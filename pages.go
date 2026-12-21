package main

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/jobs"
	"gitlab.gutocarvalho.net/open/vigia/fareja/internal/scan"
)

// The panel: the summary, the findings (an editor ignores one, or makes it an exception), the
// accounts, the new repositories, the runner, the rounds and the exceptions. Every page needs a
// viewer; every form an editor and the CSRF check (server.go).

// audit logs one change made by a person or a token (stdout, one line, quoted values): the
// database keeps only the current state (a reopened finding forgets who ignored it, a deleted
// exception leaves nothing), so the log is the trail of who did what.
func audit(by, action string, kv ...any) {
	line := "audit: by=%q action=%s"
	args := []any{by, action}
	for i := 0; i+1 < len(kv); i += 2 {
		line += " %s=%q"
		args = append(args, kv[i], fmt.Sprint(kv[i+1]))
	}
	log.Printf(line, args...)
}

const (
	pageFindings = 100 // findings on one page; the rest behind "next"
	pageList     = 200 // accounts, repositories, runner rows
)

// forgeView is a forge of the file with what the database knows of it.
type forgeView struct {
	forgeConfig
	Last  round
	Count forgeCount
}

type summaryData struct {
	Serious map[string]bool
	Forges  []forgeView
	Others  []string // forges with data that are no longer in the file
}

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	if p.Account == "" {
		s.render(w, http.StatusOK, "index.html", p)
		return
	}
	p.Nav = "summary"
	last, err := s.st.lastRounds(r.Context())
	if err != nil {
		s.fail(w, r, "rounds", err)
		return
	}
	cs, err := s.st.counts(r.Context(), s.now())
	if err != nil {
		s.fail(w, r, "counts", err)
		return
	}
	d := summaryData{Serious: scan.Serious}
	inFile := map[string]bool{}
	for _, fc := range s.settings().forges {
		inFile[fc.Name] = true
		v := forgeView{forgeConfig: fc, Last: last[fc.Name], Count: forgeCount{ByKind: map[string]int{}}}
		if c := cs[fc.Name]; c != nil {
			v.Count = *c
		}
		d.Forges = append(d.Forges, v)
	}
	for name := range last {
		if !inFile[name] {
			d.Others = append(d.Others, name)
		}
	}
	slices.Sort(d.Others)
	p.Data = d
	s.render(w, http.StatusOK, "summary.html", p)
}

// forgeParam is the ?forge= of a page: "" (every forge) or one in the file.
func (s *server) forgeParam(r *http.Request) string {
	f := r.URL.Query().Get("forge")
	if hasForge(s.settings().forges, f) {
		return f
	}
	return ""
}

// forgeURL is where a repository is seen in a browser ("" when its forge left the file).
func (s *server) forgeURL(name, path string) string {
	for _, fc := range s.settings().forges {
		if fc.Name == name {
			return fc.repoURL(path)
		}
	}
	return ""
}

type findingsData struct {
	Filter   findingFilter
	States   []string
	Kinds    []string
	Forges   []forgeConfig
	Findings []findingRow
	Total    int
	Page     int
	Prev     string // query of the previous page, "" on the first
	Next     string
	Done     string // a text key: what the last action did
	Back     string // this list's query, for the forms to come back to
}

type findingRow struct {
	finding
	URL string
}

func (s *server) handleFindings(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	p.Nav = "findings"
	q := r.URL.Query()
	ff := findingFilter{Forge: s.forgeParam(r), State: q.Get("state"), New: q.Get("new") == "1"}
	if !slices.Contains(findingStates, ff.State) {
		ff.State = stateOpen
	}
	if k := q.Get("kind"); knownKind(k) {
		ff.Kind = k
	}
	page, _ := strconv.Atoi(q.Get("page"))
	page = max(page, 1)
	fs, total, err := s.st.findings(r.Context(), ff, pageFindings, (page-1)*pageFindings)
	if err != nil {
		s.fail(w, r, "findings", err)
		return
	}
	d := findingsData{Filter: ff, States: findingStates, Kinds: scan.Kinds, Forges: s.settings().forges, Total: total, Page: page}
	for _, f := range fs {
		d.Findings = append(d.Findings, findingRow{finding: f, URL: s.forgeURL(f.Forge, f.Repo)})
	}
	link := func(n int) string {
		v := url.Values{"state": {ff.State}, "page": {strconv.Itoa(n)}}
		if ff.Forge != "" {
			v.Set("forge", ff.Forge)
		}
		if ff.Kind != "" {
			v.Set("kind", ff.Kind)
		}
		if ff.New {
			v.Set("new", "1")
		}
		return v.Encode()
	}
	d.Back = link(page)
	if page > 1 {
		d.Prev = link(page - 1)
	}
	if page*pageFindings < total {
		d.Next = link(page + 1)
	}
	switch q.Get("done") {
	case "ignored", "reopened", "excepted":
		d.Done = "done_" + q.Get("done")
	}
	p.Data = d
	s.render(w, http.StatusOK, "findings.html", p)
}

// findingID is the {id} of a finding form; 0 when it is not a number.
func findingID(r *http.Request) int64 {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		return 0
	}
	return id
}

// back is where a finding form returns: the list it came from (only its own query).
func back(r *http.Request, done string) string {
	v, _ := url.ParseQuery(r.PostFormValue("back"))
	keep := url.Values{}
	for _, k := range []string{"forge", "state", "kind", "new", "page"} {
		if x := v.Get(k); x != "" {
			keep.Set(k, x)
		}
	}
	keep.Set("done", done)
	return "/findings?" + keep.Encode()
}

func (s *server) handleIgnore(w http.ResponseWriter, r *http.Request) {
	s.setIgnored(w, r, true)
}

func (s *server) handleReopen(w http.ResponseWriter, r *http.Request) {
	s.setIgnored(w, r, false)
}

func (s *server) setIgnored(w http.ResponseWriter, r *http.Request, on bool) {
	id := findingID(r)
	u, _ := s.auth.User(r)
	err := s.st.setIgnored(r.Context(), id, on, u.Key(), s.now())
	if err == nil {
		audit(u.Key(), ignoreAction(on), "finding", id)
	}
	switch {
	case errors.Is(err, errNotFound) || id == 0:
		s.renderError(w, r, http.StatusNotFound)
	case err != nil:
		s.fail(w, r, "ignore", err)
	case on:
		http.Redirect(w, r, back(r, "ignored"), http.StatusSeeOther)
	default:
		http.Redirect(w, r, back(r, "reopened"), http.StatusSeeOther)
	}
}

// handleExceptFinding makes one finding an exception (its key): it stays expected even when its
// repository changes and it is found again.
func (s *server) handleExceptFinding(w http.ResponseWriter, r *http.Request) {
	f, err := s.st.finding(r.Context(), findingID(r))
	if errors.Is(err, errNotFound) {
		s.renderError(w, r, http.StatusNotFound)
		return
	} else if err != nil {
		s.fail(w, r, "finding", err)
		return
	}
	u, _ := s.auth.User(r)
	reason := r.PostFormValue("reason")
	if reason == "" {
		reason = "-"
	}
	e, field, _ := checkException(exception{Forge: f.Forge, Repo: f.Repo, Kind: f.Kind, Key: f.Key, Reason: reason, CreatedBy: u.Key()}, s.settings().forges)
	if field == "forge" { // its forge left the file: keep the exception for every forge
		e.Forge = ""
		e, field, _ = checkException(e, s.settings().forges)
	}
	if field != "" {
		s.renderError(w, r, http.StatusUnprocessableEntity)
		return
	}
	x, err := s.st.addException(r.Context(), e, s.now())
	if err != nil {
		s.fail(w, r, "add exception", err)
		return
	}
	auditException(x, "finding", f.ID)
	http.Redirect(w, r, back(r, "excepted"), http.StatusSeeOther)
}

type listData struct {
	Forge    string
	Forges   []forgeConfig
	Accounts []account
	Repos    []repoRow
	Unread   []repoRow
	Usage    []usageRow
	Heavy    map[string]int // by forge: its heavy_minutes
}

type repoRow struct {
	repo
	URL string
}

func (s *server) listPage(w http.ResponseWriter, r *http.Request, nav string) (page, listData) {
	p := s.newPage(w, r)
	p.Nav = nav
	return p, listData{Forge: s.forgeParam(r), Forges: s.settings().forges}
}

func (s *server) handleAccounts(w http.ResponseWriter, r *http.Request) {
	p, d := s.listPage(w, r, "accounts")
	var err error
	if d.Accounts, err = s.st.accounts(r.Context(), d.Forge, pageList); err != nil {
		s.fail(w, r, "accounts", err)
		return
	}
	p.Data = d
	s.render(w, http.StatusOK, "accounts.html", p)
}

func (s *server) handleRepos(w http.ResponseWriter, r *http.Request) {
	p, d := s.listPage(w, r, "repos")
	rows := func(rs []repo) []repoRow {
		out := []repoRow{}
		for _, x := range rs {
			out = append(out, repoRow{repo: x, URL: s.forgeURL(x.Forge, x.Path)})
		}
		return out
	}
	rs, err := s.st.newRepos(r.Context(), d.Forge, pageList)
	if err != nil {
		s.fail(w, r, "repos", err)
		return
	}
	un, err := s.st.unreadRepos(r.Context(), d.Forge, pageList)
	if err != nil {
		s.fail(w, r, "repos", err)
		return
	}
	d.Repos, d.Unread = rows(rs), rows(un)
	p.Data = d
	s.render(w, http.StatusOK, "repos.html", p)
}

func (s *server) handleRunner(w http.ResponseWriter, r *http.Request) {
	p, d := s.listPage(w, r, "runner")
	var err error
	if d.Usage, err = s.st.usage(r.Context(), d.Forge, pageList); err != nil {
		s.fail(w, r, "usage", err)
		return
	}
	d.Heavy = map[string]int{}
	for _, fc := range d.Forges {
		d.Heavy[fc.Name] = fc.heavy()
	}
	p.Data = d
	s.render(w, http.StatusOK, "runner.html", p)
}

// The rounds page: the worker's pulse, the schedule (kept in the database by goweb jobs), the
// last rounds and jobs, and "run now" for editors (every forge, or one).

type roundsData struct {
	WorkerSeen time.Time
	Schedule   string
	Forges     []forgeConfig
	Rounds     []round
	Jobs       []jobs.Job
	Queued     bool // "run now" was pressed and is waiting or running
	Already    bool // it was pressed again while waiting
}

func (s *server) handleRounds(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	p.Nav = "rounds"
	d := roundsData{Forges: s.settings().forges}
	var err error
	if d.WorkerSeen, err = s.st.jobs.WorkerLastSeen(); err != nil {
		s.fail(w, r, "worker", err)
		return
	}
	if sc, ok, err := s.st.jobs.Schedule(); err == nil && ok {
		d.Schedule = sc.Describe(jobDaily)
	}
	if d.Rounds, _, err = s.st.rounds(r.Context(), "", 30, 0); err != nil {
		s.fail(w, r, "rounds", err)
		return
	}
	if d.Jobs, err = s.st.jobs.Jobs(20); err != nil {
		s.fail(w, r, "jobs", err)
		return
	}
	d.Queued, d.Already = r.URL.Query().Get("queued") == "1", r.URL.Query().Get("queued") == "again"
	p.Data = d
	s.render(w, http.StatusOK, "rounds.html", p)
}

// handleRunNow queues a round by hand: every forge, or the one the form names. One at a time
// per choice (the key ends in @manual, freed when the job ends), run on the worker's next tick.
// "Every forge" queues one job per forge with the one-forge keys (worker.fanOut), so a forge
// already waiting or running is not queued twice.
func (s *server) handleRunNow(w http.ResponseWriter, r *http.Request) {
	u, _ := s.auth.User(r)
	now := s.now()
	name := r.PostFormValue("forge")
	if name != "" && !hasForge(s.settings().forges, name) {
		s.renderError(w, r, http.StatusUnprocessableEntity)
		return
	}
	key := jobs.ManualKey(jobRound)
	if name != "" {
		key = jobs.ManualKey(jobRound + ":" + name)
	}
	err := s.st.jobs.EnqueueWith(jobRound, key, name, u.Key(), now, now)
	if err == nil {
		forgeAll := name
		if forgeAll == "" {
			forgeAll = "(all)"
		}
		audit(u.Key(), "run-now", "forge", forgeAll)
	}
	switch {
	case errors.Is(err, jobs.ErrQueued):
		http.Redirect(w, r, "/rounds?queued=again", http.StatusSeeOther)
	case err != nil:
		s.fail(w, r, "run now", err)
	default:
		http.Redirect(w, r, "/rounds?queued=1", http.StatusSeeOther)
	}
}

type exceptionsData struct {
	Exceptions []exception
	Forges     []forgeConfig
	Kinds      []string
	Form       exception
	Error      string // a text key
}

func (s *server) handleExceptions(w http.ResponseWriter, r *http.Request) {
	s.renderExceptions(w, r, http.StatusOK, exceptionsData{})
}

func (s *server) renderExceptions(w http.ResponseWriter, r *http.Request, status int, d exceptionsData) {
	p := s.newPage(w, r)
	p.Nav = "exceptions"
	var err error
	if d.Exceptions, err = s.st.exceptions(r.Context()); err != nil {
		s.fail(w, r, "exceptions", err)
		return
	}
	d.Forges, d.Kinds = s.settings().forges, scan.Kinds
	p.Data = d
	s.render(w, status, "exceptions.html", p)
}

func (s *server) handleExceptionCreate(w http.ResponseWriter, r *http.Request) {
	u, _ := s.auth.User(r)
	e := exception{Forge: r.PostFormValue("forge"), Repo: r.PostFormValue("repo"), Kind: r.PostFormValue("kind"),
		Reason: r.PostFormValue("reason"), CreatedBy: u.Key()}
	e, field, code := checkException(e, s.settings().forges)
	if field != "" {
		s.renderExceptions(w, r, http.StatusUnprocessableEntity, exceptionsData{Form: e, Error: "exc_" + field + "_" + code})
		return
	}
	x, err := s.st.addException(r.Context(), e, s.now())
	if err != nil {
		s.fail(w, r, "add exception", err)
		return
	}
	auditException(x)
	http.Redirect(w, r, "/exceptions", http.StatusSeeOther)
}

func (s *server) handleExceptionDelete(w http.ResponseWriter, r *http.Request) {
	id := findingID(r)
	if err := s.st.deleteException(r.Context(), id); errors.Is(err, errNotFound) || id == 0 {
		s.renderError(w, r, http.StatusNotFound)
		return
	} else if err != nil {
		s.fail(w, r, "delete exception", err)
		return
	}
	u, _ := s.auth.User(r)
	audit(u.Key(), "exception-delete", "exception", id)
	http.Redirect(w, r, "/exceptions", http.StatusSeeOther)
}

func ignoreAction(on bool) string {
	if on {
		return "ignore"
	}
	return "reopen"
}

// auditException logs a new exception with what it covers (extra: where it came from).
func auditException(e exception, extra ...any) {
	kv := append([]any{"exception", e.ID, "forge", e.Forge, "repo", e.Repo, "kind", e.Kind, "key", e.Key, "reason", e.Reason}, extra...)
	audit(e.CreatedBy, "exception-add", kv...)
}
