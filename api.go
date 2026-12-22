package main

import (
	"context"
	_ "embed"
	"errors"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"gitlab.gutocarvalho.net/open/base/goweb/api"
	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/base/goweb/metrics"
	"gitlab.gutocarvalho.net/open/vigia/fareja/internal/scan"
)

// The API (/api/v1) follows goweb's API standard (docs/api-standard.md there, decisions 0008
// and 0009): reads with a token or a signed-in session, writes only with a Bearer token holding
// the route's scope (never a session: the API has no CSRF). openapi.yaml is the contract: served
// at /api/v1/openapi.json, shown on /api-docs, and held against the routes by api_test.go.
// Change both together.

//go:embed openapi.yaml
var openapiDoc []byte

const (
	scopeFindings = "findings:write" // ignore a finding, or open it again
)

// apiRoutes registers the API and returns its router (the tests hold its routes against
// openapi.yaml).
func (s *server) apiRoutes(mux *http.ServeMux) *api.Router {
	read := func(h http.Handler) http.Handler { return s.auth.RequireToken(s.tokens, auth.Viewer, h) }
	write := func(h http.HandlerFunc) http.Handler { return s.auth.RequireScope(s.tokens, scopeFindings, h) }
	r := api.NewRouter(mux, read) // unknown /api/v1 paths: JSON 404, still behind the guard
	r.Handle("GET /health", read(http.HandlerFunc(s.apiHealth)))
	r.Handle("GET /summary", read(http.HandlerFunc(s.apiSummary)))
	r.Handle("GET /findings", read(http.HandlerFunc(s.apiFindings)))
	r.Handle("GET /rounds", read(http.HandlerFunc(s.apiRounds)))
	r.Handle("GET /accounts", read(http.HandlerFunc(s.apiAccounts)))
	r.Handle("GET /repos", read(http.HandlerFunc(s.apiRepos)))
	r.Handle("GET /runner", read(http.HandlerFunc(s.apiRunner)))
	r.Handle("GET /exceptions", read(http.HandlerFunc(s.apiExceptions)))
	r.Handle("POST /findings/{id}/ignore", write(s.apiIgnore))
	r.Handle("DELETE /findings/{id}/ignore", write(s.apiReopen))
	if err := r.ServeSpec(openapiDoc); err != nil {
		panic(err) // the embedded document is checked by the tests
	}
	return r
}

func (s *server) apiFail(w http.ResponseWriter, what string, err error) {
	log.Printf("api %s: %v", what, err)
	api.Error(w, http.StatusInternalServerError, api.CodeInternal, "internal error, logged")
}

// GET /api/v1/health: the database, the worker's pulse and the config file.
func (s *server) apiHealth(w http.ResponseWriter, r *http.Request) {
	api.WriteHealth(w, s.health(r.Context()))
}

// newMetrics is what /metrics shows (goweb metrics): the requests and the health's checks.
func (s *server) newMetrics() *metrics.Registry {
	m := metrics.New(appName, version)
	m.Health(s.health)
	return m
}

// health is the answer of /api/v1/health, read by /metrics too.
func (s *server) health(ctx context.Context) api.Health {
	h := api.Health{App: appName, Version: version, Checks: map[string]api.Check{}}
	now := s.now()
	if err := s.st.db.PingContext(ctx); err != nil {
		log.Printf("health: database: %v", err)
		h.Checks["database"] = api.Check{Status: api.StatusDown, Detail: "unreachable"}
	} else {
		h.Checks["database"] = api.Check{Status: api.StatusOK, At: api.Time(now)}
	}
	seen, err := s.st.jobs.WorkerLastSeen()
	switch {
	case err != nil:
		h.Checks["worker"] = api.Check{Status: api.StatusDegraded, Detail: "unknown"}
	case seen.IsZero():
		h.Checks["worker"] = api.Check{Status: api.StatusDegraded, Detail: "has not run yet"}
	case now.Sub(seen) > 3*workerTick:
		h.Checks["worker"] = api.Check{Status: api.StatusDegraded, Detail: "late", At: api.Time(seen)}
	default:
		h.Checks["worker"] = api.Check{Status: api.StatusOK, At: api.Time(seen)}
	}
	if s.rl != nil {
		_, st := s.rl.Current()
		c := api.Check{Status: api.StatusOK, At: api.Time(st.LoadedAt)}
		if st.Err != nil || st.FromLastGood {
			c = api.Check{Status: api.StatusDegraded, Detail: "the file was refused; the last good one is in use", At: api.Time(st.LoadedAt)}
		}
		h.Checks["config"] = c
	}
	return h
}

type apiRound struct {
	ID          int64   `json:"id"`
	Forge       string  `json:"forge"`
	State       string  `json:"state"`
	Seed        bool    `json:"first_round"`
	By          string  `json:"created_by"`
	StartedAt   *string `json:"started_at"`
	FinishedAt  *string `json:"finished_at"`
	Repos       int     `json:"repos"`
	Read        int     `json:"read"`
	Failed      int     `json:"failed"`
	TooBig      int     `json:"too_big"`
	Partial     int     `json:"partial"`
	Findings    int     `json:"findings"`
	NewFindings int     `json:"new_findings"`
	Gone        int     `json:"gone"`
	NewAccounts int     `json:"new_accounts"`
	NewRepos    int     `json:"new_repos"`
	Problems    int     `json:"problems"`
	Error       string  `json:"error"`
}

func apiRoundOf(r round) *apiRound {
	if r.ID == 0 {
		return nil
	}
	return &apiRound{ID: r.ID, Forge: r.Forge, State: r.State, Seed: r.Seed, By: r.By, StartedAt: api.Time(r.Started),
		FinishedAt: api.Time(r.Finished), Repos: r.Repos, Read: r.Read, Failed: r.Failed, TooBig: r.TooBig, Partial: r.Partial,
		Findings: r.Findings, NewFindings: r.New, Gone: r.Gone, NewAccounts: r.Accounts, NewRepos: r.NewRepos,
		Problems: r.Problems, Error: r.Error}
}

type apiForge struct {
	Name            string         `json:"name"`
	Kind            string         `json:"kind"`
	URL             string         `json:"url"`
	LastRound       *apiRound      `json:"last_round"`
	Open            int            `json:"open"`
	Serious         int            `json:"serious"`
	New             int            `json:"new"`
	ByKind          map[string]int `json:"by_kind"`
	PendingAccounts int            `json:"pending_accounts"`
	NewRepos7d      int            `json:"new_repos_7d"`
}

// GET /api/v1/summary: each forge of the file, its last round and what is open.
func (s *server) apiSummary(w http.ResponseWriter, r *http.Request) {
	last, err := s.st.lastRounds(r.Context())
	if err != nil {
		s.apiFail(w, "rounds", err)
		return
	}
	cs, err := s.st.counts(r.Context(), s.now())
	if err != nil {
		s.apiFail(w, "counts", err)
		return
	}
	out := []apiForge{}
	for _, fc := range s.settings().forges {
		f := apiForge{Name: fc.Name, Kind: fc.Kind, URL: fc.URL, LastRound: apiRoundOf(last[fc.Name]), ByKind: map[string]int{}}
		if c := cs[fc.Name]; c != nil {
			f.Open, f.Serious, f.New, f.ByKind, f.PendingAccounts, f.NewRepos7d = c.Open, c.Serious, c.New, c.ByKind, c.Pending, c.NewRepos
		}
		out = append(out, f)
	}
	api.JSON(w, http.StatusOK, struct {
		Version string     `json:"version"`
		Forges  []apiForge `json:"forges"`
	}{version, out})
}

type apiFinding struct {
	ID        int64   `json:"id"`
	Forge     string  `json:"forge"`
	Key       string  `json:"key"`
	Kind      string  `json:"kind"`
	Serious   bool    `json:"serious"`
	Repo      string  `json:"repo"`
	URL       string  `json:"url"`
	Detail    string  `json:"detail"`
	State     string  `json:"state"`
	Baseline  bool    `json:"baseline"`
	FirstSeen *string `json:"first_seen"`
	LastSeen  *string `json:"last_seen"`
	GoneAt    *string `json:"gone_at"`
	IgnoredAt *string `json:"ignored_at"`
	IgnoredBy string  `json:"ignored_by"`
}

func (s *server) apiFindingOf(f finding) apiFinding {
	return apiFinding{ID: f.ID, Forge: f.Forge, Key: f.Key, Kind: f.Kind, Serious: f.Serious(), Repo: f.Repo,
		URL: s.forgeURL(f.Forge, f.Repo), Detail: f.Detail, State: f.State(), Baseline: f.Baseline,
		FirstSeen: api.Time(f.FirstSeen), LastSeen: api.Time(f.LastSeen), GoneAt: api.Time(f.GoneAt),
		IgnoredAt: api.Time(f.IgnoredAt), IgnoredBy: f.IgnoredBy}
}

// badParam answers 400 naming the parameter.
func badParam(w http.ResponseWriter, msg string) {
	api.Error(w, http.StatusBadRequest, api.CodeBadParameter, msg)
}

// GET /api/v1/findings?forge=&state=open&kind=&new=true&limit=50&offset=0: newest first.
func (s *server) apiFindings(w http.ResponseWriter, r *http.Request) {
	pg, err := api.ParsePage(r)
	if err != nil {
		badParam(w, err.Error())
		return
	}
	q := r.URL.Query()
	ff := findingFilter{Forge: q.Get("forge"), State: q.Get("state"), Kind: q.Get("kind")}
	switch q.Get("new") {
	case "", "false":
	case "true":
		ff.New = true
	default:
		badParam(w, "new is true or false")
		return
	}
	switch {
	case ff.Forge != "" && !hasForge(s.settings().forges, ff.Forge):
		badParam(w, "forge is the name of a forge in the config file")
		return
	case ff.State != "" && !slices.Contains(findingStates, ff.State):
		badParam(w, "state is one of "+strings.Join(findingStates, ", "))
		return
	case ff.Kind != "" && !knownKind(ff.Kind):
		badParam(w, "kind is one of "+strings.Join(scan.Kinds, ", "))
		return
	}
	fs, total, err := s.st.findings(r.Context(), ff, pg.Limit, pg.Offset)
	if err != nil {
		s.apiFail(w, "findings", err)
		return
	}
	out := []apiFinding{}
	for _, f := range fs {
		out = append(out, s.apiFindingOf(f))
	}
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		api.List
		Findings []apiFinding `json:"findings"`
	}{version, api.List{Total: total, Limit: pg.Limit, Offset: pg.Offset}, out})
}

// GET /api/v1/rounds?forge=&limit=50&offset=0: newest first.
func (s *server) apiRounds(w http.ResponseWriter, r *http.Request) {
	pg, err := api.ParsePage(r)
	if err != nil {
		badParam(w, err.Error())
		return
	}
	name := r.URL.Query().Get("forge")
	if name != "" && !hasForge(s.settings().forges, name) {
		badParam(w, "forge is the name of a forge in the config file")
		return
	}
	rs, total, err := s.st.rounds(r.Context(), name, pg.Limit, pg.Offset)
	if err != nil {
		s.apiFail(w, "rounds", err)
		return
	}
	out := []*apiRound{}
	for _, x := range rs {
		out = append(out, apiRoundOf(x))
	}
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		api.List
		Rounds []*apiRound `json:"rounds"`
	}{version, api.List{Total: total, Limit: pg.Limit, Offset: pg.Offset}, out})
}

// who names the token that wrote, for ignored_by.
func who(r *http.Request) string {
	if t, ok := auth.TokenFrom(r); ok {
		return "token:" + t.Name
	}
	return "token"
}

// POST /api/v1/findings/{id}/ignore: needs findings:write.
func (s *server) apiIgnore(w http.ResponseWriter, r *http.Request) { s.apiSetIgnored(w, r, true) }

// DELETE /api/v1/findings/{id}/ignore: open it again; needs findings:write.
func (s *server) apiReopen(w http.ResponseWriter, r *http.Request) { s.apiSetIgnored(w, r, false) }

func (s *server) apiSetIgnored(w http.ResponseWriter, r *http.Request, on bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		badParam(w, "id is a positive number")
		return
	}
	by := who(r)
	if err := s.st.setIgnored(r.Context(), id, on, by, s.now()); errors.Is(err, errNotFound) {
		api.Error(w, http.StatusNotFound, api.CodeNotFound, "no such finding")
		return
	} else if err != nil {
		s.apiFail(w, "ignore", err)
		return
	}
	audit(by, ignoreAction(on), "finding", id)
	f, err := s.st.finding(r.Context(), id)
	if err != nil {
		s.apiFail(w, "finding", err)
		return
	}
	api.JSON(w, http.StatusOK, struct {
		Version string     `json:"version"`
		Finding apiFinding `json:"finding"`
	}{version, s.apiFindingOf(f)})
}

// listQuery reads a list's page and its forge parameter (a name from the file, or empty); false
// when it answered 400.
func (s *server) listQuery(w http.ResponseWriter, r *http.Request) (api.Page, string, bool) {
	pg, err := api.ParsePage(r)
	if err != nil {
		badParam(w, err.Error())
		return pg, "", false
	}
	name := r.URL.Query().Get("forge")
	if name != "" && !hasForge(s.settings().forges, name) {
		badParam(w, "forge is the name of a forge in the config file")
		return pg, "", false
	}
	return pg, name, true
}

type apiAccount struct {
	Forge     string  `json:"forge"`
	Name      string  `json:"name"`
	Domain    string  `json:"domain"`
	State     string  `json:"state"`
	Pending   bool    `json:"pending"`
	Admin     bool    `json:"admin"`
	Created   *string `json:"created"`
	FirstSeen *string `json:"first_seen"`
	Baseline  bool    `json:"baseline"`
}

// GET /api/v1/accounts?forge=&limit=50&offset=0: waiting for approval first, then the newest.
func (s *server) apiAccounts(w http.ResponseWriter, r *http.Request) {
	pg, name, ok := s.listQuery(w, r)
	if !ok {
		return
	}
	as, total, err := s.st.accountsPage(r.Context(), name, pg.Limit, pg.Offset)
	if err != nil {
		s.apiFail(w, "accounts", err)
		return
	}
	out := []apiAccount{}
	for _, a := range as {
		out = append(out, apiAccount{Forge: a.Forge, Name: a.Name, Domain: a.Domain, State: a.State, Pending: a.Pending,
			Admin: a.Admin, Created: api.Time(a.Created), FirstSeen: api.Time(a.FirstSeen), Baseline: a.Baseline})
	}
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		api.List
		Accounts []apiAccount `json:"accounts"`
	}{version, api.List{Total: total, Limit: pg.Limit, Offset: pg.Offset}, out})
}

type apiRepo struct {
	Forge        string  `json:"forge"`
	Path         string  `json:"path"`
	URL          string  `json:"url"`
	Visibility   string  `json:"visibility"`
	ImportURL    string  `json:"import_url"`
	SizeKB       int64   `json:"size_kb"`
	Created      *string `json:"created"`
	FirstSeen    *string `json:"first_seen"`
	LastActivity *string `json:"last_activity"`
	Content      string  `json:"content"`
	ReadAt       *string `json:"read_at"`
	Gone         bool    `json:"gone"`
}

// GET /api/v1/repos?list=new|unread&forge=&limit=50&offset=0: the panel's two lists.
func (s *server) apiRepos(w http.ResponseWriter, r *http.Request) {
	pg, name, ok := s.listQuery(w, r)
	if !ok {
		return
	}
	list := r.URL.Query().Get("list")
	if list == "" {
		list = repoListNew
	}
	if _, known := repoLists[list]; !known {
		badParam(w, "list is new or unread")
		return
	}
	rs, total, err := s.st.reposPage(r.Context(), list, name, pg.Limit, pg.Offset)
	if err != nil {
		s.apiFail(w, "repos", err)
		return
	}
	out := []apiRepo{}
	for _, x := range rs {
		out = append(out, apiRepo{Forge: x.Forge, Path: x.Path, URL: s.forgeURL(x.Forge, x.Path), Visibility: x.Visibility,
			ImportURL: x.ImportURL, SizeKB: x.SizeKB, Created: api.Time(x.Created), FirstSeen: api.Time(x.FirstSeen),
			LastActivity: api.Time(x.LastActivity), Content: x.Content, ReadAt: api.Time(x.ReadAt), Gone: x.Gone})
	}
	api.JSON(w, http.StatusOK, struct {
		Version  string `json:"version"`
		RepoList string `json:"list"`
		api.List
		Repos []apiRepo `json:"repos"`
	}{version, list, api.List{Total: total, Limit: pg.Limit, Offset: pg.Offset}, out})
}

type apiUsage struct {
	Forge        string  `json:"forge"`
	Repo         string  `json:"repo"`
	URL          string  `json:"url"`
	Runs         int     `json:"runs"`
	Minutes      int     `json:"minutes"`
	HeavyMinutes int     `json:"heavy_minutes"`
	At           *string `json:"at"`
}

// GET /api/v1/runner?forge=&limit=50&offset=0: the runner's use in the 24 h before each forge's
// last complete round, heaviest first.
func (s *server) apiRunner(w http.ResponseWriter, r *http.Request) {
	pg, name, ok := s.listQuery(w, r)
	if !ok {
		return
	}
	us, total, err := s.st.usagePage(r.Context(), name, pg.Limit, pg.Offset)
	if err != nil {
		s.apiFail(w, "usage", err)
		return
	}
	heavy := map[string]int{}
	for _, fc := range s.settings().forges {
		heavy[fc.Name] = fc.heavy()
	}
	out := []apiUsage{}
	for _, u := range us {
		out = append(out, apiUsage{Forge: u.Forge, Repo: u.Repo, URL: s.forgeURL(u.Forge, u.Repo), Runs: u.Runs,
			Minutes: u.Minutes, HeavyMinutes: heavy[u.Forge], At: api.Time(u.At)})
	}
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		api.List
		Usage []apiUsage `json:"usage"`
	}{version, api.List{Total: total, Limit: pg.Limit, Offset: pg.Offset}, out})
}

type apiException struct {
	ID        int64   `json:"id"`
	Forge     string  `json:"forge"`
	Repo      string  `json:"repo"`
	Kind      string  `json:"kind"`
	Key       string  `json:"key"`
	Reason    string  `json:"reason"`
	CreatedBy string  `json:"created_by"`
	CreatedAt *string `json:"created_at"`
}

// GET /api/v1/exceptions?forge=&limit=50&offset=0: what is never news, by forge and repository.
// forge= keeps the exceptions that apply to that forge (its own and the ones for every forge).
func (s *server) apiExceptions(w http.ResponseWriter, r *http.Request) {
	pg, name, ok := s.listQuery(w, r)
	if !ok {
		return
	}
	es, err := s.st.exceptions(r.Context()) // a short list, written by people: paged here
	if err != nil {
		s.apiFail(w, "exceptions", err)
		return
	}
	out := []apiException{}
	for _, e := range es {
		if name != "" && e.Forge != "" && e.Forge != name {
			continue
		}
		out = append(out, apiException{ID: e.ID, Forge: e.Forge, Repo: e.Repo, Kind: e.Kind, Key: e.Key, Reason: e.Reason,
			CreatedBy: e.CreatedBy, CreatedAt: api.Time(e.CreatedAt)})
	}
	total := len(out)
	out = out[min(pg.Offset, total):min(pg.Offset+pg.Limit, total)]
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		api.List
		Exceptions []apiException `json:"exceptions"`
	}{version, api.List{Total: total, Limit: pg.Limit, Offset: pg.Offset}, out})
}
