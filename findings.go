package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/dbkit"
	"gitlab.gutocarvalho.net/open/vigia/fareja/internal/scan"
)

// Finding states, as the pages and the API name them. "excepted" is an open finding that an
// exception covers: expected, not worth a look.
const (
	stateOpen     = "open"
	stateIgnored  = "ignored"
	stateExcepted = "excepted"
	stateGone     = "gone"
	stateAll      = "all"
)

var findingStates = []string{stateOpen, stateIgnored, stateExcepted, stateGone, stateAll}

// finding is one row of findings, as shown.
type finding struct {
	ID        int64
	Forge     string
	Key       string
	Kind      string
	Repo      string
	Detail    string
	FirstSeen time.Time
	LastSeen  time.Time
	GoneAt    time.Time
	Baseline  bool
	IgnoredAt time.Time
	IgnoredBy string
	Excepted  bool
}

func (f finding) State() string {
	switch {
	case !f.GoneAt.IsZero():
		return stateGone
	case !f.IgnoredAt.IsZero():
		return stateIgnored
	case f.Excepted:
		return stateExcepted
	}
	return stateOpen
}

func (f finding) Serious() bool { return scan.Serious[f.Kind] }

// excepted is the SQL test for "an exception covers this finding" (alias f). An exception
// names one finding (finding_key), or a repository (exact) or a group (ending in /), and
// optionally a kind and a forge.
const excepted = `EXISTS (SELECT 1 FROM exceptions e WHERE (e.forge = '' OR e.forge = f.forge)
  AND (e.kind = '' OR e.kind = f.kind) AND (e.finding_key = '' OR e.finding_key = f.key)
  AND (f.repo = e.repo OR (substr(e.repo, length(e.repo), 1) = '/' AND substr(f.repo, 1, length(e.repo)) = e.repo)))`

// findingFilter selects findings for a page or the API.
type findingFilter struct {
	Forge string
	State string // one of findingStates; "" = open
	Kind  string
	New   bool // only what was news (not baseline)
}

func (ff findingFilter) where() (string, []any) {
	var (
		conds []string
		args  []any
	)
	switch ff.State {
	case stateIgnored:
		conds = append(conds, `f.gone_at IS NULL AND f.ignored_at IS NOT NULL`)
	case stateExcepted:
		conds = append(conds, `f.gone_at IS NULL AND f.ignored_at IS NULL AND `+excepted)
	case stateGone:
		conds = append(conds, `f.gone_at IS NOT NULL`)
	case stateAll:
	default:
		conds = append(conds, `f.gone_at IS NULL AND f.ignored_at IS NULL AND NOT `+excepted)
	}
	if ff.Forge != "" {
		conds, args = append(conds, `f.forge = ?`), append(args, ff.Forge)
	}
	if ff.Kind != "" {
		conds, args = append(conds, `f.kind = ?`), append(args, ff.Kind)
	}
	if ff.New {
		conds = append(conds, `f.baseline = 0`)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

const findingCols = `f.id, f.forge, f.key, f.kind, f.repo, f.detail, f.first_seen, f.last_seen, f.gone_at, f.baseline,
  f.ignored_at, f.ignored_by, ` + excepted

func scanFinding(sc interface{ Scan(...any) error }) (finding, error) {
	var (
		f                          finding
		first, last, gone, ignored sql.NullString
		baseline                   int
		exc                        bool
	)
	err := sc.Scan(&f.ID, &f.Forge, &f.Key, &f.Kind, &f.Repo, &f.Detail, &first, &last, &gone, &baseline, &ignored, &f.IgnoredBy, &exc)
	f.FirstSeen, f.LastSeen, f.GoneAt, f.IgnoredAt = dbkit.ParseTime(first), dbkit.ParseTime(last), dbkit.ParseTime(gone), dbkit.ParseTime(ignored)
	f.Baseline, f.Excepted = baseline == 1, exc
	return f, err
}

// findings is one page of findings, serious kinds first then newest, and how many match.
func (s *store) findings(ctx context.Context, ff findingFilter, limit, offset int) ([]finding, int, error) {
	where, args := ff.where()
	var total int
	if err := s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM findings f`+where), args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+findingCols+` FROM findings f`+where+`
  ORDER BY f.first_seen DESC, f.id DESC LIMIT ? OFFSET ?`), append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []finding{}
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, f)
	}
	return out, total, rows.Err()
}

func (s *store) finding(ctx context.Context, id int64) (finding, error) {
	f, err := scanFinding(s.db.QueryRowContext(ctx, s.q(`SELECT `+findingCols+` FROM findings f WHERE f.id = ?`), id))
	if errors.Is(err, sql.ErrNoRows) {
		return f, errNotFound
	}
	return f, err
}

// setIgnored marks a finding as fine (on) or open again (off).
func (s *store) setIgnored(ctx context.Context, id int64, on bool, by string, at time.Time) error {
	var res sql.Result
	var err error
	if on {
		res, err = s.db.ExecContext(ctx, s.q(`UPDATE findings SET ignored_at = ?, ignored_by = ? WHERE id = ?`), dbTime(at), by, id)
	} else {
		res, err = s.db.ExecContext(ctx, s.q(`UPDATE findings SET ignored_at = NULL, ignored_by = '' WHERE id = ?`), id)
	}
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return errNotFound
	}
	return nil
}

// forgeCount is the open findings of one forge by kind, and the rest of its summary.
type forgeCount struct {
	Open     int
	Serious  int
	New      int // open and not baseline
	ByKind   map[string]int
	Pending  int // accounts waiting for approval
	NewRepos int // first seen in the last 7 days, after the forge's first round
}

// querier is what counts reads through: the database, or the transaction of a round.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// counts is the summary of every forge that has data, by name.
func (s *store) counts(ctx context.Context, now time.Time) (map[string]*forgeCount, error) {
	return s.countsOn(ctx, s.db, now)
}

// countsOn is counts read through db or a transaction (a round's, before its commit).
func (s *store) countsOn(ctx context.Context, db querier, now time.Time) (map[string]*forgeCount, error) {
	out := map[string]*forgeCount{}
	get := func(name string) *forgeCount {
		if out[name] == nil {
			out[name] = &forgeCount{ByKind: map[string]int{}}
		}
		return out[name]
	}
	where, args := findingFilter{}.where()
	rows, err := db.QueryContext(ctx, s.q(`SELECT f.forge, f.kind, f.baseline, COUNT(*) FROM findings f`+where+` GROUP BY f.forge, f.kind, f.baseline`), args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var (
			name, kind string
			baseline   int
			n          int
		)
		if err := rows.Scan(&name, &kind, &baseline, &n); err != nil {
			rows.Close()
			return nil, err
		}
		c := get(name)
		c.Open += n
		c.ByKind[kind] += n
		if scan.Serious[kind] {
			c.Serious += n
		}
		if baseline == 0 {
			c.New += n
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	type grouped struct {
		query string
		args  []any
		set   func(*forgeCount, int)
	}
	for _, g := range []grouped{
		{`SELECT forge, COUNT(*) FROM accounts WHERE pending = 1 GROUP BY forge`, nil, func(c *forgeCount, n int) { c.Pending = n }},
		{`SELECT r.forge, COUNT(*) FROM repos r WHERE r.gone_at IS NULL AND r.first_seen >= ?
  AND r.first_round > (SELECT MIN(x.id) FROM rounds x WHERE x.forge = r.forge AND x.state = 'complete') GROUP BY r.forge`,
			[]any{dbTime(now.Add(-7 * 24 * time.Hour))}, func(c *forgeCount, n int) { c.NewRepos = n }},
	} {
		rows, err := db.QueryContext(ctx, s.q(g.query), g.args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var (
				name string
				n    int
			)
			if err := rows.Scan(&name, &n); err != nil {
				rows.Close()
				return nil, err
			}
			g.set(get(name), n)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// exception is one row of exceptions.
type exception struct {
	ID        int64
	Forge     string // "" = every forge
	Repo      string // a repository, or a group ending in /
	Kind      string // "" = every kind
	Key       string // one finding; "" = all that match the rest
	Reason    string
	CreatedBy string
	CreatedAt time.Time
}

func (s *store) exceptions(ctx context.Context) ([]exception, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, forge, repo, kind, finding_key, reason, created_by, created_at FROM exceptions ORDER BY forge, repo, kind, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []exception{}
	for rows.Next() {
		var (
			e  exception
			at sql.NullString
		)
		if err := rows.Scan(&e.ID, &e.Forge, &e.Repo, &e.Kind, &e.Key, &e.Reason, &e.CreatedBy, &at); err != nil {
			return nil, err
		}
		e.CreatedAt = dbkit.ParseTime(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// maxReason is the most characters of an exception's reason.
const maxReason = 300

// checkException trims an exception and names what is wrong with it ("" when fine): the
// form's and the API's field codes.
func checkException(e exception, forges []forgeConfig) (exception, string, string) {
	e.Forge, e.Repo, e.Kind, e.Reason = strings.TrimSpace(e.Forge), strings.TrimSpace(e.Repo), strings.TrimSpace(e.Kind), strings.TrimSpace(e.Reason)
	switch {
	case e.Forge != "" && !hasForge(forges, e.Forge):
		return e, "forge", "unknown"
	case e.Kind != "" && !knownKind(e.Kind):
		return e, "kind", "unknown"
	case e.Repo == "" && e.Key == "":
		return e, "repo", "empty" // an exception for everything would hide the whole forge
	case strings.ContainsAny(e.Repo, "\x00\r\n") || len(e.Repo) > scan.MaxText:
		return e, "repo", "invalid"
	case e.Reason == "":
		return e, "reason", "empty"
	case len([]rune(e.Reason)) > maxReason:
		return e, "reason", "too_long"
	}
	return e, "", ""
}

func hasForge(forges []forgeConfig, name string) bool {
	for _, f := range forges {
		if f.Name == name {
			return true
		}
	}
	return false
}

func (s *store) addException(ctx context.Context, e exception, at time.Time) (exception, error) {
	e.CreatedAt = at.UTC().Truncate(time.Second)
	err := s.db.QueryRowContext(ctx, s.q(`INSERT INTO exceptions (forge, repo, kind, finding_key, reason, created_by, created_at)
  VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id`), e.Forge, e.Repo, e.Kind, e.Key, e.Reason, e.CreatedBy, dbTime(at)).Scan(&e.ID)
	return e, err
}

func (s *store) deleteException(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, s.q(`DELETE FROM exceptions WHERE id = ?`), id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return errNotFound
	}
	return nil
}

// account is one row of accounts.
type account struct {
	Forge     string
	Name      string
	Domain    string
	State     string
	Pending   bool
	Admin     bool
	Created   time.Time
	FirstSeen time.Time
	Baseline  bool // seen on the forge's first round
}

// accounts: the ones waiting for approval first, then the newest seen.
func (s *store) accounts(ctx context.Context, forgeName string, limit int) ([]account, error) {
	as, _, err := s.accountsPage(ctx, forgeName, limit, 0)
	return as, err
}

// accountsPage is accounts with an offset and the total that match (the API's list).
func (s *store) accountsPage(ctx context.Context, forgeName string, limit, offset int) ([]account, int, error) {
	where, args := "", []any{}
	if forgeName != "" {
		where, args = ` WHERE a.forge = ?`, []any{forgeName}
	}
	var total int
	if err := s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM accounts a`+where), args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT a.forge, a.name, a.domain, a.state, a.pending, a.admin, a.created, a.first_seen,
  a.first_round = (SELECT MIN(x.id) FROM rounds x WHERE x.forge = a.forge AND x.state = 'complete')
  FROM accounts a`+where+` ORDER BY a.pending DESC, a.created DESC, a.name LIMIT ? OFFSET ?`), append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []account{}
	for rows.Next() {
		var (
			a              account
			pending, admin int
			created, first sql.NullString
			baseline       sql.NullBool
		)
		if err := rows.Scan(&a.Forge, &a.Name, &a.Domain, &a.State, &pending, &admin, &created, &first, &baseline); err != nil {
			return nil, 0, err
		}
		a.Pending, a.Admin, a.Baseline = pending == 1, admin == 1, baseline.Bool
		a.Created, a.FirstSeen = dbkit.ParseTime(created), dbkit.ParseTime(first)
		out = append(out, a)
	}
	return out, total, rows.Err()
}

// repo is one row of repos.
type repo struct {
	Forge        string
	Path         string
	Visibility   string
	ImportURL    string
	SizeKB       int64
	Created      time.Time
	FirstSeen    time.Time
	LastActivity time.Time
	Content      string // read | partial | failed | too_big | "" (empty, or not changed since)
	ReadAt       time.Time
	Gone         bool
}

func (r repo) SizeMB() int64 { return r.SizeKB / 1024 }

// The two lists of repositories: the panel's page and the API's ?list=.
const (
	repoListNew    = "new"    // first seen after their forge's first round, newest first
	repoListUnread = "unread" // content not read in full (failed, too big, partial), largest first
)

var repoLists = map[string][2]string{ // list -> condition, order
	repoListNew:    {`r.first_round > (SELECT MIN(x.id) FROM rounds x WHERE x.forge = r.forge AND x.state = 'complete')`, `r.first_seen DESC, r.path`},
	repoListUnread: {`r.gone_at IS NULL AND r.content IN ('failed', 'too_big', 'partial')`, `r.size_kb DESC, r.path`},
}

// newRepos: the repositories first seen after their forge's first round, newest first.
func (s *store) newRepos(ctx context.Context, forgeName string, limit int) ([]repo, error) {
	rs, _, err := s.reposPage(ctx, repoListNew, forgeName, limit, 0)
	return rs, err
}

// unreadRepos: the repositories whose content could not be read in full, largest first.
func (s *store) unreadRepos(ctx context.Context, forgeName string, limit int) ([]repo, error) {
	rs, _, err := s.reposPage(ctx, repoListUnread, forgeName, limit, 0)
	return rs, err
}

// reposPage is one of repoLists with an offset and the total that match.
func (s *store) reposPage(ctx context.Context, list, forgeName string, limit, offset int) ([]repo, int, error) {
	l, ok := repoLists[list]
	if !ok {
		return nil, 0, fmt.Errorf("no repository list %q", list)
	}
	cond, args := l[0], []any{}
	if forgeName != "" {
		cond, args = cond+` AND r.forge = ?`, []any{forgeName}
	}
	var total int
	if err := s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM repos r WHERE `+cond), args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT r.forge, r.path, r.visibility, r.import_url, r.size_kb, r.created, r.first_seen,
  r.last_activity, r.content, r.read_at, r.gone_at IS NOT NULL FROM repos r WHERE `+cond+` ORDER BY `+l[1]+` LIMIT ? OFFSET ?`), append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []repo{}
	for rows.Next() {
		var (
			r                              repo
			created, first, activity, read sql.NullString
		)
		if err := rows.Scan(&r.Forge, &r.Path, &r.Visibility, &r.ImportURL, &r.SizeKB, &created, &first, &activity, &r.Content, &read, &r.Gone); err != nil {
			return nil, 0, err
		}
		r.Created, r.FirstSeen, r.LastActivity, r.ReadAt = dbkit.ParseTime(created), dbkit.ParseTime(first), dbkit.ParseTime(activity), dbkit.ParseTime(read)
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// usageRow is one repository's use of the shared runner in the 24 h before a round.
type usageRow struct {
	Forge   string
	Repo    string
	Runs    int
	Minutes int
	At      time.Time // the round's start
}

// usage is the runner's use as the last complete round of each forge saw it, heaviest first.
func (s *store) usage(ctx context.Context, forgeName string, limit int) ([]usageRow, error) {
	us, _, err := s.usagePage(ctx, forgeName, limit, 0)
	return us, err
}

// usagePage is usage with an offset and the total that match.
func (s *store) usagePage(ctx context.Context, forgeName string, limit, offset int) ([]usageRow, int, error) {
	cond, args := "", []any{}
	if forgeName != "" {
		cond, args = ` AND u.forge = ?`, []any{forgeName}
	}
	from := ` FROM usage u JOIN rounds r ON r.id = u.round_id
  WHERE u.round_id IN (SELECT MAX(id) FROM rounds WHERE state = 'complete' GROUP BY forge)` + cond
	var total int
	if err := s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*)`+from), args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT u.forge, u.repo, u.runs, u.minutes, r.started_at`+from+`
  ORDER BY u.minutes DESC, u.runs DESC, u.repo LIMIT ? OFFSET ?`), append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []usageRow{}
	for rows.Next() {
		var (
			u  usageRow
			at sql.NullString
		)
		if err := rows.Scan(&u.Forge, &u.Repo, &u.Runs, &u.Minutes, &at); err != nil {
			return nil, 0, err
		}
		u.At = dbkit.ParseTime(at)
		out = append(out, u)
	}
	return out, total, rows.Err()
}

func knownKind(k string) bool { return slices.Contains(scan.Kinds, k) }

func kindsList() []string { return scan.Kinds }
