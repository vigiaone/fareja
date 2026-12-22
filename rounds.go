package main

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/dbkit"
	"gitlab.gutocarvalho.net/open/vigia/fareja/internal/scan"
)

// A round is saved in one transaction, after it ran: never across network calls. The rules:
//
//   - A finding is new the first time its key is ever stored for that forge. It is baseline (not
//     news) when the forge was never fully looked at before (the first complete round, the seed),
//     or when it comes from a source that had never been checked in full on a repository that
//     already existed: a repository that failed during the seed does not raise everything it
//     holds on its first good read.
//   - A finding goes away only when its source was checked in full this round and did not find
//     it, or when its repository is gone. A round stopped midway retires nothing.
//   - Since, for accounts and new repositories, is the start of the last complete round, and a
//     repository's content counts as read from the start of the round that read it.

// Round states.
const (
	roundComplete    = "complete"
	roundInterrupted = "interrupted" // stopped midway (shutdown, timeout): what it found stands
	roundFailed      = "failed"      // the forge could not be listed
)

// round is one row of rounds.
type round struct {
	ID       int64
	Forge    string
	Started  time.Time
	Finished time.Time
	By       string
	State    string
	Seed     bool
	Repos    int
	Read     int
	Failed   int
	TooBig   int
	Partial  int
	Findings int // seen this round
	New      int // stored for the first time and not baseline
	Gone     int
	Accounts int // new accounts (not baseline)
	NewRepos int
	Problems int
	Error    string // why it failed, a code (roundErrNoToken...): the details are in the worker's log
}

// Why a round failed, stored as a code and translated on the page (round_err_<code>); the
// forge's own words go to the worker's log only. 0.2.0 stored English sentences: oldRoundErrors
// reads them back as their codes.
const (
	roundErrNoToken    = "no_token"    // the forge's reader could not be built (its token)
	roundErrListFailed = "list_failed" // the forge could not be listed
)

var roundErrorText = map[string]string{ // for the job's result, which is English
	roundErrNoToken:    "no token (see the worker's log)",
	roundErrListFailed: "the forge could not be listed (see the worker's log)",
}

var oldRoundErrors = map[string]string{
	"no token (see the worker's log)":                      roundErrNoToken,
	"the forge could not be listed (see the worker's log)": roundErrListFailed,
}

func (r round) Seconds() int { return int(r.Finished.Sub(r.Started).Seconds()) }

// roundStart is what the next round of a forge needs from the last ones.
type roundStart struct {
	Since time.Time            // start of the last complete round (zero: never)
	Read  map[string]time.Time // by path: when its content was last read
}

func (s *store) roundStart(ctx context.Context, forgeName string) (roundStart, error) {
	rs := roundStart{Read: map[string]time.Time{}}
	var since sql.NullString
	if err := s.db.QueryRowContext(ctx, s.q(`SELECT MAX(started_at) FROM rounds WHERE forge = ? AND state = ?`),
		forgeName, roundComplete).Scan(&since); err != nil {
		return rs, err
	}
	rs.Since = dbkit.ParseTime(since)
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT path, read_at FROM repos WHERE forge = ? AND gone_at IS NULL
  AND content IN ('read', 'partial') AND read_at IS NOT NULL`), forgeName)
	if err != nil {
		return rs, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			path string
			at   sql.NullString
		)
		if err := rows.Scan(&path, &at); err != nil {
			return rs, err
		}
		rs.Read[path] = dbkit.ParseTime(at)
	}
	return rs, rows.Err()
}

// lastRound is when any round last started (the worker's LastRun): zero when none did.
func (s *store) lastRound(ctx context.Context) (time.Time, error) {
	var at sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT MAX(started_at) FROM rounds`).Scan(&at)
	return dbkit.ParseTime(at), err
}

// saveFailedRound records a round that could not list the forge.
func (s *store) saveFailedRound(ctx context.Context, forgeName, by string, started, finished time.Time, why string) (round, error) {
	r := round{Forge: forgeName, By: by, Started: started, Finished: finished, State: roundFailed, Error: why}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return r, err
	}
	defer tx.Rollback() // #nosec G104 -- after Commit it is a no-op
	if err := tx.QueryRowContext(ctx, s.q(`INSERT INTO rounds (forge, started_at, finished_at, created_by, state, error)
  VALUES (?, ?, ?, ?, ?, ?) RETURNING id`), forgeName, dbTime(started), dbTime(finished), by, roundFailed, why).Scan(&r.ID); err != nil {
		return r, err
	}
	if err := s.queued(ctx, tx, r); err != nil {
		return r, err
	}
	return r, tx.Commit()
}

type knownRepo struct {
	firstRound int64
	checked    scan.Source
	gone       bool
}

type knownFinding struct {
	id   int64
	repo string
	kind string
	gone bool
}

// saveRound stores a round's result and reconciles the findings, in one transaction.
func (s *store) saveRound(ctx context.Context, forgeName, by string, started, finished time.Time, res *scan.Result) (round, error) {
	r := round{Forge: forgeName, By: by, Started: started, Finished: finished, State: roundComplete,
		Repos: res.Repos, Read: len(res.Read), Failed: len(res.Failed), TooBig: len(res.TooBig),
		Partial: len(res.Partial), Problems: len(res.Problems)}
	if res.Interrupted {
		r.State = roundInterrupted
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return r, err
	}
	defer tx.Rollback() // #nosec G104 -- after Commit it is a no-op
	q := s.q
	var complete int
	if err := tx.QueryRowContext(ctx, q(`SELECT COUNT(*) FROM rounds WHERE forge = ? AND state = ?`), forgeName, roundComplete).Scan(&complete); err != nil {
		return r, err
	}
	r.Seed = complete == 0
	if err := tx.QueryRowContext(ctx, q(`INSERT INTO rounds (forge, started_at, finished_at, created_by, state, seed)
  VALUES (?, ?, ?, ?, ?, ?) RETURNING id`), forgeName, dbTime(started), dbTime(finished), by, r.State, bit(r.Seed)).Scan(&r.ID); err != nil {
		return r, err
	}
	now := dbTime(finished)

	// repositories: what was known before this round, then this round's view
	repos, err := loadRepos(ctx, tx, q, forgeName)
	if err != nil {
		return r, err
	}
	outcome := map[string]string{}
	for _, p := range res.Read {
		outcome[p] = "read"
	}
	for _, p := range res.Partial {
		outcome[p] = "partial"
	}
	for _, p := range res.Failed {
		outcome[p] = "failed"
	}
	for _, p := range res.TooBig {
		outcome[p] = "too_big"
	}
	// paths are stored cleaned (they come from other people), so the maps below use that form
	listed := map[string]bool{}
	checkedNow := map[string]scan.Source{}
	for _, x := range res.All {
		path := scan.Clean(x.Path)
		listed[path] = true
		checked := res.Checked[x.Path]
		checkedNow[path] |= checked
		content := outcome[x.Path]
		var readAt any
		if content == "read" || content == "partial" {
			readAt = dbTime(started) // a push during the round is newer than this, so it is read next time
		}
		k, known := repos[path]
		if !known {
			if _, err := tx.ExecContext(ctx, q(`INSERT INTO repos (forge, path, first_round, first_seen, last_seen, created,
  visibility, import_url, size_kb, last_activity, content, read_at, checked) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
				forgeName, path, r.ID, now, now, nullTime(x.Created), x.Visibility, scan.Clean(x.ImportURL), x.SizeKB,
				nullTime(x.LastActivity), content, readAt, int(checked)); err != nil {
				return r, err
			}
			if !r.Seed {
				r.NewRepos++ // made, or made visible to the token, since the last round
			}
			continue
		}
		set := `last_seen = ?, gone_at = NULL, visibility = ?, import_url = ?, size_kb = ?, last_activity = ?, checked = ?`
		args := []any{now, x.Visibility, scan.Clean(x.ImportURL), x.SizeKB, nullTime(x.LastActivity), int(k.checked | checked)}
		if content != "" {
			set += `, content = ?`
			args = append(args, content)
		}
		if readAt != nil {
			set += `, read_at = ?`
			args = append(args, readAt)
		}
		args = append(args, forgeName, path)
		if _, err := tx.ExecContext(ctx, q(`UPDATE repos SET `+set+` WHERE forge = ? AND path = ?`), args...); err != nil {
			return r, err
		}
	}
	if !res.Interrupted {
		for path, k := range repos {
			if !listed[path] && !k.gone {
				if _, err := tx.ExecContext(ctx, q(`UPDATE repos SET gone_at = ? WHERE forge = ? AND path = ?`), now, forgeName, path); err != nil {
					return r, err
				}
			}
		}
	}

	// findings
	known, err := loadFindings(ctx, tx, q, forgeName)
	if err != nil {
		return r, err
	}
	seen := map[string]bool{}
	for _, f := range res.Findings {
		if seen[f.Key] {
			continue
		}
		seen[f.Key] = true
		r.Findings++
		if k, ok := known[f.Key]; ok {
			if _, err := tx.ExecContext(ctx, q(`UPDATE findings SET last_seen = ?, gone_at = NULL, detail = ? WHERE id = ?`), now, f.Detail, k.id); err != nil {
				return r, err
			}
			if k.gone {
				// back after it was gone: a new occurrence, so an old "it is fine" no longer covers it,
				// and it is news even if the first sighting was the baseline
				if _, err := tx.ExecContext(ctx, q(`UPDATE findings SET ignored_at = NULL, ignored_by = '', baseline = 0 WHERE id = ?`), k.id); err != nil {
					return r, err
				}
			}
			continue
		}
		before, existed := repos[f.Repo]
		baseline := r.Seed || (existed && before.checked&scan.SourceOf(f.Kind) == 0)
		if _, err := tx.ExecContext(ctx, q(`INSERT INTO findings (forge, key, kind, repo, detail, first_round, first_seen, last_seen, baseline)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`), forgeName, f.Key, f.Kind, f.Repo, f.Detail, r.ID, now, now, bit(baseline)); err != nil {
			return r, err
		}
		if !baseline {
			r.New++
		}
	}
	if !res.Interrupted {
		for key, k := range known {
			if seen[key] || k.gone {
				continue
			}
			if listed[k.repo] && checkedNow[k.repo]&scan.SourceOf(k.kind) == 0 {
				continue // its source was not checked in full this round: it stands
			}
			if _, err := tx.ExecContext(ctx, q(`UPDATE findings SET gone_at = ? WHERE id = ?`), now, k.id); err != nil {
				return r, err
			}
			r.Gone++
		}
	}

	// accounts: the forge returns the new ones and every one waiting for approval
	accts, err := loadAccounts(ctx, tx, q, forgeName)
	if err != nil {
		return r, err
	}
	pendingNow := map[string]bool{}
	for _, a := range res.Accounts {
		a.Name, a.Domain, a.State = scan.Clean(a.Name), scan.Clean(a.Domain), scan.Clean(a.State) // from other people
		if a.Pending {
			pendingNow[a.Name] = true
		}
		if _, ok := accts[a.Name]; ok {
			if _, err := tx.ExecContext(ctx, q(`UPDATE accounts SET domain = ?, state = ?, pending = ?, admin = ?, last_seen = ? WHERE forge = ? AND name = ?`),
				a.Domain, a.State, bit(a.Pending), bit(a.Admin), now, forgeName, a.Name); err != nil {
				return r, err
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, q(`INSERT INTO accounts (forge, name, domain, state, pending, admin, created, first_round, first_seen, last_seen)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`), forgeName, a.Name, a.Domain, a.State, bit(a.Pending), bit(a.Admin),
			nullTime(a.Created), r.ID, now, now); err != nil {
			return r, err
		}
		if !r.Seed {
			r.Accounts++
		}
	}
	if !res.Interrupted {
		for name, pending := range accts {
			if pending && !pendingNow[name] { // approved, or removed, since the last round
				if _, err := tx.ExecContext(ctx, q(`UPDATE accounts SET pending = 0, state = CASE WHEN state = 'pending' THEN '' ELSE state END
  WHERE forge = ? AND name = ?`), forgeName, name); err != nil {
					return r, err
				}
			}
		}
	}

	for _, u := range res.Usage {
		if _, err := tx.ExecContext(ctx, q(`INSERT INTO usage (round_id, forge, repo, runs, minutes) VALUES (?, ?, ?, ?, ?)`),
			r.ID, forgeName, scan.Clean(u.Repo), u.Runs, u.Minutes); err != nil {
			return r, err
		}
	}

	if _, err := tx.ExecContext(ctx, q(`UPDATE rounds SET repos = ?, read = ?, failed = ?, too_big = ?, partial = ?, findings = ?,
  new_findings = ?, gone = ?, accounts = ?, new_repos = ?, problems = ? WHERE id = ?`),
		r.Repos, r.Read, r.Failed, r.TooBig, r.Partial, r.Findings, r.New, r.Gone, r.Accounts, r.NewRepos, r.Problems, r.ID); err != nil {
		return r, err
	}
	if err := s.queued(ctx, tx, r); err != nil {
		return r, err
	}
	return r, tx.Commit()
}

// queued hands a round to queueForge, in tx; nothing when reporting is off.
func (s *store) queued(ctx context.Context, tx *sql.Tx, r round) error {
	if s.queueForge == nil {
		return nil
	}
	return s.queueForge(ctx, tx, r)
}

// The loaders read a whole result into memory and close it before the transaction writes:
// SQLite has one connection, so a write while rows are open would wait forever.

func loadRepos(ctx context.Context, tx *sql.Tx, q func(string) string, forgeName string) (map[string]knownRepo, error) {
	rows, err := tx.QueryContext(ctx, q(`SELECT path, first_round, checked, gone_at IS NOT NULL FROM repos WHERE forge = ?`), forgeName)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]knownRepo{}
	for rows.Next() {
		var (
			path    string
			k       knownRepo
			checked int
		)
		if err := rows.Scan(&path, &k.firstRound, &checked, &k.gone); err != nil {
			return nil, err
		}
		if checked >= 0 && checked <= 0xff { // written by saveRound; anything else counts as nothing checked
			k.checked = scan.Source(checked)
		}
		out[path] = k
	}
	return out, rows.Err()
}

func loadFindings(ctx context.Context, tx *sql.Tx, q func(string) string, forgeName string) (map[string]knownFinding, error) {
	rows, err := tx.QueryContext(ctx, q(`SELECT key, id, repo, kind, gone_at IS NOT NULL FROM findings WHERE forge = ?`), forgeName)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]knownFinding{}
	for rows.Next() {
		var (
			key string
			k   knownFinding
		)
		if err := rows.Scan(&key, &k.id, &k.repo, &k.kind, &k.gone); err != nil {
			return nil, err
		}
		out[key] = k
	}
	return out, rows.Err()
}

// loadAccounts: name -> pending.
func loadAccounts(ctx context.Context, tx *sql.Tx, q func(string) string, forgeName string) (map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, q(`SELECT name, pending FROM accounts WHERE forge = ?`), forgeName)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var (
			name    string
			pending int
		)
		if err := rows.Scan(&name, &pending); err != nil {
			return nil, err
		}
		out[name] = pending == 1
	}
	return out, rows.Err()
}

const roundCols = `id, forge, started_at, finished_at, created_by, state, seed, repos, read, failed, too_big, partial,
  findings, new_findings, gone, accounts, new_repos, problems, error`

func scanRound(sc interface{ Scan(...any) error }) (round, error) {
	var (
		r             round
		started, done sql.NullString
		seed          int
	)
	err := sc.Scan(&r.ID, &r.Forge, &started, &done, &r.By, &r.State, &seed, &r.Repos, &r.Read, &r.Failed, &r.TooBig,
		&r.Partial, &r.Findings, &r.New, &r.Gone, &r.Accounts, &r.NewRepos, &r.Problems, &r.Error)
	r.Started, r.Finished, r.Seed = dbkit.ParseTime(started), dbkit.ParseTime(done), seed == 1
	if code, ok := oldRoundErrors[r.Error]; ok {
		r.Error = code
	}
	return r, err
}

// rounds is one page of rounds, newest first ("" forge: all), and how many there are.
func (s *store) rounds(ctx context.Context, forgeName string, limit, offset int) ([]round, int, error) {
	where, args := "", []any{}
	if forgeName != "" {
		where, args = ` WHERE forge = ?`, append(args, forgeName)
	}
	var total int
	if err := s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM rounds`+where), args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+roundCols+` FROM rounds`+where+` ORDER BY id DESC LIMIT ? OFFSET ?`),
		append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []round{}
	for rows.Next() {
		r, err := scanRound(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// lastRounds is the newest round of each forge, by name.
func (s *store) lastRounds(ctx context.Context) (map[string]round, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+roundCols+` FROM rounds WHERE id IN (SELECT MAX(id) FROM rounds GROUP BY forge)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]round{}
	for rows.Next() {
		r, err := scanRound(rows)
		if err != nil {
			return nil, err
		}
		out[r.Forge] = r
	}
	return out, rows.Err()
}

// describe is a round in one line, for the job's result (counts only: no names from forges).
func (r round) describe() string {
	switch r.State {
	case roundFailed:
		why := r.Error
		if t, ok := roundErrorText[why]; ok {
			why = t
		}
		return fmt.Sprintf("%s: failed: %s", r.Forge, why)
	}
	parts := []string{fmt.Sprintf("%d repos", r.Repos), fmt.Sprintf("%d read", r.Read)}
	for _, x := range []struct {
		n    int
		what string
	}{{r.Failed, "failed"}, {r.TooBig, "too big"}, {r.Partial, "partial"}, {r.New, "new findings"},
		{r.Gone, "gone"}, {r.Accounts, "new accounts"}, {r.NewRepos, "new repos"}} {
		if x.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", x.n, x.what))
		}
	}
	head := r.Forge
	if r.Seed {
		head += " (first round)"
	}
	if r.State == roundInterrupted {
		head += " (interrupted)"
	}
	return head + ": " + strings.Join(parts, ", ")
}
