package main

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/pgkit"
	"gitlab.gutocarvalho.net/open/vigia/fareja/internal/forge"
	"gitlab.gutocarvalho.net/open/vigia/fareja/internal/rules"
	"gitlab.gutocarvalho.net/open/vigia/fareja/internal/scan"
)

const allSources = scan.SrcUploads | scan.SrcPackages | scan.SrcSite | scan.SrcUsage | scan.SrcContent

func hit(kind, repo, detail string) scan.Finding {
	return scan.Finding{Key: scan.Key("forgejo", kind, repo, detail), Forge: "forgejo", Kind: kind, Repo: repo, Detail: detail}
}

// result builds a round's result: every repo in checked is listed, with what was checked.
func result(checked map[string]scan.Source, fs ...scan.Finding) *scan.Result {
	r := &scan.Result{Checked: map[string]scan.Source{}, Findings: fs}
	paths := []string{}
	for p := range checked {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	for _, p := range paths {
		r.All = append(r.All, forge.Repo{Path: p})
		r.Checked[p] = checked[p]
		if checked[p]&scan.SrcContent != 0 {
			r.Read = append(r.Read, p)
		}
	}
	r.Repos = len(r.All)
	return r
}

// states is each finding's state by "kind repo", for the assertions.
func states(t *testing.T, st *store) map[string]string {
	t.Helper()
	fs, _, err := st.findings(context.Background(), findingFilter{State: stateAll}, 200, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range fs {
		s := f.State()
		if f.Baseline {
			s += "+baseline"
		}
		out[f.Kind+" "+f.Repo] = s
	}
	return out
}

func eqMap(t *testing.T, what string, got, want map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s: %v, want %v", what, got, want)
		return
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %v, want %v", what, got, want)
			return
		}
	}
}

// TestSaveRound walks a forge through four rounds: the seed, a round with news, one stopped
// midway and one after a repository was deleted. It runs on both databases.
func TestSaveRound(t *testing.T) {
	st, err := openStore(testDB(t, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	save := func(at time.Time, res *scan.Result) round {
		t.Helper()
		r, err := st.saveRound(ctx, "forgejo", "schedule", at, at.Add(time.Minute), res)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	// 1. the seed: a/two's content failed and its uploads could not be read either
	r1res := result(map[string]scan.Source{"a/one": allSources, "a/two": scan.SrcPackages | scan.SrcSite | scan.SrcUsage},
		hit(rules.Pat, "a/one", "m.sh: xmrig"), hit(scan.Pages, "a/two", "static site"))
	r1res.Read, r1res.Failed = []string{"a/one"}, []string{"a/two"}
	r1res.Accounts = []forge.Account{{Name: "waiting", Pending: true, State: "pending"}, {Name: "old", State: "active"}}
	r1 := save(t0, r1res)
	if !r1.Seed || r1.New != 0 || r1.Accounts != 0 || r1.Findings != 2 || r1.State != roundComplete {
		t.Fatalf("seed: %+v", r1)
	}
	eqMap(t, "after the seed", states(t, st), map[string]string{"PAT a/one": "open+baseline", "PAGES a/two": "open+baseline"})
	rs, err := st.roundStart(ctx, "forgejo")
	if err != nil || !rs.Since.Equal(t0) || len(rs.Read) != 1 || !rs.Read["a/one"].Equal(t0) {
		t.Fatalf("round start after the seed: %+v %v", rs, err)
	}

	// 2. a/one read again without its PAT (gone); a/two read now for the first time: what it
	// holds was there before (baseline); a/three is new, and so is what is in it. a/two's
	// releases fail this time: nothing about them is decided. The waiting account was approved.
	t1 := t0.Add(24 * time.Hour)
	r2res := result(map[string]scan.Source{"a/one": allSources, "a/two": allSources &^ scan.SrcUploads, "a/three": allSources},
		hit(scan.Pages, "a/two", "static site"), hit(rules.PE, "a/two", "bin/x.exe"),
		hit(rules.Pat, "a/three", "run.sh: stratum+tcp"), hit(scan.Upload, "a/three", "Setup.exe (1 KB) [u1]"))
	r2res.Accounts = []forge.Account{{Name: "new", State: "active"}}
	r2 := save(t1, r2res)
	if r2.Seed || r2.New != 2 || r2.Gone != 1 || r2.Accounts != 1 || r2.NewRepos != 1 {
		t.Fatalf("second round: %+v", r2)
	}
	eqMap(t, "after the second round", states(t, st), map[string]string{"PAT a/one": "gone+baseline",
		"PAGES a/two": "open+baseline", "PE a/two": "open+baseline", "PAT a/three": "open", "REL a/three": "open"})
	as, _ := st.accounts(ctx, "", 10)
	if len(as) != 3 || as[0].Pending {
		t.Fatalf("accounts: %+v", as)
	}

	// 3. stopped midway: a/three is not listed (the round never got there), the PAT on a/one
	// is back (news now, though it was in the baseline). What it found stands, nothing is
	// retired, Since does not move.
	t2 := t1.Add(24 * time.Hour)
	r3res := result(map[string]scan.Source{"a/one": allSources, "a/two": allSources}, hit(rules.Pat, "a/one", "m.sh: xmrig"))
	r3res.Interrupted = true
	r3 := save(t2, r3res)
	if r3.State != roundInterrupted || r3.Gone != 0 || r3.New != 0 {
		t.Fatalf("interrupted: %+v", r3)
	}
	eqMap(t, "after the interrupted round", states(t, st), map[string]string{"PAT a/one": "open",
		"PAGES a/two": "open+baseline", "PE a/two": "open+baseline", "PAT a/three": "open", "REL a/three": "open"})
	if rs, _ := st.roundStart(ctx, "forgejo"); !rs.Since.Equal(t1) {
		t.Fatalf("an interrupted round moved Since: %v", rs.Since)
	}

	// 4. a/two was deleted: its findings go with it. An exception covers a/three's REL, and
	// someone ignored the PAT.
	t3 := t2.Add(24 * time.Hour)
	r4 := save(t3, result(map[string]scan.Source{"a/one": allSources, "a/three": allSources},
		hit(rules.Pat, "a/one", "m.sh: xmrig"), hit(rules.Pat, "a/three", "run.sh: stratum+tcp"), hit(scan.Upload, "a/three", "Setup.exe (1 KB) [u1]")))
	if r4.Gone != 2 {
		t.Fatalf("deleted repository: %+v", r4)
	}
	if _, err := st.addException(ctx, exception{Forge: "forgejo", Repo: "a/", Kind: scan.Upload, Reason: "our installer", CreatedBy: "local:ana"}, t3); err != nil {
		t.Fatal(err)
	}
	open, _, _ := st.findings(ctx, findingFilter{Kind: rules.Pat}, 10, 0)
	if len(open) != 2 {
		t.Fatalf("open PAT: %+v", open)
	}
	var pat int64
	for _, f := range open {
		if f.Repo == "a/three" {
			pat = f.ID
		}
	}
	if err := st.setIgnored(ctx, pat, true, "local:ana", t3); err != nil {
		t.Fatal(err)
	}
	eqMap(t, "at the end", states(t, st), map[string]string{"PAT a/one": "open",
		"PAGES a/two": "gone+baseline", "PE a/two": "gone+baseline", "PAT a/three": "ignored", "REL a/three": "excepted"})
	if err := st.setIgnored(ctx, 999999, true, "x", t3); err != errNotFound {
		t.Errorf("ignore a missing finding: %v", err)
	}

	cs, err := st.counts(ctx, t3)
	if err != nil {
		t.Fatal(err)
	}
	if c := cs["forgejo"]; c == nil || c.Open != 1 || c.Serious != 1 || c.New != 1 || c.NewRepos != 1 {
		t.Fatalf("counts: %+v", c)
	}
	rounds, total, err := st.rounds(ctx, "forgejo", 2, 0)
	if err != nil || total != 4 || len(rounds) != 2 || rounds[0].ID != r4.ID || !strings.Contains(rounds[1].describe(), "interrupted") {
		t.Fatalf("rounds: %v %d %+v", err, total, rounds)
	}
	if last, _ := st.lastRound(ctx); !last.Equal(t3) {
		t.Errorf("last round: %v", last)
	}
	if nr, _ := st.newRepos(ctx, "", 10); len(nr) != 1 || nr[0].Path != "a/three" {
		t.Errorf("new repos: %+v", nr)
	}
}

// TestTooBigAndPartial: a repository over the size limit is not in the next round's Read (it
// costs no request to check again); one read in part is, so it is read again only when it changes.
func TestTooBigAndPartial(t *testing.T) {
	st, err := openStore(testDB(t, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	at := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	res := result(map[string]scan.Source{"big/a": allSources &^ scan.SrcContent, "big/b": allSources &^ scan.SrcContent},
		hit(rules.PE, "big/b", "x.exe"))
	res.TooBig, res.Partial = []string{"big/a"}, []string{"big/b"}
	if _, err := st.saveRound(ctx, "gitlab", "schedule", at, at.Add(time.Minute), res); err != nil {
		t.Fatal(err)
	}
	rs, _ := st.roundStart(ctx, "gitlab")
	if _, ok := rs.Read["big/a"]; ok || !rs.Read["big/b"].Equal(at) {
		t.Fatalf("read map: %+v", rs.Read)
	}
	un, _ := st.unreadRepos(ctx, "gitlab", 10)
	if len(un) != 2 {
		t.Fatalf("unread: %+v", un)
	}
}

// TestFailedRound: a forge that could not be listed is a failed round, which neither seeds the
// forge nor moves Since.
func TestFailedRound(t *testing.T) {
	st, err := openStore(testDB(t, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	at := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	r, err := st.saveFailedRound(ctx, "gitlab", "schedule", at, at, "the forge could not be listed")
	if err != nil || r.ID == 0 || !strings.Contains(r.describe(), "failed") {
		t.Fatalf("failed round: %v %+v", err, r)
	}
	if rs, _ := st.roundStart(ctx, "gitlab"); !rs.Since.IsZero() {
		t.Errorf("Since after a failed round: %v", rs.Since)
	}
	next, err := st.saveRound(ctx, "gitlab", "schedule", at.Add(time.Hour), at.Add(time.Hour), result(map[string]scan.Source{"a/x": allSources}))
	if err != nil || !next.Seed {
		t.Fatalf("the first complete round is the seed: %v %+v", err, next)
	}
}

// TestMigrationsAppend: a later version appends a step; the same database opens, keeps its data,
// and gains the step.
func TestMigrationsAppend(t *testing.T) {
	target := testDB(t, t.TempDir())
	st, err := openStore(target)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	if _, err := st.saveRound(context.Background(), "gitlab", "schedule", at, at, result(map[string]scan.Source{"a/x": allSources})); err != nil {
		t.Fatal(err)
	}
	st.Close()
	sqliteSchema = append(slices.Clone(sqliteSchema), `CREATE TABLE IF NOT EXISTS later (id INTEGER)`)
	pgMigrations = append(slices.Clone(pgMigrations), pgkit.Migration{Name: "app-later", SQL: `CREATE TABLE later (id INTEGER)`})
	t.Cleanup(func() {
		sqliteSchema, pgMigrations = sqliteSchema[:len(sqliteSchema)-1], pgMigrations[:len(pgMigrations)-1]
	})
	st2, err := openStore(target)
	if err != nil {
		t.Fatalf("reopen with a new step: %v", err)
	}
	defer st2.Close()
	if _, err := st2.db.Exec(`INSERT INTO later (id) VALUES (1)`); err != nil {
		t.Fatalf("the new step did not run: %v", err)
	}
	if _, total, _ := st2.rounds(context.Background(), "", 10, 0); total != 1 {
		t.Fatalf("the data did not survive: %d rounds", total)
	}
}

// seedRounds gives a store two rounds of a forge named "lab", with open, new and ignored
// findings, accounts and runner use: data for the pages and the API.
func seedRounds(t *testing.T, st *store) {
	t.Helper()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	r1 := result(map[string]scan.Source{"ana/old": allSources}, hit(rules.Flow, "ana/old", ".forgejo/workflows/ci.yml"))
	r1.Accounts = []forge.Account{{Name: "waiting", Pending: true, State: "pending", Domain: "example.test"}}
	if _, err := st.saveRound(ctx, "lab", "schedule", t0, t0.Add(time.Minute), r1); err != nil {
		t.Fatal(err)
	}
	t1 := t0.Add(24 * time.Hour)
	r2 := result(map[string]scan.Source{"ana/old": allSources, "bob/new<b>": allSources},
		hit(rules.Flow, "ana/old", ".forgejo/workflows/ci.yml"), hit(rules.Pat, "bob/new<b>", "m.sh: xmrig <script>"))
	r2.All[1].Visibility, r2.All[1].SizeKB = "public", 2048
	r2.Accounts = r1.Accounts // the forge returns every account still waiting, each round
	r2.Usage = []forge.Usage{{Repo: "bob/new<b>", Runs: 9, Minutes: 400}}
	if _, err := st.saveRound(ctx, "lab", "schedule", t1, t1.Add(time.Minute), r2); err != nil {
		t.Fatal(err)
	}
}

const labForge = "forges:\n  - {name: lab, kind: forgejo, url: https://forge.example, token_env: FAREJA_LAB, heavy_minutes: 180}\n"

// TestExceptionMatch: a repository without a final / is that repository only; with it, the group.
func TestExceptionMatch(t *testing.T) {
	st, err := openStore(testDB(t, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	at := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	if _, err := st.saveRound(ctx, "lab", "schedule", at, at, result(map[string]scan.Source{"ana/x": allSources, "ana/xy": allSources, "bob/z": allSources},
		hit(rules.Pat, "ana/x", "a"), hit(rules.Pat, "ana/xy", "b"), hit(rules.Pat, "bob/z", "c"))); err != nil {
		t.Fatal(err)
	}
	excepted := func() string {
		fs, _, _ := st.findings(ctx, findingFilter{State: stateExcepted}, 10, 0)
		var out []string
		for _, f := range fs {
			out = append(out, f.Repo)
		}
		slices.Sort(out)
		return strings.Join(out, ",")
	}
	e, _ := st.addException(ctx, exception{Repo: "ana/x", Reason: "r", CreatedBy: "t"}, at)
	if got := excepted(); got != "ana/x" {
		t.Errorf("exact: %q", got)
	}
	st.deleteException(ctx, e.ID)
	st.addException(ctx, exception{Repo: "ana/", Reason: "r", CreatedBy: "t"}, at)
	if got := excepted(); got != "ana/x,ana/xy" {
		t.Errorf("group: %q", got)
	}
	st.addException(ctx, exception{Repo: "bob/z", Kind: rules.PE, Reason: "r", CreatedBy: "t"}, at)
	st.addException(ctx, exception{Forge: "other", Repo: "bob/", Reason: "r", CreatedBy: "t"}, at)
	if got := excepted(); got != "ana/x,ana/xy" {
		t.Errorf("another kind or forge: %q", got)
	}
}

// TestDetailFollowsTheForge: a finding found again keeps its key and shows the newest detail
// (the minutes on the runner, an attachment's size).
func TestDetailFollowsTheForge(t *testing.T) {
	st, err := openStore(testDB(t, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	at := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	heavy := func(detail string) scan.Finding {
		return scan.Finding{Key: scan.Key("forgejo", scan.Heavy, "a/x", ""), Forge: "forgejo", Kind: scan.Heavy, Repo: "a/x", Detail: detail}
	}
	for i, d := range []string{"200 min in 24 h", "350 min in 24 h"} {
		day := at.Add(time.Duration(i) * 24 * time.Hour)
		if _, err := st.saveRound(ctx, "lab", "schedule", day, day, result(map[string]scan.Source{"a/x": allSources}, heavy(d))); err != nil {
			t.Fatal(err)
		}
	}
	fs, total, _ := st.findings(ctx, findingFilter{State: "all"}, 10, 0)
	if total != 1 || fs[0].Detail != "350 min in 24 h" || fs[0].State() != stateOpen {
		t.Fatalf("findings: %d %+v", total, fs)
	}
}

// TestIgnoreEndsWhenItComesBack: a finding of the baseline, ignored, then gone, then found again
// is open again and news.
func TestIgnoreEndsWhenItComesBack(t *testing.T) {
	st, err := openStore(testDB(t, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	at := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	h := hit(rules.Pat, "a/x", "m.sh: xmrig")
	checked := map[string]scan.Source{"a/x": allSources}
	save := func(i int, fs ...scan.Finding) {
		day := at.Add(time.Duration(i) * 24 * time.Hour)
		if _, err := st.saveRound(ctx, "lab", "schedule", day, day, result(checked, fs...)); err != nil {
			t.Fatal(err)
		}
	}
	save(0, h)
	fs, _, _ := st.findings(ctx, findingFilter{State: "all"}, 10, 0)
	if err := st.setIgnored(ctx, fs[0].ID, true, "local:gutocarvalho", at); err != nil {
		t.Fatal(err)
	}
	save(1, h) // still there: stays ignored
	if f, _ := st.finding(ctx, fs[0].ID); f.State() != stateIgnored {
		t.Fatalf("still there: %+v", f)
	}
	save(2)    // gone
	save(3, h) // back
	if f, _ := st.finding(ctx, fs[0].ID); f.State() != stateOpen || f.IgnoredBy != "" || f.Baseline {
		t.Fatalf("back: %+v", f)
	}
	if news, _, _ := st.findings(ctx, findingFilter{New: true}, 10, 0); len(news) != 1 {
		t.Fatalf("back but not among the new ones: %+v", news)
	}
}
