package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/base/goweb/jobs"
	"gitlab.gutocarvalho.net/open/vigia/fareja/internal/forge"
)

// fakeForge is a forge in memory: repositories with their files.
type fakeForge struct {
	kind   string
	files  map[string]map[string]string // repo path -> name -> body
	fail   bool                         // the listing fails
	cancel context.CancelFunc           // called when the first archive is opened
}

func (f *fakeForge) Kind() string { return f.kind }
func (f *fakeForge) Accounts(context.Context, time.Time) ([]forge.Account, error) {
	return []forge.Account{{Name: "someone", Pending: true, State: "pending"}}, nil
}
func (f *fakeForge) Repos(context.Context) ([]forge.Repo, error) {
	if f.fail {
		return nil, errors.New("HTTP 502 from ana's secret proxy")
	}
	var out []forge.Repo
	for p := range f.files {
		out = append(out, forge.Repo{Path: p, Archive: "x", LastActivity: time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)})
	}
	return out, nil
}
func (f *fakeForge) Uploads(context.Context, forge.Repo) ([]forge.Upload, error)   { return nil, nil }
func (f *fakeForge) Packages(context.Context, forge.Repo) ([]forge.Package, error) { return nil, nil }
func (f *fakeForge) Site(context.Context, forge.Repo) (bool, error)                { return false, nil }
func (f *fakeForge) Usage(_ context.Context, r forge.Repo, _ time.Time) (forge.Usage, error) {
	return forge.Usage{Repo: r.Path}, nil
}
func (f *fakeForge) OpenArchive(_ context.Context, r forge.Repo) (io.ReadCloser, error) {
	if f.cancel != nil {
		f.cancel()
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, body := range f.files[r.Path] {
		tw.WriteHeader(&tar.Header{Name: "top/" + name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	tw.Close()
	zw.Close()
	return io.NopCloser(&buf), nil
}

const twoForges = "timezone: UTC\nforges:\n" +
	"  - {name: lab, kind: forgejo, url: https://forge.example, token_env: FAREJA_LAB}\n" +
	"  - {name: down, kind: gitlab, url: https://down.example, token_env: FAREJA_DOWN}\n"

// TestWorker: the first tick writes the default schedule and runs the due slot, as one job per
// forge (one failing does not stop the other); "run now" for one forge queues it once; the
// next tick runs it; the job's result has counts, never the forge's own words.
func TestWorker(t *testing.T) {
	f := newFixture(t, twoForges, "editor")
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	f.s.now = clock
	lab := &fakeForge{kind: "forgejo", files: map[string]map[string]string{"ana/x": {"m.sh": "xmrig -o pool"}}}
	w := &worker{st: f.st, cfg: f.s.cfg, now: clock, logw: io.Discard, open: func(fc forgeConfig) (forge.Forge, error) {
		if fc.Name == "lab" {
			return lab, nil
		}
		return &fakeForge{kind: "gitlab", fail: true}, nil
	}}
	ctx := context.Background()
	if w.runner().TickOnce(ctx) { // the 00:00 slot is due; the "down" forge fails, so the job fails
		t.Fatal("first tick should report the failed forge")
	}
	sc, ok, err := f.st.jobs.Schedule()
	if err != nil || !ok || sc.EveryHours != 24 || sc.TZ != "UTC" {
		t.Fatalf("schedule in the database: %v %v %+v", ok, err, sc)
	}
	js, _ := f.st.jobs.Jobs(10) // newest first: the slot's job queued one job per forge
	if len(js) != 3 || js[2].UniqueKey != "round@2026-12-20T00:00:00Z" || js[2].Result != "queued a round for lab, down" ||
		js[1].UniqueKey != "round@1:lab" || !strings.Contains(js[1].Result, "lab (first round): 1 repos, 1 read") || js[1].State != "done" ||
		js[0].UniqueKey != "round@1:down" || !strings.Contains(js[0].Result, "down: failed") || js[0].State != "failed" ||
		js[0].CreatedBy != "schedule" || strings.Contains(js[0].Result, "secret") {
		t.Fatalf("jobs: %+v", js)
	}
	rounds, _, _ := f.st.rounds(ctx, "", 10, 0)
	if len(rounds) != 2 {
		t.Fatalf("rounds: %+v", rounds)
	}
	if res := f.post(f.client, "/rounds", url.Values{"forge": {"lab"}}); res.StatusCode != 200 || !strings.Contains(res.Request.URL.RawQuery, "queued=1") {
		t.Fatalf("run now: %d", res.StatusCode)
	}
	if res := f.post(f.client, "/rounds", url.Values{"forge": {"lab"}}); !strings.Contains(res.Request.URL.RawQuery, "queued=again") {
		t.Fatal("a second run now was queued")
	}
	if res := f.post(f.client, "/rounds", url.Values{"forge": {"nope"}}); res.StatusCode != 422 {
		t.Fatalf("run now for a forge not in the file: %d", res.StatusCode)
	}
	lab.files["bob/y"] = map[string]string{"z.sh": "stratum+tcp://pool"}
	now = now.Add(time.Minute)
	if !w.runner().TickOnce(ctx) {
		t.Fatal("second tick: only lab runs, and it works")
	}
	r, _, _ := f.st.rounds(ctx, "lab", 1, 0)
	if len(r) != 1 || r[0].By != "local:ana" || r[0].New != 1 || r[0].NewRepos != 1 || r[0].Seed {
		t.Fatalf("manual round: %+v", r)
	}
	if _, body := f.get(f.client, "/rounds"); !strings.Contains(body, "1 new findings") || !strings.Contains(body, `action="/rounds"`) {
		t.Fatal("the rounds page")
	}
	vw := newFixture(t, twoForges, "viewer")
	if _, body := vw.get(vw.client, "/rounds"); strings.Contains(body, `action="/rounds"`) {
		t.Error("a viewer sees run now")
	}
	if res := vw.post(vw.client, "/rounds", nil); res.StatusCode != 403 {
		t.Errorf("viewer run now: %d", res.StatusCode)
	}
}

// TestJobsFitTheLease: each job is one forge's round, which must end before goweb jobs takes
// the job as dead (it never renews a lease); a round over every forge only queues those jobs,
// once even when it runs again.
func TestJobsFitTheLease(t *testing.T) {
	if forgeTimeout+repoTimeout+30*time.Minute > workerLease {
		t.Fatalf("forgeTimeout %v (+ storing it) does not fit in workerLease %v", forgeTimeout, workerLease)
	}
	f := newFixture(t, twoForges, "")
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	w := &worker{st: f.st, cfg: f.s.cfg, now: func() time.Time { return now }, logw: io.Discard,
		open: func(forgeConfig) (forge.Forge, error) { t.Fatal("the parent job ran a round"); return nil, nil }}
	parent := &jobs.Job{ID: 9, Kind: jobRound, CreatedBy: "local:ana"}
	for _, want := range []string{"queued a round for lab, down", "already queued: lab, down"} { // run twice, as after a worker died
		if res, ok := w.round(context.Background(), parent, jobs.Schedule{}); !ok || res != want {
			t.Fatalf("fan out: %v %q, want %q", ok, res, want)
		}
	}
	rows, err := f.st.db.Query(`SELECT payload, unique_key, created_by FROM jobs WHERE kind = 'round' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var p, k, by string
		rows.Scan(&p, &k, &by)
		got = append(got, p+" "+k+" "+by)
	}
	if strings.Join(got, "|") != "lab round@9:lab local:ana|down round@9:down local:ana" {
		t.Fatalf("queued: %q", got)
	}
}

// TestRunNowAllOnce: "run now" for every forge, pressed again while its forges' jobs wait, does
// not queue them twice, and the one-forge button sees them as queued too.
func TestRunNowAllOnce(t *testing.T) {
	f := newFixture(t, twoForges, "editor")
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	w := &worker{st: f.st, cfg: f.s.cfg, now: func() time.Time { return now }, logw: io.Discard,
		open: func(forgeConfig) (forge.Forge, error) { t.Fatal("the parent job ran a round"); return nil, nil }}
	for id := int64(1); id <= 2; id++ { // two presses, each run by the worker as a parent
		p := &jobs.Job{ID: id, Kind: jobRound, UniqueKey: jobs.ManualKey(jobRound), CreatedBy: "local:ana"}
		if _, ok := w.round(context.Background(), p, jobs.Schedule{}); !ok {
			t.Fatal("fan out")
		}
	}
	var n int
	if err := f.st.db.QueryRow(`SELECT COUNT(*) FROM jobs WHERE kind = 'round' AND state = 'queued'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("jobs queued: %d %v", n, err)
	}
	if res := f.post(f.client, "/rounds", url.Values{"forge": {"lab"}}); !strings.Contains(res.Request.URL.RawQuery, "queued=again") {
		t.Error("run now for lab while its round waits was queued again")
	}
}

// TestRoundResumes: a round stopped by a shutdown stores what it found and queues itself again.
func TestRoundResumes(t *testing.T) {
	f := newFixture(t, twoForges, "")
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lab := &fakeForge{kind: "forgejo", cancel: cancel, files: map[string]map[string]string{"ana/x": {"m.sh": "xmrig -o pool"}, "ana/y": {}}}
	w := &worker{st: f.st, cfg: f.s.cfg, now: func() time.Time { return now }, logw: io.Discard,
		open: func(forgeConfig) (forge.Forge, error) { return lab, nil }}
	res, ok := w.round(ctx, &jobs.Job{ID: 7, Kind: jobRound, Payload: "lab", CreatedBy: "schedule"}, jobs.Schedule{})
	if ok || !strings.Contains(res, "queued again") {
		t.Fatalf("stopped round: %v %q", ok, res)
	}
	rs, _, _ := f.st.rounds(context.Background(), "lab", 1, 0)
	if len(rs) != 1 || rs[0].State != roundInterrupted {
		t.Fatalf("stored: %+v", rs)
	}
	var payload, key, by string
	if err := f.st.db.QueryRow(`SELECT payload, unique_key, created_by FROM jobs WHERE kind = 'round'`).Scan(&payload, &key, &by); err != nil ||
		payload != "lab" || key != "round@resume-7" || by != "resume" {
		t.Fatalf("resume job: %v %q %q %q", err, payload, key, by)
	}
	if res, ok := w.round(context.Background(), &jobs.Job{Payload: "nope"}, jobs.Schedule{}); ok || !strings.Contains(res, "no forge named") {
		t.Errorf("unknown forge: %v %q", ok, res)
	}
}

// TestUserCLI: the account commands use the file's local provider (its id included), and
// deleting an account revokes the tokens it made on the web (goweb decision 0015).
func TestUserCLI(t *testing.T) {
	setSecrets(t)
	dir := t.TempDir()
	path := dir + "/" + appName + ".yaml"
	yml := "base_url: https://x.example\nauth:\n  providers:\n    - {id: team, type: local, totp_level: \"off\"}\n"
	if err := writeFile(path, yml); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envPrefix+"_CONFIG", path)
	t.Setenv(envPrefix+"_DATA_DIR", dir)
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := runCLI(args[0], args[1:], strings.NewReader(testPassword+"\n"), &out)
		return out.String(), err
	}
	if _, err := run("user", "add", "ana", "viewer", "--password-stdin"); err != nil {
		t.Fatal(err)
	}
	cfg, _ := parseConfig([]byte(yml))
	tk := apiTokens(dir, cfg)
	if _, _, err := tk.CreateOwned("team:ana", auth.Viewer, "web", 7, []string{"read"}); err != nil {
		t.Fatal(err)
	}
	if _, err := run("user", "delete", "ana"); err != nil {
		t.Fatal(err)
	}
	if toks, _ := tk.Owned("team:ana"); len(toks) != 0 {
		t.Fatalf("the deleted account's tokens survived: %+v", toks)
	}
	out, err := run("token", "add", "bot", "--days", "1", "--scope", scopeFindings)
	if err != nil || !strings.HasPrefix(out, appName+"_") {
		t.Fatalf("token add: %v", err)
	}
	if out, err := run("token", "list"); err != nil || !strings.Contains(out, "bot") {
		t.Fatalf("token list: %v %q", err, out)
	}
}

func writeFile(path, body string) error { return os.WriteFile(path, []byte(body), 0o600) }

// TestExceptionCLI: `fareja exception` adds, lists and deletes, with the panel's checks.
func TestExceptionCLI(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/" + appName + ".yaml"
	if err := writeFile(path, labForge); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envPrefix+"_CONFIG", path)
	t.Setenv(envPrefix+"_DATA_DIR", dir)
	t.Setenv(envPrefix+"_DB", testDB(t, dir))
	var out bytes.Buffer
	if err := runException([]string{"add", "--forge", "lab", "--repo", "ops/fareja", "--reason", "holds the patterns"}, &out); err != nil ||
		!strings.Contains(out.String(), "exception 1 added") {
		t.Fatalf("add: %v %q", err, out.String())
	}
	for _, bad := range [][]string{{"add", "--reason", "x"}, {"add", "--repo", "a/", "--forge", "nope", "--reason", "x"}, {"nope"}, {"delete", "x"}} {
		if err := runException(bad, io.Discard); err == nil {
			t.Errorf("%v: no error", bad)
		}
	}
	out.Reset()
	if err := runException([]string{"list"}, &out); err != nil || !strings.Contains(out.String(), "repo=ops/fareja") || !strings.Contains(out.String(), "kind=*") {
		t.Fatalf("list: %v %q", err, out.String())
	}
	if err := runException([]string{"delete", "1"}, io.Discard); err != nil {
		t.Fatalf("delete: %v", err)
	}
}
