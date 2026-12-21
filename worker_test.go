package main

import (
	"bytes"
	"context"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/gcn/goweb/auth"
	"gitlab.gutocarvalho.net/open/gcn/goweb/pgkit"
)

// TestStore runs on SQLite and, with GOWEB_TEST_BACKEND=postgres, on PostgreSQL.
func TestStore(t *testing.T) {
	target := testDB(t, t.TempDir())
	st, err := openStore(target)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	at := time.Date(2026, 12, 20, 15, 4, 5, 999, time.FixedZone("x", -3*3600))
	var ids []int64
	for _, b := range []string{"a", "b", "c"} {
		n, err := st.addNote(ctx, b, "local:ana", at)
		if err != nil || n.ID == 0 {
			t.Fatalf("add: %v %+v", err, n)
		}
		ids = append(ids, n.ID)
	}
	ns, total, err := st.notes(ctx, 2, 0)
	if err != nil || total != 3 || len(ns) != 2 || ns[0].Body != "c" || !ns[0].CreatedAt.Equal(at.Truncate(time.Second)) || ns[0].CreatedAt.Location() != time.UTC {
		t.Fatalf("list: %v %d %+v", err, total, ns)
	}
	if err := st.deleteNote(ctx, ids[0]); err != nil {
		t.Fatal(err)
	}
	if err := st.deleteNote(ctx, ids[0]); err != errNotFound {
		t.Fatalf("delete twice: %v", err)
	}
	if last, err := st.lastSummary(ctx); err != nil || !last.IsZero() {
		t.Fatalf("no summary yet: %v %v", last, err)
	}
	if err := st.addSummary(ctx, summary{At: at, Notes: 2, By: "schedule"}); err != nil {
		t.Fatal(err)
	}
	if last, err := st.lastSummary(ctx); err != nil || !last.Equal(at.Truncate(time.Second)) {
		t.Fatalf("last summary: %v %v", last, err)
	}
	// a later version appends a step: the same database opens, keeps its data, gains the step
	sqliteSchema = append(slices.Clone(sqliteSchema), `CREATE TABLE IF NOT EXISTS later (id INTEGER)`)
	pgMigrations = append(slices.Clone(pgMigrations), pgkit.Migration{Name: "app-2", SQL: `CREATE TABLE later (id INTEGER)`})
	t.Cleanup(func() {
		sqliteSchema, pgMigrations = sqliteSchema[:len(sqliteSchema)-1], pgMigrations[:len(pgMigrations)-1]
	})
	st3, err := openStore(target)
	if err != nil {
		t.Fatalf("reopen with a new step: %v", err)
	}
	defer st3.Close()
	if _, err := st3.db.Exec(`INSERT INTO later (id) VALUES (1)`); err != nil {
		t.Fatalf("the new step did not run: %v", err)
	}
}

// TestWorker: the first tick writes the default schedule to the database; "run now" from the
// runs page queues one job (twice is refused), and the next tick runs it and records a summary.
func TestWorker(t *testing.T) {
	f := newFixture(t, "timezone: UTC\n", "editor")
	f.post(f.client, "/notes", url.Values{"body": {"one"}})
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	f.s.now = clock // "run now" is queued for the page's now
	w := &worker{st: f.st, cfg: f.s.cfg, now: clock, logw: io.Discard}
	ctx := context.Background()
	if !w.runner().TickOnce(ctx) { // the 00:00 slot of today is due: it runs
		t.Fatal("first tick")
	}
	sc, ok, err := f.st.jobs.Schedule()
	if err != nil || !ok || sc.EveryHours != 24 || sc.TZ != "UTC" {
		t.Fatalf("schedule in the database: %v %v %+v", ok, err, sc)
	}
	if res := f.post(f.client, "/runs", nil); res.StatusCode != 200 || !strings.Contains(res.Request.URL.RawQuery, "queued=1") {
		t.Fatalf("run now: %d", res.StatusCode)
	}
	if res := f.post(f.client, "/runs", nil); !strings.Contains(res.Request.URL.RawQuery, "queued=again") {
		t.Fatal("a second run now was queued")
	}
	now = now.Add(time.Minute)
	if !w.runner().TickOnce(ctx) {
		t.Fatal("second tick")
	}
	sms, _ := f.st.summaries(ctx, 10)
	if len(sms) != 2 || sms[0].By != "local:ana" || sms[0].Notes != 1 || sms[1].By != "schedule" {
		t.Fatalf("summaries: %+v", sms)
	}
	js, _ := f.st.jobs.Jobs(10)
	if len(js) != 2 || js[0].State != "done" || js[0].Result != "1 notes" {
		t.Fatalf("jobs: %+v", js)
	}
	if _, body := f.get(f.client, "/runs"); !strings.Contains(body, "1 notes") || !strings.Contains(body, `action="/runs"`) {
		t.Fatal("the runs page")
	}
	// a viewer sees the page but can't run
	vw := newFixture(t, "", "viewer")
	if _, body := vw.get(vw.client, "/runs"); strings.Contains(body, `action="/runs"`) {
		t.Error("a viewer sees run now")
	}
	if res := vw.post(vw.client, "/runs", nil); res.StatusCode != 403 {
		t.Errorf("viewer run now: %d", res.StatusCode)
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
	out, err := run("token", "add", "bot", "--days", "1", "--scope", scopeNotes)
	if err != nil || !strings.HasPrefix(out, appName+"_") {
		t.Fatalf("token add: %v", err)
	}
	if out, err := run("token", "list"); err != nil || !strings.Contains(out, "bot") {
		t.Fatalf("token list: %v %q", err, out)
	}
}

func writeFile(path, body string) error { return os.WriteFile(path, []byte(body), 0o600) }
