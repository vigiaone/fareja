package main

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/report"
	"gitlab.gutocarvalho.net/open/vigia/fareja/internal/forge"
)

// Reporting (report.go) is off by default and refuses what would send a secret elsewhere or
// leave a headless app with nobody watching it.
func TestReporting(t *testing.T) {
	c := defaultConfig()
	if c.VigiaCentral.Enabled() || c.headless() {
		t.Fatal("reporting must be off by default")
	}
	if err := startReporting(context.Background(), c, nil, ":8080", nil); err != nil {
		t.Fatalf("off: %v", err)
	}
	for body, want := range map[string]string{
		"panel: false\n": "needs vigia_central",
		"vigia_central: {url: https://c.example, token_env: " + envPrefix + "_SECRET}\n": "VIGIA_CENTRAL_", // not another of the app's secrets
		"vigia_central: {token_env: VIGIA_CENTRAL_TOKEN}\n":                              "without url",
	} {
		_, err := parseConfig([]byte(body))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", body, err, want)
		}
		if err != nil && strings.Contains(err.Error(), "hunter2") {
			t.Errorf("the error echoes a value: %v", err)
		}
	}
	hl, err := parseConfig([]byte("vigia_central: {url: \"http://127.0.0.1:1\", token_env: VIGIA_CENTRAL_TOKEN}\npanel: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := refuseHeadlessPanel(hl); err == nil {
		t.Error("a headless installation started the panel")
	}
	if err := refuseHeadlessPanel(defaultConfig()); err != nil {
		t.Error(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	t.Setenv("VIGIA_CENTRAL_TOKEN", "")
	if err := startReporting(ctx, hl, nil, "127.0.0.1:0", nil); err == nil {
		t.Error("an empty token variable was accepted")
	}
	t.Setenv("VIGIA_CENTRAL_TOKEN", "t")
	st, err := openStore(testDB(t, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := startReporting(ctx, hl, st.db, ":8080", nil); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Errorf("headless on every address: %v", err)
	}
}

// TestPulse: the headless health's own check is the worker's last tick.
func TestPulse(t *testing.T) {
	st, err := openStore(testDB(t, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	w := &worker{st: st, cfg: defaultConfig(), now: func() time.Time { return now }, logw: io.Discard}
	if err := w.pulse(); err == nil {
		t.Fatal("pulse before any tick")
	}
	w.runner().TickOnce(context.Background())
	if err := w.pulse(); err != nil {
		t.Fatalf("pulse right after a tick: %v", err)
	}
	now = now.Add(time.Hour)
	if err := w.pulse(); err == nil {
		t.Fatal("pulse an hour later")
	}
}

// Each forge's round queues one summary, keyed by the forge's name, in the round's
// transaction: counts only, never a repository, an account or a finding's text. A failed round
// queues one too (its counts are the findings still open). Nothing is queued when reporting is
// off.
func TestReportForge(t *testing.T) {
	f := newFixture(t, twoForges, "editor")
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	lab := &fakeForge{kind: "forgejo", files: map[string]map[string]string{"ana/x": {"m.sh": "xmrig -o pool", "a.exe": "MZ.."}}}
	w := &worker{st: f.st, cfg: f.s.cfg, now: clock, logw: io.Discard, open: func(fc forgeConfig) (forge.Forge, error) {
		if fc.Name == "lab" {
			return lab, nil
		}
		return &fakeForge{kind: "gitlab", fail: true}, nil
	}}
	ctx := context.Background()
	queued := func() map[string]report.FarejaForge {
		t.Helper()
		rows, err := f.st.db.QueryContext(ctx, `SELECT kind, key, data FROM report_queue ORDER BY id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]report.FarejaForge{}
		for rows.Next() {
			var kind, key, data string
			if err := rows.Scan(&kind, &key, &data); err != nil {
				t.Fatal(err)
			}
			for _, leak := range []string{"ana", "someone", "xmrig", "m.sh", "a.exe", "502", "proxy"} {
				if strings.Contains(data, leak) {
					t.Errorf("the summary of %s holds %q: %s", key, leak, data)
				}
			}
			var ff report.FarejaForge
			if err := json.Unmarshal([]byte(data), &ff); err != nil || kind != report.KindFarejaForge {
				t.Fatalf("%s %s: %v", kind, key, err)
			}
			out[key] = ff
		}
		return out
	}
	w.runner().TickOnce(ctx) // reporting off: the rounds run, nothing is queued
	// the second round reads nothing again (ana/x did not change), and its counts still hold
	if q := queued(); len(q) != 0 {
		t.Fatalf("queued with reporting off: %+v", q)
	}
	f.st.queueForge = w.reportForge
	now = now.Add(24 * time.Hour)
	w.runner().TickOnce(ctx)
	q := queued()
	l, d := q["lab"], q["down"]
	if len(q) != 2 || l.Kind != "forgejo" || l.State != "complete" || l.FirstRound || l.Repos != 1 || l.Read != 0 || l.New != 0 ||
		l.Open != 2 || l.Serious != 2 || l.ByKind["PAT"] != 1 || l.ByKind["BIN"] != 1 || l.PendingAccounts != 1 || l.At.IsZero() {
		t.Fatalf("lab: %+v", l)
	}
	if d.Kind != "gitlab" || d.State != "failed" || d.Repos != 0 || d.Open != 0 || d.ByKind != nil {
		t.Fatalf("down: %+v", d)
	}
}
