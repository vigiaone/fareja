package scan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/fareja/internal/forge"
	"gitlab.gutocarvalho.net/open/vigia/fareja/internal/rules"
)

type memForge struct {
	kind     string
	repos    []forge.Repo
	files    map[string]map[string]string // repo path -> files
	uploads  map[string][]forge.Upload
	sites    map[string]bool
	usage    map[string]forge.Usage
	opened   []string
	failRepo string
}

func (m *memForge) Kind() string { return m.kind }
func (m *memForge) Accounts(context.Context, time.Time) ([]forge.Account, error) {
	return []forge.Account{{Name: "someone", Pending: true}}, nil
}
func (m *memForge) Repos(context.Context) ([]forge.Repo, error) { return m.repos, nil }
func (m *memForge) Uploads(_ context.Context, r forge.Repo) ([]forge.Upload, error) {
	return m.uploads[r.Path], nil
}
func (m *memForge) Packages(context.Context, forge.Repo) ([]forge.Package, error) { return nil, nil }
func (m *memForge) Site(_ context.Context, r forge.Repo) (bool, error)            { return m.sites[r.Path], nil }
func (m *memForge) Usage(_ context.Context, r forge.Repo, _ time.Time) (forge.Usage, error) {
	return m.usage[r.Path], nil
}
func (m *memForge) OpenArchive(_ context.Context, r forge.Repo) (io.ReadCloser, error) {
	m.opened = append(m.opened, r.Path)
	if r.Path == m.failRepo {
		return nil, errors.New("HTTP 500")
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, body := range m.files[r.Path] {
		tw.WriteHeader(&tar.Header{Name: "top/" + name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	tw.Close()
	zw.Close()
	return io.NopCloser(&buf), nil
}

func TestRound(t *testing.T) {
	since := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	now := since.Add(36 * time.Hour)
	recent, old := since.Add(time.Hour), since.Add(-time.Hour)
	f := &memForge{kind: "forgejo",
		repos: []forge.Repo{
			{Path: "ours/app", Archive: "x", LastActivity: recent},
			{Path: "them/new", Archive: "x", LastActivity: recent, Created: recent},
			{Path: "them/quiet", Archive: "x", LastActivity: old},
			{Path: "them/huge", Archive: "x", LastActivity: recent, SizeKB: 900000},
			{Path: "them/broken", Archive: "x", LastActivity: recent},
			{Path: "them/empty", LastActivity: recent},
		},
		files: map[string]map[string]string{
			"ours/app": {".forgejo/workflows/ci.yml": "on:\n  schedule:\n    - cron: '0 1 * * *'\n"},
			"them/new": {".forgejo/workflows/k.yml": "on:\n  schedule:\n    - cron: '*/9 * * * *'\n", "m.sh": "xmrig -o x"},
		},
		uploads:  map[string][]forge.Upload{"them/quiet": {{ID: "u1", Name: "Setup.EXE", Size: 4096}, {ID: "u2", Name: "pic.png"}}},
		sites:    map[string]bool{"them/quiet": true, "ours/app": true},
		usage:    map[string]forge.Usage{"them/quiet": {Repo: "them/quiet", Runs: 30, Minutes: 400}},
		failRepo: "them/broken",
	}
	res, err := Round(context.Background(), f, Options{Since: since, Trusted: []string{"ours/"}, HeavyMinutes: 180,
		MaxRepoKB: 500000, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range res.Findings {
		got = append(got, x.Kind+" "+x.Repo+" "+x.Detail)
	}
	want := []string{
		"SCHED them/new .forgejo/workflows/k.yml (*/9 * * * *)",
		"PAT them/new m.sh: xmrig",
		"WF them/new .forgejo/workflows/k.yml",
		"REL them/quiet Setup.EXE (4 KB) [u1]",
		"PAGES them/quiet static site",
		"HEAVY them/quiet 2026-12-21",
	}
	if strings.Join(sortStrings(got), "\n") != strings.Join(sortStrings(want), "\n") {
		t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// content read only for what changed, is not empty, and fits
	if strings.Join(f.opened, ",") != "ours/app,them/new,them/broken" {
		t.Errorf("opened = %v", f.opened)
	}
	if res.Scanned != 2 || len(res.Problems) != 2 || len(res.NewRepos) != 1 || len(res.Accounts) != 1 {
		t.Errorf("scanned=%d problems=%v new=%d accounts=%d", res.Scanned, res.Problems, len(res.NewRepos), len(res.Accounts))
	}
	k := res.Findings[0].Key
	if k != Key("forgejo", res.Findings[0].Kind, res.Findings[0].Repo, res.Findings[0].Detail) {
		t.Errorf("key = %q", k)
	}
}

// TestRoundFirst: with no last round, every repository with content is read.
func TestRoundFirst(t *testing.T) {
	f := &memForge{kind: "gitlab", repos: []forge.Repo{{Path: "a/b", Archive: "x"}}}
	res, err := Round(context.Background(), f, Options{})
	if err != nil || res.Scanned != 1 {
		t.Fatalf("scanned=%v err=%v", res, err)
	}
	_ = rules.DefaultLimits
}

func sortStrings(s []string) []string {
	out := append([]string(nil), s...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}
