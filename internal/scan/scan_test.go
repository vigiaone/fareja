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
	failUp   string // its uploads answer an error
	stopAt   string // cancels the round when this repository is opened
	cancel   context.CancelFunc
}

func (m *memForge) Kind() string { return m.kind }
func (m *memForge) Accounts(context.Context, time.Time) ([]forge.Account, error) {
	return []forge.Account{{Name: "someone", Pending: true}}, nil
}
func (m *memForge) Repos(context.Context) ([]forge.Repo, error) { return m.repos, nil }
func (m *memForge) Uploads(_ context.Context, r forge.Repo) ([]forge.Upload, error) {
	if r.Path == m.failUp {
		return nil, errors.New("HTTP 403")
	}
	return m.uploads[r.Path], nil
}
func (m *memForge) Packages(context.Context, forge.Repo) ([]forge.Package, error) { return nil, nil }
func (m *memForge) Site(_ context.Context, r forge.Repo) (bool, error)            { return m.sites[r.Path], nil }
func (m *memForge) Usage(_ context.Context, r forge.Repo, _ time.Time) (forge.Usage, error) {
	return m.usage[r.Path], nil
}
func (m *memForge) OpenArchive(_ context.Context, r forge.Repo) (io.ReadCloser, error) {
	m.opened = append(m.opened, r.Path)
	if r.Path == m.stopAt {
		m.cancel()
	}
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
	res, err := Round(context.Background(), f, Options{Since: since, Read: map[string]time.Time{"them/quiet": since},
		Margin: time.Hour, Trusted: []string{"ours/"}, HeavyMinutes: 180,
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
		"REL them/quiet Setup.EXE (4 KB)",
		"PAGES them/quiet static site",
		"HEAVY them/quiet 400 min in 24 h",
	}
	if strings.Join(sortStrings(got), "\n") != strings.Join(sortStrings(want), "\n") {
		t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// content read only for what changed, is not empty, and fits
	if strings.Join(f.opened, ",") != "ours/app,them/new,them/broken" {
		t.Errorf("opened = %v", f.opened)
	}
	if strings.Join(res.Read, ",") != "ours/app,them/new" || strings.Join(res.Failed, ",") != "them/broken" ||
		strings.Join(res.TooBig, ",") != "them/huge" || res.Interrupted || len(res.All) != 6 ||
		len(res.Problems) != 2 || len(res.NewRepos) != 1 || len(res.Accounts) != 1 {
		t.Errorf("read=%v failed=%v problems=%v new=%d accounts=%d", res.Read, res.Failed, res.Problems, len(res.NewRepos), len(res.Accounts))
	}
	// what was checked in full: content only where it was read (or the repository is empty)
	all := SrcUploads | SrcPackages | SrcSite | SrcUsage
	for path, want := range map[string]Source{"ours/app": all | SrcContent, "them/new": all | SrcContent,
		"them/quiet": all, "them/huge": all, "them/broken": all, "them/empty": all | SrcContent} {
		if res.Checked[path] != want {
			t.Errorf("checked %s = %05b, want %05b", path, res.Checked[path], want)
		}
	}
	k := res.Findings[0].Key
	if k != Key("forgejo", res.Findings[0].Kind, res.Findings[0].Repo, res.Findings[0].Detail) {
		t.Errorf("key = %q", k)
	}
}

// TestRoundRead: a repository is read when it was never read in full (first round, or it failed
// last time), or when its activity is newer than its last read minus the margin.
func TestRoundRead(t *testing.T) {
	read := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	f := &memForge{kind: "gitlab", repos: []forge.Repo{
		{Path: "a/never", Archive: "x", LastActivity: read.Add(-48 * time.Hour)},  // failed before: not in Read
		{Path: "a/quiet", Archive: "x", LastActivity: read.Add(-2 * time.Hour)},   // older than read - margin
		{Path: "a/edge", Archive: "x", LastActivity: read.Add(-30 * time.Minute)}, // inside the margin
	}}
	res, err := Round(context.Background(), f, Options{Since: read, Margin: time.Hour,
		Read: map[string]time.Time{"a/quiet": read, "a/edge": read}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(f.opened, ",") != "a/never,a/edge" {
		t.Errorf("opened = %v", f.opened)
	}
	_ = res
}

// TestRoundSourcesAndStop: a source that fails is not counted as checked, and a round stopped
// midway returns what it found with Interrupted set.
func TestRoundSourcesAndStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &memForge{kind: "forgejo", failUp: "a/one", stopAt: "a/one", cancel: cancel,
		repos: []forge.Repo{{Path: "a/one", Archive: "x"}, {Path: "a/two", Archive: "x"}},
		files: map[string]map[string]string{"a/one": {"m.sh": "xmrig -o x"}}}
	res, err := Round(ctx, f, Options{})
	if !errors.Is(err, context.Canceled) || res == nil || !res.Interrupted {
		t.Fatalf("stopped round: %v %+v", err, res)
	}
	if res.Checked["a/one"]&SrcUploads != 0 {
		t.Error("failed uploads counted as checked")
	}
	if len(res.Findings) != 1 || res.Findings[0].Kind != rules.Pat || len(res.Problems) != 1 {
		t.Errorf("findings %+v problems %v", res.Findings, res.Problems)
	}
	if _, ok := res.Checked["a/two"]; ok || len(f.opened) != 1 {
		t.Errorf("went on after the stop: %v", f.opened)
	}
	if SourceOf(Upload) != SrcUploads || SourceOf(Heavy) != SrcUsage || SourceOf(rules.PE) != SrcContent {
		t.Error("SourceOf")
	}
}

func TestCleanAndKey(t *testing.T) {
	in := "bad\xff\x00name\u2028" + strings.Repeat("x", 400)
	got := Clean(in)
	if !strings.HasPrefix(got, "bad\uFFFD name ") || len([]rune(got)) != MaxText+1 {
		t.Errorf("Clean = %q (%d runes)", got[:20], len([]rune(got)))
	}
	if Key("gitlab", "PAT", "a/b", "x") == Key("gitlab", "PAT", "a/b", "y") || len(Key("g", "k", "r", strings.Repeat("d", 5000))) != 32 {
		t.Error("keys must differ by detail and have a fixed size")
	}
	_ = rules.DefaultLimits
}

// TestKeyBeforeCut: a long detail that only differs after MaxText gets its own key.
//
// TestKeyIsTheIdent checks the other side: the same attachment resized, or a repository heavy
// on the runner another day, stays the same finding; renamed, it is a new one.
func TestKeyBeforeCut(t *testing.T) {
	long := strings.Repeat("a", MaxText+10)
	f := &memForge{kind: "gitlab", repos: []forge.Repo{{Path: "x/y"}},
		uploads: map[string][]forge.Upload{"x/y": {{ID: "1", Name: long + "1.exe"}, {ID: "2", Name: long + "2.exe"}}}}
	res, err := Round(context.Background(), f, Options{})
	if err != nil || len(res.Findings) != 2 {
		t.Fatalf("findings = %+v, %v", res, err)
	}
	if res.Findings[0].Key == res.Findings[1].Key {
		t.Error("findings that differ only after the cut share a key")
	}
	if res.Findings[0].Detail != res.Findings[1].Detail {
		t.Error("the shown text is cut the same way for both")
	}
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

// TestRoundCIByForge: a CI file counts only on the forge that runs it.
func TestRoundCIByForge(t *testing.T) {
	files := map[string]map[string]string{"a/b": {
		".gitlab-ci.yml":           "job:\n  script: [x]\n",
		".github/workflows/ci.yml": "on:\n  schedule:\n    - cron: '1 * * * *'\n",
	}}
	for kind, want := range map[string]string{"gitlab": "WF .gitlab-ci.yml", "forgejo": "SCHED .github/workflows/ci.yml (1 * * * *)|WF .github/workflows/ci.yml"} {
		f := &memForge{kind: kind, repos: []forge.Repo{{Path: "a/b", Archive: "x"}}, files: files}
		res, err := Round(context.Background(), f, Options{})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, x := range res.Findings {
			got = append(got, x.Kind+" "+x.Detail)
		}
		if strings.Join(sortStrings(got), "|") != want {
			t.Errorf("%s: %v, want %s", kind, got, want)
		}
	}
}

func TestKeyIsTheIdent(t *testing.T) {
	round := func(name string, size int64, minutes int) map[string]string {
		f := &memForge{kind: "gitlab", repos: []forge.Repo{{Path: "x/y"}},
			uploads: map[string][]forge.Upload{"x/y": {{ID: "7", Name: name, Size: size}}},
			usage:   map[string]forge.Usage{"x/y": {Repo: "x/y", Runs: 3, Minutes: minutes}}}
		res, err := Round(context.Background(), f, Options{HeavyMinutes: 60})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, x := range res.Findings {
			out[x.Kind] = x.Key
		}
		return out
	}
	a, b, c := round("a.exe", 1024, 90), round("a.exe", 4096, 300), round("b.exe", 4096, 300)
	if a[Upload] == "" || a[Upload] != b[Upload] || a[Heavy] == "" || a[Heavy] != b[Heavy] {
		t.Errorf("keys moved: %v %v", a, b)
	}
	if c[Upload] == b[Upload] {
		t.Error("a renamed attachment kept its key (an ignore would carry over to the new name)")
	}
}
