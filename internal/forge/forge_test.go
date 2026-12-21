package forge

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fake serves canned JSON by path (query ignored unless the key has one) and checks the token.
func fake(t *testing.T, header, value string, routes map[string]any) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("%s %s: fareja must only GET", r.Method, r.URL.Path)
		}
		if got := r.Header.Get(header); got != value {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, ok := routes[r.URL.Path+"?"+r.URL.RawQuery]
		if !ok {
			body, ok = routes[r.URL.EscapedPath()]
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		switch b := body.(type) {
		case int:
			w.WriteHeader(b)
		case string:
			io.WriteString(w, b)
		default:
			json.NewEncoder(w).Encode(b)
		}
	}))
	t.Cleanup(ts.Close)
	return ts
}

var ctx = context.Background()

func TestGitLab(t *testing.T) {
	since := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	ts := fake(t, "PRIVATE-TOKEN", "tok", map[string]any{
		"/api/v4/users?created_after=2026-12-20T00%3A00%3A00Z&exclude_internal=true&page=1&per_page=100&without_project_bots=true": []map[string]any{
			{"username": "new1", "email": "a@Example.ORG", "state": "active", "created_at": "2026-12-20T10:00:00Z"},
			{"username": "wait1", "email": "b@x.test", "state": "blocked_pending_approval", "created_at": "2026-12-20T11:00:00Z"},
		},
		"/api/v4/users?approved=false&exclude_internal=true&page=1&per_page=100&without_project_bots=true": []map[string]any{
			{"username": "wait1", "email": "b@x.test", "state": "blocked_pending_approval", "created_at": "2026-12-20T11:00:00Z"},
			{"username": "wait0", "email": "c@y.test", "state": "blocked_pending_approval", "created_at": "2026-11-01T11:00:00Z"},
		},
		"/api/v4/projects": []map[string]any{
			{"id": 7, "path_with_namespace": "grp/one", "visibility": "public", "default_branch": "main",
				"import_url": "https://user:secret@example.org/x.git?t=1", "created_at": "2026-12-20T10:00:00Z",
				"last_activity_at": "2026-12-21T10:00:00Z", "statistics": map[string]any{"repository_size": 4096}},
			{"id": 8, "path_with_namespace": "grp/empty", "visibility": "private", "empty_repo": true},
		},
		"/api/v4/projects/7/uploads":                            []map[string]any{{"id": 1, "size": 2048, "filename": "x.exe"}},
		"/api/v4/projects/7/packages":                           []map[string]any{{"id": 3, "name": "pkg", "version": "1.0", "package_type": "npm"}},
		"/api/v4/projects/7/pages":                              map[string]any{"deployments": []map[string]any{{}}},
		"/api/v4/projects/7/repository/archive.tar.gz?sha=main": "TARGZ",
	})
	g := NewGitLab(ts.URL, "tok", "fareja-test")

	accts, err := g.Accounts(ctx, since)
	if err != nil {
		t.Fatal(err)
	}
	if len(accts) != 3 || accts[0].Domain != "example.org" || !accts[1].Pending || accts[2].Name != "wait0" {
		t.Errorf("accounts = %+v", accts)
	}

	repos, err := g.Repos(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(repos) != 2 {
		t.Fatalf("repos = %+v", repos)
	}
	one, empty := repos[0], repos[1]
	if one.ImportURL != "https://example.org/x.git" || one.SizeKB != 4 || one.Archive == "" || one.LastActivity.IsZero() {
		t.Errorf("repo = %+v", one)
	}
	if empty.Archive != "" {
		t.Errorf("an empty repo has no archive: %+v", empty)
	}

	if ups, err := g.Uploads(ctx, one); err != nil || len(ups) != 1 || ups[0].Name != "x.exe" {
		t.Errorf("uploads = %+v, %v", ups, err)
	}
	if ups, err := g.Uploads(ctx, empty); err != nil || ups != nil {
		t.Errorf("uploads of a project without any = %+v, %v", ups, err)
	}
	if ps, err := g.Packages(ctx, one); err != nil || len(ps) != 1 || ps[0].Type != "npm" {
		t.Errorf("packages = %+v, %v", ps, err)
	}
	if ok, err := g.Site(ctx, one); err != nil || !ok {
		t.Errorf("site = %v, %v", ok, err)
	}
	if ok, err := g.Site(ctx, empty); err != nil || ok {
		t.Errorf("no site = %v, %v", ok, err)
	}
	rc, err := g.OpenArchive(ctx, one)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rc)
	rc.Close()
	if string(b) != "TARGZ" {
		t.Errorf("archive = %q", b)
	}
	if _, err := g.OpenArchive(ctx, empty); err != ErrNotFound {
		t.Errorf("archive of an empty repo: %v", err)
	}

	if _, err := NewGitLab(ts.URL, "wrong", "t").Repos(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("a refused token must be an error: %v", err)
	}
}

func TestForgejo(t *testing.T) {
	since := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	ts := fake(t, "Authorization", "token tok", map[string]any{
		"/api/v1/admin/users": []map[string]any{
			{"login": "old", "email": "o@x.test", "created": "2026-10-01T00:00:00Z", "active": true},
			{"login": "new", "email": "n@Y.test", "created": "2026-12-20T09:00:00Z", "active": true},
			{"login": "waiting", "email": "w@x.test", "created": "2026-11-01T00:00:00Z", "active": false},
			{"login": "banned", "email": "b@x.test", "created": "2026-12-20T09:00:00Z", "active": false, "prohibit_login": true},
		},
		"/api/v1/repos/search": map[string]any{"ok": true, "data": []map[string]any{
			{"id": 5, "owner": map[string]any{"login": "ana"}, "name": "my repo", "private": true, "mirror": true,
				"original_url": "https://u:p@example.org/r.git", "default_branch": "dev/x", "size": 120,
				"created_at": "2026-12-20T09:00:00Z", "updated_at": "2026-12-21T09:00:00Z"},
			{"id": 6, "owner": map[string]any{"login": "ana"}, "name": "off", "empty": true, "has_releases": false, "has_actions": false},
		}},
		// the units are off: asking would be a 404 toward a WAF ban, so a request is a failure
		"/api/v1/repos/ana/off/releases":      500,
		"/api/v1/repos/ana/off/actions/tasks": 500,
		"/api/v1/repos/ana/my%20repo/releases": []map[string]any{
			{"assets": []map[string]any{{"uuid": "u-1", "name": "tool.zip", "size": 99}}},
		},
		"/api/v1/repos/ana/my%20repo/actions/tasks": map[string]any{"workflow_runs": []map[string]any{
			{"status": "running", "run_started_at": "2026-12-21T11:00:00Z", "updated_at": "2026-12-21T11:10:00Z"},
			{"status": "success", "run_started_at": "2026-12-21T08:00:00Z", "updated_at": "2026-12-21T08:30:00Z"},
			{"status": "success", "run_started_at": "2026-12-19T08:00:00Z", "updated_at": "2026-12-19T09:00:00Z"},
		}},
		"/api/v1/repos/ana/my%20repo/archive/dev%2Fx.tar.gz": "TARGZ",
	})
	f := NewForgejo(ts.URL, "tok", "fareja-test")
	f.now = func() time.Time { return now }

	accts, err := f.Accounts(ctx, since)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, a := range accts {
		names = append(names, a.Name+":"+a.State)
	}
	if strings.Join(names, ",") != "new:active,waiting:pending,banned:blocked" {
		t.Errorf("accounts = %v", names)
	}

	repos, err := f.Repos(ctx)
	if err != nil || len(repos) != 2 {
		t.Fatalf("repos = %+v, %v", repos, err)
	}
	r, off := repos[0], repos[1]
	if r.NoReleases || r.NoActions || !off.NoReleases || !off.NoActions || off.Archive != "" {
		t.Errorf("units: %+v / %+v", r, off)
	}
	if ups, err := f.Uploads(ctx, off); err != nil || ups != nil {
		t.Errorf("releases off: %+v, %v", ups, err)
	}
	if u, err := f.Usage(ctx, off, since); err != nil || u.Runs != 0 {
		t.Errorf("actions off: %+v, %v", u, err)
	}
	if r.Path != "ana/my repo" || r.Visibility != "private" || r.ImportURL != "https://example.org/r.git" || r.SizeKB != 120 {
		t.Errorf("repo = %+v", r)
	}
	if ups, err := f.Uploads(ctx, r); err != nil || len(ups) != 1 || ups[0].Name != "tool.zip" {
		t.Errorf("uploads = %+v, %v", ups, err)
	}
	u, err := f.Usage(ctx, r, now.Add(-24*time.Hour))
	if err != nil || u.Runs != 2 || u.Minutes != 90 {
		t.Errorf("usage = %+v, %v (want 2 runs, 60 min running + 30 min done)", u, err)
	}
	rc, err := f.OpenArchive(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rc)
	rc.Close()
	if string(b) != "TARGZ" {
		t.Errorf("archive = %q", b)
	}
}

// TestNoRedirect: a redirect would carry the token to another host, so it is an error.
func TestNoRedirect(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example/steal", http.StatusFound)
	}))
	defer ts.Close()
	if _, err := NewGitLab(ts.URL, "tok", "t").Repos(ctx); err == nil {
		t.Fatal("a redirect must not be followed")
	}
}

func TestCleanURL(t *testing.T) {
	for in, want := range map[string]string{
		"":                                  "",
		"https://u:p@host.test/a.git?x=1#f": "https://host.test/a.git",
		"not a url":                         "(invalid URL)",
	} {
		if got := CleanURL(in); got != want {
			t.Errorf("CleanURL(%q) = %q, want %q", in, got, want)
		}
	}
}
