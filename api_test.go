package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/api"
	"gitlab.gutocarvalho.net/open/base/goweb/apidocs"
)

// The OpenAPI document and the routes change together.
func TestAPISpec(t *testing.T) {
	f := newFixture(t, "", "")
	r := f.s.apiRoutes(http.NewServeMux())
	if d := api.CheckSpec(openapiDoc, r.Routes()); len(d) > 0 {
		t.Fatal(strings.Join(d, "\n"))
	}
	if res, body := f.get(f.anon, "/api/v1/openapi.json"); res.StatusCode != 200 || !strings.Contains(body, `"openapi"`) {
		t.Fatalf("openapi.json: %d", res.StatusCode)
	}
}

// token makes a command-line token with the given scopes.
func (f *fixture) token(t *testing.T, scopes ...string) string {
	t.Helper()
	tok, _, err := f.s.tokens.CreateScoped("script", "test", time.Hour, scopes)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestAPI(t *testing.T) {
	f := newFixture(t, labForge, "editor")
	seedRounds(t, f.st)
	reader, writer := f.token(t), f.token(t, "read", scopeFindings)

	if res, _ := f.api("GET", "/api/v1/findings", "", ""); res.StatusCode != 401 {
		t.Fatalf("no token: %d", res.StatusCode)
	}
	if res, body := f.api("GET", "/api/v1/nope", "", ""); res.StatusCode != 401 || !strings.Contains(body, `"error"`) {
		t.Fatalf("unknown path, no token: %d %s", res.StatusCode, body)
	}
	// a signed-in browser session reads but never writes
	if res, _ := f.get(f.client, "/api/v1/findings"); res.StatusCode != 200 {
		t.Fatalf("session read: %d", res.StatusCode)
	}

	res, body := f.api("GET", "/api/v1/findings?new=true", reader, "")
	var list struct {
		Version string `json:"version"`
		api.List
		Findings []apiFinding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil || res.StatusCode != 200 {
		t.Fatalf("list: %d %v", res.StatusCode, err)
	}
	if list.Version != version || list.Total != 1 || len(list.Findings) != 1 {
		t.Fatalf("list shape: %+v", list)
	}
	x := list.Findings[0]
	if x.Kind != "PAT" || !x.Serious || x.Repo != "bob/new<b>" || x.State != "open" || x.Baseline || x.URL != "https://forge.example/bob/new<b>" {
		t.Fatalf("finding: %+v", x)
	}
	for _, q := range []string{"limit=500", "state=nope", "kind=XX", "forge=other", "new=1"} {
		if res, _ := f.api("GET", "/api/v1/findings?"+q, reader, ""); res.StatusCode != 400 {
			t.Errorf("%s: %d", q, res.StatusCode)
		}
	}
	id := itoa(x.ID)
	if res, _ := f.api("POST", "/api/v1/findings/"+id+"/ignore", reader, ""); res.StatusCode != 403 {
		t.Fatalf("a read token ignored: %d", res.StatusCode)
	}
	req, _ := http.NewRequest("POST", f.ts.URL+"/api/v1/findings/"+id+"/ignore", nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if res, _ := f.do(f.client, req); res.StatusCode != 401 && res.StatusCode != 403 {
		t.Fatalf("a session wrote: %d", res.StatusCode)
	}
	if res, body := f.api("POST", "/api/v1/findings/"+id+"/ignore", writer, ""); res.StatusCode != 200 ||
		!strings.Contains(body, `"state": "ignored"`) || !strings.Contains(body, `"ignored_by": "token:script"`) {
		t.Fatalf("ignore: %d %s", res.StatusCode, body)
	}
	if res, body := f.api("GET", "/api/v1/findings?state=ignored", reader, ""); res.StatusCode != 200 || !strings.Contains(body, `"total": 1`) {
		t.Fatalf("ignored list: %d %s", res.StatusCode, body)
	}
	if res, body := f.api("DELETE", "/api/v1/findings/"+id+"/ignore", writer, ""); res.StatusCode != 200 || !strings.Contains(body, `"state": "open"`) {
		t.Fatalf("reopen: %d %s", res.StatusCode, body)
	}
	if res, _ := f.api("POST", "/api/v1/findings/999999/ignore", writer, ""); res.StatusCode != 404 {
		t.Fatalf("missing: %d", res.StatusCode)
	}
	if res, _ := f.api("POST", "/api/v1/findings/x/ignore", writer, ""); res.StatusCode != 400 {
		t.Fatalf("bad id: %d", res.StatusCode)
	}

	res, body = f.api("GET", "/api/v1/summary", reader, "")
	if res.StatusCode != 200 || !strings.Contains(body, `"name": "lab"`) || !strings.Contains(body, `"pending_accounts": 1`) ||
		!strings.Contains(body, `"new": 1`) || !strings.Contains(body, `"state": "complete"`) {
		t.Fatalf("summary: %d %s", res.StatusCode, body)
	}
	res, body = f.api("GET", "/api/v1/rounds?forge=lab&limit=1", reader, "")
	if res.StatusCode != 200 || !strings.Contains(body, `"total": 2`) || !strings.Contains(body, `"new_findings": 1`) {
		t.Fatalf("rounds: %d %s", res.StatusCode, body)
	}

	res, body = f.api("GET", "/api/v1/health", reader, "")
	var h api.Health
	if err := json.Unmarshal([]byte(body), &h); err != nil || res.StatusCode != 200 || h.App != appName ||
		h.Checks["database"].Status != "ok" || h.Checks["worker"].Status != "degraded" {
		t.Fatalf("health: %d %s", res.StatusCode, body)
	}
}

// TestAPIDocsPage: the API page shows the documentation to everyone; signed in, a person makes
// a read token there that reads the API and never writes (goweb decision 0014).
func TestAPIDocsPage(t *testing.T) {
	f := newFixture(t, "", "editor")
	res, body := f.get(f.anon, "/api-docs")
	if res.StatusCode != 200 || strings.Contains(body, "<form method") {
		t.Fatalf("signed out: %d", res.StatusCode)
	}
	d, err := api.ReadDocs(openapiDoc)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range d.Operations {
		if !strings.Contains(body, string(apidocs.Path(o.Path))) {
			t.Errorf("the page misses %s %s", o.Method, o.Path)
		}
	}
	if !strings.Contains(body, `<span class="scope w">`+scopeFindings+`</span>`) {
		t.Error("the write routes show their scope")
	}
	req, _ := http.NewRequest("POST", f.ts.URL+"/api-docs", strings.NewReader(url.Values{"action": {"create"}, "name": {"script"}, "days": {"7"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	res, body = f.do(f.client, req)
	tok := regexp.MustCompile(appName + `_[0-9a-f]{16}_[A-Za-z0-9_-]+`).FindString(body)
	if tok == "" || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("no token, or cacheable: %d %q", res.StatusCode, res.Header.Get("Cache-Control"))
	}
	if res, _ := f.api("GET", "/api/v1/findings", tok, ""); res.StatusCode != 200 {
		t.Fatalf("the web token reads: %d", res.StatusCode)
	}
	if res, _ := f.api("POST", "/api/v1/findings/1/ignore", tok, ""); res.StatusCode != 403 {
		t.Fatalf("the web token wrote: %d", res.StatusCode)
	}
	toks, _ := f.s.tokens.List()
	if len(toks) != 1 || toks[0].Owner != "local:ana" || toks[0].Expires.IsZero() {
		t.Fatalf("owned and ending: %+v", toks)
	}
}

// TestAPILists: accounts, repositories, the runner and the exceptions, as the panel shows them,
// in the family's list shape, with their parameters checked.
func TestAPILists(t *testing.T) {
	f := newFixture(t, labForge, "editor")
	seedRounds(t, f.st)
	if _, err := f.st.addException(t.Context(), exception{Forge: "lab", Repo: "ana/", Kind: "WF", Reason: "ours", CreatedBy: "test"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.addException(t.Context(), exception{Repo: "x/y", Reason: "every forge", CreatedBy: "test"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	reader := f.token(t)
	get := func(path string, into any) {
		t.Helper()
		res, body := f.api("GET", path, reader, "")
		if res.StatusCode != 200 {
			t.Fatalf("%s: %d %s", path, res.StatusCode, body)
		}
		if err := json.Unmarshal([]byte(body), into); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	for _, p := range []string{"/api/v1/accounts", "/api/v1/repos", "/api/v1/runner", "/api/v1/exceptions"} {
		if res, _ := f.api("GET", p, "", ""); res.StatusCode != 401 {
			t.Errorf("%s without a token: %d", p, res.StatusCode)
		}
		for _, q := range []string{"forge=other", "limit=500", "offset=-1"} {
			if res, _ := f.api("GET", p+"?"+q, reader, ""); res.StatusCode != 400 {
				t.Errorf("%s?%s: %d", p, q, res.StatusCode)
			}
		}
	}

	var as struct {
		Version string `json:"version"`
		api.List
		Accounts []apiAccount `json:"accounts"`
	}
	get("/api/v1/accounts?forge=lab", &as)
	if as.Version != version || as.Total != 1 || len(as.Accounts) != 1 || as.Accounts[0].Name != "waiting" ||
		!as.Accounts[0].Pending || as.Accounts[0].Domain != "example.test" || !as.Accounts[0].Baseline {
		t.Fatalf("accounts: %+v", as)
	}

	var rs struct {
		Which string `json:"list"`
		api.List
		Repos []apiRepo `json:"repos"`
	}
	get("/api/v1/repos", &rs)
	if rs.Which != "new" || rs.Total != 1 || rs.Repos[0].Path != "bob/new<b>" || rs.Repos[0].SizeKB != 2048 ||
		rs.Repos[0].URL != "https://forge.example/bob/new<b>" {
		t.Fatalf("new repos: %+v", rs)
	}
	get("/api/v1/repos?list=unread", &rs)
	if rs.Which != "unread" || rs.Total != 0 || len(rs.Repos) != 0 {
		t.Fatalf("unread repos: %+v", rs)
	}
	if res, _ := f.api("GET", "/api/v1/repos?list=all", reader, ""); res.StatusCode != 400 {
		t.Errorf("list=all: %d", res.StatusCode)
	}

	var us struct {
		api.List
		Usage []apiUsage `json:"usage"`
	}
	get("/api/v1/runner", &us)
	if us.Total != 1 || us.Usage[0].Minutes != 400 || us.Usage[0].Runs != 9 || us.Usage[0].HeavyMinutes != 180 || us.Usage[0].At == nil {
		t.Fatalf("runner: %+v", us)
	}

	var es struct {
		api.List
		Exceptions []apiException `json:"exceptions"`
	}
	get("/api/v1/exceptions?forge=lab", &es)
	if es.Total != 2 || len(es.Exceptions) != 2 {
		t.Fatalf("exceptions for lab (its own and every forge's): %+v", es)
	}
	get("/api/v1/exceptions?limit=1&offset=1", &es)
	if es.Total != 2 || len(es.Exceptions) != 1 || es.Limit != 1 || es.Offset != 1 {
		t.Fatalf("exceptions page: %+v", es)
	}
	get("/api/v1/exceptions?offset=9", &es)
	if es.Total != 2 || len(es.Exceptions) != 0 {
		t.Fatalf("past the end: %+v", es)
	}
}
