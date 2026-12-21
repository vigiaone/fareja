package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/gcn/goweb/api"
	"gitlab.gutocarvalho.net/open/gcn/goweb/apidocs"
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
	f := newFixture(t, "", "editor")
	reader, writer := f.token(t), f.token(t, "read", scopeNotes)

	if res, _ := f.api("GET", "/api/v1/notes", "", ""); res.StatusCode != 401 {
		t.Fatalf("no token: %d", res.StatusCode)
	}
	if res, body := f.api("GET", "/api/v1/nope", "", ""); res.StatusCode != 401 || !strings.Contains(body, `"error"`) {
		t.Fatalf("unknown path, no token: %d %s", res.StatusCode, body)
	}
	if res, _ := f.api("POST", "/api/v1/notes", reader, `{"text":"x"}`); res.StatusCode != 403 {
		t.Fatalf("a read token wrote: %d", res.StatusCode)
	}
	// a signed-in browser session reads but never writes
	if res, _ := f.get(f.client, "/api/v1/notes"); res.StatusCode != 200 {
		t.Fatalf("session read: %d", res.StatusCode)
	}
	req, _ := http.NewRequest("POST", f.ts.URL+"/api/v1/notes", strings.NewReader(`{"text":"x"}`))
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if res, _ := f.do(f.client, req); res.StatusCode != 401 && res.StatusCode != 403 {
		t.Fatalf("a session wrote: %d", res.StatusCode)
	}

	for body, code := range map[string]int{`{"text":"  "}`: 422, `{"text":"x","extra":1}`: 400, `not json`: 400, `{"text":"a"}{}`: 400} {
		if res, _ := f.api("POST", "/api/v1/notes", writer, body); res.StatusCode != code {
			t.Errorf("%s: %d, want %d", body, res.StatusCode, code)
		}
	}
	for _, text := range []string{"one", "two", "three"} {
		res, body := f.api("POST", "/api/v1/notes", writer, `{"text":"`+text+`"}`)
		if res.StatusCode != 201 || !strings.Contains(body, `"created_by": "token:script"`) {
			t.Fatalf("create: %d %s", res.StatusCode, body)
		}
	}
	res, body := f.api("GET", "/api/v1/notes?limit=2&offset=1", reader, "")
	var list struct {
		Version string `json:"version"`
		api.List
		Notes []apiNote `json:"notes"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil || res.StatusCode != 200 {
		t.Fatalf("list: %d %v", res.StatusCode, err)
	}
	if list.Version != version || list.Total != 3 || list.Limit != 2 || list.Offset != 1 || len(list.Notes) != 2 || list.Notes[0].Text != "two" {
		t.Fatalf("list shape: %+v", list)
	}
	if res, _ := f.api("GET", "/api/v1/notes?limit=500", reader, ""); res.StatusCode != 400 {
		t.Fatalf("limit 500: %d", res.StatusCode)
	}
	id := itoa(list.Notes[0].ID)
	if res, _ := f.api("DELETE", "/api/v1/notes/"+id, reader, ""); res.StatusCode != 403 {
		t.Fatalf("a read token deleted: %d", res.StatusCode)
	}
	if res, _ := f.api("DELETE", "/api/v1/notes/"+id, writer, ""); res.StatusCode != 200 {
		t.Fatalf("delete: %d", res.StatusCode)
	}
	if res, _ := f.api("DELETE", "/api/v1/notes/"+id, writer, ""); res.StatusCode != 404 {
		t.Fatalf("delete twice: %d", res.StatusCode)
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
	if !strings.Contains(body, `<span class="scope w">`+scopeNotes+`</span>`) {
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
	if res, _ := f.api("GET", "/api/v1/notes", tok, ""); res.StatusCode != 200 {
		t.Fatalf("the web token reads: %d", res.StatusCode)
	}
	if res, _ := f.api("POST", "/api/v1/notes", tok, `{"text":"x"}`); res.StatusCode != 403 {
		t.Fatalf("the web token wrote: %d", res.StatusCode)
	}
	toks, _ := f.s.tokens.List()
	if len(toks) != 1 || toks[0].Owner != "local:ana" || toks[0].Expires.IsZero() {
		t.Fatalf("owned and ending: %+v", toks)
	}
}
