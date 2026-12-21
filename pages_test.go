package main

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestPanelPages: every page shows the data, escaped (names come from other people); editors
// ignore, reopen and except findings and manage exceptions; viewers only read; forms need the
// CSRF check.
func TestPanelPages(t *testing.T) {
	ed := newFixture(t, labForge, "editor")
	seedRounds(t, ed.st)
	for path, want := range map[string][]string{
		"/":           {"lab", `href="/findings?forge=lab&amp;new=1">1<`, `href="/accounts?forge=lab">1<`},
		"/findings":   {"bob/new&lt;b&gt;", "m.sh: xmrig &lt;script&gt;", `href="https://forge.example/bob/new%3cb%3e"`},
		"/accounts":   {"waiting", "example.test"},
		"/repos":      {"bob/new&lt;b&gt;", "2 MB"},
		"/runner":     {"bob/new&lt;b&gt;", `<span class="pill danger">400</span>`},
		"/rounds":     {"lab", "complete"},
		"/exceptions": {`action="/exceptions"`},
	} {
		res, body := ed.get(ed.client, path)
		if res.StatusCode != 200 {
			t.Errorf("%s: %d", path, res.StatusCode)
			continue
		}
		if strings.Contains(body, "<b>") || strings.Contains(body, "xmrig <script>") {
			t.Errorf("%s shows a name unescaped", path)
		}
		for _, w := range want {
			if !strings.Contains(body, w) {
				t.Errorf("%s lacks %q", path, w)
			}
		}
	}
	if _, body := ed.get(ed.client, "/findings?state=all&kind=WF"); !strings.Contains(body, "ana/old") || !strings.Contains(body, "already there") {
		t.Error("the baseline WF finding")
	}

	fs, _, _ := ed.st.findings(t.Context(), findingFilter{New: true}, 10, 0)
	if len(fs) != 1 {
		t.Fatalf("new findings: %+v", fs)
	}
	id := itoa(fs[0].ID)
	back := url.Values{"back": {"state=open&forge=lab&evil=1"}}
	res := ed.post(ed.client, "/findings/"+id+"/ignore", back)
	if res.StatusCode != 200 || res.Request.URL.Query().Get("done") != "ignored" || res.Request.URL.Query().Get("evil") != "" {
		t.Fatalf("ignore: %d %s", res.StatusCode, res.Request.URL)
	}
	if f, _ := ed.st.finding(t.Context(), fs[0].ID); f.State() != stateIgnored || f.IgnoredBy != "local:ana" {
		t.Fatalf("ignored: %+v", f)
	}
	ed.post(ed.client, "/findings/"+id+"/reopen", nil)
	if res := ed.post(ed.client, "/findings/"+id+"/except", url.Values{"reason": {"our test pool"}}); res.StatusCode != 200 {
		t.Fatalf("except: %d", res.StatusCode)
	}
	if f, _ := ed.st.finding(t.Context(), fs[0].ID); f.State() != stateExcepted {
		t.Fatalf("excepted: %+v", f)
	}
	if _, body := ed.get(ed.client, "/exceptions"); !strings.Contains(body, "our test pool") || !strings.Contains(body, "one finding") {
		t.Fatal("the exception is not listed")
	}
	if res := ed.post(ed.client, "/findings/999999/ignore", nil); res.StatusCode != 404 {
		t.Errorf("ignore missing: %d", res.StatusCode)
	}

	// exceptions: refused ones show the form again with the reason
	for form, key := range map[string]string{
		"repo=&reason=x":              "exc_repo_empty",
		"repo=a/&reason=":             "exc_reason_empty",
		"repo=a/&reason=x&forge=nope": "exc_forge_unknown",
		"repo=a/&reason=x&kind=XX":    "exc_kind_unknown",
	} {
		v, _ := url.ParseQuery(form)
		req, _ := http.NewRequest("POST", ed.ts.URL+"/exceptions", strings.NewReader(v.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		res, body := ed.do(ed.client, req)
		if res.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, html.EscapeString(translations["en"][key])) {
			t.Errorf("%s: %d, want the text of %s", form, res.StatusCode, key)
		}
	}
	if res := ed.post(ed.client, "/exceptions", url.Values{"repo": {"ana/"}, "kind": {"WF"}, "forge": {"lab"}, "reason": {"our CI"}}); res.StatusCode != 200 {
		t.Fatalf("add exception: %d", res.StatusCode)
	}
	es, _ := ed.st.exceptions(t.Context())
	if len(es) != 2 {
		t.Fatalf("exceptions: %+v", es)
	}
	if res := ed.post(ed.client, "/exceptions/"+itoa(es[0].ID)+"/delete", nil); res.StatusCode != 200 {
		t.Fatalf("delete exception: %d", res.StatusCode)
	}
	if res := ed.post(ed.client, "/exceptions/999999/delete", nil); res.StatusCode != 404 {
		t.Errorf("delete missing: %d", res.StatusCode)
	}

	// a post from another site is refused, whatever the session
	req, _ := http.NewRequest("POST", ed.ts.URL+"/findings/"+id+"/ignore", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	if res, _ := ed.do(ed.client, req); res.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site post: %d", res.StatusCode)
	}

	vw := newFixture(t, labForge, "viewer")
	seedRounds(t, vw.st)
	if _, body := vw.get(vw.client, "/findings"); strings.Contains(body, "/ignore") {
		t.Error("a viewer sees the ignore button")
	}
	if _, body := vw.get(vw.client, "/exceptions"); strings.Contains(body, `action="/exceptions"`) {
		t.Error("a viewer sees the exception form")
	}
	for _, p := range []string{"/findings/1/ignore", "/exceptions"} {
		if res := vw.post(vw.client, p, url.Values{"repo": {"a/"}, "reason": {"x"}}); res.StatusCode != http.StatusForbidden {
			t.Errorf("viewer %s: %d", p, res.StatusCode)
		}
	}
}

// TestRoundErrorTranslated: why a round failed is stored as a code and shown in the page's
// language; 0.2.0's English sentences read back as their codes; any other text shows as is.
// The API gives the code.
func TestRoundErrorTranslated(t *testing.T) {
	f := newFixture(t, labForge, "viewer")
	ctx := context.Background()
	at := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	for _, why := range []string{roundErrNoToken, "the forge could not be listed (see the worker's log)", "something else"} {
		if _, err := f.st.saveFailedRound(ctx, "lab", "schedule", at, at, why); err != nil {
			t.Fatal(err)
		}
	}
	for lang, want := range map[string][]string{"pt": {"sem token para a forja", "não foi possível listar a forja", "something else"},
		"en": {"no token for the forge", "the forge could not be listed", "something else"}} {
		_, body := f.get(f.client, "/rounds?lang="+lang)
		for _, w := range want {
			if !strings.Contains(body, w) {
				t.Errorf("%s: /rounds lacks %q", lang, w)
			}
		}
	}
	_, body := f.api("GET", "/api/v1/rounds?forge=lab", f.token(t), "")
	if !strings.Contains(body, `"error": "no_token"`) || !strings.Contains(body, `"error": "list_failed"`) {
		t.Errorf("API: %s", body)
	}
}
