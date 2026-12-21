package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestScanCommand(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PRIVATE-TOKEN") != "tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v4/users":
			io.WriteString(w, `[]`)
		case "/api/v4/projects":
			io.WriteString(w, `[{"id":1,"path_with_namespace":"a/b","empty_repo":true}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	env := map[string]string{"T": "tok"}
	var out, errOut bytes.Buffer
	if err := runScan([]string{"-forge", "gitlab", "-url", ts.URL, "-token-env", "T"}, func(k string) string { return env[k] }, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Forge string `json:"forge"`
		Repos int    `json:"repos"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Forge != "gitlab" || got.Repos != 1 {
		t.Errorf("out = %s, %v", out.String(), err)
	}
	for _, bad := range [][]string{
		{"-forge", "gitlab", "-url", "http://example.org", "-token-env", "T"},
		{"-forge", "gitlab", "-url", ts.URL, "-token-env", "MISSING"},
		{"-forge", "github", "-url", ts.URL, "-token-env", "T"},
	} {
		if err := runScan(bad, func(k string) string { return env[k] }, io.Discard, io.Discard); err == nil {
			t.Errorf("%v must be refused", bad)
		}
	}
	if strings.Contains(out.String(), "tok") {
		t.Error("the token must never be printed")
	}
}
