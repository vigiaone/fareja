// Package forge reads what fareja looks at from a code forge (GitLab or Forgejo) through its
// HTTP API, with a read-only token. It never writes: every request is a GET.
package forge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Account is a user account on the forge.
type Account struct {
	Name    string    // username
	Domain  string    // domain of the e-mail address, when the API shows it
	State   string    // as the forge says it: active, blocked, ...
	Pending bool      // waiting for an administrator's approval
	Created time.Time // when the account was made
	Admin   bool
}

// Repo is a project (GitLab) or repository (Forgejo).
type Repo struct {
	ID           string // the forge's id, as text
	Path         string // owner/name, with subgroups on GitLab
	Visibility   string // public, internal or private
	ImportURL    string // where it was imported or mirrored from, without credentials
	Created      time.Time
	LastActivity time.Time
	Default      string // default branch; empty when the repository is empty
	Archive      string // URL of the default branch as a .tar.gz, empty when there is none
	SizeKB       int64  // repository size, when the API gives it (0 = unknown)
	// NoReleases and NoActions: the forge says the unit is off, so asking for it would only
	// answer 404. Each 404 counts toward a WAF's bad-behavior ban of the scanner's address.
	NoReleases, NoActions bool
}

// Upload is a file someone attached to an issue, a merge request or a release.
type Upload struct {
	ID   string
	Repo string
	Name string
	Size int64
}

// Package is an item of the forge's package registry.
type Package struct {
	ID      string
	Repo    string
	Type    string
	Name    string
	Version string
}

// Usage is what one repository used of the shared CI runner in a window.
type Usage struct {
	Repo    string
	Runs    int
	Minutes int
}

// Forge is what fareja reads from one forge. Every call is a GET with a read-only token.
type Forge interface {
	Kind() string // gitlab or forgejo
	// Accounts lists the accounts made since the given time, plus every account still waiting
	// for an administrator's approval.
	Accounts(ctx context.Context, since time.Time) ([]Account, error)
	// Repos lists every repository the token can see.
	Repos(ctx context.Context) ([]Repo, error)
	// Uploads lists the files attached to r (issues and releases on GitLab, releases on Forgejo).
	Uploads(ctx context.Context, r Repo) ([]Upload, error)
	// Packages lists r's items in the package registry; nil when the forge is not asked.
	Packages(ctx context.Context, r Repo) ([]Package, error)
	// Site says whether r publishes a static site (GitLab Pages); always false on Forgejo.
	Site(ctx context.Context, r Repo) (bool, error)
	// Usage is the CI runner time r used since the given time; zero when the forge does not
	// run CI for others.
	Usage(ctx context.Context, r Repo, since time.Time) (Usage, error)
	// OpenArchive streams the default branch of r as a .tar.gz.
	OpenArchive(ctx context.Context, r Repo) (io.ReadCloser, error)
}

// client is the HTTP side both forges share: GET with the token, JSON, bounded bodies.
type client struct {
	base   string       // https://host, no trailing slash
	header string       // Authorization or PRIVATE-TOKEN
	value  string       // its value
	http   *http.Client // API calls: the whole call within a minute
	stream *http.Client // archives: no total limit (the caller's context bounds it), headers within a minute
	ua     string
}

// ErrNotFound is a 404: the object (or the feature) is not there.
var ErrNotFound = errors.New("not found")

const maxJSON = 32 << 20 // a page of the API is far smaller; this only stops a runaway body

func newClient(base, header, value, ua string) *client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = 60 * time.Second
	return &client{base: strings.TrimRight(base, "/"), header: header, value: value, ua: ua,
		http:   &http.Client{Timeout: 60 * time.Second, CheckRedirect: noRedirect},
		stream: &http.Client{Transport: tr, CheckRedirect: noRedirect}}
}

// noRedirect keeps the token on the forge: a redirect elsewhere is an error, not a follow.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func (c *client) get(ctx context.Context, path string, q url.Values) (*http.Response, error) {
	return c.do(ctx, c.http, path, q)
}

func (c *client) do(ctx context.Context, hc *http.Client, path string, q url.Values) (*http.Response, error) {
	u := c.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(c.header, c.value)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.ua)
	resp, err := hc.Do(req) // #nosec G107 -- the URL is the configured forge plus an API path
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		resp.Body.Close()
		return nil, ErrNotFound
	case resp.StatusCode >= 300:
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: HTTP %d", path, resp.StatusCode)
	}
	return resp, nil
}

func (c *client) json(ctx context.Context, path string, q url.Values, out any) (http.Header, error) {
	resp, err := c.get(ctx, path, q)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSON)).Decode(out); err != nil {
		return nil, fmt.Errorf("GET %s: %w", path, err)
	}
	return resp.Header, nil
}

// CleanURL drops the user, password, query and fragment of an import URL before it is shown.
func CleanURL(s string) string {
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "(invalid URL)"
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}

func domainOf(email string) string {
	if i := strings.LastIndexByte(email, '@'); i >= 0 {
		return strings.ToLower(email[i+1:])
	}
	return ""
}

func parseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

// maxPages stops a listing that never ends (a forge bug, or a forge with far more than we expect).
const maxPages = 500

// pages calls fetch for page 1, 2, ... until it returns fewer items than per, or maxPages. per
// must not be above the forge's own cap, or a full page looks like the last one: GitLab allows
// 100 per page, Forgejo 50 (max_response_items in /api/v1/settings/api).
func pages(per int, fetch func(page int) (int, error)) error {
	for p := 1; p <= maxPages; p++ {
		n, err := fetch(p)
		if err != nil {
			return err
		}
		if n < per {
			return nil
		}
	}
	return fmt.Errorf("more than %d pages", maxPages)
}

// archive opens a streamed GET; the caller closes it.
func (c *client) archive(ctx context.Context, path string, q url.Values) (io.ReadCloser, error) {
	resp, err := c.do(ctx, c.stream, path, q)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}
