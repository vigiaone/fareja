package forge

import (
	"context"
	"errors"
	"io"
	"net/url"
	"strconv"
	"time"
)

// Forgejo reads a Forgejo (or Gitea) instance through its REST API (v1). The token needs
// read:admin, read:repository and read:user: only an administrator sees every account and every
// private repository.
type Forgejo struct {
	c   *client
	now func() time.Time
}

// NewForgejo returns a Forgejo reader for base (https://host).
func NewForgejo(base, token, ua string) *Forgejo {
	return &Forgejo{c: newClient(base, "Authorization", "token "+token, ua), now: time.Now}
}

func (f *Forgejo) Kind() string { return "forgejo" }

const fjPer = 50

func (f *Forgejo) Accounts(ctx context.Context, since time.Time) ([]Account, error) {
	var out []Account
	q := url.Values{"limit": {strconv.Itoa(fjPer)}}
	err := pages(fjPer, func(p int) (int, error) {
		q.Set("page", strconv.Itoa(p))
		var us []struct {
			Login         string `json:"login"`
			Email         string `json:"email"`
			Created       string `json:"created"`
			Active        bool   `json:"active"`
			ProhibitLogin bool   `json:"prohibit_login"`
			IsAdmin       bool   `json:"is_admin"`
		}
		if _, err := f.c.json(ctx, "/api/v1/admin/users", q, &us); err != nil {
			return 0, err
		}
		for _, u := range us {
			a := Account{Name: u.Login, Domain: domainOf(u.Email), Created: parseTime(u.Created),
				Admin: u.IsAdmin, Pending: !u.Active, State: "active"}
			switch {
			case u.ProhibitLogin:
				a.State, a.Pending = "blocked", false
			case !u.Active:
				a.State = "pending"
			}
			if a.Pending || a.Created.After(since) {
				out = append(out, a)
			}
		}
		return len(us), nil
	})
	return out, err
}

type fjRepo struct {
	ID    int64 `json:"id"`
	Owner struct {
		Login string `json:"login"`
	} `json:"owner"`
	Name          string `json:"name"`
	Private       bool   `json:"private"`
	Internal      bool   `json:"internal"`
	Mirror        bool   `json:"mirror"`
	OriginalURL   string `json:"original_url"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
	DefaultBranch string `json:"default_branch"`
	Empty         bool   `json:"empty"`
	Size          int64  `json:"size"`         // KB
	HasReleases   *bool  `json:"has_releases"` // nil on a forge that does not say
	HasActions    *bool  `json:"has_actions"`
}

func (f *Forgejo) Repos(ctx context.Context) ([]Repo, error) {
	var out []Repo
	q := url.Values{"limit": {strconv.Itoa(fjPer)}, "sort": {"id"}, "order": {"asc"}}
	err := pages(fjPer, func(p int) (int, error) {
		q.Set("page", strconv.Itoa(p))
		var res struct {
			Data []fjRepo `json:"data"`
		}
		if _, err := f.c.json(ctx, "/api/v1/repos/search", q, &res); err != nil {
			return 0, err
		}
		for _, x := range res.Data {
			r := Repo{ID: strconv.FormatInt(x.ID, 10), Path: x.Owner.Login + "/" + x.Name, Visibility: "public",
				Created: parseTime(x.CreatedAt), LastActivity: parseTime(x.UpdatedAt), SizeKB: x.Size,
				NoReleases: x.HasReleases != nil && !*x.HasReleases, NoActions: x.HasActions != nil && !*x.HasActions}
			switch {
			case x.Private:
				r.Visibility = "private"
			case x.Internal:
				r.Visibility = "internal"
			}
			if x.Mirror {
				r.ImportURL = CleanURL(x.OriginalURL)
			}
			if !x.Empty && x.DefaultBranch != "" {
				r.Default = x.DefaultBranch
				r.Archive = f.repo(r, "/archive/"+url.PathEscape(x.DefaultBranch)+".tar.gz")
			}
			out = append(out, r)
		}
		return len(res.Data), nil
	})
	return out, err
}

// repo is the API path of r, each part escaped (owner and name come from other people).
func (f *Forgejo) repo(r Repo, sub string) string {
	owner, name := r.Path, ""
	for i := 0; i < len(r.Path); i++ {
		if r.Path[i] == '/' {
			owner, name = r.Path[:i], r.Path[i+1:]
			break
		}
	}
	return "/api/v1/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(name) + sub
}

// Uploads: the files attached to releases. Files attached to issues have no listing in the API
// (a known gap, see the README).
func (f *Forgejo) Uploads(ctx context.Context, r Repo) ([]Upload, error) {
	if r.NoReleases {
		return nil, nil
	}
	var out []Upload
	q := url.Values{"limit": {strconv.Itoa(fjPer)}}
	err := pages(fjPer, func(p int) (int, error) {
		q.Set("page", strconv.Itoa(p))
		var rels []struct {
			Assets []struct {
				UUID string `json:"uuid"`
				Name string `json:"name"`
				Size int64  `json:"size"`
			} `json:"assets"`
		}
		if _, err := f.c.json(ctx, f.repo(r, "/releases"), q, &rels); err != nil {
			return 0, err
		}
		for _, rel := range rels {
			for _, a := range rel.Assets {
				out = append(out, Upload{ID: a.UUID, Repo: r.Path, Name: a.Name, Size: a.Size})
			}
		}
		return len(rels), nil
	})
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return out, err
}

func (f *Forgejo) Packages(context.Context, Repo) ([]Package, error) { return nil, nil }

func (f *Forgejo) Site(context.Context, Repo) (bool, error) { return false, nil }

// Usage adds up the Actions tasks of r that started since the given time; one still running
// counts until now.
func (f *Forgejo) Usage(ctx context.Context, r Repo, since time.Time) (Usage, error) {
	u := Usage{Repo: r.Path}
	if r.NoActions {
		return u, nil
	}
	var secs float64
	q := url.Values{"limit": {strconv.Itoa(fjPer)}}
	done := false
	err := pages(fjPer, func(p int) (int, error) {
		if done {
			return 0, nil
		}
		q.Set("page", strconv.Itoa(p))
		var res struct {
			Runs []struct {
				Status    string `json:"status"`
				Started   string `json:"run_started_at"`
				UpdatedAt string `json:"updated_at"`
			} `json:"workflow_runs"`
		}
		if _, err := f.c.json(ctx, f.repo(r, "/actions/tasks"), q, &res); err != nil {
			return 0, err
		}
		for _, t := range res.Runs { // newest first
			start := parseTime(t.Started)
			if start.IsZero() {
				continue
			}
			if start.Before(since) {
				done = true
				break
			}
			end := parseTime(t.UpdatedAt)
			if t.Status == "running" || t.Status == "waiting" || end.Before(start) {
				end = f.now()
			}
			u.Runs++
			secs += end.Sub(start).Seconds()
		}
		return len(res.Runs), nil
	})
	if errors.Is(err, ErrNotFound) { // Actions is off for this repository
		return u, nil
	}
	u.Minutes = int(secs / 60)
	return u, err
}

func (f *Forgejo) OpenArchive(ctx context.Context, r Repo) (io.ReadCloser, error) {
	if r.Archive == "" {
		return nil, ErrNotFound
	}
	return f.c.archive(ctx, r.Archive, nil)
}
