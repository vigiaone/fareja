package forge

import (
	"context"
	"errors"
	"io"
	"net/url"
	"strconv"
	"time"
)

// GitLab reads a GitLab instance through its REST API (v4). The token needs read_api and
// read_repository, from an administrator account: only an administrator sees every project,
// the e-mail of an account and the accounts waiting for approval.
type GitLab struct{ c *client }

// NewGitLab returns a GitLab reader for base (https://host).
func NewGitLab(base, token, ua string) *GitLab {
	return &GitLab{c: newClient(base, "PRIVATE-TOKEN", token, ua)}
}

func (g *GitLab) Kind() string { return "gitlab" }

const glPer = 100

type glUser struct {
	Username  string `json:"username"`
	Email     string `json:"email"`
	State     string `json:"state"`
	CreatedAt string `json:"created_at"`
	IsAdmin   bool   `json:"is_admin"`
}

func (u glUser) account() Account {
	return Account{Name: u.Username, Domain: domainOf(u.Email), State: u.State,
		Pending: u.State == "blocked_pending_approval", Created: parseTime(u.CreatedAt), Admin: u.IsAdmin}
}

func (g *GitLab) users(ctx context.Context, q url.Values, add func(glUser)) error {
	q.Set("per_page", strconv.Itoa(glPer))
	q.Set("exclude_internal", "true")
	q.Set("without_project_bots", "true")
	return pages(glPer, func(p int) (int, error) {
		q.Set("page", strconv.Itoa(p))
		var us []glUser
		if _, err := g.c.json(ctx, "/api/v4/users", q, &us); err != nil {
			return 0, err
		}
		for _, u := range us {
			add(u)
		}
		return len(us), nil
	})
}

func (g *GitLab) Accounts(ctx context.Context, since time.Time) ([]Account, error) {
	seen := map[string]bool{}
	var out []Account
	add := func(u glUser) {
		if !seen[u.Username] {
			seen[u.Username] = true
			out = append(out, u.account())
		}
	}
	if err := g.users(ctx, url.Values{"created_after": {since.UTC().Format(time.RFC3339)}}, add); err != nil {
		return nil, err
	}
	if err := g.users(ctx, url.Values{"approved": {"false"}}, add); err != nil {
		return nil, err
	}
	return out, nil
}

type glProject struct {
	ID             int64  `json:"id"`
	Path           string `json:"path_with_namespace"`
	Visibility     string `json:"visibility"`
	ImportURL      string `json:"import_url"`
	CreatedAt      string `json:"created_at"`
	LastActivityAt string `json:"last_activity_at"`
	DefaultBranch  string `json:"default_branch"`
	Empty          bool   `json:"empty_repo"`
	Statistics     *struct {
		RepositorySize int64 `json:"repository_size"`
	} `json:"statistics"`
}

func (g *GitLab) Repos(ctx context.Context) ([]Repo, error) {
	var out []Repo
	q := url.Values{"per_page": {strconv.Itoa(glPer)}, "order_by": {"id"}, "sort": {"asc"}, "statistics": {"true"}}
	err := pages(glPer, func(p int) (int, error) {
		q.Set("page", strconv.Itoa(p))
		var ps []glProject
		if _, err := g.c.json(ctx, "/api/v4/projects", q, &ps); err != nil {
			return 0, err
		}
		for _, p := range ps {
			r := Repo{ID: strconv.FormatInt(p.ID, 10), Path: p.Path, Visibility: p.Visibility,
				ImportURL: CleanURL(p.ImportURL), Created: parseTime(p.CreatedAt),
				LastActivity: parseTime(p.LastActivityAt)}
			if !p.Empty && p.DefaultBranch != "" {
				r.Default = p.DefaultBranch
				r.Archive = "/api/v4/projects/" + r.ID + "/repository/archive.tar.gz?sha=" + url.QueryEscape(p.DefaultBranch)
			}
			if p.Statistics != nil {
				r.SizeKB = p.Statistics.RepositorySize / 1024
			}
			out = append(out, r)
		}
		return len(ps), nil
	})
	return out, err
}

func (g *GitLab) project(r Repo, sub string) string {
	return "/api/v4/projects/" + url.PathEscape(r.ID) + sub
}

func (g *GitLab) Uploads(ctx context.Context, r Repo) ([]Upload, error) {
	var out []Upload
	q := url.Values{"per_page": {strconv.Itoa(glPer)}}
	err := pages(glPer, func(p int) (int, error) {
		q.Set("page", strconv.Itoa(p))
		var us []struct {
			ID       int64  `json:"id"`
			Size     int64  `json:"size"`
			Filename string `json:"filename"`
		}
		if _, err := g.c.json(ctx, g.project(r, "/uploads"), q, &us); err != nil {
			return 0, err
		}
		for _, u := range us {
			out = append(out, Upload{ID: strconv.FormatInt(u.ID, 10), Repo: r.Path, Name: u.Filename, Size: u.Size})
		}
		return len(us), nil
	})
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return out, err
}

func (g *GitLab) Packages(ctx context.Context, r Repo) ([]Package, error) {
	var out []Package
	q := url.Values{"per_page": {strconv.Itoa(glPer)}}
	err := pages(glPer, func(p int) (int, error) {
		q.Set("page", strconv.Itoa(p))
		var ps []struct {
			ID      int64  `json:"id"`
			Name    string `json:"name"`
			Version string `json:"version"`
			Type    string `json:"package_type"`
		}
		if _, err := g.c.json(ctx, g.project(r, "/packages"), q, &ps); err != nil {
			return 0, err
		}
		for _, x := range ps {
			out = append(out, Package{ID: strconv.FormatInt(x.ID, 10), Repo: r.Path, Type: x.Type, Name: x.Name, Version: x.Version})
		}
		return len(ps), nil
	})
	if errors.Is(err, ErrNotFound) { // the registry is off for this project
		return nil, nil
	}
	return out, err
}

func (g *GitLab) Site(ctx context.Context, r Repo) (bool, error) {
	var site struct {
		Deployments []struct{} `json:"deployments"`
	}
	_, err := g.c.json(ctx, g.project(r, "/pages"), nil, &site)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil && len(site.Deployments) > 0, err
}

// Usage: GitLab's runners here are ours, so nobody else's CI time is counted.
func (g *GitLab) Usage(context.Context, Repo, time.Time) (Usage, error) { return Usage{}, nil }

func (g *GitLab) OpenArchive(ctx context.Context, r Repo) (io.ReadCloser, error) {
	if r.Archive == "" {
		return nil, ErrNotFound
	}
	u, err := url.Parse(r.Archive)
	if err != nil {
		return nil, err
	}
	return g.c.archive(ctx, u.Path, u.Query())
}
