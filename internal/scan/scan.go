// Package scan runs one round of fareja over one forge: it reads the accounts and repositories,
// looks at the content of the repositories that changed since the last round, and returns the
// findings with stable keys. Deciding what is new, and telling anyone, is the caller's job.
package scan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/fareja/internal/forge"
	"gitlab.gutocarvalho.net/open/vigia/fareja/internal/rules"
)

// Kinds a round adds to the content kinds of package rules.
const (
	Upload = "REL"   // an attached file with an executable, installer or archive extension
	Pkg    = "PKG"   // an item in the package registry
	Pages  = "PAGES" // a static site published outside the trusted groups
	Heavy  = "HEAVY" // a repository that used the shared runner for longer than the limit
)

// Serious kinds are the ones worth an alarm, not only a line in the summary.
var Serious = map[string]bool{rules.PE: true, rules.Pat: true, rules.Bin: true, Upload: true, Pages: true}

// RiskyUpload: extensions of an attached file that deserve a look.
var RiskyUpload = []string{".exe", ".dll", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".lnk",
	".jar", ".apk", ".iso", ".img", ".zip", ".rar", ".7z", ".tar", ".gz", ".xz", ".dmg", ".pkg", ".deb", ".rpm",
	".appimage", ".bin", ".sh", ".py", ".docm", ".xlsm"}

// Options for one round.
type Options struct {
	Since        time.Time // the last round; zero = look at everything
	Trusted      []string  // path prefixes (group/) of our own projects: their CI and sites are expected
	HeavyMinutes int       // runner minutes in 24 h that make a repository "heavy"; 0 = off
	MaxRepoKB    int64     // a repository larger than this is not downloaded; 0 = no limit
	Limits       rules.Limits
	Now          func() time.Time
}

// Finding is one thing worth a look. Key identifies it across rounds.
type Finding struct {
	Key    string
	Forge  string // gitlab or forgejo
	Kind   string
	Repo   string
	Detail string
}

// Result of a round.
type Result struct {
	Accounts []forge.Account // made since the last round, or waiting for approval
	NewRepos []forge.Repo    // made since the last round
	Findings []Finding
	Scanned  int // repositories whose content was read
	Repos    int // repositories seen
	Usage    []forge.Usage
	Problems []string // what could not be read (one repository each); the round still counts
}

// Round reads f once. It fails only when the forge cannot be listed at all.
func Round(ctx context.Context, f forge.Forge, o Options) (*Result, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Limits == (rules.Limits{}) {
		o.Limits = rules.DefaultLimits
	}
	res := &Result{}
	accts, err := f.Accounts(ctx, o.Since)
	if err != nil {
		return nil, fmt.Errorf("%s accounts: %w", f.Kind(), err)
	}
	res.Accounts = accts
	repos, err := f.Repos(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s repositories: %w", f.Kind(), err)
	}
	res.Repos = len(repos)
	add := func(kind, repo, detail string) {
		res.Findings = append(res.Findings, Finding{Key: Key(f.Kind(), kind, repo, detail),
			Forge: f.Kind(), Kind: kind, Repo: repo, Detail: detail})
	}
	problem := func(r forge.Repo, what string, err error) {
		res.Problems = append(res.Problems, fmt.Sprintf("%s %s: %v", r.Path, what, err))
	}
	day := o.Now().UTC().Format("2006-01-02")
	for _, r := range repos {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if r.Created.After(o.Since) {
			res.NewRepos = append(res.NewRepos, r)
		}
		ours := trusted(r.Path, o.Trusted)
		if ups, err := f.Uploads(ctx, r); err != nil {
			problem(r, "uploads", err)
		} else {
			for _, u := range ups {
				if risky(u.Name) {
					add(Upload, r.Path, fmt.Sprintf("%s (%d KB) [%s]", u.Name, u.Size/1024, u.ID))
				}
			}
		}
		if ps, err := f.Packages(ctx, r); err != nil {
			problem(r, "packages", err)
		} else {
			for _, p := range ps {
				add(Pkg, r.Path, strings.TrimSpace(fmt.Sprintf("%s: %s %s [%s]", p.Type, p.Name, p.Version, p.ID)))
			}
		}
		if !ours {
			if ok, err := f.Site(ctx, r); err != nil {
				problem(r, "site", err)
			} else if ok {
				add(Pages, r.Path, "static site")
			}
		}
		if o.HeavyMinutes > 0 {
			if u, err := f.Usage(ctx, r, o.Now().Add(-24*time.Hour)); err != nil {
				problem(r, "runner usage", err)
			} else if u.Runs > 0 {
				res.Usage = append(res.Usage, u)
				if u.Minutes >= o.HeavyMinutes {
					add(Heavy, r.Path, day)
				}
			}
		}
		if r.Archive == "" || !r.LastActivity.After(o.Since) && !o.Since.IsZero() {
			continue // empty, or nothing changed since the last round: its findings stand
		}
		if o.MaxRepoKB > 0 && r.SizeKB > o.MaxRepoKB {
			problem(r, "content", fmt.Errorf("%d MB, over the limit", r.SizeKB/1024))
			continue
		}
		hits, err := content(ctx, f, r, o.Limits)
		if err != nil {
			problem(r, "content", err)
		}
		if err == nil || errors.Is(err, rules.ErrTooBig) {
			res.Scanned++
		}
		for _, h := range hits {
			if ours && (h.Kind == rules.Flow || h.Kind == rules.Sched) {
				continue // our own CI and its schedules are expected
			}
			add(h.Kind, r.Path, h.Detail)
		}
	}
	return res, nil
}

func content(ctx context.Context, f forge.Forge, r forge.Repo, lim rules.Limits) ([]rules.Hit, error) {
	rc, err := f.OpenArchive(ctx, r)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return rules.Scan(rc, lim)
}

// Key is the stable identity of a finding: the same thing found again has the same key.
func Key(forgeKind, kind, repo, detail string) string {
	return forgeKind + "\t" + kind + "\t" + repo + "\t" + detail
}

func trusted(path string, prefixes []string) bool {
	for _, p := range prefixes {
		if p != "" && strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

func risky(name string) bool {
	l := strings.ToLower(name)
	for _, ext := range RiskyUpload {
		if strings.HasSuffix(l, ext) {
			return true
		}
	}
	return false
}
