// Package scan runs one round of fareja over one forge: it reads the accounts and repositories,
// looks at the content of the repositories that changed since the last round, and returns the
// findings with stable keys. Deciding what is new, and telling anyone, is the caller's job.
package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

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

// Kinds is every kind of finding, the content kinds of package rules first.
var Kinds = []string{rules.PE, rules.Bin, rules.Pat, rules.Flow, rules.Sched, Upload, Pkg, Pages, Heavy}

// Serious kinds are the ones worth an alarm, not only a line in the summary.
var Serious = map[string]bool{rules.PE: true, rules.Pat: true, rules.Bin: true, Upload: true, Pages: true}

// RiskyUpload: extensions of an attached file that deserve a look.
var RiskyUpload = []string{".exe", ".dll", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".lnk",
	".jar", ".apk", ".iso", ".img", ".zip", ".rar", ".7z", ".tar", ".gz", ".xz", ".dmg", ".pkg", ".deb", ".rpm",
	".appimage", ".bin", ".sh", ".py", ".docm", ".xlsm"}

// Options for one round.
type Options struct {
	Since time.Time // the last round; zero = every account and repository is new
	// Read is when each repository's content was last read in full (by Repo.Path). A repository
	// missing here is read; one that failed is left out by the caller, so it is tried again.
	Read map[string]time.Time
	// Margin is how far back of Read a repository's activity still counts as new: a forge may
	// update its activity time lazily, so a push just before a round can look older.
	Margin       time.Duration
	RepoTimeout  time.Duration // for reading one repository's content; 0 = 10 minutes
	Trusted      []string      // path prefixes (group/) of our own projects: their CI and sites are expected
	HeavyMinutes int           // runner minutes in 24 h that make a repository "heavy"; 0 = off
	MaxRepoKB    int64         // a repository larger than this is not downloaded; 0 = no limit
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

// Source is one thing a round checks on a repository. A finding is retired only when its
// source was checked in full this round and did not find it again: a 403 or a timeout on one
// source must not look like the finding went away.
type Source uint8

const (
	SrcUploads Source = 1 << iota
	SrcPackages
	SrcSite
	SrcUsage
	SrcContent
)

// SourceOf is the source a kind of finding comes from.
func SourceOf(kind string) Source {
	switch kind {
	case Upload:
		return SrcUploads
	case Pkg:
		return SrcPackages
	case Pages:
		return SrcSite
	case Heavy:
		return SrcUsage
	}
	return SrcContent
}

// Result of a round.
type Result struct {
	Accounts []forge.Account // made since the last round, or waiting for approval
	NewRepos []forge.Repo    // made since the last round
	Findings []Finding
	Read     []string // repositories whose content was read in full this round
	Failed   []string // repositories whose content could not be read: tried again next round
	TooBig   []string // over MaxRepoKB: not downloaded (checked again every round, it costs no request)
	Partial  []string // the archive went over the limits while being read: what was found stands
	Repos    int      // repositories seen
	Usage    []forge.Usage
	Problems []string // what could not be read (one repository each); the round still counts
	// Interrupted: the round stopped before the last repository (shutdown, timeout). What it
	// found stands, but nothing it did not reach may be retired.
	Interrupted bool

	All     []forge.Repo      `json:"-"` // every repository listed
	Checked map[string]Source `json:"-"` // by path: the sources checked in full this round
}

// Round reads f once. It fails only when the forge cannot be listed at all; stopped midway
// (ctx), it returns what it has with Interrupted set, and ctx's error.
func Round(ctx context.Context, f forge.Forge, o Options) (*Result, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Limits == (rules.Limits{}) {
		o.Limits = rules.DefaultLimits
	}
	if o.RepoTimeout == 0 {
		o.RepoTimeout = 10 * time.Minute
	}
	res := &Result{Checked: map[string]Source{}}
	accts, err := f.Accounts(ctx, o.Since)
	if err != nil {
		return nil, fmt.Errorf("%s accounts: %w", f.Kind(), err)
	}
	res.Accounts = accts
	repos, err := f.Repos(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s repositories: %w", f.Kind(), err)
	}
	res.Repos, res.All = len(repos), repos
	// add records a finding. ident is what makes it the same thing next round: the forge's id and
	// name of an attachment or a package (renamed, it is a new finding: what was ignored was the
	// old name), "" for what a repository has at most one of (a site, heavy use of the runner),
	// or the full detail of a content hit. The detail is what is shown; only a size or the
	// minutes may change in it without making a new finding. The key is taken from the full
	// ident: two findings that only differ after the cut must not share a key.
	add := func(kind, repo, ident, detail string) {
		res.Findings = append(res.Findings, Finding{Key: Key(f.Kind(), kind, repo, ident),
			Forge: f.Kind(), Kind: kind, Repo: Clean(repo), Detail: Clean(detail)})
	}
	problem := func(r forge.Repo, what string, err error) {
		res.Problems = append(res.Problems, fmt.Sprintf("%s %s: %v", r.Path, what, err))
	}
	for _, r := range repos {
		if err := ctx.Err(); err != nil {
			res.Interrupted = true
			return res, err
		}
		if r.Created.After(o.Since) {
			res.NewRepos = append(res.NewRepos, r)
		}
		var done Source
		ours := trusted(r.Path, o.Trusted)
		if ups, err := f.Uploads(ctx, r); err != nil {
			problem(r, "uploads", err)
		} else {
			done |= SrcUploads
			for _, u := range ups {
				if risky(u.Name) {
					add(Upload, r.Path, "id:"+u.ID+"\x00"+u.Name, fmt.Sprintf("%s (%d KB)", u.Name, u.Size/1024))
				}
			}
		}
		if ps, err := f.Packages(ctx, r); err != nil {
			problem(r, "packages", err)
		} else {
			done |= SrcPackages
			for _, p := range ps {
				pkg := strings.TrimSpace(fmt.Sprintf("%s: %s %s", p.Type, p.Name, p.Version))
				add(Pkg, r.Path, "id:"+p.ID+"\x00"+pkg, pkg)
			}
		}
		if ours {
			done |= SrcSite // our own sites are expected: a PAGES finding of a repo now trusted goes away
		} else if ok, err := f.Site(ctx, r); err != nil {
			problem(r, "site", err)
		} else {
			done |= SrcSite
			if ok {
				add(Pages, r.Path, "", "static site")
			}
		}
		if o.HeavyMinutes <= 0 {
			done |= SrcUsage
		} else if u, err := f.Usage(ctx, r, o.Now().Add(-24*time.Hour)); err != nil {
			problem(r, "runner usage", err)
		} else {
			done |= SrcUsage
			if u.Runs > 0 {
				res.Usage = append(res.Usage, u)
				if u.Minutes >= o.HeavyMinutes {
					add(Heavy, r.Path, "", fmt.Sprintf("%d min in 24 h", u.Minutes))
				}
			}
		}
		res.Checked[r.Path] = done
		if r.Archive == "" {
			res.Checked[r.Path] |= SrcContent // empty: nothing in it can be found
			continue
		}
		if last, ok := o.Read[r.Path]; ok && !r.LastActivity.After(last.Add(-o.Margin)) {
			continue // nothing changed since it was read: its findings stand
		}
		if o.MaxRepoKB > 0 && r.SizeKB > o.MaxRepoKB {
			problem(r, "content", fmt.Errorf("%d MB, over the limit", r.SizeKB/1024))
			res.TooBig = append(res.TooBig, r.Path)
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, o.RepoTimeout)
		hits, err := content(rctx, f, r, o.Limits)
		cancel()
		switch {
		case err == nil:
			res.Read = append(res.Read, r.Path)
			res.Checked[r.Path] |= SrcContent
		case errors.Is(err, rules.ErrTooBig):
			problem(r, "content", err)
			res.Partial = append(res.Partial, r.Path)
		default:
			problem(r, "content", err)
			res.Failed = append(res.Failed, r.Path)
		}
		for _, h := range hits {
			if (h.Kind == rules.Flow || h.Kind == rules.Sched) && (ours || !runs(f.Kind(), h.Detail)) {
				continue // our own CI is expected, and a file this forge does not run is not CI here
			}
			add(h.Kind, r.Path, h.Detail, h.Detail)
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

// Key is the stable identity of a finding: the same thing found again has the same key. It is a
// hash, so a long or odd name from someone else's repository fits any index. Changing what goes
// into it makes every stored finding new again: keep it as it is.
func Key(forgeKind, kind, repo, ident string) string {
	h := sha256.Sum256([]byte(forgeKind + "\x00" + kind + "\x00" + repo + "\x00" + ident))
	return hex.EncodeToString(h[:16])
}

// MaxText is the most runes kept of a name or detail that comes from someone else's repository.
const MaxText = 300

// Clean makes text from a forge safe to store and show: valid UTF-8, no control characters,
// at most MaxText runes.
func Clean(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	n := 0
	for _, c := range s {
		if n == MaxText {
			b.WriteString("…")
			break
		}
		if unicode.IsControl(c) || c == '\u2028' || c == '\u2029' {
			c = ' '
		}
		b.WriteRune(c)
		n++
	}
	return b.String()
}

// runs says whether a forge runs the CI file at path (a Sched detail starts with the path):
// GitLab runs .gitlab-ci.yml, Forgejo the workflows under .forgejo, .gitea and .github.
func runs(forgeKind, path string) bool {
	if forgeKind == "gitlab" {
		return strings.HasPrefix(path, ".gitlab-ci.yml")
	}
	return !strings.HasPrefix(path, ".gitlab-ci.yml")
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
