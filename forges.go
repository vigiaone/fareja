package main

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"gitlab.gutocarvalho.net/open/base/goweb/confkit"
	"gitlab.gutocarvalho.net/open/vigia/fareja/internal/forge"
)

// The forges fareja looks at, from the file's forges: list. The worker reads the list again
// before each round, so a forge added, removed or changed takes effect on the next round. A
// forge's name is how its rounds and findings are kept: renaming one starts it over (a new
// first round), so pick the name once.

// forgeConfig is one entry of forges:.
type forgeConfig struct {
	Name     string   `yaml:"name"`      // a-z, 0-9 and -: the key of its data
	Kind     string   `yaml:"kind"`      // gitlab | forgejo
	URL      string   `yaml:"url"`       // https://host
	TokenEnv string   `yaml:"token_env"` // the variable with the read-only admin token: FAREJA_...
	Trusted  []string `yaml:"trusted"`   // path prefixes (group/) of our own projects
	// HeavyMinutes: runner minutes in 24 h that make a repository heavy. Missing: 180; 0: off.
	HeavyMinutes *int `yaml:"heavy_minutes"`
	MaxRepoMB    int  `yaml:"max_repo_mb"` // a larger repository is not downloaded; 0: 4096
}

const (
	defaultHeavyMinutes = 180
	defaultMaxRepoMB    = 4096
)

var forgeName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

func (f forgeConfig) heavy() int {
	if f.HeavyMinutes == nil {
		return defaultHeavyMinutes
	}
	return *f.HeavyMinutes
}

func (f forgeConfig) maxRepoKB() int64 {
	if f.MaxRepoMB == 0 {
		return defaultMaxRepoMB * 1024
	}
	return int64(f.MaxRepoMB) * 1024
}

// repoURL is where a repository of this forge is seen in a browser.
func (f forgeConfig) repoURL(path string) string {
	return strings.TrimRight(f.URL, "/") + "/" + path
}

// checkForges validates the forges: list (parseConfig calls it). It needs no token: the panel
// and the CLI accept the file without the worker's secrets.
func checkForges(fs []forgeConfig) error {
	seen := map[string]bool{}
	for i, f := range fs {
		where := fmt.Sprintf("forges[%d]", i)
		switch {
		case !forgeName.MatchString(f.Name):
			return fmt.Errorf("%s.name: 1-32 of a-z, 0-9 and -, starting with a letter or digit", where)
		case seen[f.Name]:
			return fmt.Errorf("%s.name: %q is used twice", where, f.Name)
		case f.Kind != "gitlab" && f.Kind != "forgejo":
			return fmt.Errorf("%s.kind: gitlab or forgejo", where)
		case !strings.HasPrefix(f.TokenEnv, envPrefix+"_"):
			return fmt.Errorf("%s.token_env: the variable's name, starting with %s_", where, envPrefix)
		case f.HeavyMinutes != nil && (*f.HeavyMinutes < 0 || *f.HeavyMinutes > 1440):
			return fmt.Errorf("%s.heavy_minutes: 0-1440", where)
		case f.MaxRepoMB < 0 || f.MaxRepoMB > 64*1024:
			return fmt.Errorf("%s.max_repo_mb: 0-65536", where)
		}
		if err := confkit.CheckEnvName(where+".token_env", f.TokenEnv); err != nil {
			return err
		}
		if err := checkForgeURL(f.URL); err != nil {
			return fmt.Errorf("%s.url: %w", where, err)
		}
		for _, p := range f.Trusted {
			if p == "" || strings.HasPrefix(p, "/") {
				return fmt.Errorf("%s.trusted: a path prefix like group/, not empty and not starting with /", where)
			}
		}
		seen[f.Name] = true
	}
	return nil
}

// checkForgeURL: https, a host, nothing after it. http only on loopback, for tests.
func checkForgeURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return errors.New("an address like https://host")
	}
	switch {
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost"):
		return nil
	}
	return errors.New("must be https")
}

// client is the forge's reader, with the token resolved now (only the worker does this).
func (f forgeConfig) client(getenv func(string) string) (forge.Forge, error) {
	token, err := confkit.Env("forge "+f.Name+" token_env", f.TokenEnv, getenv)
	if err != nil {
		return nil, err
	}
	ua := appName + "/" + version
	base := strings.TrimRight(f.URL, "/")
	if f.Kind == "gitlab" {
		return forge.NewGitLab(base, token, ua), nil
	}
	return forge.NewForgejo(base, token, ua), nil
}
