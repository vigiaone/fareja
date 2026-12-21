package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/gcn/goweb/auth"
	"gitlab.gutocarvalho.net/open/gcn/goweb/confkit"
)

// Configuration is YAML first (goweb decision 0011, this repo's docs/decisions/0002): the app's
// settings, its sign-in providers and its optional parts live in one file, fareja.yaml, which the
// pipeline deploys and the app reads again while it runs. Environment variables hold only what
// the file can't: where to listen, where the data and the database are, where the file is, and
// the secrets (named by the file's *_env fields, or the two fixed ones below).

const (
	appName   = "fareja" // cookies, token prefix, the API document's app name
	envPrefix = "FAREJA" // every variable starts with it

	defaultFamily = "gcn" // new.sh sets gcn for open/gcn/... projects
	configEvery   = time.Minute
)

// Optional parts plug in from their own file's init (report.go does), so removing a part is
// deleting its file and its keys' line in fileConfig; nothing else calls it.
var (
	configChecks []func(fileConfig) error                                    // more checks in parseConfig
	restartKeys  []func(now, next fileConfig) []string                       // more restart-only settings
	panelChecks  []func(fileConfig) error                                    // may refuse to start the panel
	workerStarts []func(ctx context.Context, w *worker, listen string) error // when the worker starts
)

// envConfig is what comes from the environment (see .env.example).
type envConfig struct {
	listen  string // FAREJA_LISTEN: host:port or :port; the healthcheck follows it
	dataDir string // FAREJA_DATA_DIR: accounts, tokens, revoked sessions, the SQLite file
	db      string // FAREJA_DB: a postgres:// DSN or a SQLite file (default <data dir>/fareja.db)
	config  string // FAREJA_CONFIG: the YAML file; empty = the defaults below, no sign-in config
}

func getenv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(envPrefix + "_" + key)); v != "" {
		return v
	}
	return fallback
}

func loadEnv() (envConfig, error) {
	e := envConfig{listen: getenv("LISTEN", ":8080"), dataDir: getenv("DATA_DIR", "data"), config: getenv("CONFIG", "")}
	e.db = getenv("DB", filepath.Join(e.dataDir, appName+".db"))
	if _, _, err := net.SplitHostPort(e.listen); err != nil {
		return e, fmt.Errorf("%s_LISTEN must be host:port or :port, got %q", envPrefix, e.listen)
	}
	return e, nil
}

// fileConfig is fareja.yaml (config.example.yaml has every key, commented). Unknown keys are
// refused; a secret is never in the file, only the name of the variable holding it (*_env).
type fileConfig struct {
	BaseURL        string   `yaml:"base_url"`        // the public https address (sign-in callback, API docs)
	Lang           string   `yaml:"lang"`            // pt | en: when the browser asks for neither (live)
	Family         string   `yaml:"family"`          // bolha (yellow) | gcn (red), VISUAL.md
	TimeZone       string   `yaml:"timezone"`        // dates on the pages and the worker's default schedule
	TrustedProxies []string `yaml:"trusted_proxies"` // whose X-Forwarded-For the rate limits believe
	Notes          struct {
		MaxLength int `yaml:"max_length"` // characters in one note (live)
	} `yaml:"notes"`
	// reportKeys (report.go): vigia_central, panel, instance. Remove this line with report.go.
	reportKeys `yaml:",inline"`
	// Auth is goweb's "auth:" section (providers, session_ttl), read by auth.FromEnv at start.
	// Without it the app signs in with local accounts.
	Auth any `yaml:"auth"`

	raw []byte // the accepted body: the sign-in providers are read from exactly this
}

// live is what may change while the app runs; the rest waits for a restart.
type live struct {
	lang      string
	maxLength int
}

func (c fileConfig) live() live { return live{lang: c.Lang, maxLength: c.Notes.MaxLength} }

func (c fileConfig) location() *time.Location {
	l, err := time.LoadLocation(c.TimeZone)
	if err != nil {
		return time.UTC // parseConfig refuses a bad zone; never reached
	}
	return l
}

// defaultConfig is the configuration without a file.
func defaultConfig() fileConfig {
	c, _ := parseConfig(nil)
	return c
}

// parseConfig decodes and validates fareja.yaml. It needs no secret: the worker and the CLI parse
// the same file without the web's session secret (secrets resolve where they are used).
func parseConfig(b []byte) (fileConfig, error) {
	var c fileConfig
	if err := confkit.Decode(b, &c); err != nil {
		return c, err
	}
	c.raw = b
	c.BaseURL = strings.TrimRight(c.BaseURL, "/")
	if c.Lang == "" {
		c.Lang = "en"
	}
	if c.Family == "" {
		c.Family = defaultFamily
	}
	if c.TimeZone == "" {
		c.TimeZone = "America/Sao_Paulo"
	}
	if c.Notes.MaxLength == 0 {
		c.Notes.MaxLength = 500
	}
	switch {
	case c.BaseURL != "" && !strings.HasPrefix(c.BaseURL, "https://"):
		return c, errors.New("base_url must be an https URL (the sign-in cookies are Secure)")
	case translations[c.Lang] == nil:
		return c, fmt.Errorf("lang must be pt or en, got %q", c.Lang)
	case c.Family != "bolha" && c.Family != "gcn":
		return c, fmt.Errorf("family must be bolha or gcn, got %q", c.Family)
	case c.Notes.MaxLength < 1 || c.Notes.MaxLength > 10000:
		return c, errors.New("notes.max_length must be 1-10000")
	}
	if _, err := time.LoadLocation(c.TimeZone); err != nil {
		return c, fmt.Errorf("timezone: %q is not a zone like America/Sao_Paulo", c.TimeZone)
	}
	if _, err := auth.ParseProxies(strings.Join(c.TrustedProxies, ",")); err != nil {
		return c, fmt.Errorf("trusted_proxies: %w", err)
	}
	for _, check := range configChecks {
		if err := check(c); err != nil {
			return c, err
		}
	}
	return c, nil
}

// openConfig reads the file, with its last good copy in the database (lg): a restart on a
// broken file starts on the last good one, and says so. No path: the defaults, no reloader.
func openConfig(path string, lg confkit.LastGood) (*confkit.Reloader[fileConfig], fileConfig, error) {
	if path == "" {
		return nil, defaultConfig(), nil
	}
	rl, err := confkit.NewReloader(path, confkit.Options{LastGood: lg}, parseConfig)
	if err != nil {
		return nil, fileConfig{}, fmt.Errorf("%s_CONFIG %s: %v", envPrefix, path, err)
	}
	c, st := rl.Current()
	if st.FromLastGood {
		log.Printf("config: %s refused (%v): running on the last good copy", path, st.Err)
	} else {
		log.Printf("config: %s (%s)", path, st.Digest)
	}
	return rl, c, nil
}

// restartOnly names the settings of next that differ from now and wait for a restart.
func restartOnly(now, next fileConfig) []string {
	var out []string
	add := func(changed bool, key string) {
		if changed {
			out = append(out, key)
		}
	}
	add(now.BaseURL != next.BaseURL, "base_url")
	add(now.Family != next.Family, "family")
	add(now.TimeZone != next.TimeZone, "timezone")
	add(strings.Join(now.TrustedProxies, ",") != strings.Join(next.TrustedProxies, ","), "trusted_proxies")
	add(fmt.Sprint(now.Auth) != fmt.Sprint(next.Auth), "auth")
	for _, f := range restartKeys {
		out = append(out, f(now, next)...)
	}
	return out
}

// authEnv is the environment as goweb's auth.FromEnv sees it: the settings come from the file
// (base_url, trusted_proxies, the auth section in authFile), the secrets from the environment.
// The variables goweb would read as settings are hidden, so the file is the only source.
func authEnv(c fileConfig, authFile string) func(string) string {
	setting := map[string]bool{}
	for _, k := range []string{"AUTH", "AUTH_CONFIG", "BASE_URL", "TRUSTED_PROXIES", "ROLES", "INSTANCE", "OIDC_ISSUER", "OIDC_SCOPES", "OIDC_ROLES_CLAIM", "OIDC_ORG_ROLES_CLAIM", "OIDC_END_SESSION",
		"OIDC_PROMPT", "GLOBAL_ADMINS", "USERS_FILE", "TOTP_LEVEL", "SESSION_TTL", "SESSIONS_FILE"} {
		setting[envPrefix+"_"+k] = true
	}
	return func(k string) string {
		switch k {
		case envPrefix + "_BASE_URL":
			return c.BaseURL
		case envPrefix + "_TRUSTED_PROXIES":
			return strings.Join(c.TrustedProxies, ",")
		case envPrefix + "_AUTH_CONFIG":
			return authFile
		case envPrefix + "_AUTH":
			if authFile == "" {
				return "local" // no auth section: local accounts, the app works on its own
			}
			return ""
		}
		if setting[k] {
			return ""
		}
		return os.Getenv(k)
	}
}

// authConfig builds the sign-in from the accepted file (the last good copy included: the
// providers are read from c.raw, written to a private temporary file for auth.FromEnv) and the
// secrets FAREJA_SECRET and FAREJA_AUTH_KEY.
func authConfig(c fileConfig, dataDir string) (auth.Config, error) {
	if c.BaseURL == "" {
		return auth.Config{}, errors.New("base_url is required in the config file (the public https address)")
	}
	authFile := ""
	if c.Auth != nil {
		f, err := os.CreateTemp("", appName+"-auth-*.yaml") // 0600
		if err != nil {
			return auth.Config{}, err
		}
		defer os.Remove(f.Name())
		_, err = f.Write(c.raw)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return auth.Config{}, err
		}
		authFile = f.Name()
	}
	ac, err := auth.FromEnv(envPrefix, authEnv(c, authFile), dataDir)
	if err != nil {
		// FromEnv names its temporary path; say which file it really is
		if authFile != "" {
			return ac, errors.New(strings.ReplaceAll(err.Error(), authFile, "the config file"))
		}
		return ac, err
	}
	ac.App = appName // not FromEnv's lower-cased prefix, which turns "-" into "_"
	// goweb reads a local provider's proxies from its own entry in auth:; the file's
	// trusted_proxies count for it too, so the sign-in limits see the real client
	if l, ok := localProvider(ac); ok && len(l.TrustedProxies) == 0 {
		l.TrustedProxies, _ = auth.ParseProxies(strings.Join(c.TrustedProxies, ",")) // checked by parseConfig
	}
	return ac, nil
}

// localProvider is the local accounts provider of ac, if there is one.
func localProvider(ac auth.Config) (*auth.Local, bool) {
	ps := ac.Providers
	if len(ps) == 0 && ac.Provider != nil {
		ps = []auth.Provider{ac.Provider}
	}
	for _, p := range ps {
		if l, ok := p.(*auth.Local); ok {
			return l, true
		}
	}
	return nil, false
}
