package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/fareja/internal/forge"
	"gitlab.gutocarvalho.net/open/vigia/fareja/internal/scan"
)

// runScan is `fareja scan`: one round over one forge, printed as JSON, nothing stored and nobody
// told. It is for trying a forge and a token before they go in the config file, and for comparing
// a round with another scanner.
func runScan(args []string, getenv func(string) string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(errOut)
	kind := fs.String("forge", "", "gitlab or forgejo")
	base := fs.String("url", "", "the forge, https://host")
	tokenEnv := fs.String("token-env", "", "the variable that holds the read-only token")
	trusted := fs.String("trusted", "", "comma-separated path prefixes of our own projects (group/)")
	since := fs.String("since", "", "the last round, RFC 3339; empty = everything is new")
	heavy := fs.Int("heavy-minutes", 180, "runner minutes in 24 h that make a repository heavy; 0 = off")
	maxMB := fs.Int64("max-repo-mb", 4096, "do not download a repository larger than this; 0 = no limit")
	timeout := fs.Duration("timeout", 2*time.Hour, "for the whole round")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !strings.HasPrefix(*base, "https://") && !strings.HasPrefix(*base, "http://127.0.0.1") {
		return errors.New("scan: -url must be https:// (or http://127.0.0.1 for a test)")
	}
	if *tokenEnv == "" || getenv(*tokenEnv) == "" {
		return errors.New("scan: -token-env must name a variable that holds the token")
	}
	token := getenv(*tokenEnv)
	ua := "fareja/" + version
	var f forge.Forge
	switch *kind {
	case "gitlab":
		f = forge.NewGitLab(*base, token, ua)
	case "forgejo":
		f = forge.NewForgejo(*base, token, ua)
	default:
		return errors.New("scan: -forge must be gitlab or forgejo")
	}
	o := scan.Options{HeavyMinutes: *heavy, MaxRepoKB: *maxMB * 1024, Margin: 2 * time.Hour}
	for _, p := range strings.Split(*trusted, ",") {
		if p = strings.TrimSpace(p); p != "" {
			o.Trusted = append(o.Trusted, p)
		}
	}
	if *since != "" {
		t, err := time.Parse(time.RFC3339, *since)
		if err != nil {
			return fmt.Errorf("scan: -since: %w", err)
		}
		o.Since = t
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	start := time.Now()
	res, err := scan.Round(ctx, f, o)
	if err != nil {
		return err // the forge's own words, never the token
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", " ")
	return enc.Encode(struct {
		Forge   string  `json:"forge"`
		Seconds float64 `json:"seconds"`
		Repos   int     `json:"repos"`
		*scan.Result
	}{f.Kind(), time.Since(start).Seconds(), res.Repos, res})
}
