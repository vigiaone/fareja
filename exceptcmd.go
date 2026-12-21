package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// runException is `fareja exception add|list|delete`: the exceptions from the command line, for
// the ones a deployment brings along (fareja's own repository holds the patterns it looks for).
// It uses the same database and config file as the panel.
func runException(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: fareja exception add --repo group/ [--forge name] [--kind KIND] --reason text | list | delete ID")
	}
	e, err := loadEnv()
	if err != nil {
		return err
	}
	st, err := openStore(e.db)
	if err != nil {
		return err
	}
	defer st.Close()
	_, cfg, err := openConfig(e.config, nil)
	if err != nil {
		return err
	}
	ctx := context.Background()
	switch args[0] {
	case "list":
		es, err := st.exceptions(ctx)
		if err != nil {
			return err
		}
		for _, x := range es {
			fmt.Fprintf(out, "%d\tforge=%s\trepo=%s\tkind=%s\tone=%v\t%s\n", x.ID, orAll(x.Forge), x.Repo, orAll(x.Kind), x.Key != "", x.Reason)
		}
		return nil
	case "delete":
		if len(args) != 2 {
			return errors.New("usage: fareja exception delete ID")
		}
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			return errors.New("the ID is a number (fareja exception list)")
		}
		if err := st.deleteException(ctx, id); err != nil {
			return err
		}
		audit("cli", "exception-delete", "exception", id)
		return nil
	case "add":
		fs := flag.NewFlagSet("exception add", flag.ContinueOnError)
		fs.SetOutput(out)
		x := exception{CreatedBy: "cli"}
		fs.StringVar(&x.Forge, "forge", "", "a forge's name from the config file; empty = every forge")
		fs.StringVar(&x.Repo, "repo", "", "a repository (owner/name), or a group ending in /")
		fs.StringVar(&x.Kind, "kind", "", "one kind ("+strings.Join(kindsList(), ", ")+"); empty = every kind")
		fs.StringVar(&x.Reason, "reason", "", "why it is expected")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		x, field, code := checkException(x, cfg.Forges)
		if field != "" {
			return fmt.Errorf("exception: %s is %s", field, strings.ReplaceAll(code, "_", " "))
		}
		x, err := st.addException(ctx, x, time.Now())
		if err != nil {
			return err
		}
		auditException(x)
		fmt.Fprintf(out, "exception %d added\n", x.ID)
		return nil
	}
	return fmt.Errorf("unknown exception command %q (add, list, delete)", args[0])
}

func orAll(s string) string {
	if s == "" {
		return "*"
	}
	return s
}
