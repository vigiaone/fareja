package main

import (
	"bytes"
	"log"
	"strings"
	"testing"
)

// The audit line is one line whatever the values hold: a reason or a repository typed by a
// person, or a name from a forge, cannot forge a second line in the log.
func TestAuditOneLine(t *testing.T) {
	var buf bytes.Buffer
	out, flags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(out); log.SetFlags(flags) })

	auditException(exception{ID: 7, Repo: "group/", Reason: "fine\naudit: by=\"admin\" action=forged", CreatedBy: "local:ana"}, "finding", int64(3))
	got := buf.String()
	if strings.Count(got, "\n") != 1 {
		t.Fatalf("want one line, got %q", got)
	}
	for _, want := range []string{`by="local:ana"`, "action=exception-add", `exception="7"`, `repo="group/"`, `finding="3"`, `\naudit:`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %q", want, got)
		}
	}
}
