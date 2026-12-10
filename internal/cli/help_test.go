package cli

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestREADMEExitCodes holds the README's exit-code table to exitCodes,
// the source of "jwt help exit-codes" and the skill.
func TestREADMEExitCodes(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	readme := strings.ReplaceAll(string(b), "`", "")
	for _, e := range exitCodes {
		row := fmt.Sprintf("| %d | %s |", e.code, e.meaning)
		if !strings.Contains(readme, row) {
			t.Errorf("README lacks the row %s", row)
		}
	}
}

func TestHelp(t *testing.T) {
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"-h"}, ExitOK, "jwt help TOPIC"},
		{[]string{"help"}, ExitOK, "topics, exit-codes, input, secrets, skill"},
		{[]string{"help", "topics"}, ExitOK, "exit-codes   what each exit status means"},
		{[]string{"help", "exit-codes"}, ExitOK, "    8  The signature verified"},
		{[]string{"help", "input"}, ExitOK, "--creds FILE"},
		{[]string{"help", "secrets"}, ExitOK, "runtime/secret"},
		{[]string{"help", "skill"}, ExitOK, "| 8 | The signature verified"},
		{[]string{"help", "verify"}, ExitOK, "--issuer-nkey-seed"},
		{[]string{"help", "nkey", "gen"}, ExitOK, "ROLE is operator"},
		{[]string{"help", "jwk"}, ExitOK, "jwt jwk thumbprint"},
		{[]string{"help", "bogus"}, ExitUsage, ""},
	} {
		r := runCLI(t, "", false, nil, c.args...)
		if r.code != c.code || !strings.Contains(r.stdout, c.want) {
			t.Errorf("%q: got %d\n%s%s", c.args, r.code, r.stdout, r.stderr)
		}
	}
	// The skill is a SKILL.md: front matter first, then no placeholders.
	r := runCLI(t, "", false, nil, "help", "skill")
	if !strings.HasPrefix(r.stdout, "---\nname: jwt\ndescription: ") || strings.Contains(r.stdout, "{{") {
		t.Errorf("skill:\n%s", r.stdout)
	}
}
