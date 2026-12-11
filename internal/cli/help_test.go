package cli

import (
	"os"
	"strings"
	"testing"
)

// TestREADMEExitCodes holds the README's summary of the exit codes to
// exitCodes, the source of "jwt help exit-codes" and the skill: the README
// names only 0, 8 and the unused 1, and points to the full list.
func TestREADMEExitCodes(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	readme := strings.Join(strings.Fields(string(b)), " ")
	if !strings.Contains(readme, "`jwt help exit-codes`") {
		t.Error("README does not point to jwt help exit-codes")
	}
	meaning := map[int]string{}
	for _, e := range exitCodes {
		meaning[e.code] = e.meaning
	}
	if _, ok := meaning[1]; ok {
		t.Error("README says 1 is never used")
	}
	for code, prefix := range map[int]string{
		ExitOK:        "OK: for verify, the signature verified against a key you chose",
		ExitUntrusted: "The signature verified, but against a key the token itself chose",
	} {
		if !strings.HasPrefix(meaning[code], prefix) {
			t.Errorf("README describes exit %d as %q; exitCodes says %q", code, prefix, meaning[code])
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
		{[]string{"help"}, ExitOK, "topics, algorithms, exit-codes, input, secrets, skill"},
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
