package cli

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestPlannedFeatureCases runs testdata/corpus/cases (written by
// gen/cases): the positive and negative cases for the features planned in
// FUTURE.md.  Each case states the outcome it should have once its feature
// exists and, while the feature is missing, the outcome it has today.  The
// test holds jwt to the second, so that implementing a feature means moving
// its cases from "today" to "expect", one by one, and a case that changes
// outcome without that edit fails.
//
// A case whose today outcome is "ok" while it expects a failure is a token
// that jwt silently accepts now: the gaps the features close.
func TestPlannedFeatureCases(t *testing.T) {
	var m struct {
		Now   time.Time `json:"now"`
		Cases []struct {
			Name    string            `json:"name"`
			Feature string            `json:"feature"`
			Input   map[string]string `json:"input"`
			Expect  struct{ Outcome, Reason string }
			Today   *struct{ Outcome, Reason string }
		}
	}
	data, err := os.ReadFile(corpus + "cases/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if !m.Now.Equal(fixedNow) {
		t.Fatalf("cases are written for %v, tests run at %v", m.Now, fixedNow)
	}
	if len(m.Cases) < 60 {
		t.Fatalf("only %d cases", len(m.Cases))
	}
	exit := map[string]int{
		"ok": ExitOK, "parse": ExitParse, "signature": ExitSignature, "claims": ExitClaims,
		"key": ExitKey, "unsupported": ExitUnsupported, "policy": ExitPolicy,
		"untrusted": ExitUntrusted, "usage": ExitUsage,
	}
	// Inputs the CLI has an option for.  The others belong to features
	// not yet built: a case using one must say what happens today.
	supported := []string{"token", "key", "leeway", "ignore_exp", "jti", "payload", "diagnose", "acme", "eab_key"}
	silent := 0
	for _, c := range m.Cases {
		t.Run(c.Name, func(t *testing.T) {
			want, why := c.Expect.Outcome, "expected"
			if c.Today != nil {
				want, why = c.Today.Outcome, "today"
			}
			for in := range c.Input {
				if !slices.Contains(supported, in) && c.Today == nil {
					t.Fatalf("input %q has no option yet, but the case has no today outcome", in)
				}
			}
			code, ok := exit[want]
			if !ok {
				t.Fatalf("outcome %q has no exit status: give the case a today outcome", want)
			}
			args := []string{"verify"}
			if k := c.Input["key"]; k != "" {
				args = append(args, "-k", corpus+k)
			}
			if l := c.Input["leeway"]; l != "" {
				args = append(args, "--leeway", l)
			}
			if p := c.Input["payload"]; p != "" {
				args = append(args, "--payload", corpus+p)
			}
			if c.Input["acme"] == "true" {
				args = append(args, "--profile=acme")
			}
			if k := c.Input["eab_key"]; k != "" {
				args = append(args, "--eab-key", corpus+k)
			}
			if c.Input["diagnose"] == "true" {
				args = append(args, "--diagnose")
			}
			if j, ok := c.Input["jti"]; ok {
				args = append(args, "--jti", j)
			}
			if c.Input["ignore_exp"] == "true" {
				args = append(args, "--ignore-exp")
			}
			args = append(args, "@"+corpus+c.Input["token"])
			r := runCLI(t, "", false, nil, args...)
			if r.code != code {
				t.Fatalf("exit %d, want %d (%s: %s)\nargs: %q\nstderr: %s", r.code, code, why, want, args, r.stderr)
			}
			if c.Today == nil && c.Expect.Reason != "" &&
				!strings.Contains(strings.ToLower(r.stderr), strings.ToLower(c.Expect.Reason)) {
				t.Errorf("stderr lacks %q:\n%s", c.Expect.Reason, r.stderr)
			}
			if c.Today != nil && c.Today.Outcome == "ok" && c.Expect.Outcome != "ok" {
				silent++
			}
		})
	}
	t.Logf("%d of %d cases are accepted today but should fail", silent, len(m.Cases))
}
