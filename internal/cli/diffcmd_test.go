package cli

import (
	"encoding/base64"
	"encoding/json/v2"
	"strings"
	"testing"
)

// mkTok builds a compact token from JSON text; the signature is never
// checked by diff.
func mkTok(header, payload, sig string) string {
	e := base64.RawURLEncoding.EncodeToString
	return e([]byte(header)) + "." + e([]byte(payload)) + "." + e([]byte(sig))
}

func TestDiffCommand(t *testing.T) {
	h := `{"alg":"HS256","typ":"JWT"}`
	a := mkTok(h, `{"sub":"alice","aud":["a","b"],"exp":1796947200,"nats":{"pub":{"allow":["foo.>","bar"],"deny":[]}}}`, "s1")
	b := mkTok(h, `{"sub":"alice","aud":["b","a","c"],"exp":1796950800,"nats":{"pub":{"allow":["bar"],"deny":["foo.>"]}}}`, "s2")

	r := runCLI(t, "", false, nil, "diff", a, b)
	if r.code != ExitDiffer {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, ExitDiffer, r.stderr)
	}
	want := []string{
		`/payload/aud/2  added  "c"`,
		`/payload/exp  changed  1796947200 → 1796950800  // +1h: 2026-12-11T00:00:00Z → 2026-12-11T01:00:00Z`,
		`/payload/nats/pub/allow/0  moved to /payload/nats/pub/deny/0  "foo.>"`,
	}
	if got := strings.TrimSpace(r.stdout); got != strings.Join(want, "\n") {
		t.Errorf("got:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}

	r = runCLI(t, "", false, nil, "diff", "--jq-paths", a, b)
	if !strings.Contains(r.stdout, ".payload.aud[2]  added") || !strings.Contains(r.stdout, "moved to .payload.nats.pub.deny[0]") {
		t.Errorf("--jq-paths: %s", r.stdout)
	}

	r = runCLI(t, "", false, nil, "diff", "--json", a, b)
	var entries []map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &entries); err != nil || len(entries) != 3 {
		t.Fatalf("--json: %v: %s", err, r.stdout)
	}
	if entries[2]["op"] != "moved" || entries[2]["to"] != "/payload/nats/pub/deny/0" {
		t.Errorf("--json move: %v", entries[2])
	}

	t.Run("claims", func(t *testing.T) {
		a2 := mkTok(h, `{"aud":"x","scope":"read write admin"}`, "s")
		b2 := mkTok(h, `{"aud":["x"],"scope":"write read delete"}`, "s")
		r := runCLI(t, "", false, nil, "diff", a2, b2)
		for _, w := range []string{
			`/payload/aud  changed  "x" → ["x"]  // type changed: string → array; the same audience`,
			`// scopes removed: admin; scopes added: delete`,
		} {
			if !strings.Contains(r.stdout, w) {
				t.Errorf("missing %q in:\n%s", w, r.stdout)
			}
		}
	})
	t.Run("same", func(t *testing.T) {
		r := runCLI(t, "", false, nil, "diff", a, a)
		if r.code != ExitOK || r.stdout != "" || r.stderr != "" {
			t.Errorf("exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
		}
	})
	t.Run("signature only", func(t *testing.T) {
		a2 := mkTok(h, `{"sub":"alice"}`, "one")
		b2 := mkTok(h, `{"sub":"alice"}`, "two")
		r := runCLI(t, "", false, nil, "diff", a2, b2)
		if r.code != ExitOK || r.stdout != "" || !strings.Contains(r.stderr, "only the signatures differ") {
			t.Errorf("exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
		}
	})
	t.Run("written differently", func(t *testing.T) {
		a2 := mkTok(h, `{"sub":"alice","n":1}`, "s")
		b2 := mkTok(h, `{"n":1, "sub":"alice"}`, "s")
		r := runCLI(t, "", false, nil, "diff", a2, b2)
		if r.code != ExitOK || !strings.Contains(r.stderr, "the payloads hold the same members, written differently") {
			t.Errorf("exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
		}
		b3 := mkTok(h, `{"sub":"alice","n":1.0}`, "s")
		r = runCLI(t, "", false, nil, "diff", a2, b3)
		if r.code != ExitDiffer || !strings.Contains(r.stdout, "/payload/n  changed  1 → 1.0  // same value, written differently") {
			t.Errorf("exit %d stdout %q", r.code, r.stdout)
		}
	})
	t.Run("both on stdin", func(t *testing.T) {
		r := runCLI(t, a+"\n"+b+"\n", false, nil, "diff", "-q", "-")
		if r.code != ExitDiffer || r.stdout != "" {
			t.Errorf("exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
		}
	})
	t.Run("needs two", func(t *testing.T) {
		for _, args := range [][]string{{"diff"}, {"diff", a}, {"diff", a, b, a}} {
			if r := runCLI(t, "", false, nil, args...); r.code != ExitUsage {
				t.Errorf("%d args: exit %d", len(args), r.code)
			}
		}
		if r := runCLI(t, "", false, nil, "diff", a, "not.a.token"); r.code != ExitParse {
			t.Errorf("bad token: exit %d", r.code)
		}
	})
	t.Run("hostile values", func(t *testing.T) {
		a2 := mkTok(h, `{"x":"a"}`, "s")
		b2 := mkTok(h, "{\"x\":\"b\u202e\u009b2J\"}", "s")
		r := runCLI(t, "", false, nil, "diff", a2, b2)
		if strings.ContainsAny(r.stdout, "\u202e\u009b") {
			t.Errorf("unsafe characters written: %q", r.stdout)
		}
	})
}
