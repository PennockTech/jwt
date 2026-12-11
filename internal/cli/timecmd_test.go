package cli

import (
	"strings"
	"testing"
)

func TestTimeCommand(t *testing.T) {
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"time"}, ExitOK, "1796947200  2026-12-11T00:00:00Z  (now)\n"},
		{[]string{"time", "1765340227"}, ExitOK, "1765340227  2025-12-10T04:17:07Z  (365d ago)\n"},
		{[]string{"time", "2026-12-10T04:17:07Z"}, ExitOK, "1796876227  2026-12-10T04:17:07Z  (19h ago)\n"},
		{[]string{"time", "-2h"}, ExitOK, "1796940000  2026-12-10T22:00:00Z  (2h ago)  // now -2h\n"},
		{[]string{"time", "1765340227.25"}, ExitOK, "1765340227.25  2025-12-10T04:17:07.25Z  (365d ago)\n"},
		{[]string{"time", "--ms", "1765340227123"}, ExitOK, "1765340227.123  2025-12-10T04:17:07.123Z  (365d ago)\n"},
		{[]string{"time", "-e", "2026-12-10T04:17:07+01:00"}, ExitOK, "1796872627\n"},
		{[]string{"time", "-r", "--tz", "America/New_York", "1796876227"}, ExitOK, "2026-12-09T23:17:07-05:00\n"},
		{[]string{"time", "1765340227123"}, ExitUsage, ""},
		{[]string{"time", "soon"}, ExitUsage, ""},
		{[]string{"time", "-e", "-r"}, ExitUsage, ""},
	} {
		r := runCLI(t, "", false, nil, c.args...)
		if r.code != c.code || r.stdout != c.want {
			t.Errorf("%v: got %d %q (stderr %q), want %d %q", c.args, r.code, r.stdout, r.stderr, c.code, c.want)
		}
	}
	if r := runCLI(t, "", false, nil, "time", "1765340227123"); !strings.Contains(r.stderr, "use --ms") {
		t.Errorf("milliseconds hint missing: %q", r.stderr)
	}
}

// TestAt: --at judges token times at another moment, for decode and verify.
func TestAt(t *testing.T) {
	tok := "@" + corpus + "rfc7519/s3.1-hs256.jwt" // exp 1300819380, 2011-03-22T18:43:00Z
	key := corpus + "rfc7515/a1-hs256.priv.jwk"
	if r := runCLI(t, "", false, nil, "verify", "-q", "-k", key, tok); r.code != ExitClaims {
		t.Fatalf("now: got %d %s", r.code, r.stderr)
	}
	r := runCLI(t, "", false, nil, "verify", "-c", "-k", key, "--at", "2011-03-22T18:00:00Z", tok)
	if r.code != ExitOK || !strings.Contains(r.stdout, "times judged as at 2011-03-22T18:00:00Z (--at), not now") ||
		!strings.Contains(r.stdout, "2011-03-22T18:43:00Z (in 43m)") {
		t.Errorf("--at before exp: got %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if r := runCLI(t, "", false, nil, "verify", "-q", "-k", key, "--at", "1300819380", tok); r.code != ExitClaims {
		t.Errorf("--at exp itself: got %d %s", r.code, r.stderr)
	}
	r = runCLI(t, "", false, nil, "decode", "-c", "--at", "2011-03-22T19:43:00Z", tok)
	if !strings.Contains(r.stdout, "(1h ago) EXPIRED") || !strings.Contains(r.stdout, "(--at)") {
		t.Errorf("decode --at: %s", r.stdout)
	}
	if r := runCLI(t, "", false, nil, "decode", "--at", "whenever", tok); r.code != ExitUsage {
		t.Errorf("bad --at: got %d", r.code)
	}
}
