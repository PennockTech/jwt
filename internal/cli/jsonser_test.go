package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestVerifyJSONSerialization covers reading the JWS JSON serializations
// (RFC 7515 §7.2) from arguments, files and stdin.
func TestVerifyJSONSerialization(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	secretFile := write("secret", string(secret))
	parts := func(tok string) (string, string, string) {
		s := strings.Split(tok, ".")
		return s[0], s[1], s[2]
	}
	h, p, sig := parts(hs256(t, secret, `{"alg":"HS256"}`, `{"sub":"alice"}`))
	_, _, badSig := parts(hs256(t, []byte("another secret, 32 bytes long..."), `{"alg":"HS256"}`, `{"sub":"alice"}`))
	flat := fmt.Sprintf(`{"protected":%q,"payload":%q,"signature":%q}`, h, p, sig)
	pretty := fmt.Sprintf("{\n  \"protected\": %q,\n  \"header\": {\"kid\": \"k1\"},\n  \"payload\": %q,\n  \"signature\": %q\n}\n", h, p, sig)
	general := fmt.Sprintf(`{"payload":%q,"signatures":[{"protected":%q,"signature":%q},{"protected":%q,"signature":%q}]}`, p, h, sig, h, badSig)
	_, _, dsig := parts(hs256(t, secret, `{"alg":"HS256"}`, "detached content"))
	detached := write("detached.json", fmt.Sprintf(`{"protected":%q,"signature":%q}`, h, dsig))
	content := write("content", "detached content")

	cases := []struct {
		name   string
		stdin  string
		args   []string
		code   int
		stderr []string
		stdout []string
	}{
		{"flattened argument", "", []string{"--secret-file", secretFile, flat}, ExitOK, []string{"signature VERIFIED"}, []string{`"sub": "alice"`}},
		{"pretty file", "", []string{"--secret-file", secretFile, "@" + write("pretty.json", pretty)}, ExitOK, []string{"signature VERIFIED"}, []string{`"kid": "k1"`}},
		{"pretty stdin", pretty, []string{"--secret-file", secretFile}, ExitOK, []string{"signature VERIFIED"}, nil},
		{"one per line", flat + "\n" + flat + "\n", []string{"-q", "--secret-file", secretFile}, ExitOK, nil, nil},
		{"one per line, one bad", flat + "\n" + strings.Replace(flat, sig, badSig, 1) + "\n", []string{"-q", "--secret-file", secretFile}, ExitSignature,
			[]string{"stdin line 2", "of 2 tokens, 1 failed"}, nil},
		{"general, second signature bad", "", []string{"--secret-file", secretFile, general}, ExitSignature,
			[]string{"signature 1 of 2: signature VERIFIED", "signature 2 of 2: signature FAILED", "of 2 tokens, 1 failed"}, nil},
		{"detached, no payload given", "", []string{"--secret-file", secretFile, "@" + detached}, ExitParse, []string{"detached"}, nil},
		{"detached with --payload", "", []string{"--secret-file", secretFile, "--payload", content, "@" + detached}, ExitOK, []string{"signature VERIFIED"}, nil},
		{"payload changed", "", []string{"--secret-file", secretFile, strings.Replace(flat, p, h, 1)}, ExitSignature, []string{"FAILED"}, nil},
		{"--typ from the unprotected header", "", []string{"--secret-file", secretFile, "--typ", "at+jwt", strings.Replace(flat, `"signature"`, `"header":{"typ":"at+jwt"},"signature"`, 1)}, ExitClaims,
			[]string{"claims INVALID"}, nil},
		{"not JSON", "", []string{"--secret-file", secretFile, `{"protected":`}, ExitParse, []string{"not a JWS or JWE"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := runCLI(t, c.stdin, false, nil, append([]string{"verify"}, c.args...)...)
			if r.code != c.code {
				t.Fatalf("exit %d, want %d\nstderr: %s\nstdout: %s", r.code, c.code, r.stderr, r.stdout)
			}
			for _, s := range c.stderr {
				if !strings.Contains(r.stderr, s) {
					t.Errorf("stderr lacks %q:\n%s", s, r.stderr)
				}
			}
			for _, s := range c.stdout {
				if !strings.Contains(r.stdout, s) {
					t.Errorf("stdout lacks %q:\n%s", s, r.stdout)
				}
			}
		})
	}
}

// TestShowJSONSerialization checks that show says what is not signed.
func TestShowJSONSerialization(t *testing.T) {
	h := "eyJhbGciOiJIUzI1NiJ9"
	tok := fmt.Sprintf(`{"protected":%q,"header":{"kid":"k1"},"payload":"e30","signature":"AA","x-extra":1}`, h)
	r := runCLI(t, "", false, nil, "show", "-c", tok)
	if r.code != ExitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	for _, s := range []string{"flattened JSON serialization", "JOSE protected header", "unprotected header: NOT SIGNED", `"kid": "k1"`, `member "x-extra" ignored`} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("stdout lacks %q:\n%s", s, r.stdout)
		}
	}
	r = runCLI(t, "", false, nil, "show", "--envelope", tok)
	if !strings.Contains(r.stdout, `"unprotected"`) {
		t.Errorf("envelope lacks the unprotected header:\n%s", r.stdout)
	}
}
