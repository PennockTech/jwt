package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/nats-io/nkeys"

	"go.pennock.tech/jwt/internal/b64"
)

// TestKeyLikeArguments checks the rule for values typed on the command
// line: echoed freely, unless they look like key material.
func TestKeyLikeArguments(t *testing.T) {
	kp, _ := nkeys.CreateAccount()
	seed, _ := kp.Seed()
	// A typo breaks the checksum, so nkeys no longer recognises it.
	typo := []byte(string(seed))
	typo[len(typo)-3] ^= 1
	if typo[len(typo)-3] < 'A' {
		typo[len(typo)-3] = 'A'
	}
	pem := "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n-----END PRIVATE KEY-----"
	creds := "-----BEGIN NATS USER JWT-----\neyJ0eXAiOiJKV1QifQ.e30.sig\n------END NATS USER JWT------\n\n-----BEGIN USER NKEY SEED-----\n" + string(seed) + "\n------END USER NKEY SEED------\n"
	for _, secret := range []string{string(seed), string(typo), pem, `{"kty":"oct","k":"c2VjcmV0"}`, creds} {
		for _, args := range [][]string{
			{"nkey", "inspect", secret},
			{"verify", "--key", secret, "x.y.z"},
			{"verify", "--secret-file", secret, "x.y.z"},
			{"verify", "--issuer-nkey", secret, "x.y.z"},
			{"verify", "--issuer-nkey-seed", secret, "x.y.z"},
			{"decode", secret},
			{"jwk", "public", secret},
			{"base64url", secret},
		} {
			r := runCLI(t, "", false, nil, args...)
			if r.code == ExitOK || !strings.Contains(r.stderr, "looks like private key material") {
				t.Errorf("%v: got %d\n%s", args[:2], r.code, r.stderr)
			}
			if strings.Contains(r.stdout+r.stderr, string(seed[5:25])) || strings.Contains(r.stdout+r.stderr, string(typo[5:25])) || strings.Contains(r.stdout+r.stderr, "MC4CAQAw") {
				t.Errorf("%v: echoed the value\n%s", args[:2], r.stderr)
			}
		}
	}

	// An ordinary file name is echoed.
	r := runCLI(t, "", false, nil, "verify", "--key", "no-such-file.jwk", "x.y.z")
	if !strings.Contains(r.stderr, "--key no-such-file.jwk: ") || strings.Contains(r.stderr, "open ") {
		t.Errorf("missing file: %s", r.stderr)
	}
}

func TestSecretEnvName(t *testing.T) {
	for _, flag := range []string{"--secret-env", "--env"} {
		r := runCLI(t, "", false, nil, "verify", flag, "hunter2!secret", "x.y.z")
		if r.code == ExitOK || strings.Contains(r.stderr, "hunter2") || !strings.Contains(r.stderr, "not a valid environment variable name") {
			t.Errorf("%s: got %d\n%s", flag, r.code, r.stderr)
		}
	}
	r := runCLI(t, "", false, nil, "verify", "--secret-env", "JWT_SECRET", "x.y.z")
	if !strings.Contains(r.stderr, "environment variable JWT_SECRET is empty or unset") {
		t.Errorf("unset: %s", r.stderr)
	}
}

// TestSecretDecodeErrors checks that a malformed encoded secret is not
// quoted: encoding/hex would quote the bad character.
func TestSecretDecodeErrors(t *testing.T) {
	for _, enc := range []string{"hex", "base64", "base64url"} {
		r := runCLI(t, "", false, map[string]string{"S": "zzzz-secret!"}, "verify", "--secret-env", "S", "--secret-encoding", enc, "x.y.z")
		if r.code == ExitOK || !strings.Contains(r.stderr, "not valid "+enc) || strings.Contains(r.stderr, "'z'") || strings.Contains(r.stderr, "secret!") {
			t.Errorf("%s: got %d\n%s", enc, r.code, r.stderr)
		}
	}
}

func TestKeyParseErrorsOpaque(t *testing.T) {
	dir := t.TempDir()
	der := []byte{0x30, 0x03, 0x04, 0x01, 0x41}
	files := map[string][]byte{
		dir + "/bad.der":  der,
		dir + "/bad.json": []byte(`{"kty":"oct","k":"c2VjcmV0"}Q`),
	}
	r := runMem(t, files, "", "jwk", "public", dir+"/bad.der")
	if !strings.Contains(r.stderr, "malformed DER") || strings.Contains(r.stderr, "tag:") {
		t.Errorf("DER: %s", r.stderr)
	}
	r = runMem(t, files, "", "jwk", "public", dir+"/bad.json")
	if !strings.Contains(r.stderr, "invalid JSON at byte") || strings.Contains(r.stderr, "'Q'") {
		t.Errorf("JSON: %s", r.stderr)
	}
}

func TestOctNoThumbprint(t *testing.T) {
	files := map[string][]byte{"k.jwk": []byte(`{"kty":"oct","k":"` + b64.EncodeURL([]byte("0123456789abcdef0123456789abcdef")) + `"}`)}
	r := runMem(t, files, "", "jwk", "thumbprint", "k.jwk")
	if r.stdout != "" || !strings.Contains(r.stderr, "no thumbprint") {
		t.Errorf("got %q\n%s", r.stdout, r.stderr)
	}
}

func TestJWKSShowRedacts(t *testing.T) {
	files := map[string][]byte{"s.json": []byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}]}`)}
	r := runMem(t, files, "", "jwks", "--json", "s.json")
	if strings.Contains(r.stdout, "nWGxne") || !strings.Contains(r.stdout, `"d": "<redacted: 32 bytes>"`) {
		t.Errorf("redacted: %s", r.stdout)
	}
	r = runMem(t, files, "", "jwks", "--json", "--show-private", "s.json")
	if !strings.Contains(r.stdout, "nWGxne") {
		t.Errorf("--show-private: %s", r.stdout)
	}
}

// TestTerminalEscapes checks that control characters from a token reach
// neither stderr nor a terminal as themselves.
func TestTerminalEscapes(t *testing.T) {
	hdr := b64.EncodeURL([]byte("{\"alg\":\"none\",\"kid\":\"\\u001b[2J\u009b31m\u202e\"}"))
	pay := b64.EncodeURL([]byte(`{"sub":"x"}`))
	tok := hdr + "." + pay + "."
	for _, args := range [][]string{
		{"decode", "--json", tok},
		{"decode", "--jsonc", tok},
		{"decode", "--raw", tok},
		{"verify", "--json", "--allow-none", "--kid", "\x1b[2J", tok},
	} {
		r := runCLI(t, "", true, nil, args...)
		for _, bad := range []string{"\x1b", "\u009b", "\u202e"} {
			if strings.Contains(r.stdout, bad) || strings.Contains(r.stderr, bad) {
				t.Errorf("%v: %q reached the terminal\n%q\n%q", args, bad, r.stdout, r.stderr)
			}
		}
	}
	// Piped, --raw is exact.
	r := runCLI(t, "", false, nil, "decode", "--raw", tok)
	if !bytes.Contains([]byte(r.stdout), []byte("\u009b")) {
		t.Errorf("piped --raw changed the bytes: %q", r.stdout)
	}
}

func TestSecretInToken(t *testing.T) {
	kp, _ := nkeys.CreateUser()
	seed, _ := kp.Seed()
	pay := b64.EncodeURL([]byte(`{"sub":"x","note":"` + string(seed) + `"}`))
	tok := b64.EncodeURL([]byte(`{"alg":"none"}`)) + "." + pay + "."
	r := runCLI(t, "", false, nil, "decode", "--json", tok)
	if !strings.Contains(r.stderr, "/payload/note: WARNING: this looks like an nkey seed") {
		t.Errorf("got\n%s", r.stderr)
	}
}
