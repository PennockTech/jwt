package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"os"
	"path/filepath"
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
	if i := len(typo) - 3; typo[i] == 'A' {
		typo[i] = 'B'
	} else {
		typo[i] = 'A'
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
	r := runMem(t, files, "", "jwks", "show", "--json", "s.json")
	if strings.Contains(r.stdout, "nWGxne") || !strings.Contains(r.stdout, `"d": "<redacted: 32 bytes>"`) {
		t.Errorf("redacted: %s", r.stdout)
	}
	r = runMem(t, files, "", "jwks", "show", "--json", "--show-private", "s.json")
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

// TestKeyLikeForms checks the forms of key material that keyLike knows,
// and text that must not count: claims named like JWK members, and base64
// with runs of the same letters.
func TestKeyLikeForms(t *testing.T) {
	kp, _ := nkeys.CreateAccount()
	seed, _ := kp.Seed()
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	for _, s := range []string{
		base64.StdEncoding.EncodeToString(der),
		base64.RawURLEncoding.EncodeToString(der),
		`[{"kty":"oct","k":"c2VjcmV0"}]`,
		`{"keys":[{"kty":"OKP","crv":"Ed25519","x":"AA","d":"AA"}]}`,
		`{"typ":"JWT","jwk":{"kty":"EC","crv":"P-256","x":"AA","y":"AA","d":"AA"}}`,
		`{"d":"AA","crv":"P-256"`, // a partial paste
		"SEED=" + string(seed),
		`{"seed":"` + string(seed) + `"}`,
	} {
		if !keyLike(s) {
			t.Errorf("keyLike(%.40q) = false", s)
		}
	}
	for _, s := range []string{
		`{"sub":"x","d":"2026-12-10","k":1,"p":[1,2]}`,
		`{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}]}`,
		"eyJhbGciOiJFUzI1NiJ9.e30.P7" + strings.Repeat("A", 60),
		base64.StdEncoding.EncodeToString(make([]byte, 64)),
		"alice@example.com",
	} {
		if keyLike(s) {
			t.Errorf("keyLike(%.40q) = true", s)
		}
	}
}

// TestShown checks which command-line words are echoed.
func TestShown(t *testing.T) {
	for in, want := range map[string]string{
		"ES256":                           `"ES256"`,
		"frob":                            `"frob"`,
		"a b":                             "(value not shown)",
		"x.y.z" + strings.Repeat("A", 50): "(value not shown)",
		"":                                "(value not shown)",
	} {
		if got := shown(in); got != want {
			t.Errorf("shown(%.20q) = %s, want %s", in, got, want)
		}
	}
	if !userinfoLike("alice:pw@host") || !userinfoLike("https://a:b@h/") || userinfoLike("https://h/a:b@c") || userinfoLike("alice@example.com") {
		t.Error("userinfoLike")
	}
}

// TestSignRefusesPrivateMaterial checks that sign will not publish a key
// in a token unless --dangerous-embed-private asks it to.
func TestSignRefusesPrivateMaterial(t *testing.T) {
	dir := t.TempDir()
	kg := runCLI(t, "", false, nil, "keygen", "--alg", "ES256")
	key, claims := filepath.Join(dir, "k.jwk"), filepath.Join(dir, "c.json")
	if kg.code != ExitOK || os.WriteFile(key, []byte(kg.stdout), 0o600) != nil ||
		os.WriteFile(claims, []byte(`{"sub":"x","d":"not a key"}`), 0o600) != nil {
		t.Fatal(kg.stderr)
	}
	for _, args := range [][]string{
		{"sign", "-k", key, key},
		{"sign", "-k", key, "--header-file", key, claims},
		{"sign", "-k", key, "--any-payload", key},
	} {
		r := runCLI(t, "", false, nil, args...)
		if r.code != ExitPolicy || !strings.Contains(r.stderr, "--dangerous-embed-private") || r.stdout != "" {
			t.Errorf("%v: got %d\n%s", args[3:], r.code, r.stderr)
		}
		r = runCLI(t, "", false, nil, append(args, "--dangerous-embed-private")...)
		if r.code != ExitOK || !strings.Contains(r.stderr, "WARNING") || r.stdout == "" {
			t.Errorf("%v --dangerous-embed-private: got %d\n%s", args[3:], r.code, r.stderr)
		}
	}
	if r := runCLI(t, "", false, nil, "sign", "-k", key, claims); r.code != ExitOK {
		t.Errorf("claims with a \"d\" member: got %d\n%s", r.code, r.stderr)
	}
}
