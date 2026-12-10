package cli

import (
	"bytes"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.pennock.tech/jwt/internal/b64"
)

// runMem is runCLI with an in-memory WriteFile that refuses to overwrite.
func runMem(t *testing.T, files map[string][]byte, stdin string, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	e := &Env{
		Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb,
		Getenv: func(string) string { return "" },
		Now:    func() time.Time { return fixedNow },
		ReadFile: func(p string) ([]byte, error) {
			if b, ok := files[p]; ok {
				return append([]byte(nil), b...), nil // a fresh copy, as os.ReadFile gives
			}
			return os.ReadFile(p)
		},
		WriteFile: func(p string, b []byte) error {
			if _, ok := files[p]; ok {
				return &fs.PathError{Op: "open", Path: p, Err: fs.ErrExist}
			}
			files[p] = append([]byte(nil), b...) // as a file would: callers may wipe b
			return nil
		},
	}
	return result{Main(args, e), out.String(), errb.String()}
}

func TestSignReproducesRFCVectors(t *testing.T) {
	for _, n := range []string{"44", "65", "87"} {
		want := readFile(t, corpus+"rfc9964/ML-DSA-"+n+".jws")
		payload := "It’s a dangerous business, Frodo, going out your door."
		r := runMem(t, map[string][]byte{}, payload, "sign", "--deterministic", "--any-payload", "--no-typ",
			"-k", corpus+"rfc9964/ML-DSA-"+n+".priv.jwk")
		if r.code != ExitOK || strings.TrimSpace(r.stdout) != want {
			t.Errorf("ML-DSA-%s: got %d\n%s\nwant\n%s\n%s", n, r.code, r.stdout, want, r.stderr)
		}
	}
	// RFC 8037 A.4: Ed25519 is deterministic; "EdDSA" draws a warning.
	r := runMem(t, map[string][]byte{}, "Example of Ed25519 signing", "sign", "--alg", "EdDSA", "--any-payload",
		"--no-typ", "--no-kid", "-k", corpus+"rfc8037/a1-ed25519.priv.jwk")
	if want := readFile(t, corpus+"rfc8037/a4-eddsa.jws"); r.code != ExitOK || strings.TrimSpace(r.stdout) != want {
		t.Errorf("Ed25519: got %d %q, want %q\n%s", r.code, r.stdout, want, r.stderr)
	}
	if !strings.Contains(r.stderr, "DEPRECATED") {
		t.Errorf("no EdDSA deprecation warning: %q", r.stderr)
	}
}

func decodedPayload(t *testing.T, tok string) string {
	t.Helper()
	r := runCLI(t, "", false, nil, "decode", "--raw", "-H", strings.TrimSpace(tok))
	return strings.TrimSpace(r.stdout)
}

func decodedHeader(t *testing.T, tok string) string {
	t.Helper()
	r := runCLI(t, "", false, nil, "decode", "--raw", strings.TrimSpace(tok))
	return strings.SplitN(r.stdout, "\n", 2)[0]
}

func TestSign(t *testing.T) {
	files := map[string][]byte{
		"hdr.json":     []byte(`{"typ":"at+jwt","x5t":"abc","cty":"x"}`),
		"hdr-alg.json": []byte(`{"alg":"none"}`),
		"hdr-b64.json": []byte(`{"b64":false,"crit":["b64"]}`),
		"payload.json": []byte("{\n  \"sub\": \"a\",\n  \"exp\": 1,\n  \"big\": 12345678901234567890\n}\n"),
		"secret":       []byte("0123456789abcdef0123456789abcdef"),
		"short":        []byte("short"),
		"notjson.json": []byte(`[1,2]`),
		"dup.json":     []byte(`{"a":1,"a":2}`),
	}
	es256 := corpus + "rfc7515/a3-es256.priv.jwk"

	r := runMem(t, files, "", "sign", "-k", es256, "payload.json")
	if r.code != ExitOK {
		t.Fatalf("got %d %s", r.code, r.stderr)
	}
	if got := decodedPayload(t, r.stdout); got != string(bytes.TrimSpace(files["payload.json"])) {
		t.Errorf("payload not kept exactly: %q", got)
	}
	if h := decodedHeader(t, r.stdout); !strings.HasPrefix(h, `{"alg":"ES256","kid":"`) || !strings.HasSuffix(h, `","typ":"JWT"}`) {
		t.Errorf("header %s", h)
	}
	if v := runCLI(t, "", false, nil, "verify", "-q", "--ignore-exp", "-k", corpus+"rfc7515/a3-es256.pub.jwk", strings.TrimSpace(r.stdout)); v.code != ExitOK {
		t.Errorf("verify: %d %s", v.code, v.stderr)
	}

	// Time helpers rewrite just those members; big numbers keep their text.
	r = runMem(t, files, "", "sign", "-k", es256, "--iat", "--exp", "1h", "--nbf", "-5m", "payload.json")
	want := `{"sub":"a","exp":` + itoa(fixedNow.Add(time.Hour).Unix()) + `,"big":12345678901234567890,"iat":` + itoa(fixedNow.Unix()) + `,"nbf":` + itoa(fixedNow.Add(-5*time.Minute).Unix()) + `}`
	if got := decodedPayload(t, r.stdout); r.code != ExitOK || got != want {
		t.Errorf("times: got %d %q, want %q %s", r.code, got, want, r.stderr)
	}
	for when, secs := range map[string]int64{
		"2w":                   fixedNow.Add(14 * 24 * time.Hour).Unix(),
		"1d12h":                fixedNow.Add(36 * time.Hour).Unix(),
		"2030-01-01T00:00:00Z": 1893456000,
		"1893456000":           1893456000,
	} {
		r = runMem(t, files, `{}`, "sign", "-k", es256, "--exp", when)
		if got := decodedPayload(t, r.stdout); r.code != ExitOK || got != `{"exp":`+itoa(secs)+`}` {
			t.Errorf("--exp %s: got %d %q %s", when, r.code, got, r.stderr)
		}
	}

	// --compact minifies; header file merges after alg, kid; --kid, --typ.
	r = runMem(t, files, "", "sign", "-k", es256, "--compact", "--kid", "k1", "--header-file", "hdr.json", "payload.json")
	if got := decodedPayload(t, r.stdout); got != `{"sub":"a","exp":1,"big":12345678901234567890}` {
		t.Errorf("compact: %q", got)
	}
	if h := decodedHeader(t, r.stdout); h != `{"alg":"ES256","kid":"k1","typ":"at+jwt","x5t":"abc","cty":"x"}` {
		t.Errorf("header-file: %s", h)
	}

	// HMAC: default HS256, no kid (a thumbprint would hash the secret).
	r = runMem(t, files, `{}`, "sign", "--secret-file", "secret")
	if h := decodedHeader(t, r.stdout); r.code != ExitOK || h != `{"alg":"HS256","typ":"JWT"}` {
		t.Errorf("hmac: %d %s %s", r.code, h, r.stderr)
	}

	for _, c := range []struct {
		name string
		args []string
		in   string
		code int
		msg  string
	}{
		{"no key", []string{"sign"}, `{}`, ExitUsage, "no keys"},
		{"public key", []string{"sign", "-k", corpus + "rfc7515/a3-es256.pub.jwk"}, `{}`, ExitKey, "not a private key"},
		{"not object", []string{"sign", "-k", es256, "notjson.json"}, "", ExitParse, "one JSON object"},
		{"duplicate", []string{"sign", "-k", es256, "dup.json"}, "", ExitParse, "one JSON object"},
		{"alg mismatch", []string{"sign", "-k", es256, "--alg", "ES384"}, `{}`, ExitKey, "needs an EC P-384 key"},
		{"alg unknown", []string{"sign", "-k", es256, "--alg", "XX"}, `{}`, ExitUsage, "unknown algorithm"},
		{"header alg", []string{"sign", "-k", es256, "--header-file", "hdr-alg.json"}, `{}`, ExitParse, "conflicts"},
		{"header b64", []string{"sign", "-k", es256, "--header-file", "hdr-b64.json"}, `{}`, ExitParse, "b64"},
		{"weak secret", []string{"sign", "--secret-file", "short"}, `{}`, ExitPolicy, "WEAK"},
		{"weak allowed", []string{"sign", "--secret-file", "short", "--allow-weak-crypto"}, `{}`, ExitOK, "accepted"},
		{"bad exp", []string{"sign", "-k", es256, "--exp", "soon"}, `{}`, ExitUsage, "not a duration"},
		{"any+times", []string{"sign", "-k", es256, "--any-payload", "--iat"}, `{}`, ExitUsage, "cannot be combined"},
		{"two payloads", []string{"sign", "-k", es256, "a", "b"}, ``, ExitUsage, "at most one"},
		{"ctx conflict", []string{"sign", "-k", es256, "--mldsa-context", "x", "--nats-mldsa-context"}, `{}`, ExitUsage, "conflict"},
	} {
		r := runMem(t, files, c.in, c.args...)
		if r.code != c.code || !strings.Contains(r.stderr, c.msg) {
			t.Errorf("%s: got %d %q, want %d %q", c.name, r.code, r.stderr, c.code, c.msg)
		}
	}

	// ML-DSA with the NATS context verifies only with that context.
	r = runMem(t, files, `{"sub":"x"}`, "sign", "--nats-mldsa-context", "-k", corpus+"rfc9964/ML-DSA-44.priv.jwk")
	tok := strings.TrimSpace(r.stdout)
	if v := runCLI(t, "", false, nil, "verify", "-q", "-k", corpus+"rfc9964/ML-DSA-44.pub.jwk", tok); v.code != ExitSignature {
		t.Errorf("NATS-context token verified with empty context: %d", v.code)
	}
	if v := runCLI(t, "", false, nil, "verify", "-q", "--nats-mldsa-context", "-k", corpus+"rfc9964/ML-DSA-44.pub.jwk", tok); v.code != ExitOK {
		t.Errorf("NATS-context token: %d %s", v.code, v.stderr)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestKeygenAndJWK(t *testing.T) {
	files := map[string][]byte{}
	for _, a := range []string{"ES256K", "Ed448", "ML-DSA-65", "RS256"} {
		args := []string{"keygen", "--alg", a, "--out", a + ".jwk", "--public-out", a + ".pub.jwk"}
		if a == "RS256" {
			args = append(args, "--bits", "2048")
		}
		if r := runMem(t, files, "", args...); r.code != ExitOK {
			t.Fatalf("%s: %d %s", a, r.code, r.stderr)
		}
		if bytes.Contains(files[a+".pub.jwk"], []byte(`"d"`)) || bytes.Contains(files[a+".pub.jwk"], []byte(`"priv"`)) {
			t.Errorf("%s public JWK has private material", a)
		}
		// kid is the thumbprint.
		tp := runMem(t, files, "", "jwk", "thumbprint", a+".pub.jwk")
		if tp.code != ExitOK || !bytes.Contains(files[a+".pub.jwk"], []byte(`"kid":"`+strings.TrimSpace(tp.stdout)+`"`)) {
			t.Errorf("%s thumbprint %q vs %s", a, tp.stdout, files[a+".pub.jwk"])
		}
		// public == public of private.
		pub := runMem(t, files, "", "jwk", "public", a+".jwk")
		if strings.TrimSpace(pub.stdout) != strings.TrimSpace(string(files[a+".pub.jwk"])) {
			t.Errorf("%s: jwk public differs:\n%s\n%s", a, pub.stdout, files[a+".pub.jwk"])
		}
		// JWK -> PEM -> JWK round trip, private.
		p := runMem(t, files, "", "jwk", "convert", "--format", "pem", "--private", a+".jwk")
		if p.code != ExitOK || !strings.Contains(p.stdout, "BEGIN PRIVATE KEY") {
			t.Fatalf("%s to PEM: %d %s", a, p.code, p.stderr)
		}
		back := runMem(t, files, p.stdout, "jwk", "convert", "--private", "-")
		tok := runMem(t, files, `{}`, "sign", "-k", a+".jwk")
		files[a+".back.jwk"] = []byte(back.stdout)
		tok2 := runMem(t, files, `{}`, "sign", "-k", a+".back.jwk", "--alg", a)
		for _, tk := range []string{tok.stdout, tok2.stdout} {
			files["v.jwk"] = files[a+".pub.jwk"]
			if v := runMem(t, files, "", "verify", "-q", "-k", "v.jwk", strings.TrimSpace(tk)); v.code != ExitOK {
				t.Errorf("%s: verify %d %s", a, v.code, v.stderr)
			}
			delete(files, "v.jwk")
		}
	}
	// Never overwrite.
	if r := runMem(t, files, "", "keygen", "--alg", "Ed25519", "--out", "ES256K.jwk"); r.code != ExitIOErr || !strings.Contains(r.stderr, "exist") {
		t.Errorf("overwrite: %d %s", r.code, r.stderr)
	}
	for _, c := range []struct {
		args []string
		code int
	}{
		{[]string{"keygen"}, ExitUsage},
		{[]string{"keygen", "--alg", "none"}, ExitUsage},
		{[]string{"keygen", "--alg", "RS256", "--bits", "1024"}, ExitPolicy},
		{[]string{"keygen", "--alg", "HS256", "--format", "pem"}, ExitUsage},
		{[]string{"keygen", "--alg", "SLH-DSA-SHA2-128s", "--format", "pem"}, ExitUnsupported},
		{[]string{"jwk"}, ExitUsage},
		{[]string{"jwk", "public", "/nonexistent"}, ExitKey},
	} {
		if r := runMem(t, files, "", c.args...); r.code != c.code {
			t.Errorf("%v: got %d want %d: %s", c.args, r.code, c.code, r.stderr)
		}
	}
	// HMAC keygen writes a JWK oct key of the hash size, without kid.
	r := runMem(t, files, "", "keygen", "--alg", "HS384")
	if r.code != ExitOK || !strings.Contains(r.stdout, `"kty":"oct"`) || strings.Contains(r.stdout, `"kid"`) || !strings.Contains(r.stdout, `"alg":"HS384"`) {
		t.Errorf("HS384: %s", r.stdout)
	}
	// RFC 9964 kid is the thumbprint: thumbprint alone, no kid suffix.
	if r := runMem(t, files, "", "jwk", "thumbprint", corpus+"rfc9964/ML-DSA-44.pub.jwk"); strings.TrimSpace(r.stdout) != "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o" {
		t.Errorf("thumbprint: %q", r.stdout)
	}
}

func TestJWKSShow(t *testing.T) {
	rsa := readFile(t, corpus+"rfc7515/a2-rs256.pub.jwk")
	ml := readFile(t, corpus+"rfc9964/ML-DSA-44.pub.jwk")
	slh := readFile(t, corpus+"slhdsa-draft/SLH-DSA-SHA2-128s.pub.jwk")
	eddsa := `{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","kid":"dup","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`
	set := `{"keys":[` + rsa + `,` + ml + `,` + slh + `,` + eddsa + `,` +
		`{"kty":"oct","kid":"dup","k":"c2VjcmV0"},` +
		`{"kty":"QUANTUM","kid":"future"},` +
		`{"kty":"EC","crv":"P-256","use":"enc","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}`
	files := map[string][]byte{"set.json": []byte(set)}
	r := runMem(t, files, "", "jwks", "-c", "set.json")
	if r.code != ExitOK {
		t.Fatalf("%d %s", r.code, r.stderr)
	}
	golden(t, "jwks-show.jsonc", r.stdout)
	r = runMem(t, files, "", "jwks", "show", "--json", "set.json")
	for _, w := range []string{"PRIVATE KEY MATERIAL", "SKIPPED", "DUPLICATE kid", "DEPRECATED", "WEAK"} {
		if !strings.Contains(r.stderr, w) {
			t.Errorf("plain stderr lacks %q:\n%s", w, r.stderr)
		}
	}
	if r := runMem(t, files, "", "jwks"); r.code != ExitUsage {
		t.Errorf("no args: %d", r.code)
	}
}

// TestSignHeaderKid: a kid from --header-file or --kid that differs from
// the key's own kid must not break the self-check.
func TestSignHeaderKid(t *testing.T) {
	kg := runMem(t, nil, "", "keygen", "--alg", "ES256")
	if kg.code != ExitOK {
		t.Fatalf("keygen: %d %s", kg.code, kg.stderr)
	}
	files := map[string][]byte{
		"k.jwk":    []byte(kg.stdout),
		"hdr.json": []byte(`{"kid":"other"}`),
		"p.json":   []byte(`{"sub":"x"}`),
	}
	for _, args := range [][]string{
		{"sign", "-k", "k.jwk", "--header-file", "hdr.json", "p.json"},
		{"sign", "-k", "k.jwk", "--kid", "other", "p.json"},
	} {
		r := runMem(t, files, "", args...)
		if r.code != ExitOK {
			t.Errorf("%v: %d %s", args[3:5], r.code, r.stderr)
			continue
		}
		h, _ := b64.DecodeStrict(strings.SplitN(r.stdout, ".", 2)[0])
		if !strings.Contains(string(h), `"kid":"other"`) {
			t.Errorf("%v: header %s", args[3:5], h)
		}
	}
}
