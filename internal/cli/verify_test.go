package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nats-io/nkeys"

	"go.pennock.tech/jwt/internal/b64"
	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/jose/jwk"
)

func hs256(t *testing.T, secret []byte, header, payload string) string {
	t.Helper()
	in := b64.EncodeURL([]byte(header)) + "." + b64.EncodeURL([]byte(payload))
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(in))
	return in + "." + b64.EncodeURL(m.Sum(nil))
}

// mldsaToken signs payload with the RFC 9964 ML-DSA-44 key and ctx.
func mldsaToken(t *testing.T, ctx, payload string) string {
	t.Helper()
	data, err := os.ReadFile(corpus + "rfc9964/ML-DSA-44.priv.jwk")
	if err != nil {
		t.Fatal(err)
	}
	k, err := jwk.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := alg.Lookup("ML-DSA-44")
	in := b64.EncodeURL([]byte(`{"alg":"ML-DSA-44","kid":"`+k.KID+`"}`)) + "." + b64.EncodeURL([]byte(payload))
	sig, err := a.Sign(rand.Reader, k.Key, []byte(in), &alg.Options{SigningContext: ctx})
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + b64.EncodeURL(sig)
}

func TestVerify(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	secret := []byte("0123456789abcdef0123456789abcdef") // 32 bytes
	secretFile := write("secret", string(secret))
	secretNL := write("secret-nl", string(secret)+"\n")
	secretB64 := write("secret-b64", base64.StdEncoding.EncodeToString(secret)+"\n")
	short := write("short", "tooshort")
	future := `{"sub":"alice","iss":"https://issuer.example","aud":["api","web"],"exp":4102444800,"iat":1700000000}`
	good := hs256(t, secret, `{"alg":"HS256","typ":"at+jwt"}`, future)
	expired := hs256(t, secret, `{"alg":"HS256"}`, `{"exp":1700000000}`)
	notYet := hs256(t, secret, `{"alg":"HS256"}`, `{"nbf":4102444800}`)
	dup := hs256(t, secret, `{"alg":"HS256"}`, `{"sub":"a","sub":"b"}`)
	weak := hs256(t, []byte("tooshort"), `{"alg":"HS256"}`, `{}`)
	critTok := hs256(t, secret, `{"alg":"HS256","crit":["x-custom"],"x-custom":1}`, `{}`)
	kidTok := hs256(t, secret, `{"alg":"HS256","kid":"other"}`, `{}`)
	emptyJWK := write("empty.jwk", `{"kty":"oct","k":""}`)
	emptyFile := write("empty", "")
	emptyTok := hs256(t, nil, `{"alg":"HS256"}`, `{}`)
	kidJWK := write("kid.jwk", `{"kty":"oct","kid":"mine","k":"`+b64.EncodeURL(secret)+`"}`)

	rfc := corpus + "rfc7515/"
	mldsaPub := corpus + "rfc9964/ML-DSA-44.pub.jwk"
	ctxTok := mldsaToken(t, "NATS jwt v2", `{"sub":"x"}`) // as retracted nats-io/jwt v2.9.0 signed
	rfcTok := mldsaToken(t, "", `{"sub":"x"}`)

	cases := []struct {
		name   string
		env    map[string]string
		args   []string
		code   int
		stderr []string // substrings
		stdout []string
	}{
		{"hmac ok", nil, []string{"--secret-file", secretFile, good}, ExitOK, []string{"signature VERIFIED: alg HS256 with 32-byte HMAC secret", "claims OK"}, []string{`"sub": "alice"`}},
		{"hmac env", map[string]string{"S": string(secret)}, []string{"-q", "--secret-env", "S", good}, ExitOK, nil, nil},
		{"hmac env unset", nil, []string{"-q", "--secret-env", "S", good}, ExitKey, []string{"S is empty or unset"}, nil},
		{"hmac jwk", nil, []string{"-q", "-k", rfc + "a1-hs256.priv.jwk", "--ignore-exp", "@" + rfc + "a1-hs256.jws"}, ExitOK, nil, nil},
		{"stacked options", nil, []string{"-qk" + rfc + "a1-hs256.priv.jwk", "@" + rfc + "a1-hs256.jws", "--ignore-exp"}, ExitOK, nil, nil},
		{"single-dash long option", nil, []string{"-q", "-k", rfc + "a1-hs256.priv.jwk", "-ignore-exp", "@" + rfc + "a1-hs256.jws"}, ExitUsage, []string{"unknown option -i"}, nil},
		{"wrong secret", nil, []string{"-q", "--secret-file", secretNL, good}, ExitSignature, []string{"signature FAILED (signature)"}, nil},
		{"diagnose newline", nil, []string{"-q", "--diagnose", "--secret-file", secretNL, good}, ExitSignature, []string{"DIAGNOSIS: would verify if the trailing newline were removed", "NOT accepted"}, nil},
		{"diagnose base64", nil, []string{"-q", "--diagnose", "--secret-file", secretB64, good}, ExitSignature, []string{"DIAGNOSIS: would verify with --secret-encoding base64"}, nil},
		{"secret base64", nil, []string{"-q", "--secret-encoding", "base64", "--secret-file", secretB64, good}, ExitOK, nil, nil},
		{"bad secret encoding", nil, []string{"-q", "--secret-encoding", "rot13", "--secret-file", secretB64, good}, ExitKey, []string{"unknown --secret-encoding"}, nil},
		{"weak secret", nil, []string{"-q", "--secret-file", short, weak}, ExitPolicy, []string{"WEAK: HMAC secret is 8 bytes"}, nil},
		{"weak secret allowed", nil, []string{"--allow-weak-crypto", "--secret-file", short, weak}, ExitOK, []string{"WEAK: HMAC secret is 8 bytes", "accepted: --allow-weak-crypto"}, nil},
		{"diagnose weak", nil, []string{"-q", "--diagnose", "--secret-file", short, weak}, ExitPolicy, []string{"DIAGNOSIS: would verify with --allow-weak-crypto"}, nil},
		{"expired", nil, []string{"--secret-file", secretFile, expired}, ExitClaims, []string{"claims INVALID", "INVALID: /payload/exp: EXPIRED at 2023-11-14T22:13:20Z", "/payload/exp: 2023-11-14T22:13:20Z (3y ago) EXPIRED"}, nil},
		{"expired ignored", nil, []string{"--ignore-exp", "--secret-file", secretFile, expired}, ExitOK, []string{"claims OK (exp not checked: --ignore-exp)"}, nil},
		{"expired leeway", nil, []string{"-q", "--leeway", "100000h", "--secret-file", secretFile, expired}, ExitOK, nil, nil},
		{"not yet valid", nil, []string{"-q", "--secret-file", secretFile, notYet}, ExitClaims, []string{"NOT YET VALID"}, nil},
		{"duplicate claims", nil, []string{"-q", "--secret-file", secretFile, dup}, ExitClaims, []string{`duplicate object member name "sub"`}, nil},
		{"expectations ok", nil, []string{"-q", "--secret-file", secretFile, "--aud", "web", "--iss", "https://issuer.example", "--sub", "alice", "--typ", "application/at+JWT", "--require", "iat", good}, ExitOK, nil, nil},
		{"aud mismatch", nil, []string{"--secret-file", secretFile, "--aud", "mobile", good}, ExitClaims, []string{"/payload/aud: INVALID: AUDIENCE MISMATCH"}, nil},
		{"typ mismatch", nil, []string{"--secret-file", secretFile, "--typ", "JWT", good}, ExitClaims, []string{"/header/typ: INVALID: typ is \"at+jwt\""}, nil},
		{"require missing", nil, []string{"-q", "--secret-file", secretFile, "--require", "jti", good}, ExitClaims, []string{`required claim "jti" is absent`}, nil},
		{"unknown crit", nil, []string{"-q", "--secret-file", secretFile, critTok}, ExitPolicy, []string{"x-custom"}, nil},
		{"unknown crit ignored", nil, []string{"--ignore-unknown-crit", "--secret-file", secretFile, critTok}, ExitOK, []string{`WARNING: UNKNOWN CRIT "x-custom" IGNORED`}, nil},
		{"empty secret jwk", nil, []string{"-q", "-k", emptyJWK, emptyTok}, ExitKey, []string{"HMAC secret is empty", "--allow-empty-secret"}, nil},
		{"empty secret jwk, weak allowed", nil, []string{"-q", "--allow-weak-crypto", "-k", emptyJWK, emptyTok}, ExitKey, []string{"--allow-empty-secret"}, nil},
		{"empty secret jwk allowed", nil, []string{"--allow-empty-secret", "-k", emptyJWK, emptyTok}, ExitOK, []string{"EMPTY HMAC SECRET ACCEPTED"}, nil},
		{"empty secret file", nil, []string{"-q", "--secret-file", emptyFile, emptyTok}, ExitKey, []string{"HMAC secret is empty"}, nil},
		{"empty secret file allowed", nil, []string{"--allow-empty-secret", "--secret-file", emptyFile, emptyTok}, ExitOK, []string{"EMPTY HMAC SECRET ACCEPTED"}, nil},
		{"empty secret does not verify a real one", nil, []string{"-q", "--allow-empty-secret", "-k", emptyJWK, good}, ExitSignature, nil, nil},
		{"negative leeway", nil, []string{"-q", "--secret-file", secretFile, "--leeway", "-1s", good}, ExitUsage, []string{"--leeway must not be negative"}, nil},
		{"jti mismatch", nil, []string{"-q", "--secret-file", secretFile, "--jti", "nope", good}, ExitClaims, []string{"jti is absent"}, nil},
		{"kid mismatch", nil, []string{"-q", "-k", kidJWK, kidTok}, ExitKey, []string{`no key has kid "other"`}, nil},
		{"kid override", nil, []string{"-q", "-k", kidJWK, "--kid", "mine", kidTok}, ExitOK, nil, nil},
		{"diagnose kid", nil, []string{"-q", "--diagnose", "-k", kidJWK, kidTok}, ExitKey, []string{`if the token's kid "other" were ignored (--kid "mine")`}, nil},
		{"rs256", nil, []string{"-q", "-k", rfc + "a2-rs256.pub.jwk", "--ignore-exp", "@" + rfc + "a2-rs256.jws"}, ExitOK, nil, nil},
		{"rs256 private key file", nil, []string{"-k", rfc + "a2-rs256.priv.jwk", "--ignore-exp", "@" + rfc + "a2-rs256.jws"}, ExitOK, []string{"RSA-2048 public key"}, nil},
		{"es256 wrong key", nil, []string{"-q", "-k", rfc + "a4-es512.pub.jwk", "@" + rfc + "a3-es256.jws"}, ExitKey, []string{"no key usable"}, nil},
		{"alg confusion", nil, []string{"-q", "-k", rfc + "a2-rs256.pub.jwk", "@" + rfc + "a1-hs256.jws"}, ExitKey, nil, nil},
		{"alg narrowed", nil, []string{"-q", "--alg", "ES256,ES384", "-k", rfc + "a2-rs256.pub.jwk", "@" + rfc + "a2-rs256.jws"}, ExitPolicy, []string{"not in the allowed set"}, nil},
		{"alg unknown", nil, []string{"-q", "--alg", "XS256", "-k", rfc + "a2-rs256.pub.jwk", "@" + rfc + "a2-rs256.jws"}, ExitUsage, []string{"unknown algorithm"}, nil},
		{"none refused", nil, []string{"-q", "-k", rfc + "a2-rs256.pub.jwk", "@" + rfc + "a5-none.jws"}, ExitPolicy, []string{`alg "none"`}, nil},
		{"none allowed", nil, []string{"--allow-none", "--ignore-exp", "@" + rfc + "a5-none.jws"}, ExitOK, []string{"WEAK: UNSECURED TOKEN ACCEPTED"}, nil},
		{"jwe", nil, []string{"-q", "-k", rfc + "a2-rs256.pub.jwk", "@" + corpus + "rfc7519/a1-jwe.jwt"}, ExitUnsupported, []string{"JWE"}, nil},
		{"no keys", nil, []string{"-q", "@" + rfc + "a2-rs256.jws"}, ExitUsage, []string{"no keys"}, nil},
		{"missing key file", nil, []string{"-q", "-k", "/nonexistent", "@" + rfc + "a2-rs256.jws"}, ExitKey, nil, nil},
		{"garbage token", nil, []string{"-q", "-k", rfc + "a2-rs256.pub.jwk", "a.b"}, ExitParse, nil, nil},
		{"mldsa rfc", nil, []string{"-k", mldsaPub, rfcTok}, ExitOK, []string{"strength: post-quantum"}, nil},
		{"mldsa non-empty ctx refused", nil, []string{"-q", "-k", mldsaPub, ctxTok}, ExitSignature, nil, nil},
		{"ctx flag removed", nil, []string{"-q", "-k", mldsaPub, "--nats-mldsa-context", rfcTok}, ExitUsage, nil, nil},
		{"multiple tokens first failure wins", nil, []string{"-q", "--secret-file", secretFile, good, expired, "x"}, ExitClaims, []string{"line"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			args := append([]string{"verify"}, c.args...)
			r := runCLI(t, "", false, c.env, args...)
			if c.name == "multiple tokens first failure wins" {
				// the third argument is a literal; label is "argument"
				c.stderr = []string{"argument"}
			}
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
			if strings.Contains(r.stderr, string(secret)) || strings.Contains(r.stdout, string(secret)) {
				t.Error("secret leaked into output")
			}
		})
	}
}

func TestVerifyGolden(t *testing.T) {
	cases := []struct {
		name string
		args []string
		code int
	}{
		{"verify-rs256.jsonc", []string{"verify", "-c", "-k", corpus + "rfc7515/a2-rs256.pub.jwk", "@" + corpus + "rfc7515/a2-rs256.jws"}, ExitClaims},
		{"verify-mldsa.jsonc", []string{"verify", "-c", "-k", corpus + "rfc9964/ML-DSA-87.pub.jwk", "@" + corpus + "rfc9964/ML-DSA-87.jws"}, ExitOK},
		{"verify-eddsa.json", []string{"verify", "-k", corpus + "rfc8037/a2-ed25519.pub.jwk", "@" + corpus + "rfc8037/a4-eddsa.jws"}, ExitOK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := runCLI(t, "", false, nil, c.args...)
			if r.code != c.code {
				t.Fatalf("exit %d, want %d; stderr: %s", r.code, c.code, r.stderr)
			}
			got := r.stdout
			if r.stderr != "" {
				got += "\n==== stderr ====\n" + r.stderr
			}
			golden(t, c.name, strings.ReplaceAll(got, corpus, "CORPUS/"))
		})
	}
}

// TestFirstFailure checks how several tokens' exit codes combine: the
// first failure's, but exit 8 (untrusted) never hides a real failure.
func TestFirstFailure(t *testing.T) {
	for _, c := range []struct{ cur, next, want int }{
		{ExitOK, ExitOK, ExitOK},
		{ExitOK, ExitSignature, ExitSignature},
		{ExitParse, ExitSignature, ExitParse},
		{ExitUntrusted, ExitSignature, ExitSignature},
		{ExitSignature, ExitUntrusted, ExitSignature},
		{ExitUntrusted, ExitOK, ExitUntrusted},
		{ExitOK, ExitUntrusted, ExitUntrusted},
		{ExitUntrusted, ExitUntrusted, ExitUntrusted},
	} {
		if got := firstFailure(c.cur, c.next); got != c.want {
			t.Errorf("firstFailure(%d, %d) = %d, want %d", c.cur, c.next, got, c.want)
		}
	}
}

// TestPublicKeyAsSecret checks that a public key given as an HMAC secret
// (the algorithm-confusion attack, moved into configuration) is refused
// unless --dangerous-public-key-secret asks for it.
func TestPublicKeyAsSecret(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	dir := t.TempDir()
	pub := filepath.Join(dir, "pub.pem")
	payload := filepath.Join(dir, "p.json")
	if os.WriteFile(pub, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600) != nil ||
		os.WriteFile(payload, []byte(`{"sub":"x"}`), 0o600) != nil {
		t.Fatal("write")
	}
	if r := runCLI(t, "", false, nil, "sign", "--secret-file", pub, "--alg", "HS256", payload); r.code != ExitPolicy || !strings.Contains(r.stderr, "--dangerous-public-key-secret") {
		t.Fatalf("sign: got %d\n%s", r.code, r.stderr)
	}
	s := runCLI(t, "", false, nil, "sign", "--secret-file", pub, "--alg", "HS256", "--dangerous-public-key-secret", payload)
	if s.code != ExitOK || !strings.Contains(s.stderr, "WARNING") {
		t.Fatalf("sign --dangerous-public-key-secret: got %d\n%s", s.code, s.stderr)
	}
	tok := strings.TrimSpace(s.stdout)
	if r := runCLI(t, "", false, nil, "verify", "-q", "--secret-file", pub, tok); r.code != ExitPolicy {
		t.Errorf("verify: got %d\n%s", r.code, r.stderr)
	}
	if r := runCLI(t, "", false, nil, "verify", "-q", "--secret-file", pub, "--dangerous-public-key-secret", tok); r.code != ExitOK || !strings.Contains(r.stderr, "WARNING") {
		t.Errorf("verify --dangerous-public-key-secret: got %d\n%s", r.code, r.stderr)
	}
	user, _ := nkeys.CreateUser()
	userPub, _ := user.PublicKey()
	for _, b := range []string{`{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}`, `{"keys":[{"kty":"RSA","n":"AQ","e":"AQAB"}]}`, userPub + "\n"} {
		if !publicKeyLike([]byte(b)) {
			t.Errorf("publicKeyLike(%s) = false", b)
		}
	}
	if publicKeyLike([]byte("hunter2-hunter2-hunter2")) || publicKeyLike([]byte(`{"kty":"oct","k":"AA"}`)) {
		t.Error("publicKeyLike of a secret")
	}
}
