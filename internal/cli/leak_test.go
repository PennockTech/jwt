package cli

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/nats-io/nkeys"

	"go.pennock.tech/jwt/internal/b64"
	"go.pennock.tech/jwt/jose/jwk"
)

// TestNoSecretLeaks plants secrets of every kind in files, environment
// variables and arguments, runs commands over them (succeeding and
// failing), and checks that no 12-character run of any secret appears in
// their output.  A new error path that quotes its input is caught here,
// whichever library wrote the message.
func TestNoSecretLeaks(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	var secrets []string

	acct, _ := nkeys.CreateAccount()
	acctSeed, _ := acct.Seed()
	acctPub, _ := acct.PublicKey()
	pq, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	pqSeed, _ := pq.Seed()
	user, _ := nkeys.CreateUser()
	userSeed, _ := user.Seed()
	userPub, _ := user.PublicKey()
	secrets = append(secrets, string(acctSeed), string(pqSeed), string(userSeed))
	userJWT := natsToken(t, acct, `{"typ":"JWT","alg":"ed25519-nkey"}`,
		`{"iss":"`+acctPub+`","sub":"`+userPub+`","nats":{"type":"user","version":2}}`, false)

	hmac := "leak-test-hmac-secret-0123456789abcdef"
	secrets = append(secrets, hmac, b64.EncodeURL([]byte(hmac)))

	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecJWK, err := jwk.Marshal(ec, "ec", "ES256", "", true)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := ec.Bytes()
	secrets = append(secrets, b64.EncodeURL(d))

	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	secrets = append(secrets, strings.Split(pemText, "\n")[1], b64.EncodeURL(edPriv.Seed()))

	creds := "-----BEGIN NATS USER JWT-----\n" + userJWT + "\n------END NATS USER JWT------\n\n" +
		"-----BEGIN USER NKEY SEED-----\n" + string(userSeed) + "\n------END USER NKEY SEED------\n"

	f := map[string]string{
		"acct.nk":     write("acct.nk", append(acctSeed, '\n')),
		"pq.nk":       write("pq.nk", append(pqSeed, '\n')),
		"user.creds":  write("user.creds", []byte(creds)),
		"secret":      write("secret", []byte(hmac)),
		"oct.jwk":     write("oct.jwk", []byte(`{"kty":"oct","k":"`+b64.EncodeURL([]byte(hmac))+`"}`)),
		"oct.jwks":    write("oct.jwks", []byte(`{"keys":[{"kty":"oct","k":"`+b64.EncodeURL([]byte(hmac))+`"}]}`)),
		"ec.jwk":      write("ec.jwk", ecJWK),
		"ec.jwks":     write("ec.jwks", []byte(`{"keys":[`+string(ecJWK)+`]}`)),
		"ed.pem":      write("ed.pem", []byte(pemText)),
		"broken.pem":  write("broken.pem", []byte(strings.Replace(pemText, "PRIVATE KEY", "EC PRIVATE KEY", 2))),
		"broken.jwk":  write("broken.jwk", append(ecJWK[:len(ecJWK)-1], []byte(`,"x":"`+b64.EncodeURL(d)+`"}`)...)),
		"payload":     write("payload", []byte(`{"sub":"x"}`)),
		"two.nk":      write("two.nk", []byte(string(acctSeed)+"\n"+string(userSeed)+"\n")),
		"header.json": write("header.json", []byte(`{"jwk":`+string(ecJWK)+`}`)),
	}
	hs := runCLI(t, "", false, nil, "sign", "--secret-file", f["secret"], "--alg", "HS256", f["payload"])
	es := runCLI(t, "", false, nil, "sign", "--key", f["ec.jwk"], f["payload"])
	if hs.code != ExitOK || es.code != ExitOK {
		t.Fatalf("signing: %s %s", hs.stderr, es.stderr)
	}
	hsTok, esTok := strings.TrimSpace(hs.stdout), strings.TrimSpace(es.stdout)
	env := map[string]string{"HMAC": hmac, "SEED": string(acctSeed)}

	cases := [][]string{
		// Secrets read from files, used successfully and not.
		{"verify", "--secret-file", f["secret"], hsTok},
		{"verify", "--secret-file", f["secret"], esTok},
		{"verify", "--secret-file", f["secret"], "--secret-encoding", "hex", hsTok},
		{"verify", "--secret-file", f["secret"], "--secret-encoding", "base64", hsTok},
		{"verify", "--secret-env", "HMAC", hsTok},
		{"verify", "--secret-env", "HMAC", "--secret-encoding", "hex", hsTok},
		{"verify", "--key", f["oct.jwk"], hsTok},
		{"verify", "--key", f["ec.jwk"], esTok},
		{"verify", "--key", f["ec.jwk"], hsTok},
		{"verify", "--key", f["ed.pem"], esTok},
		{"verify", "--key", f["broken.pem"], esTok},
		{"verify", "--key", f["broken.jwk"], esTok},
		{"verify", "--key", f["acct.nk"], esTok},
		{"verify", "--jwks", f["oct.jwks"], hsTok},
		{"verify", "--jwks", f["ec.jwks"], esTok},
		{"verify", "--issuer-nkey-seed", f["acct.nk"], userJWT},
		{"verify", "--issuer-nkey-seed", f["pq.nk"], userJWT},
		{"verify", "--issuer-nkey-seed", f["user.creds"], userJWT},
		{"verify", "--issuer-nkey", f["acct.nk"], userJWT},
		{"verify", "--issuer-nkey", f["user.creds"], userJWT},
		{"verify", "--creds", f["user.creds"]},
		{"decode", "--creds", f["user.creds"]},
		{"decode", "@" + f["user.creds"]},
		{"decode", "@" + f["acct.nk"]},
		{"decode", "-f", f["ed.pem"]},
		{"decode", "--env", "SEED"},
		{"verify", "--env", "HMAC"},
		{"hmac", "--secret-file", f["secret"], f["payload"]},
		{"hmac", "--secret-file", f["secret"], "--expect", "sha256=00", f["payload"]},
		{"hmac", "--github", "--secret-file", f["secret"], "--expect", "sha256=" + strings.Repeat("ab", 32), "--diagnose", f["payload"]},
		{"hmac", "--secret-file", f["secret"], "--secret-encoding", "hex", f["payload"]},
		{"hmac", "--secret-file", f["oct.jwk"], f["payload"]},
		{"hmac", "--secret-file", f["ed.pem"], f["payload"]},
		{"hmac", "--secret-file", f["acct.nk"], "--expect", strings.Repeat("cd", 32), "--diagnose", f["payload"]},
		{"cert", "show", f["ed.pem"]},
		{"cert", "show", f["ec.jwk"]},
		{"cert", "show", f["user.creds"]},
		{"cert", "show", f["acct.nk"]},
		{"cert", "show", "--pem", f["ec.jwks"]},
		{"verify", "--ca", f["ed.pem"], esTok},
		{"verify", "--ca", f["ec.jwk"], esTok},
		{"jwk", "thumbprint", f["oct.jwk"]},
		{"jwk", "thumbprint", f["ec.jwk"]},
		{"jwk", "public", f["ec.jwk"]},
		{"jwk", "public", f["ed.pem"]},
		{"jwk", "public", f["oct.jwk"]},
		{"jwk", "public", f["broken.pem"]},
		{"jwk", "public", f["broken.jwk"]},
		{"jwk", "convert", "--format", "pem", f["ec.jwk"]},
		{"jwks", "show", f["oct.jwks"]},
		{"jwks", "show", "--json", f["ec.jwks"]},
		{"jwks", "show", f["ec.jwk"]},
		{"nkey", "public", f["acct.nk"]},
		{"nkey", "public", "--id", f["pq.nk"]},
		{"nkey", "inspect", f["acct.nk"]},
		{"nkey", "inspect", f["pq.nk"]},
		{"nkey", "inspect", f["user.creds"]},
		{"nkey", "export", f["acct.nk"]},
		{"nkey", "import", "--role", "account", f["ec.jwk"]},
		{"nkey", "import", "--role", "account", f["ed.pem"]},
		{"sign", "--key", f["oct.jwk"], f["payload"]},
		{"sign", "--key", f["acct.nk"], f["payload"]},
		{"sign", "--secret-file", f["secret"], f["ec.jwk"]},
		{"sign", "--key", f["ec.jwk"], "--header-file", f["secret"], f["payload"]},
		{"sign", "--key", f["ec.jwk"], f["ec.jwk"]},
		{"base64url", "-d", f["ed.pem"]},
		// Private material signed into a token: refused.
		{"sign", "--key", f["ec.jwk"], "--header-file", f["ec.jwk"], f["payload"]},
		{"sign", "--key", f["ec.jwk"], "--header-file", f["header.json"], f["payload"]},
		{"sign", "--key", f["ec.jwk"], "--any-payload", f["acct.nk"]},
		{"sign", "--key", f["ec.jwk"], "--any-payload", f["user.creds"]},
		{"sign", "--key", f["ec.jwk"], "--any-payload", f["ed.pem"]},
		{"sign", "--key", f["ec.jwk"], f["oct.jwks"]},
		// Public output from files that hold private material.
		{"nkey", "export", "--format", "pem", f["user.creds"]},
		{"nkey", "export", f["two.nk"]},
		{"jwk", "thumbprint", f["oct.jwks"]},
		{"jwk", "convert", "--private", "--format", "pem", f["oct.jwk"]},
	}
	// A raw secret typed where the secret's file or variable name belongs:
	// the likely mistake, so not echoed.  (Typed elsewhere, it looks like
	// any file name, and typed values are echoed: they are on the screen
	// and in the shell history already.)
	cases = append(cases,
		[]string{"verify", "--secret-file", hmac, hsTok},
		[]string{"verify", "--secret-env", hmac, hsTok},
		[]string{"sign", "--secret-file", hmac, f["payload"]},
		[]string{"decode", "--env", hmac},
	)
	// Key material typed where a name or a word belongs: refused, unechoed.
	derB64 := base64.StdEncoding.EncodeToString(der)
	secrets = append(secrets, derB64[20:])
	typed := []string{
		string(acctSeed), string(pqSeed), creds, pemText, string(ecJWK),
		derB64, `[{"kty":"oct","k":"` + b64.EncodeURL([]byte(hmac)) + `"}]`,
		"SEED=" + string(acctSeed), `"` + string(acctSeed) + `",`,
	}
	for _, s := range typed {
		cases = append(cases,
			[]string{"verify", "--key", s, hsTok},
			[]string{"verify", "--secret-file", s, hsTok},
			[]string{"verify", "--secret-env", s, hsTok},
			[]string{"verify", "--jwks", s, hsTok},
			[]string{"verify", "--issuer-nkey", s, userJWT},
			[]string{"verify", "--issuer-nkey-seed", s, userJWT},
			[]string{"decode", s},
			[]string{"decode", "--env", s},
			[]string{"jwk", "public", s},
			[]string{"jwks", "show", s},
			[]string{"jwks", s},
			[]string{"cert", "show", s},
			[]string{"cert", s},
			[]string{"nkey", "inspect", s},
			[]string{"sign", "--key", s, f["payload"]},
			[]string{"sign", "--key", f["ec.jwk"], "--alg", s, f["payload"]},
			[]string{"sign", "--key", f["ec.jwk"], "--exp", s, f["payload"]},
			[]string{"sign", "--key", f["ec.jwk"], "--kid", s, f["payload"]},
			[]string{"verify", "--key=" + s, hsTok},
			[]string{"verify", "--alg", s, hsTok},
			[]string{"verify", "--tz", s, hsTok},
			[]string{"verify", "--issuer", s, hsTok},
			[]string{"verify", "--" + s, hsTok},
			[]string{"keygen", "--alg", s},
			[]string{"keygen", "--alg", "ES256", "--out", s},
			[]string{"nkey", s},
			[]string{"nkey", "gen", s},
			[]string{"nkey", "gen", "user", "--alg", s},
			[]string{"nkey", "import", "--role", s, f["ec.jwk"]},
			[]string{"jwk", s},
			[]string{"help", s},
		)
	}
	// extract prints tokens only: never a cookie, header or body value that
	// is not one, nor key material in the text it scans.
	cookieFile := filepath.Join(t.TempDir(), "curl.txt")
	if err := os.WriteFile(cookieFile, []byte("> Cookie: sid="+hmac+"; tok="+hsTok+"\n> X-Api-Key: "+hmac+"\n"+
		"< Set-Cookie: __Host-sid="+hmac+"; Path=/x\n"+creds+"\n"+pemText+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{cookieFile, f["user.creds"], f["acct.nk"], f["ed.pem"], f["oct.jwks"], f["two.nk"]} {
		cases = append(cases,
			[]string{"extract", file},
			[]string{"extract", "--json", file},
			[]string{"decode", "--extract", "@" + file},
			[]string{"verify", "--extract", "--secret-file", f["secret"], "@" + file},
		)
	}
	// A URL with a password, without its scheme.
	pw := "alice:leak-password-123@example.com"
	secrets = append(secrets, "leak-password-123")
	cases = append(cases,
		[]string{"jwks", "show", pw},
		[]string{"jwks", pw},
		[]string{"verify", "--jwks", pw, hsTok},
		[]string{"verify", "--issuer", pw, hsTok},
		[]string{"verify", "--key", pw, hsTok},
	)
	for _, args := range cases {
		for _, tty := range []bool{false, true} {
			r := runCLI(t, "", tty, env, args...)
			if s := leaked(r.stdout+r.stderr, secrets); s != "" {
				t.Errorf("%s (tty %v): output holds %q\n%s%s", shortArgs(args), tty, s, r.stdout, r.stderr)
			}
		}
	}
}

// leaked returns a 12-character run of a secret found in out, if any,
// either as it is or inside base64 in out: a secret signed into a token
// is base64url of JSON.
func leaked(out string, secrets []string) string {
	texts := []string{out}
	for _, w := range base64RunRE.FindAllString(out, -1) {
		w = strings.NewReplacer("+", "-", "/", "_", "=", "").Replace(w)
		for len(w)%4 == 1 || w != "" {
			if b, err := base64.RawURLEncoding.DecodeString(w); err == nil {
				texts = append(texts, string(b))
				break
			}
			w = w[:len(w)-1]
		}
	}
	for _, s := range secrets {
		for i := 0; i+12 <= len(s); i++ {
			w := s[i : i+12]
			for _, t := range texts {
				if strings.Contains(t, w) {
					return w
				}
			}
		}
	}
	return ""
}

var base64RunRE = regexp.MustCompile(`[A-Za-z0-9_+/-]{16,}={0,2}`)

func shortArgs(args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		if len(a) > 30 {
			a = a[:12] + "…"
		}
		out[i] = a
	}
	return strings.Join(out, " ")
}
