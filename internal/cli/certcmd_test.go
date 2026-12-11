package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"
)

// testPKI is a root, an intermediate and a leaf, with the leaf's key.
type testPKI struct {
	root, inter, leaf *x509.Certificate
	leafKeyPEM        []byte
}

func newTestPKI(t *testing.T, leafNotAfter time.Time) *testPKI {
	t.Helper()
	mk := func(tmpl, parent *x509.Certificate, pub any, signer any) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	nb := fixedNow.Add(-24 * time.Hour)
	rk, ik, lk := key(), key(), key()
	rootT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"},
		NotBefore: nb, NotAfter: fixedNow.Add(10 * 365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	root := mk(rootT, rootT, &rk.PublicKey, rk)
	interT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Test Intermediate"},
		NotBefore: nb, NotAfter: fixedNow.Add(5 * 365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	inter := mk(interT, root, &ik.PublicKey, rk)
	spiffe, _ := url.Parse("spiffe://example.org/ns/prod/sa/api")
	leafT := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "signer"},
		NotBefore: nb, NotAfter: leafNotAfter, DNSNames: []string{"signer.example.org"}, URIs: []*url.URL{spiffe},
		KeyUsage: x509.KeyUsageDigitalSignature}
	leaf := mk(leafT, inter, &lk.PublicKey, ik)
	der, err := x509.MarshalPKCS8PrivateKey(lk)
	if err != nil {
		t.Fatal(err)
	}
	return &testPKI{root, inter, leaf, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})}
}

func pemOf(cs ...*x509.Certificate) []byte {
	var out []byte
	for _, c := range cs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

// x5cToken signs a token whose header carries chain as x5c, plus extra
// header members.
func (p *testPKI) x5cToken(t *testing.T, chain []*x509.Certificate, extra map[string]any) string {
	t.Helper()
	var x5c []string
	for _, c := range chain {
		x5c = append(x5c, base64.StdEncoding.EncodeToString(c.Raw))
	}
	h := map[string]any{"x5c": x5c}
	for k, v := range extra {
		h[k] = v
	}
	hj, _ := json.Marshal(h)
	files := map[string][]byte{"leaf.pem": p.leafKeyPEM, "h.json": hj}
	r := runMem(t, files, `{"sub":"x","exp":1800000000}`, "sign", "--no-kid", "-k", "leaf.pem", "--header-file", "h.json", "-")
	if r.code != ExitOK {
		t.Fatalf("sign: %d %s", r.code, r.stderr)
	}
	return strings.TrimSpace(r.stdout)
}

func TestVerifyCA(t *testing.T) {
	p := newTestPKI(t, fixedNow.Add(30*24*time.Hour))
	other := newTestPKI(t, fixedNow.Add(30*24*time.Hour))
	tok := p.x5cToken(t, []*x509.Certificate{p.leaf, p.inter}, nil)
	files := map[string][]byte{"root.pem": pemOf(p.root), "other.pem": pemOf(other.root)}

	cases := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"chain to root", []string{"--ca", "root.pem"}, ExitOK, "x5c chain VERIFIED to CN=Test Root (--ca); no --ca-name"},
		{"dns name", []string{"--ca", "root.pem", "--ca-name", "signer.example.org"}, ExitOK, "leaf for signer.example.org, spiffe://"},
		{"spiffe id", []string{"--ca", "root.pem", "--ca-name", "spiffe://example.org/ns/prod/sa/api"}, ExitOK, "signature VERIFIED"},
		{"wrong name", []string{"--ca", "root.pem", "--ca-name", "evil.example.org"}, ExitKey, "is not for evil.example.org"},
		{"other root", []string{"--ca", "other.pem"}, ExitKey, "x5c chain: x509: certificate signed by unknown authority"},
		{"too late", []string{"--ca", "root.pem", "--at", "+60d"}, ExitKey, "expired"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			args := append(append([]string{"verify", "--json"}, c.args...), tok)
			r := runMem(t, files, "", args...)
			if r.code != c.code || !strings.Contains(r.stderr, c.want) {
				t.Errorf("exit %d (want %d); stderr:\n%s", r.code, c.code, r.stderr)
			}
		})
	}

	t.Run("x5t mismatch", func(t *testing.T) {
		bad := p.x5cToken(t, []*x509.Certificate{p.leaf, p.inter}, map[string]any{"x5t#S256": "AAAA"})
		r := runMem(t, files, "", "verify", "--json", "--ca", "root.pem", bad)
		if r.code != ExitKey || !strings.Contains(r.stderr, "x5t#S256 \"AAAA\" is not the SHA-256 thumbprint") {
			t.Errorf("exit %d; stderr:\n%s", r.code, r.stderr)
		}
		r = runMem(t, files, "", "decode", "--json", bad)
		if !strings.Contains(r.stderr, "NOT THE THUMBPRINT OF x5c[0]") {
			t.Errorf("decode: %s", r.stderr)
		}
	})
	t.Run("no x5c", func(t *testing.T) {
		plain := mkTok(`{"alg":"ES256"}`, `{}`, "s")
		r := runMem(t, files, "", "verify", "--json", "--ca", "root.pem", plain)
		if r.code != ExitKey || !strings.Contains(r.stderr, "the token has no x5c") {
			t.Errorf("exit %d; stderr:\n%s", r.code, r.stderr)
		}
	})
	t.Run("ca-name needs ca", func(t *testing.T) {
		if r := runMem(t, files, "", "verify", "--ca-name", "x", tok); r.code != ExitUsage {
			t.Errorf("exit %d", r.code)
		}
	})
	t.Run("decode annotates", func(t *testing.T) {
		r := runMem(t, files, "", "decode", "--jsonc", tok)
		for _, w := range []string{"trusted only by verify --ca", "leaf: CN=signer", "for signer.example.org", "[1]: CN=Test Intermediate"} {
			if !strings.Contains(r.stdout, w) {
				t.Errorf("missing %q in:\n%s", w, r.stdout)
			}
		}
	})
}

func TestCertShow(t *testing.T) {
	p := newTestPKI(t, fixedNow.Add(-time.Hour))
	bundle := append(pemOf(p.leaf, p.inter), []byte("-----BEGIN PRIVATE KEY-----\nc2VjcmV0\n-----END PRIVATE KEY-----\n")...)
	files := map[string][]byte{"bundle.pem": bundle, "leaf.der": p.leaf.Raw}

	r := runMem(t, files, "", "cert", "show", "--jsonc", "bundle.pem")
	if r.code != ExitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	for _, w := range []string{
		`"subject": "CN=signer"`,
		"signed by the next certificate",
		"EXPIRED",
		`"x5t#S256": "` + base64.RawURLEncoding.EncodeToString(sha256Of(p.leaf.Raw)) + `"`,
		"pin-sha256",
		"jwkThumbprint",
		`"digitalSignature"`,
	} {
		if !strings.Contains(r.stdout, w) {
			t.Errorf("missing %q in:\n%s", w, r.stdout)
		}
	}
	if strings.Contains(r.stdout+r.stderr, "c2VjcmV0") || !strings.Contains(r.stderr, `skipped a "PRIVATE KEY" PEM block`) {
		t.Errorf("private block: stderr %s", r.stderr)
	}

	r = runMem(t, files, "", "cert", "show", "--json", "leaf.der")
	var v map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &v); err != nil || v["subject"] != "CN=signer" {
		t.Errorf("DER: %v %s", err, r.stdout)
	}

	tok := p.x5cToken(t, []*x509.Certificate{p.leaf, p.inter}, nil)
	r = runMem(t, files, tok, "cert", "show", "--pem", "-")
	if r.code != ExitOK || r.stdout != string(pemOf(p.leaf, p.inter)) {
		t.Errorf("--pem from token: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}

	set, _ := json.Marshal(map[string]any{"keys": []any{map[string]any{"kty": "EC", "kid": "k1", "x5c": []string{base64.StdEncoding.EncodeToString(p.leaf.Raw)}}}})
	r = runMem(t, files, string(set), "cert", "show", "--jsonc", "-")
	if r.code != ExitOK || !strings.Contains(r.stdout, `keys[0].x5c (kid "k1")`) {
		t.Errorf("JWKS: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}

	if r := runMem(t, files, "hello", "cert", "show", "-"); r.code != ExitParse {
		t.Errorf("junk: exit %d", r.code)
	}
}

func sha256Of(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}
