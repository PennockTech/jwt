// Command acme writes ACME (RFC 8555) request vectors made by an
// implementation other than ours, golang.org/x/crypto/acme, talking to a
// fake CA in memory at https://acme.example.  Every request body the
// client POSTs is saved as it was sent, with the values derived from the
// account key (RFC 8555 §8.1 key authorizations).
//
// Usage: go run . CORPUS_DIR
//
// Keys are read from CORPUS_DIR/acme/keys, and made there first if absent.
// RSA (RS256) and HMAC signatures are deterministic, so with the same keys
// the requests signed by them are reproduced byte for byte; ECDSA ones and
// the tls-alpn-01 certificate are not.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

const base = "https://acme.example"

// fakeCA answers just enough of RFC 8555 for the client to send each
// request, and records the bodies in order.
type fakeCA struct {
	nonce    int
	label    string // name for the next POST body
	requests []saved
}

type saved struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	File string `json:"file"`
}

var bodies = map[string][]byte{}

func (f *fakeCA) RoundTrip(r *http.Request) (*http.Response, error) {
	h := http.Header{}
	f.nonce++
	h.Set("Replay-Nonce", b64(fmt.Appendf(nil, "nonce-%04d", f.nonce)))
	h.Set("Content-Type", "application/json")
	status, body := http.StatusOK, "{}"
	u := r.URL.String()
	switch {
	case u == base+"/dir":
		body = `{"newNonce":"` + base + `/new-nonce","newAccount":"` + base + `/new-acct",` +
			`"newOrder":"` + base + `/new-order","revokeCert":"` + base + `/revoke-cert",` +
			`"keyChange":"` + base + `/key-change","meta":{"externalAccountRequired":true}}`
	case u == base+"/new-nonce":
		status, body = http.StatusOK, ""
	case r.Method == http.MethodPost:
		b, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		if f.label == "" {
			return nil, fmt.Errorf("unexpected POST to %s", u)
		}
		file := "acme/requests/" + f.label + ".json"
		bodies[file] = b
		f.requests = append(f.requests, saved{Name: f.label, URL: u, File: file})
		f.label = ""
		switch u {
		case base + "/new-acct":
			status = http.StatusCreated
			h.Set("Location", base+"/acct/"+fmt.Sprint(len(f.requests)))
			body = `{"status":"valid"}`
		case base + "/new-order":
			status = http.StatusCreated
			h.Set("Location", base+"/order/1")
			body = `{"status":"pending","identifiers":[{"type":"dns","value":"www.example.org"}],` +
				`"authorizations":["` + base + `/authz/1"],"finalize":"` + base + `/order/1/finalize"}`
		case base + "/order/1":
			body = `{"status":"pending","identifiers":[{"type":"dns","value":"www.example.org"}],` +
				`"authorizations":["` + base + `/authz/1"],"finalize":"` + base + `/order/1/finalize"}`
		}
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func loadOrMake(dir, name string, mk func() (crypto.Signer, error)) crypto.Signer {
	p := filepath.Join(dir, name+".pem")
	if b, err := os.ReadFile(p); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			log.Fatalf("%s: no PEM", p)
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			log.Fatal(err)
		}
		return k.(crypto.Signer)
	} else if !errors.Is(err, os.ErrNotExist) {
		log.Fatal(err)
	}
	k, err := mk()
	if err != nil {
		log.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		log.Fatal(err)
	}
	write(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	return k
}

func write(p string, b []byte) {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		log.Fatal(err)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: acme CORPUS_DIR")
	}
	out := os.Args[1]
	keys := filepath.Join(out, "acme", "keys")
	rsaKey := loadOrMake(keys, "account-rs256", func() (crypto.Signer, error) { return rsa.GenerateKey(rand.Reader, 2048) })
	ecKey := loadOrMake(keys, "account-es256", func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) })
	newKey := loadOrMake(keys, "rollover-new-rs256", func() (crypto.Signer, error) { return rsa.GenerateKey(rand.Reader, 2048) })
	certKey := loadOrMake(keys, "cert-es256", func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) })
	eabKey := sha256.Sum256([]byte("go.pennock.tech/jwt test corpus: ACME EAB HMAC key"))
	write(filepath.Join(keys, "eab-hs256.jwk"), fmt.Appendf(nil, `{"kty":"oct","kid":"kid-eab-1","alg":"HS256","k":"%s"}`+"\n", b64(eabKey[:])))

	ctx := context.Background()
	ca := &fakeCA{}
	hc := &http.Client{Transport: ca}
	step := func(label string, f func() error) {
		ca.label = label
		if err := f(); err != nil {
			log.Fatalf("%s: %v", label, err)
		}
		if ca.label != "" {
			log.Fatalf("%s: nothing was posted", label)
		}
	}

	// RS256 account: new account with external account binding, an
	// order, POST-as-GET of it, then key rollover to another RS256 key.
	c := &acme.Client{Key: rsaKey, DirectoryURL: base + "/dir", HTTPClient: hc}
	step("new-account-rs256-eab", func() error {
		_, err := c.Register(ctx, &acme.Account{Contact: []string{"mailto:admin@example.org"},
			ExternalAccountBinding: &acme.ExternalAccountBinding{KID: "kid-eab-1", Key: eabKey[:]}}, acme.AcceptTOS)
		return err
	})
	step("new-order-rs256-kid", func() error {
		_, err := c.AuthorizeOrder(ctx, acme.DomainIDs("www.example.org"))
		return err
	})
	step("post-as-get-order-rs256-kid", func() error {
		_, err := c.GetOrder(ctx, base+"/order/1")
		return err
	})
	step("key-change-rs256", func() error { return c.AccountKeyRollover(ctx, newKey) })

	// ES256 account: new account without EAB; revocation signed by the
	// certificate's own key (jwk form).
	c2 := &acme.Client{Key: ecKey, DirectoryURL: base + "/dir", HTTPClient: hc}
	step("new-account-es256", func() error {
		_, err := c2.Register(ctx, &acme.Account{}, acme.AcceptTOS)
		return err
	})
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"www.example.org"},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	certDER := must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, certKey.Public(), certKey))
	step("revoke-cert-es256-certkey-jwk", func() error { return c2.RevokeCert(ctx, certKey, certDER, acme.CRLReasonKeyCompromise) })

	for f, b := range bodies {
		write(filepath.Join(out, f), append(bytes.TrimSpace(b), '\n'))
	}

	// Key authorizations (§8.1) and the values challenges derive from them.
	token := "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA" // RFC 8555 §8.3's example token
	type authz struct {
		Account    string `json:"account_key"`
		Thumbprint string `json:"thumbprint"`
		Token      string `json:"token"`
		KeyAuthz   string `json:"key_authorization"`
		DNS01      string `json:"dns01_txt"`
		TLSALPN01  string `json:"tlsalpn01_acme_identifier_hex"`
	}
	var authzs []authz
	for _, a := range []struct {
		name string
		key  crypto.Signer
	}{{"account-rs256", rsaKey}, {"account-es256", ecKey}} {
		cl := &acme.Client{Key: a.key}
		ka := must(cl.HTTP01ChallengeResponse(token))
		cert := must(cl.TLSALPN01ChallengeCert(token, "www.example.org"))
		leaf := must(x509.ParseCertificate(cert.Certificate[0]))
		var ext []byte
		for _, e := range leaf.Extensions {
			if e.Id.String() == "1.3.6.1.5.5.7.1.31" {
				ext = e.Value
			}
		}
		authzs = append(authzs, authz{
			Account: "acme/keys/" + a.name + ".pem", Thumbprint: must(acme.JWKThumbprint(a.key.Public())),
			Token: token, KeyAuthz: ka, DNS01: must(cl.DNS01ChallengeRecord(token)), TLSALPN01: hex.EncodeToString(ext),
		})
		write(filepath.Join(out, "acme", "tls-alpn-01-"+a.name+".pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	}
	write(filepath.Join(out, "acme", "revoked-cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))

	m := map[string]any{
		"generated_by":   "gen/acme (golang.org/x/crypto/acme against an in-memory CA)",
		"requests":       ca.requests,
		"authorizations": authzs,
	}
	write(filepath.Join(out, "acme", "generated.json"), append(must(json.MarshalIndent(m, "", "  ")), '\n'))
}

func b64(b []byte) string {
	const enc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var sb strings.Builder
	for i := 0; i < len(b); i += 3 {
		var n uint32
		k := min(3, len(b)-i)
		for j := 0; j < 3; j++ {
			n <<= 8
			if j < k {
				n |= uint32(b[i+j])
			}
		}
		for j := 0; j < k+1; j++ {
			sb.WriteByte(enc[(n>>(18-6*j))&63])
		}
	}
	return sb.String()
}
