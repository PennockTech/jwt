package acme_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.pennock.tech/jwt/jose/acme"
	"go.pennock.tech/jwt/jose/jwk"
	"go.pennock.tech/jwt/jose/jws"
)

const corpus = "../../testdata/corpus/"

func keys(t *testing.T, rel string) []*jwk.Key {
	t.Helper()
	b, err := os.ReadFile(corpus + rel)
	if err != nil {
		t.Fatal(err)
	}
	ks, _, err := jwk.ParseKeyData(b, rel)
	if err != nil {
		t.Fatal(err)
	}
	for i, k := range ks {
		ks[i] = k.Public()
	}
	return ks
}

// TestXCryptoRequests holds the rules to what an independent client,
// golang.org/x/crypto/acme, sends (gen/acme): every request passes, each
// verifies with the key it should, and the nested JWSs bind.
func TestXCryptoRequests(t *testing.T) {
	var g struct {
		Requests []struct{ Name, URL, File string }
	}
	b, err := os.ReadFile(corpus + "acme/generated.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	rsAcct := keys(t, "acme/keys/account-rs256.pem")
	esAcct := keys(t, "acme/keys/account-es256.pem")
	certKey := keys(t, "acme/keys/cert-es256.pem")
	eab := keys(t, "acme/keys/eab-hs256.jwk")
	signer := map[string][]*jwk.Key{
		"new-account-rs256-eab":         rsAcct,
		"new-order-rs256-kid":           rsAcct,
		"post-as-get-order-rs256-kid":   rsAcct,
		"key-change-rs256":              rsAcct,
		"new-account-es256":             esAcct,
		"revoke-cert-es256-certkey-jwk": certKey,
	}
	wantNote := map[string]string{
		"new-account-rs256-eab": "external account binding VERIFIED",
		"key-change-rs256":      "key change VERIFIED",
	}
	if len(g.Requests) != len(signer) {
		t.Fatalf("%d requests, %d expected", len(g.Requests), len(signer))
	}
	for _, r := range g.Requests {
		t.Run(r.Name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(corpus, r.File))
			if err != nil {
				t.Fatal(err)
			}
			tok, err := jws.Parse(string(raw))
			if err != nil {
				t.Fatal(err)
			}
			if err := acme.CheckRequest(tok); err != nil {
				t.Fatal(err)
			}
			res, err := jws.Verify(tok, signer[r.Name], jws.Policy{})
			if err != nil {
				t.Fatal(err)
			}
			n, err := acme.CheckNested(tok, res.Key, eab, jws.Policy{})
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(n.Notes, "\n")
			if w := wantNote[r.Name]; w != "" && !strings.Contains(got, w) || w == "" && got != "" {
				t.Errorf("notes %q, want %q", got, w)
			}
			// The compact form of the same request is refused.
			c, err := jws.Parse(tok.Segments[0] + "." + tok.Segments[1] + "." + tok.Segments[2])
			if err != nil {
				t.Fatal(err)
			}
			if err := acme.CheckRequest(c); jws.KindOf(err) != jws.KindParse {
				t.Errorf("compact form: got %v", err)
			}
		})
	}
}
