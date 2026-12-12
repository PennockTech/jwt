package cli

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestACMEKeyAuth holds jwt acme keyauth and cert show to the values
// golang.org/x/crypto/acme computed (gen/acme).
func TestACMEKeyAuth(t *testing.T) {
	var g struct {
		Authorizations []struct {
			Account    string `json:"account_key"`
			Thumbprint string `json:"thumbprint"`
			Token      string `json:"token"`
			KeyAuth    string `json:"key_authorization"`
			DNS01      string `json:"dns01_txt"`
			TLSALPN01  string `json:"tlsalpn01_acme_identifier_hex"`
		}
	}
	b, err := os.ReadFile(corpus + "acme/generated.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	if len(g.Authorizations) < 2 {
		t.Fatalf("%d authorizations", len(g.Authorizations))
	}
	for _, a := range g.Authorizations {
		t.Run(a.Account, func(t *testing.T) {
			r := runCLI(t, "", false, nil, "acme", "keyauth", "--json", "--token", a.Token, corpus+a.Account)
			if r.code != ExitOK {
				t.Fatalf("exit %d: %s", r.code, r.stderr)
			}
			var got keyAuthView
			if err := json.Unmarshal([]byte(r.stdout), &got); err != nil {
				t.Fatal(err)
			}
			want := keyAuthView{Token: a.Token, Thumbprint: a.Thumbprint, KeyAuthorization: a.KeyAuth, DNS01: a.DNS01, TLSALPN01: a.TLSALPN01}
			if got != want {
				t.Errorf("got  %+v\nwant %+v", got, want)
			}
			// The tls-alpn-01 certificate x/crypto/acme made for it.
			cert := corpus + "acme/tls-alpn-01-" + strings.TrimSuffix(strings.TrimPrefix(a.Account, "acme/keys/"), ".pem") + ".pem"
			r = runCLI(t, "", false, nil, "cert", "show", "--json", cert)
			if r.code != ExitOK || !strings.Contains(r.stdout, `"acmeIdentifier":"`+a.DNS01+`"`) && !strings.Contains(r.stdout, `"acmeIdentifier": "`+a.DNS01+`"`) {
				t.Errorf("cert show (exit %d) lacks acmeIdentifier %s:\n%s%s", r.code, a.DNS01, r.stdout, r.stderr)
			}
			if strings.Contains(r.stderr, "NOT CRITICAL") {
				t.Errorf("x/crypto/acme's extension is critical: %s", r.stderr)
			}
		})
	}
	for _, c := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"no token", []string{corpus + "acme/keys/account-rs256.pem"}, ExitUsage, "--token is required"},
		{"quoted token", []string{"--token", `"abc"`, corpus + "acme/keys/account-rs256.pem"}, ExitUsage, "not base64url"},
		{"short token", []string{"--token", "abc", corpus + "acme/keys/account-rs256.pem"}, ExitOK, "128 bits"},
		{"HMAC key", []string{"--token", "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA", corpus + "acme/keys/eab-hs256.jwk"}, ExitKey, "no account keys"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := runCLI(t, "", false, nil, append([]string{"acme", "keyauth"}, c.args...)...)
			if r.code != c.code || !strings.Contains(r.stderr, c.want) {
				t.Errorf("exit %d, want %d; stderr lacks %q:\n%s", r.code, c.code, c.want, r.stderr)
			}
		})
	}
}
