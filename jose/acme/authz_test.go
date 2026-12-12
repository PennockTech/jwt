package acme_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"go.pennock.tech/jwt/jose/acme"
)

// TestFindIdentifier checks that a malformed acmeIdentifier is reported,
// not shown as if good.
func TestFindIdentifier(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mkCert := func(value []byte, critical bool) *x509.Certificate {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"},
			NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<31, 0), DNSNames: []string{"example.com"},
		}
		if value != nil {
			tmpl.ExtraExtensions = []pkix.Extension{{Id: acme.OIDACMEIdentifier, Critical: critical, Value: value}}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	good := acme.TLSALPN01("token.thumbprint")
	short, _ := asn1.Marshal([]byte("short"))
	for _, tc := range []struct {
		name     string
		value    []byte
		critical bool
		err      string
	}{
		{"good", good, true, ""},
		{"not critical", good, false, ""},
		{"short digest", short, true, "5 bytes"},
		{"not an octet string", []byte{0x02, 0x01, 0x05}, true, "OCTET STRING"},
		{"trailing data", append(append([]byte(nil), good...), 0), true, "trailing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, err := acme.FindIdentifier(mkCert(tc.value, tc.critical))
			if id == nil {
				t.Fatalf("not found: %v", err)
			}
			if id.Critical != tc.critical {
				t.Errorf("critical %v", id.Critical)
			}
			if tc.err == "" {
				if err != nil || len(id.Digest) != 32 {
					t.Errorf("got %v, %d-byte digest", err, len(id.Digest))
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.err) || id.Digest != nil {
				t.Errorf("got %v, want %q and no digest", err, tc.err)
			}
		})
	}
	if _, err := acme.FindIdentifier(mkCert(nil, false)); !errors.Is(err, acme.ErrNoIdentifier) {
		t.Errorf("no extension: got %v", err)
	}
}
