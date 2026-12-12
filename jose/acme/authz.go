package acme

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"

	"go.pennock.tech/jwt/internal/b64"
	"go.pennock.tech/jwt/jose/jwk"
)

// KeyAuthorization is a challenge token joined to the account key's
// RFC 7638 thumbprint (RFC 8555 §8.1); http-01 serves it as it is.
func KeyAuthorization(token string, account *jwk.Key) (string, error) {
	if account.Thumbprint == "" {
		return "", fmt.Errorf("%s has no RFC 7638 thumbprint", account.Label())
	}
	return token + "." + account.Thumbprint, nil
}

// DNS01 is the TXT record value for a key authorization (RFC 8555 §8.4):
// its SHA-256, base64url.
func DNS01(keyAuth string) string {
	h := sha256.Sum256([]byte(keyAuth))
	return b64.EncodeURL(h[:])
}

// OIDACMEIdentifier is the tls-alpn-01 acmeIdentifier certificate
// extension (RFC 8737 §3).
var OIDACMEIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}

// TLSALPN01 is the DER value of the acmeIdentifier extension for a key
// authorization: an OCTET STRING of its SHA-256.
func TLSALPN01(keyAuth string) []byte {
	h := sha256.Sum256([]byte(keyAuth))
	der, _ := asn1.Marshal(h[:])
	return der
}

// Identifier is a certificate's acmeIdentifier extension.
type Identifier struct {
	// Digest is the SHA-256 of the key authorization, if the value is
	// well formed.
	Digest   []byte
	Critical bool
}

// ErrNoIdentifier is returned by FindIdentifier for a certificate without
// the extension.
var ErrNoIdentifier = errors.New("no acmeIdentifier extension")

// FindIdentifier returns c's acmeIdentifier extension.  A value that is
// not an OCTET STRING of 32 bytes is an error, with Identifier still set.
func FindIdentifier(c *x509.Certificate) (*Identifier, error) {
	for _, e := range c.Extensions {
		if !e.Id.Equal(OIDACMEIdentifier) {
			continue
		}
		id := &Identifier{Critical: e.Critical}
		var d []byte
		rest, err := asn1.Unmarshal(e.Value, &d)
		switch {
		case err != nil:
			return id, fmt.Errorf("acmeIdentifier: not an OCTET STRING: %v", err)
		case len(rest) > 0:
			return id, errors.New("acmeIdentifier: trailing data after the OCTET STRING")
		case len(d) != sha256.Size:
			return id, fmt.Errorf("acmeIdentifier: %d bytes, not a SHA-256 digest (32)", len(d))
		}
		id.Digest = d
		return id, nil
	}
	return nil, ErrNoIdentifier
}
