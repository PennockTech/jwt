// Package x5c handles X.509 certificates in JOSE: the x5c header (RFC 7515
// §4.1.6), the x5t and x5t#S256 thumbprints (§4.1.7, §4.1.8), and the
// fingerprints people compare certificates by.
//
// A chain in a token is the token's own claim about its key: it says
// nothing until it is verified against trust anchors the user chose.
package x5c

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // x5t is defined as SHA-1 (RFC 7515 §4.1.7)
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Parse decodes an x5c chain: standard base64 (not base64url) DER
// certificates, leaf first.
func Parse(chain []string) ([]*x509.Certificate, error) {
	if len(chain) == 0 {
		return nil, errors.New("x5c is empty")
	}
	out := make([]*x509.Certificate, 0, len(chain))
	for i, s := range chain {
		der, err := base64.StdEncoding.Strict().DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("x5c[%d] is not standard base64 (RFC 7515 §4.1.6): %w", i, err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("x5c[%d]: %w", i, err)
		}
		out = append(out, c)
	}
	return out, nil
}

// X5T is the x5t header value for c: base64url SHA-1 of its DER.
func X5T(c *x509.Certificate) string {
	h := sha1.Sum(c.Raw) //nolint:gosec // defined as SHA-1
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// X5TS256 is the x5t#S256 header value for c: base64url SHA-256 of its DER.
func X5TS256(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// PinSHA256 is the SHA-256 of c's SubjectPublicKeyInfo, standard base64:
// the form of HPKP pins and curl's --pinnedpubkey "sha256//".  It stays
// the same when a certificate is reissued for the same key.
func PinSHA256(c *x509.Certificate) string {
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(h[:])
}

// SHA256Hex is the SHA-256 of c's DER as colon-separated upper-case hex,
// as "openssl x509 -fingerprint -sha256" prints it.
func SHA256Hex(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	var sb strings.Builder
	for i, b := range h {
		if i > 0 {
			sb.WriteByte(':')
		}
		fmt.Fprintf(&sb, "%02X", b)
	}
	return sb.String()
}

// CheckThumbprints compares header x5t and x5t#S256 values, where given,
// with leaf.
func CheckThumbprints(x5t, x5tS256 string, leaf *x509.Certificate) error {
	if x5t != "" && x5t != X5T(leaf) {
		return fmt.Errorf("x5t %q is not the SHA-1 thumbprint of the certificate (%s)", x5t, X5T(leaf))
	}
	if x5tS256 != "" && x5tS256 != X5TS256(leaf) {
		return fmt.Errorf("x5t#S256 %q is not the SHA-256 thumbprint of the certificate (%s)", x5tS256, X5TS256(leaf))
	}
	return nil
}

// LoadRoots reads PEM certificates (a CA bundle) into a pool.  Blocks
// that are not certificates are an error: a key file given as --ca is a
// mistake worth reporting.
func LoadRoots(pool *x509.CertPool, data []byte, source string) (int, error) {
	n := 0
	rest := bytes.TrimSpace(data)
	for len(rest) > 0 {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			if n == 0 {
				return 0, fmt.Errorf("%s: no PEM certificates", source)
			}
			return n, fmt.Errorf("%s: text after certificate %d is not PEM", source, n)
		}
		if b.Type != "CERTIFICATE" {
			return n, fmt.Errorf("%s: a %q PEM block, not a CERTIFICATE", source, b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return n, fmt.Errorf("%s: certificate %d: %w", source, n+1, err)
		}
		pool.AddCert(c)
		n++
		rest = bytes.TrimSpace(rest)
	}
	if n == 0 {
		return 0, fmt.Errorf("%s: no PEM certificates", source)
	}
	return n, nil
}

// Options for Verify.
type Options struct {
	Roots *x509.CertPool
	Now   time.Time
	// Names, if any, must include one the leaf certificate is for: a DNS
	// name (with the usual wildcard rules), an IP address, a URI (such as
	// a SPIFFE ID) or an email address, compared exactly.
	Names []string
}

// Verify checks that chain (leaf first; the rest are intermediates, in
// any order) leads to one of the roots, and that the leaf is for one of
// the names.  It returns the chain that verified, leaf to root.
func Verify(chain []*x509.Certificate, o Options) ([]*x509.Certificate, error) {
	if len(chain) == 0 {
		return nil, errors.New("x5c is empty")
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	chains, err := chain[0].Verify(x509.VerifyOptions{
		Roots:         o.Roots,
		Intermediates: inter,
		CurrentTime:   o.Now,
		// A JWS signing certificate has no settled extended key usage.
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, err
	}
	if len(o.Names) > 0 {
		ok := false
		for _, n := range o.Names {
			if MatchName(chain[0], n) {
				ok = true
				break
			}
		}
		if !ok {
			return nil, fmt.Errorf("the certificate is not for %s (it is for %s)", strings.Join(o.Names, " or "), strings.Join(Names(chain[0]), ", "))
		}
	}
	return chains[0], nil
}

// MatchName reports whether c is for name.
func MatchName(c *x509.Certificate, name string) bool {
	if strings.Contains(name, ":") && net.ParseIP(name) == nil {
		for _, u := range c.URIs {
			if u.String() == name {
				return true
			}
		}
		return false
	}
	if strings.Contains(name, "@") {
		for _, e := range c.EmailAddresses {
			if e == name {
				return true
			}
		}
		return false
	}
	return c.VerifyHostname(name) == nil
}

// Names lists the names c is for, from its subject alternative names.
func Names(c *x509.Certificate) []string {
	var out []string
	out = append(out, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	for _, u := range c.URIs {
		out = append(out, u.String())
	}
	out = append(out, c.EmailAddresses...)
	if len(out) == 0 {
		return []string{"no names"}
	}
	return out
}
