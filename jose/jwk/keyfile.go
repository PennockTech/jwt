package jwk

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/pki"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"go.pennock.tech/jwt/jose/alg"
)

// ParseKeyData loads every key in data, which may be a JWK, a JWK Set, one
// or more PEM blocks, or a single DER structure.  Problems with individual
// keys of a set are returned as notes rather than errors.
func ParseKeyData(data []byte, source string) (keys []*Key, notes []string, err error) {
	trimmed := bytes.TrimSpace(data)
	defer func() {
		for _, k := range keys {
			if k.Source == "" {
				k.Source = source
			}
		}
	}()
	if bytes.HasPrefix(trimmed, []byte("{")) {
		if bytes.Contains(trimmed, []byte(`"keys"`)) {
			set, err := ParseSet(trimmed)
			if err == nil {
				return set.Keys, set.Skipped, nil
			}
		}
		k, err := Parse(trimmed)
		if err != nil {
			return nil, nil, err
		}
		return []*Key{k}, nil, nil
	}
	if bytes.Contains(trimmed, []byte("-----BEGIN ")) {
		rest := trimmed
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			k, err := parsePEMBlock(block)
			err = opaque(err)
			if err != nil {
				notes = append(notes, fmt.Sprintf("PEM %q block: %v", block.Type, err))
				continue
			}
			if k != nil {
				keys = append(keys, k)
			}
		}
		if len(keys) == 0 {
			return nil, notes, errors.Join(append([]error{errors.New("no usable key in PEM data")}, errs(notes)...)...)
		}
		return keys, notes, nil
	}
	// DER is binary and can end in a byte TrimSpace would strip.
	k, err := parseDER(data)
	if err != nil {
		return nil, nil, fmt.Errorf("unrecognized key format (not JWK, JWKS, PEM, or DER): %w", opaque(err))
	}
	return []*Key{k}, nil, nil
}

func errs(notes []string) []error {
	out := make([]error, len(notes))
	for i, n := range notes {
		out[i] = errors.New(n)
	}
	return out
}

// FromGoKey wraps a Go key, computing its thumbprint (except for an HMAC
// key, which has none).
func FromGoKey(key any) (*Key, error) {
	if h, ok := key.(alg.HMACKey); ok {
		return &Key{Key: h, KTY: "oct"}, nil
	}
	k := &Key{Key: key}
	m, err := members(key)
	if err != nil {
		return nil, err
	}
	k.KTY = m["kty"]
	k.Alg = m["alg"] // only AKP sets this
	k.Thumbprint = thumbprint(m)
	return k, nil
}

func parsePEMBlock(b *pem.Block) (*Key, error) {
	if len(b.Headers) != 0 {
		return nil, errors.New("encrypted PEM is not supported")
	}
	switch b.Type {
	case "PUBLIC KEY":
		return wrap(parsePKIXPublic(b.Bytes))
	case "PRIVATE KEY":
		return wrap(parsePKCS8(b.Bytes))
	case "RSA PRIVATE KEY":
		return wrap(x509.ParsePKCS1PrivateKey(b.Bytes))
	case "RSA PUBLIC KEY":
		return wrap(x509.ParsePKCS1PublicKey(b.Bytes))
	case "EC PRIVATE KEY":
		return wrap(parseSEC1(b.Bytes))
	case "CERTIFICATE":
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, err
		}
		return wrap(c.PublicKey, nil)
	case "EC PARAMETERS":
		return nil, nil // emitted by "openssl ecparam -genkey"; skip silently
	case "ENCRYPTED PRIVATE KEY":
		return nil, errors.New("encrypted private keys are not supported; decrypt with openssl first")
	}
	return nil, fmt.Errorf("unsupported PEM block type %q", b.Type)
}

func parseDER(der []byte) (*Key, error) {
	var errsSeen []error
	for _, f := range []func([]byte) (any, error){parsePKIXPublic, parsePKCS8, parseSEC1,
		func(b []byte) (any, error) { return x509.ParsePKCS1PrivateKey(b) },
		func(b []byte) (any, error) { return x509.ParsePKCS1PublicKey(b) },
		func(b []byte) (any, error) {
			c, err := x509.ParseCertificate(b)
			if err != nil {
				return nil, err
			}
			return c.PublicKey, nil
		}} {
		k, err := f(der)
		if err == nil {
			return wrap(k, nil)
		}
		errsSeen = append(errsSeen, err)
	}
	return nil, errsSeen[0]
}

func wrap(key any, err error) (*Key, error) {
	if err != nil {
		return nil, err
	}
	// circl's pki returns value types for some schemes; normalize.
	switch k := key.(type) {
	case slhdsa.PublicKey:
		key = &k
	case slhdsa.PrivateKey:
		key = &k
	}
	return FromGoKey(key)
}

var (
	oidECPublicKey = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidSecp256k1   = asn1.ObjectIdentifier{1, 3, 132, 0, 10}
)

type spki struct {
	Algo struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue `asn1:"optional"`
	}
	PublicKey asn1.BitString
}

func parsePKIXPublic(der []byte) (any, error) {
	k, err := x509.ParsePKIXPublicKey(der)
	if err == nil {
		return k, nil
	}
	// secp256k1: x509 refuses the curve.
	var s spki
	if rest, e2 := asn1.Unmarshal(der, &s); e2 == nil && len(rest) == 0 && s.Algo.Algorithm.Equal(oidECPublicKey) {
		var curve asn1.ObjectIdentifier
		if _, e3 := asn1.Unmarshal(s.Algo.Parameters.FullBytes, &curve); e3 == nil && curve.Equal(oidSecp256k1) {
			return secp256k1.ParsePubKey(s.PublicKey.RightAlign())
		}
	}
	// Ed448, SLH-DSA: circl knows the OIDs.
	if k, e2 := pki.UnmarshalPKIXPublicKey(der); e2 == nil {
		return k, nil
	}
	return nil, err
}

func parsePKCS8(der []byte) (any, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err == nil {
		return k, nil
	}
	var p8 struct {
		Version int
		Algo    struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		PrivateKey []byte
	}
	if _, e2 := asn1.Unmarshal(der, &p8); e2 == nil && p8.Algo.Algorithm.Equal(oidECPublicKey) {
		var curve asn1.ObjectIdentifier
		if _, e3 := asn1.Unmarshal(p8.Algo.Parameters.FullBytes, &curve); e3 == nil && curve.Equal(oidSecp256k1) {
			return parseSEC1secp256k1(p8.PrivateKey)
		}
	}
	if k, e2 := pki.UnmarshalPKIXPrivateKey(der); e2 == nil {
		return k, nil
	}
	return nil, err
}

type sec1 struct {
	Version    int
	PrivateKey []byte
	Curve      asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
	PublicKey  asn1.BitString        `asn1:"optional,explicit,tag:1"`
}

func parseSEC1(der []byte) (any, error) {
	k, err := x509.ParseECPrivateKey(der)
	if err == nil {
		return k, nil
	}
	if k2, e2 := parseSEC1secp256k1(der); e2 == nil {
		return k2, nil
	}
	return nil, err
}

func parseSEC1secp256k1(der []byte) (any, error) {
	var s sec1
	if _, err := asn1.Unmarshal(der, &s); err != nil {
		return nil, err
	}
	if len(s.Curve) != 0 && !s.Curve.Equal(oidSecp256k1) {
		return nil, errors.New("not a secp256k1 key")
	}
	if len(s.PrivateKey) != 32 {
		return nil, errors.New("secp256k1 private key must be 32 bytes")
	}
	priv := secp256k1.PrivKeyFromBytes(s.PrivateKey)
	if pub := s.PublicKey.RightAlign(); len(pub) != 0 {
		p, err := secp256k1.ParsePubKey(pub)
		if err != nil || !p.IsEqual(priv.PubKey()) {
			return nil, errors.New("secp256k1 private key does not match embedded public key")
		}
	}
	return priv, nil
}
