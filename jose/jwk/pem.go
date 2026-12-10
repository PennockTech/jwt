package jwk

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/pki"
	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"go.pennock.tech/jwt/jose/alg"
)

// MarshalPEM renders key as PEM: "PRIVATE KEY" (PKCS #8) when private and
// includePrivate is set, else "PUBLIC KEY" (SubjectPublicKeyInfo).  An
// HMAC secret has no PEM form.
func MarshalPEM(key any, includePrivate bool) ([]byte, error) {
	if _, ok := key.(alg.HMACKey); ok {
		return nil, errors.New("an HMAC secret has no PEM form; use a JWK")
	}
	if includePrivate && alg.IsPrivate(key) {
		der, err := marshalPKCS8(key)
		if err != nil {
			return nil, err
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
	}
	der, err := marshalSPKI(alg.PublicOf(key))
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

func circlForm(key any) any {
	switch k := key.(type) {
	case *slhdsa.PublicKey:
		return *k
	case *slhdsa.PrivateKey:
		return *k
	}
	return key
}

func marshalSPKI(pub any) ([]byte, error) {
	if k, ok := pub.(*secp256k1.PublicKey); ok {
		params, err := asn1.Marshal(oidSecp256k1)
		if err != nil {
			return nil, err
		}
		var s spki
		s.Algo.Algorithm = oidECPublicKey
		s.Algo.Parameters = asn1.RawValue{FullBytes: params}
		raw := k.SerializeUncompressed()
		s.PublicKey = asn1.BitString{Bytes: raw, BitLength: 8 * len(raw)}
		return asn1.Marshal(s)
	}
	if der, err := x509.MarshalPKIXPublicKey(pub); err == nil {
		return der, nil
	}
	if k, ok := circlForm(pub).(sign.PublicKey); ok && hasOID(k.Scheme()) {
		return pki.MarshalPKIXPublicKey(k)
	}
	return nil, fmt.Errorf("cannot write %s as PEM; use a JWK", alg.Describe(pub))
}

func marshalPKCS8(priv any) ([]byte, error) {
	if k, ok := priv.(*secp256k1.PrivateKey); ok {
		pub := k.PubKey().SerializeUncompressed()
		inner, err := asn1.Marshal(sec1{
			Version:    1,
			PrivateKey: k.Serialize(),
			PublicKey:  asn1.BitString{Bytes: pub, BitLength: 8 * len(pub)},
		})
		if err != nil {
			return nil, err
		}
		params, err := asn1.Marshal(oidSecp256k1)
		if err != nil {
			return nil, err
		}
		var p8 struct {
			Version int
			Algo    struct {
				Algorithm  asn1.ObjectIdentifier
				Parameters asn1.RawValue `asn1:"optional"`
			}
			PrivateKey []byte
		}
		p8.Algo.Algorithm = oidECPublicKey
		p8.Algo.Parameters = asn1.RawValue{FullBytes: params}
		p8.PrivateKey = inner
		return asn1.Marshal(p8)
	}
	if der, err := x509.MarshalPKCS8PrivateKey(priv); err == nil {
		return der, nil
	}
	if k, ok := circlForm(priv).(sign.PrivateKey); ok && hasOID(k.Scheme()) {
		return pki.MarshalPKIXPrivateKey(k)
	}
	return nil, fmt.Errorf("cannot write %s as PEM; use a JWK", alg.Describe(priv))
}

// hasOID reports whether circl's pki can encode the scheme.  (circl v1.6.5
// has no OIDs for SLH-DSA, and panics rather than erring.)
func hasOID(s sign.Scheme) bool {
	_, ok := s.(pki.CertificateScheme)
	return ok
}
