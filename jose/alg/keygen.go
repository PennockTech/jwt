package alg

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// DefaultRSABits is the RSA modulus size keygen uses unless told otherwise.
const DefaultRSABits = 3072

// Generate makes a new private key (or HMAC secret) for a.  rsaBits is
// used for RSA algorithms; 0 means DefaultRSABits.  Strength policy is the
// caller's: this only refuses sizes no implementation accepts.
func Generate(a *Algorithm, rnd io.Reader, rsaBits int) (any, error) {
	switch a.Family {
	case FamNone:
		return nil, errors.New(`alg "none" has no key`)
	case FamHMAC:
		b := make([]byte, a.Hash.Size())
		if _, err := io.ReadFull(rnd, b); err != nil {
			return nil, err
		}
		return HMACKey(b), nil
	case FamRSAPKCS1, FamRSAPSS:
		if rsaBits == 0 {
			rsaBits = DefaultRSABits
		}
		return rsa.GenerateKey(rnd, rsaBits)
	case FamECDSA:
		switch a.Curve {
		case "P-256":
			return ecdsa.GenerateKey(elliptic.P256(), rnd)
		case "P-384":
			return ecdsa.GenerateKey(elliptic.P384(), rnd)
		case "P-521":
			return ecdsa.GenerateKey(elliptic.P521(), rnd)
		case "secp256k1":
			var seed [32]byte
			for {
				if _, err := io.ReadFull(rnd, seed[:]); err != nil {
					return nil, err
				}
				var s secp256k1.ModNScalar
				if overflow := s.SetByteSlice(seed[:]); !overflow && !s.IsZero() {
					return secp256k1.NewPrivateKey(&s), nil
				}
			}
		}
	case FamEdDSA:
		switch a.Curve {
		case "Ed25519":
			_, k, err := ed25519.GenerateKey(rnd)
			return k, err
		case "Ed448":
			_, k, err := ed448.GenerateKey(rnd)
			return k, err
		}
	case FamMLDSA:
		p, ok := MLDSAParameters(a.Name)
		if !ok {
			break
		}
		// crypto/mldsa draws from its own CSPRNG; rnd is not used.
		return mldsa.GenerateKey(p)
	case FamSLHDSA:
		id, ok := SLHDSAID(a.Name)
		if !ok {
			break
		}
		_, k, err := slhdsa.GenerateKey(rnd, id)
		if err != nil {
			return nil, err
		}
		return &k, nil
	}
	return nil, fmt.Errorf("%w: cannot generate a key for %s", ErrNotSupported, a.Name)
}

// Default returns the algorithm to sign with when the caller names none:
// the fully-specified, non-deprecated choice for the key's type.  RSA
// defaults to RS256, the most widely interoperable; HMAC to HS256.
func Default(key any) (*Algorithm, error) {
	pub := PublicOf(key)
	name := ""
	switch k := pub.(type) {
	case HMACKey:
		name = "HS256"
	case *rsa.PublicKey:
		name = "RS256"
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			name = "ES256"
		case elliptic.P384():
			name = "ES384"
		case elliptic.P521():
			name = "ES512"
		}
	case *secp256k1.PublicKey:
		name = "ES256K"
	case ed25519.PublicKey:
		name = "Ed25519"
	case ed448.PublicKey:
		name = "Ed448"
	default:
		// ML-DSA and SLH-DSA keys fit exactly one algorithm each.
		for _, a := range ForKey(pub) {
			if a.Family == FamMLDSA || a.Family == FamSLHDSA {
				return a, nil
			}
		}
	}
	if name == "" {
		return nil, fmt.Errorf("%w: no default algorithm for %s", ErrNotSupported, Describe(key))
	}
	a, _ := Lookup(name)
	return a, nil
}
