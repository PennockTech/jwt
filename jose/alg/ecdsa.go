package alg

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"io"
	"math/big"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	secpecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// JWS ECDSA signatures are the fixed-width concatenation R||S (RFC 7518
// §3.4), not ASN.1 DER.  The length is checked exactly.

func init() {
	families[FamECDSA] = family{
		compatible: func(a *Algorithm, key any) error {
			switch k := key.(type) {
			case *ecdsa.PublicKey:
				if a.Curve != "secp256k1" && k.Curve.Params().Name == a.Curve {
					return nil
				}
			case *secp256k1.PublicKey:
				if a.Curve == "secp256k1" {
					return nil
				}
			}
			return mismatch(a, key, "an EC "+a.Curve+" key")
		},
		verify: func(a *Algorithm, key any, input, sig []byte, _ *Options) error {
			if len(sig) != 2*a.coordSize {
				return ErrSignature
			}
			d := digest(a.Hash, input)
			if k, ok := key.(*secp256k1.PublicKey); ok {
				var r, s secp256k1.ModNScalar
				if r.SetByteSlice(sig[:a.coordSize]) || s.SetByteSlice(sig[a.coordSize:]) || r.IsZero() || s.IsZero() {
					return ErrSignature // overflow or zero
				}
				if !secpecdsa.NewSignature(&r, &s).Verify(d, k) {
					return ErrSignature
				}
				return nil
			}
			r := new(big.Int).SetBytes(sig[:a.coordSize])
			s := new(big.Int).SetBytes(sig[a.coordSize:])
			if !ecdsa.Verify(key.(*ecdsa.PublicKey), d, r, s) {
				return ErrSignature
			}
			return nil
		},
		sign: func(a *Algorithm, rnd io.Reader, key any, input []byte, _ *Options) ([]byte, error) {
			d := digest(a.Hash, input)
			out := make([]byte, 2*a.coordSize)
			if k, ok := key.(*secp256k1.PrivateKey); ok {
				sig := secpecdsa.Sign(k, d) // RFC 6979 deterministic
				r, s := sig.R(), sig.S()
				r.PutBytesUnchecked(out[:a.coordSize])
				s.PutBytesUnchecked(out[a.coordSize:])
				return out, nil
			}
			if rnd == nil {
				rnd = rand.Reader
			}
			r, s, err := ecdsa.Sign(rnd, key.(*ecdsa.PrivateKey), d)
			if err != nil {
				return nil, err
			}
			r.FillBytes(out[:a.coordSize])
			s.FillBytes(out[a.coordSize:])
			return out, nil
		},
	}
	register(&Algorithm{Name: "ES256", Family: FamECDSA, Hash: crypto.SHA256, Curve: "P-256", coordSize: 32, Spec: "RFC 7518 §3.4"})
	register(&Algorithm{Name: "ES384", Family: FamECDSA, Hash: crypto.SHA384, Curve: "P-384", coordSize: 48, Spec: "RFC 7518 §3.4"})
	register(&Algorithm{Name: "ES512", Family: FamECDSA, Hash: crypto.SHA512, Curve: "P-521", coordSize: 66, Spec: "RFC 7518 §3.4"})
	register(&Algorithm{Name: "ES256K", Family: FamECDSA, Hash: crypto.SHA256, Curve: "secp256k1", coordSize: 32, Spec: "RFC 8812 §3.2"})
}
