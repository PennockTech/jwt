package alg

import (
	"crypto/ed25519"
	"io"

	"github.com/cloudflare/circl/sign/ed448"
)

// EdDSA per RFC 8037 (polymorphic "EdDSA", curve from the key) and RFC 9864
// (fully-specified "Ed25519" / "Ed448"; RFC 9864 deprecates "EdDSA").
// NATS uses "ed25519-nkey" (and legacy "ed25519") for plain Ed25519.
// None of these uses a context or pre-hashing.  Options.SigningContext,
// which no JOSE specification allows, selects Ed25519ctx or Ed448 with that
// context; there is never pre-hashing.

func init() {
	families[FamEdDSA] = family{
		compatible: func(a *Algorithm, key any) error {
			switch key.(type) {
			case ed25519.PublicKey:
				if a.Curve == "" || a.Curve == "Ed25519" {
					return nil
				}
			case ed448.PublicKey:
				if a.Curve == "" || a.Curve == "Ed448" {
					return nil
				}
			}
			want := a.Curve
			if want == "" {
				want = "Ed25519 or Ed448"
			}
			return mismatch(a, key, "an "+want+" key")
		},
		verify: func(_ *Algorithm, key any, input, sig []byte, o *Options) error {
			ok := false
			switch k := key.(type) {
			case ed25519.PublicKey:
				ok = len(sig) == ed25519.SignatureSize &&
					ed25519.VerifyWithOptions(k, input, sig, &ed25519.Options{Context: o.SigningContext}) == nil
			case ed448.PublicKey:
				ok = len(sig) == ed448.SignatureSize && ed448.Verify(k, input, sig, o.SigningContext)
			}
			if !ok {
				return ErrSignature
			}
			return nil
		},
		sign: func(_ *Algorithm, _ io.Reader, key any, input []byte, o *Options) ([]byte, error) {
			switch k := key.(type) {
			case ed25519.PrivateKey:
				return k.Sign(nil, input, &ed25519.Options{Context: o.SigningContext})
			case ed448.PrivateKey:
				return ed448.Sign(k, input, o.SigningContext), nil
			}
			return nil, ErrKeyMismatch
		},
	}
	register(&Algorithm{Name: "Ed25519", Family: FamEdDSA, Curve: "Ed25519", Spec: "RFC 9864 §2.2"})
	register(&Algorithm{Name: "Ed448", Family: FamEdDSA, Curve: "Ed448", Spec: "RFC 9864 §2.2"})
	register(&Algorithm{Name: "EdDSA", Family: FamEdDSA, Status: Deprecated, Spec: "RFC 8037 §3.1",
		Note: "deprecated by RFC 9864; prefer Ed25519 or Ed448"})
	register(&Algorithm{Name: "ed25519-nkey", Family: FamEdDSA, Curve: "Ed25519", Status: Private,
		Spec: "NATS JWT v2", Note: "NATS Ed25519 nkey signature", caseInsensitive: true})
	register(&Algorithm{Name: "ed25519", Family: FamEdDSA, Curve: "Ed25519", Status: Private,
		Spec: "NATS JWT v1", Note: "legacy NATS name for Ed25519, used by v1 JWTs", caseInsensitive: true, NoSign: true})
}
