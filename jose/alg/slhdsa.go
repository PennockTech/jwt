package alg

import (
	"crypto/rand"
	"io"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// SLH-DSA per draft-ietf-cose-sphincs-plus-11: pure SLH-DSA (FIPS 205), empty
// context (Options.SigningContext overrides, for diagnosis only), AKP keys
// whose "priv" is the full 4n-byte private key (not a seed).
// Only the two parameter sets the draft registers are accepted.

// SLHDSADraft is the document the SLH-DSA names come from.  When it becomes
// an RFC, update this and flip Status to Standard.
const SLHDSADraft = "draft-ietf-cose-sphincs-plus-11"

var slhdsaIDs = map[string]slhdsa.ID{
	"SLH-DSA-SHA2-128s":  slhdsa.SHA2_128s,
	"SLH-DSA-SHAKE-128s": slhdsa.SHAKE_128s,
}

// SLHDSAID returns the circl parameter ID for an SLH-DSA alg name.
func SLHDSAID(name string) (slhdsa.ID, bool) {
	id, ok := slhdsaIDs[name]
	return id, ok
}

func init() {
	families[FamSLHDSA] = family{
		compatible: func(a *Algorithm, key any) error {
			if k, ok := key.(*slhdsa.PublicKey); ok && k.ID == slhdsaIDs[a.Name] {
				return nil
			}
			return mismatch(a, key, "an "+a.Name+" key")
		},
		verify: func(_ *Algorithm, key any, input, sig []byte, o *Options) error {
			if !slhdsa.Verify(key.(*slhdsa.PublicKey), slhdsa.NewMessage(input), sig, []byte(o.SigningContext)) {
				return ErrSignature
			}
			return nil
		},
		sign: func(_ *Algorithm, rnd io.Reader, key any, input []byte, o *Options) ([]byte, error) {
			k := key.(*slhdsa.PrivateKey)
			ctx := []byte(o.SigningContext)
			if o.Deterministic {
				return slhdsa.SignDeterministic(k, slhdsa.NewMessage(input), ctx)
			}
			if rnd == nil {
				rnd = rand.Reader
			}
			return slhdsa.SignRandomized(k, rnd, slhdsa.NewMessage(input), ctx)
		},
	}
	for _, n := range []string{"SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s"} {
		register(&Algorithm{Name: n, Family: FamSLHDSA, Status: Draft, Spec: SLHDSADraft,
			Note: "DRAFT: " + SLHDSADraft + ", not yet an RFC"})
	}
}
