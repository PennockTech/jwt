package alg

import (
	"crypto/mldsa"
	"io"
)

// ML-DSA per RFC 9964: pure ML-DSA (FIPS 204 Algorithm 2), empty context.

var mldsaParams = map[string]mldsa.Parameters{
	"ML-DSA-44": mldsa.MLDSA44(),
	"ML-DSA-65": mldsa.MLDSA65(),
	"ML-DSA-87": mldsa.MLDSA87(),
}

// MLDSAParameters returns the parameter set for an ML-DSA alg name.
func MLDSAParameters(name string) (mldsa.Parameters, bool) {
	p, ok := mldsaParams[name]
	return p, ok
}

func init() {
	families[FamMLDSA] = family{
		compatible: func(a *Algorithm, key any) error {
			if k, ok := key.(*mldsa.PublicKey); ok && k.Parameters() == mldsaParams[a.paramSet] {
				return nil
			}
			return mismatch(a, key, "an "+a.paramSet+" key")
		},
		verify: func(_ *Algorithm, key any, input, sig []byte, o *Options) error {
			if mldsa.Verify(key.(*mldsa.PublicKey), input, sig, &mldsa.Options{Context: o.MLDSAContext}) != nil {
				return ErrSignature
			}
			return nil
		},
		sign: func(_ *Algorithm, _ io.Reader, key any, input []byte, o *Options) ([]byte, error) {
			k := key.(*mldsa.PrivateKey)
			opts := &mldsa.Options{Context: o.MLDSAContext}
			if o.Deterministic {
				return k.SignDeterministic(input, opts)
			}
			return k.Sign(nil, input, opts)
		},
	}
	for _, n := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		register(&Algorithm{Name: n, Family: FamMLDSA, paramSet: n, Spec: "RFC 9964"})
	}
}
