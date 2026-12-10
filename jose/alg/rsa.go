package alg

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
)

func digest(h crypto.Hash, input []byte) []byte {
	d := h.New()
	d.Write(input)
	return d.Sum(nil)
}

func init() {
	compat := func(a *Algorithm, key any) error {
		if _, ok := key.(*rsa.PublicKey); !ok {
			return mismatch(a, key, "an RSA key")
		}
		return nil
	}
	families[FamRSAPKCS1] = family{
		compatible: compat,
		verify: func(a *Algorithm, key any, input, sig []byte, _ *Options) error {
			if rsa.VerifyPKCS1v15(key.(*rsa.PublicKey), a.Hash, digest(a.Hash, input), sig) != nil {
				return ErrSignature
			}
			return nil
		},
		sign: func(a *Algorithm, _ io.Reader, key any, input []byte, _ *Options) ([]byte, error) {
			return rsa.SignPKCS1v15(nil, key.(*rsa.PrivateKey), a.Hash, digest(a.Hash, input))
		},
	}
	// RFC 7518 §3.5: the salt length equals the hash output length.  We must
	// not use PSSSaltLengthAuto on verify, which would accept any salt length.
	families[FamRSAPSS] = family{
		compatible: compat,
		verify: func(a *Algorithm, key any, input, sig []byte, _ *Options) error {
			opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: a.Hash}
			if rsa.VerifyPSS(key.(*rsa.PublicKey), a.Hash, digest(a.Hash, input), sig, opts) != nil {
				return ErrSignature
			}
			return nil
		},
		sign: func(a *Algorithm, r io.Reader, key any, input []byte, _ *Options) ([]byte, error) {
			if r == nil {
				r = rand.Reader
			}
			opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: a.Hash}
			return rsa.SignPSS(r, key.(*rsa.PrivateKey), a.Hash, digest(a.Hash, input), opts)
		},
	}
	for _, h := range []struct {
		bits int
		h    crypto.Hash
	}{{256, crypto.SHA256}, {384, crypto.SHA384}, {512, crypto.SHA512}} {
		register(&Algorithm{Name: fmt.Sprintf("RS%d", h.bits), Family: FamRSAPKCS1, Hash: h.h, Spec: "RFC 7518 §3.3"})
		register(&Algorithm{Name: fmt.Sprintf("PS%d", h.bits), Family: FamRSAPSS, Hash: h.h, Spec: "RFC 7518 §3.5"})
	}
}
