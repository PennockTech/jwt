package alg

import (
	"crypto"
	"crypto/hmac"
	"fmt"
	"io"
)

func init() {
	families[FamHMAC] = family{
		compatible: func(a *Algorithm, key any) error {
			if _, ok := key.(HMACKey); !ok {
				return mismatch(a, key, "an HMAC secret")
			}
			return nil
		},
		verify: func(a *Algorithm, key any, input, sig []byte, _ *Options) error {
			if !hmac.Equal(hmacSum(a.Hash, key.(HMACKey), input), sig) {
				return ErrSignature
			}
			return nil
		},
		sign: func(a *Algorithm, _ io.Reader, key any, input []byte, _ *Options) ([]byte, error) {
			return hmacSum(a.Hash, key.(HMACKey), input), nil
		},
	}
	for _, h := range []struct {
		bits int
		h    crypto.Hash
	}{{256, crypto.SHA256}, {384, crypto.SHA384}, {512, crypto.SHA512}} {
		register(&Algorithm{Name: fmt.Sprintf("HS%d", h.bits), Family: FamHMAC, Hash: h.h, Spec: "RFC 7518 §3.2"})
	}
}

func hmacSum(h crypto.Hash, key, input []byte) []byte {
	m := hmac.New(h.New, key)
	m.Write(input)
	return m.Sum(nil)
}
