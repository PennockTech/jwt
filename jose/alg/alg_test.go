package alg_test

import (
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"go.pennock.tech/jwt/jose/alg"
)

// TestSigningContext checks that every family with a signing context binds
// the signature to it, and that the others refuse one.
func TestSigningContext(t *testing.T) {
	input := []byte("header.payload")
	ctx := &alg.Options{SigningContext: "NATS jwt v2", Deterministic: true}
	empty := &alg.Options{Deterministic: true}
	other := &alg.Options{SigningContext: "something else", Deterministic: true}

	for _, name := range []string{"ML-DSA-44", "SLH-DSA-SHA2-128s", "Ed25519", "Ed448", "ed25519-nkey"} {
		t.Run(name, func(t *testing.T) {
			a, ok := alg.Lookup(name)
			if !ok {
				t.Fatal("not registered")
			}
			priv, err := alg.Generate(a, rand.Reader, 0)
			if err != nil {
				t.Fatal(err)
			}
			pub := alg.PublicOf(priv)
			sig, err := a.Sign(nil, priv, input, ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.Verify(pub, input, sig, ctx); err != nil {
				t.Errorf("same context: %v", err)
			}
			if err := a.Verify(pub, input, sig, empty); !errors.Is(err, alg.ErrSignature) {
				t.Errorf("empty context: got %v, want ErrSignature", err)
			}
			if err := a.Verify(pub, input, sig, other); !errors.Is(err, alg.ErrSignature) {
				t.Errorf("other context: got %v, want ErrSignature", err)
			}
			// And the reverse: a plain signature fails under a context.
			plain, err := a.Sign(nil, priv, input, empty)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.Verify(pub, input, plain, ctx); !errors.Is(err, alg.ErrSignature) {
				t.Errorf("plain signature under a context: got %v, want ErrSignature", err)
			}
			long := &alg.Options{SigningContext: strings.Repeat("x", 256)}
			if _, err := a.Sign(nil, priv, input, long); !errors.Is(err, alg.ErrNotSupported) {
				t.Errorf("256-byte context: got %v, want ErrNotSupported", err)
			}
			if err := a.Verify(pub, input, sig, long); !errors.Is(err, alg.ErrNotSupported) {
				t.Errorf("256-byte context: got %v, want ErrNotSupported", err)
			}
		})
	}

	for _, name := range []string{"HS256", "RS256", "PS256", "ES256", "ES256K"} {
		t.Run(name, func(t *testing.T) {
			a, ok := alg.Lookup(name)
			if !ok {
				t.Fatal("not registered")
			}
			priv, err := alg.Generate(a, rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := a.Sign(nil, priv, input, ctx); !errors.Is(err, alg.ErrNotSupported) {
				t.Errorf("sign: got %v, want ErrNotSupported", err)
			}
			sig, err := a.Sign(nil, priv, input, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.Verify(alg.PublicOf(priv), input, sig, ctx); !errors.Is(err, alg.ErrNotSupported) {
				t.Errorf("verify: got %v, want ErrNotSupported", err)
			}
		})
	}
}
