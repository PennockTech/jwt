package alg

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"fmt"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// Tier is a coarse strength class for an (algorithm, key) pair.
type Tier int

const (
	TierBroken          Tier = iota // never acceptable without an override
	TierClassical112                // eg RSA-2048..3071
	TierClassical128                // eg P-256, secp256k1, Ed25519
	TierClassicalStrong             // eg P-384, P-521, Ed448, RSA >= 3072
	TierSymmetric                   // HMAC with an adequately long secret
	TierPostQuantum                 // ML-DSA, SLH-DSA
)

func (t Tier) String() string {
	return [...]string{"broken", "classical-112", "classical-128", "classical-strong", "symmetric", "post-quantum"}[t]
}

// weakTiers is THE policy table: tiers listed as true are refused unless the
// caller passes --allow-weak-crypto.
//
// Planned: move TierClassical128 (Ed25519, P-256, secp256k1) and
// TierClassical112 (RSA-2048) to weak "soon", as the post-quantum migration
// proceeds.  That is a one-line change here.
var weakTiers = map[Tier]bool{
	TierBroken:          true,
	TierClassical112:    false,
	TierClassical128:    false,
	TierClassicalStrong: false,
	TierSymmetric:       false,
	TierPostQuantum:     false,
}

// MinRSABits is the smallest RSA modulus we accept without an override.
const MinRSABits = 2048

// Assessment is the result of rating a key for use with an algorithm.
type Assessment struct {
	Tier   Tier
	Weak   bool
	Reason string // set when Weak, or to explain the tier
}

// Assess rates key for use with a.  a may be nil when only the key is known.
func Assess(a *Algorithm, key any) Assessment {
	t, why := tierOf(a, key)
	return Assessment{Tier: t, Weak: weakTiers[t], Reason: why}
}

// AssessAlg rates an algorithm when no key is available (decode): only
// "none" can be judged.
func AssessAlg(a *Algorithm) (Assessment, bool) {
	if a != nil && a.Family == FamNone {
		return Assessment{Tier: TierBroken, Weak: true, Reason: `alg "none": the token is not signed at all`}, true
	}
	return Assessment{}, false
}

func tierOf(a *Algorithm, key any) (Tier, string) {
	if a != nil && a.Family == FamNone {
		return TierBroken, `alg "none": no signature`
	}
	switch k := PublicOf(key).(type) {
	case HMACKey:
		need := 32
		if a != nil && a.Hash != 0 {
			need = a.Hash.Size()
		}
		if len(k) < need {
			// RFC 7518 §3.2: a key of the same size as the hash output or larger MUST be used.
			return TierBroken, fmt.Sprintf("HMAC secret is %d bytes; RFC 7518 §3.2 requires at least %d", len(k), need)
		}
		return TierSymmetric, ""
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		switch {
		case bits < MinRSABits:
			return TierBroken, fmt.Sprintf("RSA-%d is below the %d-bit minimum", bits, MinRSABits)
		case bits < 3072:
			return TierClassical112, fmt.Sprintf("RSA-%d", bits)
		}
		return TierClassicalStrong, fmt.Sprintf("RSA-%d", bits)
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize < 384 {
			return TierClassical128, k.Curve.Params().Name
		}
		return TierClassicalStrong, k.Curve.Params().Name
	case *secp256k1.PublicKey:
		return TierClassical128, "secp256k1"
	case ed25519.PublicKey:
		return TierClassical128, "Ed25519"
	case ed448.PublicKey:
		return TierClassicalStrong, "Ed448"
	case *mldsa.PublicKey, *slhdsa.PublicKey:
		return TierPostQuantum, ""
	}
	return TierBroken, "unrecognized key type " + Describe(key)
}
