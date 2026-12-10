package alg

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"fmt"
	"strings"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// Tier is a coarse class for an (algorithm, key) pair, used for policy.
//
// No tier claims a bit-security equivalent.  Such figures for asymmetric
// algorithms rest on the best known attacks, and those keep improving:
// elliptic-curve estimates once taken as n/2 bits are now doubted.  What is
// shown instead is what does not date: whether a quantum computer breaks
// the scheme, the algorithm and its parameters, and, for post-quantum
// schemes, the category that the standard itself assigns.
type Tier int

const (
	TierBroken           Tier = iota // never acceptable without an override
	TierClassicalSmaller             // RSA-2048..3071; 256-bit curves (P-256, secp256k1, Ed25519)
	TierClassicalLarger              // RSA >= 3072; P-384, P-521, Ed448
	TierSymmetric                    // HMAC with an adequately long secret
	TierPostQuantum                  // ML-DSA, SLH-DSA
)

// String names the tier by what is known for certain about it.
func (t Tier) String() string {
	return [...]string{"broken", "quantum-vulnerable", "quantum-vulnerable", "symmetric", "post-quantum"}[t]
}

// weakTiers is THE policy table: tiers listed as true are refused unless the
// caller passes --allow-weak-crypto.
//
// Planned: move TierClassicalSmaller (RSA-2048, Ed25519, P-256, secp256k1)
// to weak as the post-quantum migration proceeds, sooner if the attacks on
// elliptic curves keep improving.  That is a one-line change here.
var weakTiers = map[Tier]bool{
	TierBroken:           true,
	TierClassicalSmaller: false,
	TierClassicalLarger:  false,
	TierSymmetric:        false,
	TierPostQuantum:      false,
}

// MinRSABits is the smallest RSA modulus we accept without an override.
const MinRSABits = 2048

// Assessment is the result of rating a key for use with an algorithm.
type Assessment struct {
	Tier   Tier
	Weak   bool
	Reason string // why it is weak, or else the algorithm and parameters
}

// Summary is the tier and its detail, for display: for example
// "quantum-vulnerable: Ed25519 elliptic curve" or "post-quantum: ML-DSA-65,
// NIST category 3 (FIPS 204)".
func (a Assessment) Summary() string {
	if a.Reason == "" {
		return a.Tier.String()
	}
	return a.Tier.String() + ": " + a.Reason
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
		return TierSymmetric, fmt.Sprintf("HMAC, %d-byte secret", len(k))
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		switch {
		case bits < MinRSABits:
			return TierBroken, fmt.Sprintf("RSA-%d is below the %d-bit minimum", bits, MinRSABits)
		case bits < 3072:
			return TierClassicalSmaller, fmt.Sprintf("RSA-%d", bits)
		}
		return TierClassicalLarger, fmt.Sprintf("RSA-%d", bits)
	case *ecdsa.PublicKey:
		name := k.Curve.Params().Name + " elliptic curve"
		if k.Curve.Params().BitSize < 384 {
			return TierClassicalSmaller, name
		}
		return TierClassicalLarger, name
	case *secp256k1.PublicKey:
		return TierClassicalSmaller, "secp256k1 elliptic curve"
	case ed25519.PublicKey:
		return TierClassicalSmaller, "Ed25519 elliptic curve"
	case ed448.PublicKey:
		return TierClassicalLarger, "Ed448 elliptic curve"
	case *mldsa.PublicKey:
		p := k.Parameters().String()
		return TierPostQuantum, fmt.Sprintf("%s, NIST category %d (FIPS 204)", p, map[string]int{"ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5}[p])
	case *slhdsa.PublicKey:
		id := k.ID
		p := id.String()
		cat := 1
		switch {
		case strings.Contains(p, "192"):
			cat = 3
		case strings.Contains(p, "256"):
			cat = 5
		}
		return TierPostQuantum, fmt.Sprintf("%s, NIST category %d (FIPS 205)", p, cat)
	}
	return TierBroken, "unrecognized key type " + Describe(key)
}
