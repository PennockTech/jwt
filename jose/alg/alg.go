// Package alg is the registry of JWS signature algorithms: what each name
// means, which keys it may be used with, and how to sign and verify.
//
// The set of acceptable algorithms for a verification is always derived from
// the key (see KeyCompatible / ForKey), never from the token header alone.
package alg

import (
	"crypto"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// Family groups algorithms that share an implementation.
type Family int

const (
	FamNone Family = iota
	FamHMAC
	FamRSAPKCS1
	FamRSAPSS
	FamECDSA
	FamEdDSA
	FamMLDSA
	FamSLHDSA
)

func (f Family) String() string {
	return [...]string{"none", "HMAC", "RSASSA-PKCS1-v1_5", "RSASSA-PSS", "ECDSA", "EdDSA", "ML-DSA", "SLH-DSA"}[f]
}

// Status is the registration status of an algorithm name.
type Status int

const (
	Standard   Status = iota // registered in the IANA JOSE registry, current
	Deprecated               // registered, but marked Deprecated
	Draft                    // specified only in an Internet-Draft
	Private                  // a non-IANA name used by a specific ecosystem (eg NATS)
)

func (s Status) String() string {
	return [...]string{"standard", "deprecated", "draft", "private"}[s]
}

// Algorithm describes one JWS "alg" value.
type Algorithm struct {
	Name   string
	Family Family
	Hash   crypto.Hash // for HMAC, RSA, ECDSA
	// Curve is the ECDSA curve name, or for EdDSA the fixed curve
	// ("Ed25519"/"Ed448"); empty for polymorphic "EdDSA".
	Curve string
	// coordSize is the ECDSA field-element size in bytes (R and S are each this long).
	coordSize int

	Status Status
	Note   string // human context, eg why deprecated
	Spec   string // defining document

	// caseInsensitive marks names that are matched without regard to case
	// (only the NATS Ed25519 names, mirroring nats-io/jwt).
	caseInsensitive bool
	// NoSign marks decode/verify-only names that we will not emit.
	NoSign bool
}

func (a *Algorithm) String() string { return a.Name }

// CanSign reports whether this tool will sign (or make keys) with a.
func (a *Algorithm) CanSign() bool { return !a.NoSign && a.Family != FamNone }

// StatusNote is the warning to give when a is used: "DEPRECATED: …" or
// the draft note, or "" for a current algorithm.
func (a *Algorithm) StatusNote() string {
	switch a.Status {
	case Deprecated:
		return "DEPRECATED: " + a.Note
	case Draft:
		return a.Note
	}
	return ""
}

// Options carries per-operation choices that are not part of the algorithm.
type Options struct {
	// SigningContext is the context string of the algorithms that take one:
	// ML-DSA (FIPS 204), SLH-DSA (FIPS 205), Ed448 and Ed25519 (RFC 8032;
	// for Ed25519 a non-empty context means Ed25519ctx).  It is at most 255
	// bytes.  Every JOSE specification of these requires it to be empty, and
	// the CLI never sets it; a non-empty value is for picking apart producers
	// that get this wrong.  The other families have no context and refuse a
	// non-empty one.
	SigningContext string
	// Deterministic selects deterministic signing where the algorithm offers
	// both modes (ML-DSA, SLH-DSA).  ECDSA is always randomized; Ed25519/Ed448
	// are always deterministic.
	Deterministic bool
}

// Errors returned by Verify and Sign.
var (
	ErrSignature    = errors.New("signature verification failed")
	ErrKeyMismatch  = errors.New("key not usable with algorithm")
	ErrNotSupported = errors.New("algorithm not supported for this operation")
)

// maxContext is the longest context FIPS 204, FIPS 205 and RFC 8032 allow.
const maxContext = 255

// checkContext refuses a signing context that a cannot use.
func (a *Algorithm) checkContext(o *Options) error {
	if o.SigningContext == "" {
		return nil
	}
	switch a.Family {
	case FamMLDSA, FamSLHDSA, FamEdDSA:
	default:
		return fmt.Errorf("%w: %s has no signing context", ErrNotSupported, a.Name)
	}
	if len(o.SigningContext) > maxContext {
		return fmt.Errorf("%w: signing context is %d bytes, longer than %d", ErrNotSupported, len(o.SigningContext), maxContext)
	}
	return nil
}

var registry []*Algorithm

func register(a *Algorithm) { registry = append(registry, a) }

// Lookup finds an algorithm by its exact "alg" name.
func Lookup(name string) (*Algorithm, bool) {
	for _, a := range registry {
		if a.Name == name {
			return a, true
		}
	}
	for _, a := range registry {
		if a.caseInsensitive && strings.EqualFold(a.Name, name) {
			return a, true
		}
	}
	return nil, false
}

// All returns every registered algorithm, in registration order.
func All() []*Algorithm { return slices.Clone(registry) }

// Names returns the names of all registered algorithms.
func Names() []string {
	n := make([]string, 0, len(registry))
	for _, a := range registry {
		n = append(n, a.Name)
	}
	return n
}

// ForKey returns the algorithms that the given public (or private, or HMAC)
// key may be used with.  Legacy and private names are included; callers apply
// policy on top.
func ForKey(key any) []*Algorithm {
	var out []*Algorithm
	for _, a := range registry {
		if a.Family != FamNone && a.KeyCompatible(key) == nil {
			out = append(out, a)
		}
	}
	return out
}

// KeyCompatible reports whether key (public, private, or HMACKey) is of the
// right type and parameters for a.
func (a *Algorithm) KeyCompatible(key any) error {
	if a.Family == FamNone {
		return fmt.Errorf("%w: %q takes no key", ErrKeyMismatch, a.Name)
	}
	impl, ok := families[a.Family]
	if !ok {
		return fmt.Errorf("%w: %s", ErrNotSupported, a.Name)
	}
	return impl.compatible(a, PublicOf(key))
}

// Verify checks sig over input with the public key pub.
func (a *Algorithm) Verify(pub any, input, sig []byte, o *Options) error {
	if o == nil {
		o = &Options{}
	}
	if err := a.KeyCompatible(pub); err != nil {
		return err
	}
	if err := a.checkContext(o); err != nil {
		return err
	}
	return families[a.Family].verify(a, PublicOf(pub), input, sig, o)
}

// Sign produces a signature over input with priv.  rand may be nil for
// crypto/rand.
func (a *Algorithm) Sign(rand io.Reader, priv any, input []byte, o *Options) ([]byte, error) {
	if o == nil {
		o = &Options{}
	}
	if a.NoSign {
		return nil, fmt.Errorf("%w: %q is accepted for verification only", ErrNotSupported, a.Name)
	}
	if err := a.KeyCompatible(priv); err != nil {
		return nil, err
	}
	if err := a.checkContext(o); err != nil {
		return nil, err
	}
	return families[a.Family].sign(a, rand, priv, input, o)
}

type family struct {
	compatible func(a *Algorithm, pub any) error
	verify     func(a *Algorithm, pub any, input, sig []byte, o *Options) error
	sign       func(a *Algorithm, rand io.Reader, priv any, input []byte, o *Options) ([]byte, error)
}

var families = map[Family]family{}

func mismatch(a *Algorithm, key any, want string) error {
	return fmt.Errorf("%w: %s needs %s, have %s", ErrKeyMismatch, a.Name, want, Describe(key))
}

func init() {
	register(&Algorithm{Name: "none", Family: FamNone, Spec: "RFC 7518 §3.6", Note: "unsecured JWS: no signature at all"})
}
