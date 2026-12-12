package jws

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/jose/jwk"
)

// ErrKind classifies verification failures; the CLI maps these to exit codes.
type ErrKind int

const (
	KindParse       ErrKind = iota + 1 // malformed / non-canonical token
	KindSignature                      // signature did not verify
	KindKey                            // no usable key
	KindUnsupported                    // JWE, unknown alg, unsupported feature
	KindPolicy                         // refused by policy (weak crypto, none, crit, draft)
)

func (k ErrKind) String() string {
	return [...]string{"", "parse", "signature", "key", "unsupported", "policy"}[k]
}

// Error is a classified verification failure.
type Error struct {
	Kind ErrKind
	Err  error
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

func fail(k ErrKind, format string, args ...any) *Error {
	return &Error{Kind: k, Err: fmt.Errorf(format, args...)}
}

// KindOf returns the ErrKind of err, or 0.
func KindOf(err error) ErrKind {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind
	}
	return 0
}

// Policy controls what Verify accepts beyond the bare cryptography.
type Policy struct {
	// Algs, if non-empty, is the set of alg names acceptable to the caller;
	// it can only narrow what the key permits.
	Algs []string
	// KID overrides the header's kid for key selection.
	KID string

	AllowNone bool
	AllowWeak bool
	// AllowEmptySecret accepts a 0-byte HMAC secret, which is refused by
	// default as most likely a failed lookup; it is then accepted as weak
	// without AllowWeak.
	AllowEmptySecret  bool
	IgnoreUnknownCrit bool
	NoDraftAlgs       bool

	Options alg.Options
}

// Result describes a successful verification.
type Result struct {
	Alg      *alg.Algorithm
	Key      *jwk.Key // nil for alg "none"
	Strength alg.Assessment
	// Warnings are ALL-CAPS-prefixed notes about things accepted only
	// because of a policy override, or otherwise worth flagging.
	Warnings []string
	// HeaderWarnings are warnings about header members (a deprecated or
	// draft alg, an ignored crit), which a display of the header already
	// shows beside the member.
	HeaderWarnings []string
	// Rejected explains keys that were candidates but not used.
	Rejected []string
}

// understoodCrit lists crit names we implement.  Only b64 (RFC 7797), and
// only in its trivial b64=true form.
var understoodCrit = []string{"b64"}

// Registered header names which RFC 7515 §4.1.11 forbids in crit.
var registeredHeaders = []string{"alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit", "enc", "zip"}

// checkHeader applies the crit / b64 rules, returning warnings for things
// tolerated by policy.
func checkHeader(t *Token, p Policy) (warnings []string, err *Error) {
	h := &t.Header
	if h.Has("crit") {
		if len(h.Crit) == 0 {
			return nil, fail(KindParse, `"crit" must be a non-empty array of strings`)
		}
		for _, c := range h.Crit {
			switch {
			case slices.Contains(registeredHeaders, c):
				return nil, fail(KindParse, `"crit" lists %q, which RFC 7515 §4.1.11 forbids`, c)
			case !h.Has(c):
				return nil, fail(KindParse, `"crit" lists %q, which is not present in the header`, c)
			case slices.Contains(understoodCrit, c):
			case p.IgnoreUnknownCrit:
				warnings = append(warnings, fmt.Sprintf("WARNING: UNKNOWN CRIT %q IGNORED", c))
			default:
				return nil, fail(KindPolicy, "critical header %q is not understood (use --ignore-unknown-crit to override)", c)
			}
		}
	}
	if h.B64 != nil && !*h.B64 {
		return warnings, fail(KindUnsupported, `"b64": false (RFC 7797 unencoded payload) is not supported`)
	}
	return warnings, nil
}

// Verify checks t against the candidate keys under policy p.
func Verify(t *Token, keys []*jwk.Key, p Policy) (*Result, error) {
	if t.JWE {
		return nil, fail(KindUnsupported, "token is a JWE (encrypted); decryption is not supported")
	}
	if len(t.Problems) > 0 {
		return nil, fail(KindParse, "%s", t.Problems[0])
	}
	if t.PayloadAbsent && !t.Detached {
		return nil, fail(KindParse, `the payload is detached (there is no "payload" member): give it separately`)
	}
	a, ok := alg.Lookup(t.Header.Alg)
	if !ok {
		return nil, fail(KindUnsupported, "unknown or unsupported alg %q", t.Header.Alg)
	}
	res := &Result{Alg: a}
	if len(p.Algs) > 0 && !slices.Contains(p.Algs, a.Name) {
		return nil, fail(KindPolicy, "alg %q is not in the allowed set %v", a.Name, p.Algs)
	}
	if a.Status == alg.Draft && p.NoDraftAlgs {
		return nil, fail(KindPolicy, "alg %q is only defined in %s (draft algorithms refused)", a.Name, a.Spec)
	}
	w, herr := checkHeader(t, p)
	if herr != nil {
		return nil, herr
	}
	res.HeaderWarnings = append(res.HeaderWarnings, w...)
	if a.Status == alg.Deprecated {
		res.HeaderWarnings = append(res.HeaderWarnings, "DEPRECATED: alg "+a.Name+": "+a.Note)
	}
	if a.Family == alg.FamNone {
		if !p.AllowNone {
			return nil, fail(KindPolicy, `alg "none": the token is unsigned (use --allow-none to accept)`)
		}
		if len(t.Signature) != 0 {
			return nil, fail(KindSignature, `alg "none" with a non-empty signature`)
		}
		res.Strength, _ = alg.AssessAlg(a)
		res.Warnings = append(res.Warnings, "WEAK: UNSECURED TOKEN ACCEPTED (--allow-none)")
		return res, nil
	}

	kid := t.Header.KID
	if p.KID != "" {
		kid = p.KID
	}
	cands := selectByKID(keys, kid)
	if len(cands) == 0 {
		if len(keys) == 0 {
			return nil, fail(KindKey, "no verification keys supplied")
		}
		return nil, fail(KindKey, "no key has kid %q (and no key lacks a kid)", kid)
	}

	var compatible []*jwk.Key
	for _, k := range cands {
		if hk, ok := k.Key.(alg.HMACKey); ok && len(hk) == 0 && !p.AllowEmptySecret {
			res.Rejected = append(res.Rejected, fmt.Sprintf("%s: the HMAC secret is empty (a failed lookup?); use --allow-empty-secret to test with it", k.Label()))
			continue
		}
		if why := usable(k, a); why != "" {
			res.Rejected = append(res.Rejected, fmt.Sprintf("%s: %s", k.Label(), why))
			continue
		}
		compatible = append(compatible, k)
	}
	if len(compatible) == 0 {
		return nil, &Error{Kind: KindKey, Err: fmt.Errorf("no key usable with alg %q:\n  %s", a.Name, strings.Join(res.Rejected, "\n  "))}
	}

	var weakSkipped []string
	for _, k := range compatible {
		as := alg.Assess(a, k.Key)
		hk, isHMAC := k.Key.(alg.HMACKey)
		empty := isHMAC && len(hk) == 0
		if as.Weak && !p.AllowWeak && !empty {
			weakSkipped = append(weakSkipped, fmt.Sprintf("%s: WEAK: %s", k.Label(), as.Reason))
			continue
		}
		if err := a.Verify(k.Key, t.SigningInput, t.Signature, &p.Options); err != nil {
			res.Rejected = append(res.Rejected, fmt.Sprintf("%s: %v", k.Label(), err))
			continue
		}
		res.Key, res.Strength = k, as
		switch {
		case empty:
			res.Warnings = append(res.Warnings, "WEAK: EMPTY HMAC SECRET ACCEPTED (--allow-empty-secret): anyone can make this signature")
		case as.Weak:
			res.Warnings = append(res.Warnings, "WEAK: "+as.Reason+" (accepted: --allow-weak-crypto)")
		}
		if a.Status == alg.Draft {
			res.HeaderWarnings = append(res.HeaderWarnings, a.Note)
		}
		return res, nil
	}
	if len(weakSkipped) > 0 && len(res.Rejected) == 0 {
		return nil, &Error{Kind: KindPolicy, Err: fmt.Errorf("only weak keys available (use --allow-weak-crypto to override):\n  %s", strings.Join(weakSkipped, "\n  "))}
	}
	res.Rejected = append(res.Rejected, weakSkipped...)
	return nil, &Error{Kind: KindSignature, Err: fmt.Errorf("signature did not verify with any candidate key:\n  %s", strings.Join(res.Rejected, "\n  "))}
}

// selectByKID returns keys whose kid matches, else keys with no kid.  With
// no kid to match, every key is a candidate.
func selectByKID(keys []*jwk.Key, kid string) []*jwk.Key {
	if kid == "" {
		return keys
	}
	var match, anon []*jwk.Key
	for _, k := range keys {
		switch k.KID {
		case kid:
			match = append(match, k)
		case "":
			anon = append(anon, k)
		}
	}
	if len(match) > 0 {
		return match
	}
	return anon
}

// usable returns why k cannot verify a, or "".
func usable(k *jwk.Key, a *alg.Algorithm) string {
	if k.Alg != "" && k.Alg != a.Name {
		return fmt.Sprintf("key is for alg %q", k.Alg)
	}
	if k.Use != "" && k.Use != "sig" {
		return fmt.Sprintf("key use is %q, not \"sig\"", k.Use)
	}
	if len(k.KeyOps) > 0 && !slices.Contains(k.KeyOps, "verify") {
		return fmt.Sprintf("key_ops %v lacks \"verify\"", k.KeyOps)
	}
	if err := a.KeyCompatible(k.Key); err != nil {
		return err.Error()
	}
	return ""
}

// UnknownCrit returns the names in the header's "crit" that we do not
// implement.
func UnknownCrit(h *Header) []string {
	var out []string
	for _, c := range h.Crit {
		if !slices.Contains(understoodCrit, c) && !slices.Contains(registeredHeaders, c) {
			out = append(out, c)
		}
	}
	return out
}
