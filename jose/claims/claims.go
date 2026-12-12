// Package claims validates the registered claims of a JWT (RFC 7519 §4.1)
// against a clock and the caller's expectations.  It is separate from
// signature verification: a token can be authentic and still unacceptable.
package claims

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Expect is what the caller requires of a token.
type Expect struct {
	Now    time.Time
	Leeway time.Duration

	// IgnoreExp skips the exp check (for debugging old tokens).
	IgnoreExp bool

	// Audience: if non-empty, the token's aud must contain at least one of
	// these values.
	Audience []string
	// Issuer, Subject and JTI: if non-empty, must equal iss, sub and jti
	// exactly (the same code points: no case folding or normalization).
	Issuer, Subject, JTI string
	// Type: if non-empty, the header typ must match (RFC 7515 §4.1.9:
	// case-insensitive, "application/" prefix optional).
	Type string
	// Require lists claim names that must be present.
	Require []string
}

// Failure is one claim that is not acceptable.
type Failure struct {
	// Pointer locates the offending member, eg "/payload/exp" or
	// "/header/typ"; just "/payload" for problems with the whole set.
	Pointer string
	Msg     string
}

func (f Failure) String() string { return f.Pointer + ": " + f.Msg }

// Validate checks the claims in payload (and the header's typ) against e.
// A payload that is not a JSON object passes only when nothing is
// expected of it (see IsClaimsSet), unless it starts like one: then it is
// malformed, and parsers may disagree about what claims it holds.
func Validate(headerTyp string, payload []byte, e Expect) []Failure {
	var out []Failure
	add := func(ptr, format string, args ...any) {
		out = append(out, Failure{Pointer: ptr, Msg: fmt.Sprintf(format, args...)})
	}

	if e.Type != "" && normType(headerTyp) != normType(e.Type) {
		if headerTyp == "" {
			add("/header", "typ is absent; expected %q", e.Type)
		} else {
			add("/header/typ", "typ is %q; expected %q", headerTyp, e.Type)
		}
	}

	expectsClaims := len(e.Audience) > 0 || e.Issuer != "" || e.Subject != "" || e.JTI != "" || len(e.Require) > 0
	if !IsClaimsSet(payload) {
		switch {
		case bytes.HasPrefix(bytes.TrimLeft(payload, " \t\r\n"), []byte("{")):
			add("/payload", "payload starts like a JSON object but is not valid JSON, so its claims cannot be checked")
		case expectsClaims:
			add("/payload", "payload is not a JSON object, so has no claims")
		}
		return out
	}
	// Default json/v2 options reject duplicate names and invalid UTF-8:
	// parsers that disagree about which duplicate wins are an attack.
	var m map[string]jsontext.Value
	if err := json.Unmarshal(payload, &m); err != nil {
		add("/payload", "claims set is not acceptable: %v", err)
		return out
	}

	for _, name := range e.Require {
		if _, ok := m[name]; !ok {
			add("/payload", "required claim %q is absent", name)
		}
	}

	now := e.Now
	if raw, ok := m["exp"]; ok && !e.IgnoreExp {
		if t, err := NumericDate(raw); err != nil {
			add("/payload/exp", "%v", err)
		} else if !now.Before(t.Add(e.Leeway)) {
			add("/payload/exp", "EXPIRED at %s", t.UTC().Format(time.RFC3339))
		}
	}
	if raw, ok := m["nbf"]; ok {
		if t, err := NumericDate(raw); err != nil {
			add("/payload/nbf", "%v", err)
		} else if now.Add(e.Leeway).Before(t) {
			add("/payload/nbf", "NOT YET VALID until %s", t.UTC().Format(time.RFC3339))
		}
	}
	// iat later than now (plus leeway) means a misconfigured clock or
	// issuer.  RFC 7519 does not require refusing it; we do, as for nbf.
	// --ignore-exp does not skip this.
	if raw, ok := m["iat"]; ok {
		if t, err := NumericDate(raw); err != nil {
			add("/payload/iat", "%v", err)
		} else if now.Add(e.Leeway).Before(t) {
			add("/payload/iat", "ISSUED IN THE FUTURE at %s", t.UTC().Format(time.RFC3339Nano))
		}
	}

	if len(e.Audience) > 0 {
		auds, err := audience(m["aud"])
		switch {
		case err != nil:
			add("/payload/aud", "%v", err)
		case auds == nil:
			add("/payload", "aud is absent; expected %s", quoteList(e.Audience))
		case !slices.ContainsFunc(auds, func(a string) bool { return slices.Contains(e.Audience, a) }):
			add("/payload/aud", "AUDIENCE MISMATCH: expected %s", quoteList(e.Audience))
		}
	}
	checkString := func(name, want string) {
		if want == "" {
			return
		}
		raw, ok := m[name]
		if !ok {
			add("/payload", "%s is absent; expected %q", name, want)
			return
		}
		var got string
		if json.Unmarshal(raw, &got) != nil {
			add("/payload/"+name, "%s is not a string", name)
			return
		}
		if got != want {
			add("/payload/"+name, "%s MISMATCH: expected %q", strings.ToUpper(name), want)
		}
	}
	checkString("iss", e.Issuer)
	checkString("sub", e.Subject)
	checkString("jti", e.JTI)
	return out
}

// NumericDate parses a JSON NumericDate (RFC 7519 §2): seconds since the
// epoch, possibly non-integer.
func NumericDate(raw jsontext.Value) (time.Time, error) {
	if raw.Kind() != '0' {
		return time.Time{}, fmt.Errorf("not a NumericDate: a JSON number is required")
	}
	f, err := strconv.ParseFloat(string(raw), 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) || f < 0 || f > 253402300799 {
		return time.Time{}, fmt.Errorf("not a plausible NumericDate: %s", raw)
	}
	whole, frac := math.Modf(f)
	return time.Unix(int64(whole), int64(frac*1e9)), nil
}

// IsClaimsSet reports whether payload is a JSON object, which a JWT's
// claims set must be.
func IsClaimsSet(payload []byte) bool {
	v := jsontext.Value(payload)
	return v.IsValid(jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true)) && v.Kind() == '{'
}

// audience decodes aud, which is a string or an array of strings.  It
// returns nil, nil when aud is absent.
func audience(raw jsontext.Value) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	bad := fmt.Errorf("aud must be a string or an array of strings")
	switch raw.Kind() {
	case '"':
		var one string
		if json.Unmarshal(raw, &one) != nil {
			return nil, bad
		}
		return []string{one}, nil
	case '[':
		var elems []jsontext.Value
		if json.Unmarshal(raw, &elems) != nil {
			return nil, bad
		}
		many := []string{}
		for _, el := range elems {
			var s string
			if el.Kind() != '"' || json.Unmarshal(el, &s) != nil {
				return nil, bad
			}
			many = append(many, s)
		}
		return many, nil
	}
	// Including null, which json would otherwise read as "".
	return nil, bad
}

func normType(t string) string {
	t = strings.ToLower(strings.TrimSpace(t))
	return strings.TrimPrefix(t, "application/")
}

func quoteList(ss []string) string {
	q := make([]string, len(ss))
	for i, s := range ss {
		q[i] = strconv.Quote(s)
	}
	if len(q) == 1 {
		return q[0]
	}
	return "one of " + strings.Join(q, ", ")
}
