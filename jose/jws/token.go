// Package jws parses JWS tokens, in the compact or either JSON
// serialization, and verifies them.
//
// Parse is lenient: it decodes whatever it can and records every deviation
// from the specification as a Problem, so that a diagnostic display can show
// a malformed token.  Verify is strict: any such Problem is fatal.
package jws

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"go.pennock.tech/jwt/internal/b64"
)

// Header holds the JOSE header members we act on.  Raw keeps them all.
type Header struct {
	Alg         string          `json:"alg"`
	KID         string          `json:"kid,omitempty"`
	Typ         string          `json:"typ,omitempty"`
	Cty         string          `json:"cty,omitempty"`
	Crit        []string        `json:"crit,omitempty"`
	B64         *bool           `json:"b64,omitempty"`
	Enc         string          `json:"enc,omitempty"`
	Zip         string          `json:"zip,omitempty"`
	JKU         string          `json:"jku,omitempty"`
	X5U         string          `json:"x5u,omitempty"`
	X5C         []string        `json:"x5c,omitempty"`
	X5T         string          `json:"x5t,omitempty"`
	X5TS256     string          `json:"x5t#S256,omitempty"`
	JWK         jsontext.Value  `json:"jwk,omitempty"`
	Unknown     jsontext.Value  `json:",unknown"`
	present     map[string]bool `json:"-"`
	unprotected map[string]bool `json:"-"`
}

// Has reports whether the header has member name.
func (h *Header) Has(name string) bool { return h.present[name] }

// Protected reports whether member name is in the integrity-protected
// header: always, for a compact JWS.
func (h *Header) Protected(name string) bool { return h.present[name] && !h.unprotected[name] }

// Serializations (RFC 7515 §3.1, §7.2.1, §7.2.2).
const (
	FormCompact   = "compact"
	FormFlattened = "flattened JSON"
	FormGeneral   = "general JSON"
)

// Problem is one deviation from RFC 7515 found by Parse.
type Problem struct {
	Segment string // "header", "payload", "signature", "token"
	Msg     string
}

func (p Problem) String() string {
	if p.Segment == "" || p.Segment == "token" {
		return p.Msg
	}
	return p.Segment + ": " + p.Msg
}

// Token is a parsed JWS (or the recognizable part of a JWE).  A JSON
// serialization becomes one Token per signature, with Segments holding its
// protected header, payload and signature members as compact segments.
type Token struct {
	Raw      string
	Form     string // FormCompact (or ""), FormFlattened or FormGeneral
	Segments []string
	// HeaderBytes and PayloadBytes are the decoded segments, exactly.
	// HeaderBytes is the protected header only; Header also has the
	// members of Unprotected.
	HeaderBytes  []byte
	PayloadBytes []byte
	Signature    []byte
	// SigningInput is the ASCII header.payload string that was signed.
	SigningInput []byte
	Header       Header
	// JWE is true for 5-segment tokens: only the protected header is decoded.
	JWE bool
	// Detached is true when the payload was given separately (WithPayload).
	Detached bool
	// JSON serializations only.  Unprotected is the "header" member, as
	// given (nil when absent).  PayloadAbsent is true when there is no
	// "payload" member: a detached payload.  SigIndex counts from 1 of
	// SigCount signatures.  Ignored lists members not understood, which
	// RFC 7515 §7.2.1 says to ignore.
	Unprotected   []byte
	PayloadAbsent bool
	SigIndex      int
	SigCount      int
	Ignored       []string
	Problems      []Problem
}

// IsJSON reports whether t came from a JSON serialization.
func (t *Token) IsJSON() bool { return t.Form == FormFlattened || t.Form == FormGeneral }

// ErrNotJOSE is returned when the input cannot be read as a JWS or JWE.
var ErrNotJOSE = errors.New("not a JWS or JWE")

// Clean strips surrounding whitespace and an "Authorization: Bearer" or
// "Bearer " prefix, which people commonly paste along with a token.
func Clean(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 14 && strings.EqualFold(s[:14], "authorization:") {
		s = strings.TrimSpace(s[14:])
	}
	if len(s) > 7 && strings.EqualFold(s[:7], "bearer ") {
		s = strings.TrimSpace(s[7:])
	}
	return s
}

// ErrMultipleSignatures is returned by Parse for a general JSON
// serialization with more than one signature: use ParseAll.
var ErrMultipleSignatures = errors.New("a general JSON serialization with more than one signature")

// IsJSON reports whether raw looks like a JSON serialization rather than
// a compact one.
func IsJSON(raw string) bool {
	return strings.HasPrefix(strings.TrimLeft(raw, " \t\r\n"), "{")
}

// Parse decodes a JWS or JWE: compact, or a JSON serialization with one
// signature.  It returns an error only when nothing useful can be
// decoded; lesser issues are recorded in Token.Problems.  A compact raw
// is taken exactly: whitespace anywhere, even a trailing newline, is a
// problem (and Verify refuses the token).  Callers reading tokens from
// files or headers use Clean first.
func Parse(raw string) (*Token, error) {
	ts, err := ParseAll(raw)
	if err != nil {
		return nil, err
	}
	if len(ts) > 1 {
		return nil, fmt.Errorf("%w (%d)", ErrMultipleSignatures, len(ts))
	}
	return ts[0], nil
}

// ParseAll is Parse, returning one Token for each signature of a general
// JSON serialization.
func ParseAll(raw string) ([]*Token, error) {
	if IsJSON(raw) {
		return parseJSON(raw)
	}
	t, err := parseCompact(raw)
	if err != nil {
		return nil, err
	}
	return []*Token{t}, nil
}

func parseCompact(raw string) (*Token, error) {
	t := &Token{Raw: raw, Form: FormCompact, Segments: strings.Split(raw, ".")}
	switch len(t.Segments) {
	case 3:
	case 5:
		t.JWE = true
	default:
		return nil, fmt.Errorf("%w: %d dot-separated segments (want 3 for JWS, 5 for JWE)", ErrNotJOSE, len(t.Segments))
	}
	var err error
	if t.HeaderBytes, err = t.decode("header", t.Segments[0]); err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrNotJOSE, err)
	}
	t.parseHeader()
	if t.JWE {
		return t, nil
	}
	if t.PayloadBytes, err = t.decode("payload", t.Segments[1]); err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	if t.Signature, err = t.decode("signature", t.Segments[2]); err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	t.SigningInput = []byte(t.Segments[0] + "." + t.Segments[1])
	return t, nil
}

func (t *Token) problem(seg, format string, args ...any) {
	t.Problems = append(t.Problems, Problem{Segment: seg, Msg: fmt.Sprintf(format, args...)})
}

func (t *Token) decode(seg, s string) ([]byte, error) {
	out, probs, err := b64.DecodeLenient(s)
	for _, p := range probs {
		t.problem(seg, "%v", p)
	}
	return out, err
}

func (t *Token) parseHeader() {
	if len(t.HeaderBytes) == 0 && t.Unprotected == nil {
		if !t.IsJSON() {
			t.problem("header", "empty")
		} else {
			t.problem("header", `no "protected" or "header" member`)
		}
		return
	}
	doc := t.HeaderBytes
	var unprotected map[string]bool
	if t.Unprotected != nil {
		doc, unprotected = t.mergeHeaders()
	}
	err := json.Unmarshal(doc, &t.Header)
	if err != nil {
		switch {
		case errors.Is(err, jsontext.ErrDuplicateName):
			t.problem("header", "%v", err)
		case !utf8.Valid(doc):
			t.problem("header", "%v", err)
		default:
			t.problem("header", "%v", err)
		}
		// Retry permissively to recover what we can for display.
		t.Header = Header{}
		_ = json.Unmarshal(doc, &t.Header, jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	}
	t.Header.present = map[string]bool{}
	t.Header.unprotected = unprotected
	if names, ok := objectNames(doc); ok {
		for n := range names {
			t.Header.present[n] = true
		}
	}
	if !t.Header.present["alg"] {
		t.problem("header", `missing required "alg"`)
	}
}

// objectNames returns the member names of a JSON object, permissively.
func objectNames(b []byte) (map[string]jsontext.Value, bool) {
	var names map[string]jsontext.Value
	if json.Unmarshal(b, &names, jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true)) != nil || names == nil {
		return nil, false
	}
	return names, true
}

// mergeHeaders returns the JOSE header, the union of the protected and
// unprotected headers (RFC 7515 §7.2.1), and the unprotected names.
func (t *Token) mergeHeaders() ([]byte, map[string]bool) {
	un, ok := objectNames(t.Unprotected)
	if !ok {
		t.problem("unprotected header", `the "header" member must be a JSON object`)
		return t.HeaderBytes, nil
	}
	var strict any
	if err := json.Unmarshal(t.Unprotected, &strict); err != nil {
		t.problem("unprotected header", "%v", err)
	}
	names := map[string]bool{}
	for n := range un {
		names[n] = true
	}
	if _, ok := un["crit"]; ok {
		t.problem("unprotected header", `"crit" must be in the protected header (RFC 7515 §4.1.11)`)
	}
	u := bytes.TrimSpace(t.Unprotected)
	if len(t.HeaderBytes) == 0 {
		return u, names
	}
	pn, ok := objectNames(t.HeaderBytes)
	if !ok {
		return t.HeaderBytes, names
	}
	for _, n := range slices.Sorted(maps.Keys(un)) {
		if _, dup := pn[n]; dup {
			t.problem("header", "%q is in both the protected and the unprotected header (RFC 7515 §7.2.1 requires them to be disjoint)", n)
		}
	}
	p := bytes.TrimSpace(t.HeaderBytes)
	pi, ui := bytes.TrimSpace(p[1:len(p)-1]), bytes.TrimSpace(u[1:len(u)-1])
	switch {
	case len(ui) == 0:
		return p, names
	case len(pi) == 0:
		return u, names
	}
	return slices.Concat(p[:len(p)-1], []byte(","), u[1:]), names
}

// PayloadIsJSONObject reports whether the payload parses as a JSON object.
func (t *Token) PayloadIsJSONObject() bool {
	v := jsontext.Value(t.PayloadBytes)
	return v.IsValid(jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true)) && v.Kind() == '{'
}

// ErrAttachedPayload is returned by WithPayload for a token that carries
// its own payload: using either one silently would hide a mistake.
var ErrAttachedPayload = errors.New("the token already has a payload; a detached payload is only for a token whose payload segment is empty")

// WithPayload supplies the detached payload (RFC 7515 Appendix F) of a
// compact JWS whose payload segment is empty: the signing input becomes
// the header and the base64url encoding of payload.  An empty payload
// segment stays a real empty payload unless WithPayload is called.  A JSON
// serialization takes one only when it has no "payload" member.
func (t *Token) WithPayload(payload []byte) error {
	if t.JWE {
		return errors.New("a JWE has no detached payload")
	}
	if t.Segments[1] != "" || t.IsJSON() && !t.PayloadAbsent {
		return ErrAttachedPayload
	}
	t.PayloadBytes = payload
	t.Detached = true
	t.SigningInput = []byte(t.Segments[0] + "." + b64.EncodeURL(payload))
	return nil
}
