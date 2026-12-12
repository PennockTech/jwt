// Package jws parses JWS Compact Serialization tokens and verifies them.
//
// Parse is lenient: it decodes whatever it can and records every deviation
// from the specification as a Problem, so that a diagnostic display can show
// a malformed token.  Verify is strict: any such Problem is fatal.
package jws

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"go.pennock.tech/jwt/internal/b64"
)

// Header holds the JOSE header members we act on.  Raw keeps them all.
type Header struct {
	Alg     string          `json:"alg"`
	KID     string          `json:"kid,omitempty"`
	Typ     string          `json:"typ,omitempty"`
	Cty     string          `json:"cty,omitempty"`
	Crit    []string        `json:"crit,omitempty"`
	B64     *bool           `json:"b64,omitempty"`
	Enc     string          `json:"enc,omitempty"`
	Zip     string          `json:"zip,omitempty"`
	JKU     string          `json:"jku,omitempty"`
	X5U     string          `json:"x5u,omitempty"`
	X5C     []string        `json:"x5c,omitempty"`
	X5T     string          `json:"x5t,omitempty"`
	X5TS256 string          `json:"x5t#S256,omitempty"`
	JWK     jsontext.Value  `json:"jwk,omitempty"`
	Unknown jsontext.Value  `json:",unknown"`
	present map[string]bool `json:"-"`
}

// Has reports whether the header has member name.
func (h *Header) Has(name string) bool { return h.present[name] }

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

// Token is a parsed compact JWS (or the recognizable part of a compact JWE).
type Token struct {
	Raw      string
	Segments []string
	// HeaderBytes and PayloadBytes are the decoded segments, exactly.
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
	Problems []Problem
}

// ErrNotJOSE is returned when the input cannot be read as a compact JWS/JWE.
var ErrNotJOSE = errors.New("not a JWS or JWE compact serialization")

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

// Parse decodes a compact JWS or JWE.  It returns an error only when nothing
// useful can be decoded; lesser issues are recorded in Token.Problems.  raw
// is taken exactly: whitespace anywhere, even a trailing newline, is a
// problem (and Verify refuses the token).  Callers reading tokens from
// files or headers use Clean first.
func Parse(raw string) (*Token, error) {
	t := &Token{Raw: raw, Segments: strings.Split(raw, ".")}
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
	if len(t.HeaderBytes) == 0 {
		t.problem("header", "empty")
		return
	}
	err := json.Unmarshal(t.HeaderBytes, &t.Header)
	if err != nil {
		switch {
		case errors.Is(err, jsontext.ErrDuplicateName):
			t.problem("header", "%v", err)
		case !utf8.Valid(t.HeaderBytes):
			t.problem("header", "%v", err)
		default:
			t.problem("header", "%v", err)
		}
		// Retry permissively to recover what we can for display.
		t.Header = Header{}
		_ = json.Unmarshal(t.HeaderBytes, &t.Header, jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	}
	t.Header.present = map[string]bool{}
	var names map[string]jsontext.Value
	if json.Unmarshal(t.HeaderBytes, &names, jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true)) == nil {
		for n := range names {
			t.Header.present[n] = true
		}
	}
	if !t.Header.present["alg"] {
		t.problem("header", `missing required "alg"`)
	}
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
// segment stays a real empty payload unless WithPayload is called.
func (t *Token) WithPayload(payload []byte) error {
	if t.JWE {
		return errors.New("a JWE has no detached payload")
	}
	if t.Segments[1] != "" {
		return ErrAttachedPayload
	}
	t.PayloadBytes = payload
	t.Detached = true
	t.SigningInput = []byte(t.Segments[0] + "." + b64.EncodeURL(payload))
	return nil
}
