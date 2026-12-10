// Package b64 holds the base64 handling shared by the JWS code and the
// base64url sub-command.
//
// JWS (RFC 7515 §2) mandates unpadded base64url with no whitespace or other
// characters.  We decode strictly for verification, and leniently (with a
// list of problems) for display, so that a diagnostic tool can still show
// what a malformed token contains.
package b64

import (
	"encoding/base64"
	"errors"
	"strings"
)

// Strict is unpadded base64url which also rejects non-zero trailing bits, so
// that every byte string has exactly one accepted encoding.
var Strict = base64.RawURLEncoding.Strict()

// EncodeURL returns the unpadded base64url encoding of b.
func EncodeURL(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// DecodeStrict decodes s as JWS base64url: no padding, no whitespace,
// canonical trailing bits.
func DecodeStrict(s string) ([]byte, error) {
	return Strict.DecodeString(s)
}

// Lenient-decoding problems, reported so that callers can warn.
var (
	ErrPadding      = errors.New("base64 padding present (JWS forbids '=')")
	ErrWhitespace   = errors.New("whitespace inside base64 data")
	ErrStdAlphabet  = errors.New("standard-alphabet base64 ('+' or '/') where base64url is required")
	ErrTrailingBits = errors.New("non-canonical base64: non-zero trailing bits")
)

// DecodeLenient decodes base64 in either alphabet, tolerating padding and
// whitespace.  It returns the decoded bytes and every deviation from strict
// base64url found along the way; err is set only if the data cannot be
// decoded at all.
func DecodeLenient(s string) (out []byte, problems []error, err error) {
	if strings.ContainsAny(s, " \t\r\n") {
		problems = append(problems, ErrWhitespace)
		s = strings.Map(func(r rune) rune {
			switch r {
			case ' ', '\t', '\r', '\n':
				return -1
			}
			return r
		}, s)
	}
	if strings.ContainsAny(s, "+/") {
		problems = append(problems, ErrStdAlphabet)
		s = strings.NewReplacer("+", "-", "/", "_").Replace(s)
	}
	if strings.Contains(s, "=") {
		problems = append(problems, ErrPadding)
		s = strings.TrimRight(s, "=")
	}
	if out, err = Strict.DecodeString(s); err == nil {
		return out, problems, nil
	}
	out, err2 := base64.RawURLEncoding.DecodeString(s)
	if err2 != nil {
		return nil, problems, err2
	}
	return out, append(problems, ErrTrailingBits), nil
}
