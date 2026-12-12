package cli

import (
	"fmt"

	"go.pennock.tech/jwt/jose/jws"
)

// sizeLimits are the places a token commonly has to fit, smallest first.
// Each applies to the token alone; a cookie's name and attributes, or a
// header's name, take more.
var sizeLimits = []struct {
	max  int
	what string
}{
	{4096, "one browser cookie (4096 bytes, name and attributes included); browsers drop a larger cookie silently, so split it into chunks or keep the session server-side"},
	{8190, "one request header in common servers' defaults (Apache LimitRequestFieldSize 8190 bytes; nginx large_client_header_buffers 8 KiB)"},
	{16384, "all of a request's headers in Node.js's default (16 KiB, --max-http-header-size)"},
}

// sizeNotes warns when t is too big for the places tokens usually travel.
// Post-quantum signatures make this common: an ML-DSA-65 signature alone
// is 4412 base64url characters.
func sizeNotes(t *jws.Token) []string {
	if t.IsJSON() {
		return nil // a JSON serialization travels in a body
	}
	n := len(t.Raw)
	var over string
	for _, l := range sizeLimits {
		if n > l.max {
			over = l.what
		}
	}
	if over == "" {
		return nil
	}
	note := fmt.Sprintf("WARNING: SIZE: the token is %d bytes", n)
	if len(t.Segments) == 3 {
		note += fmt.Sprintf(" (header %d, payload %d, signature %d)", len(t.Segments[0]), len(t.Segments[1]), len(t.Segments[2]))
	}
	return []string{note + ": too big for " + over}
}
