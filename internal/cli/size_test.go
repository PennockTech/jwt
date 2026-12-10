package cli

import (
	"strings"
	"testing"

	"go.pennock.tech/jwt/jose/jws"
)

func TestSizeNotes(t *testing.T) {
	for _, c := range []struct {
		sig  int
		want string
	}{
		{100, ""},
		{4096, "one browser cookie"},
		{8190, "one request header"},
		{16384, "Node.js"},
	} {
		raw := "eyJhbGciOiJIUzI1NiJ9.e30." + strings.Repeat("A", c.sig)
		tok := &jws.Token{Raw: raw, Segments: strings.Split(raw, ".")}
		got := strings.Join(sizeNotes(tok), "\n")
		if c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("signature %d: got %q, want %q", c.sig, got, c.want)
		}
		if c.want != "" && !strings.Contains(got, "signature "+itoa(int64(c.sig))) {
			t.Errorf("signature %d: no breakdown in %q", c.sig, got)
		}
	}
}
