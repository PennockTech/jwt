package jwk

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"testing"
)

// TestParseKeyDataDERTrailingSpaceByte: DER is binary, so a key whose
// encoding ends in a byte such as 0x20 or 0x0a must still load.
func TestParseKeyDataDERTrailingSpaceByte(t *testing.T) {
	for _, last := range []byte{' ', '\t', '\n', '\v', '\f', '\r'} {
		pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
		if _, err := rand.Read(pub); err != nil {
			t.Fatal(err)
		}
		pub[len(pub)-1] = last
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		keys, _, err := ParseKeyData(der, "test")
		if err != nil || len(keys) != 1 {
			t.Errorf("last byte %#x: %d keys, %v", last, len(keys), err)
		}
	}
}
