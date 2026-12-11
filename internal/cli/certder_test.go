package cli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// TestCertShowDERTrailingSpaceByte: a DER certificate is binary, and its
// last byte (the end of the signature) can be any value, including one
// that bytes.TrimSpace would strip.
func TestCertShowDERTrailingSpaceByte(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"},
		NotBefore: fixedNow.Add(-time.Hour), NotAfter: fixedNow.Add(time.Hour)}
	var der []byte
	for i := 0; i < 5000; i++ {
		der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.ContainsAny(der[len(der)-1:], " \t\n\v\f\r") {
			break
		}
		der = nil
	}
	if der == nil {
		t.Skip("no certificate ending in a whitespace byte in 5000 tries")
	}
	r := runMem(t, map[string][]byte{"c.der": der}, "", "cert", "show", "--json", "c.der")
	if r.code != ExitOK {
		t.Errorf("exit %d: %s", r.code, r.stderr)
	}
}
