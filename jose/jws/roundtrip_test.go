package jws_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"strings"
	"sync"
	"testing"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"go.pennock.tech/jwt/internal/b64"
	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/jose/jwk"
	"go.pennock.tech/jwt/jose/jws"
)

var (
	keyOnce sync.Once
	keysBy  map[string]any // alg name -> private key
)

func testKeys(t *testing.T) map[string]any {
	t.Helper()
	keyOnce.Do(func() {
		must := func(k any, err error) any {
			if err != nil {
				t.Fatal(err)
			}
			return k
		}
		rsa2048 := must(rsa.GenerateKey(rand.Reader, 2048))
		p256 := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
		p384 := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
		p521 := must(ecdsa.GenerateKey(elliptic.P521(), rand.Reader))
		_, ed, _ := ed25519.GenerateKey(rand.Reader)
		_, ed4, _ := ed448.GenerateKey(rand.Reader)
		secp := must(secp256k1.GeneratePrivateKey())
		hmacKey := alg.HMACKey(make([]byte, 64))
		rand.Read(hmacKey)
		keysBy = map[string]any{
			"HS256": hmacKey, "HS384": hmacKey, "HS512": hmacKey,
			"RS256": rsa2048, "RS384": rsa2048, "RS512": rsa2048,
			"PS256": rsa2048, "PS384": rsa2048, "PS512": rsa2048,
			"ES256": p256, "ES384": p384, "ES512": p521, "ES256K": secp,
			"Ed25519": ed, "Ed448": ed4, "EdDSA": ed, "ed25519-nkey": ed,
		}
		for name, p := range map[string]mldsa.Parameters{"ML-DSA-44": mldsa.MLDSA44(), "ML-DSA-65": mldsa.MLDSA65(), "ML-DSA-87": mldsa.MLDSA87()} {
			keysBy[name] = must(mldsa.GenerateKey(p))
		}
		for _, name := range []string{"SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s"} {
			id, _ := alg.SLHDSAID(name)
			_, priv, err := slhdsa.GenerateKey(rand.Reader, id)
			if err != nil {
				t.Fatal(err)
			}
			keysBy[name] = &priv
		}
	})
	return keysBy
}

// makeToken signs header/payload JSON with priv.
func makeToken(t *testing.T, a *alg.Algorithm, priv any, header, payload string) string {
	t.Helper()
	in := b64.EncodeURL([]byte(header)) + "." + b64.EncodeURL([]byte(payload))
	sig, err := a.Sign(nil, priv, []byte(in), nil)
	if err != nil {
		t.Fatalf("%s sign: %v", a.Name, err)
	}
	return in + "." + b64.EncodeURL(sig)
}

func TestRoundTripAllAlgorithms(t *testing.T) {
	keys := testKeys(t)
	for _, a := range alg.All() {
		if a.Family == alg.FamNone || a.NoSign {
			continue
		}
		t.Run(a.Name, func(t *testing.T) {
			priv, ok := keys[a.Name]
			if !ok {
				t.Fatalf("no test key for %s", a.Name)
			}
			tok := makeToken(t, a, priv, `{"alg":"`+a.Name+`"}`, `{"sub":"x"}`)
			parsed, err := jws.Parse(tok)
			if err != nil {
				t.Fatal(err)
			}
			// Verify with a public key that has been through JWK marshal + parse.
			pubForm := alg.PublicOf(priv)
			includePriv := false
			if _, sym := priv.(alg.HMACKey); sym {
				includePriv = true
			}
			j, err := jwk.Marshal(pubForm, "", "", "", includePriv)
			if err != nil {
				t.Fatal(err)
			}
			k, err := jwk.Parse(j)
			if err != nil {
				t.Fatalf("parse %s: %v", j, err)
			}
			tp, _ := jwk.ThumbprintOf(pubForm)
			if tp != k.Thumbprint {
				t.Errorf("thumbprint differs after JWK round trip")
			}
			res, err := jws.Verify(parsed, []*jwk.Key{k}, jws.Policy{})
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			if res.Alg != a {
				t.Errorf("verified as %s", res.Alg)
			}
			// Private JWK round trip, where there is a private form.
			if _, sym := priv.(alg.HMACKey); !sym {
				pj, err := jwk.Marshal(priv, "", "", "", true)
				if err != nil {
					t.Fatal(err)
				}
				pk, err := jwk.Parse(pj)
				if err != nil {
					t.Fatalf("parse private %s: %v", a.Name, err)
				}
				if pk.Thumbprint != k.Thumbprint || !alg.IsPrivate(pk.Key) {
					t.Errorf("private JWK round trip lost information")
				}
			}
			// A flipped bit in the signature must fail.
			parsed.Signature[0] ^= 0x80
			if _, err := jws.Verify(parsed, []*jwk.Key{k}, jws.Policy{}); jws.KindOf(err) != jws.KindSignature {
				t.Errorf("tampered signature: got %v", err)
			}
		})
	}
}

func TestPEMRoundTrip(t *testing.T) {
	keys := testKeys(t)
	for _, name := range []string{"RS256", "ES256", "ES256K", "Ed25519", "Ed448", "ML-DSA-65", "SLH-DSA-SHA2-128s"} {
		t.Run(name, func(t *testing.T) {
			priv := keys[name]
			var der []byte
			var err error
			switch k := priv.(type) {
			case *secp256k1.PrivateKey:
				// x509 cannot marshal secp256k1; build SEC1 by hand.
				der, err = asn1.Marshal(struct {
					Version    int
					PrivateKey []byte
					Curve      asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
				}{1, k.Serialize(), asn1.ObjectIdentifier{1, 3, 132, 0, 10}})
				der = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
			case ed448.PrivateKey, *slhdsa.PrivateKey:
				return // covered by circl's pki; marshal path differs
			default:
				der, err = x509.MarshalPKCS8PrivateKey(k)
				der = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
			}
			if err != nil {
				t.Fatal(err)
			}
			got, _, err := jwk.ParseKeyData(der, "test")
			if err != nil {
				t.Fatal(err)
			}
			want, _ := jwk.ThumbprintOf(priv)
			if got[0].Thumbprint != want {
				t.Errorf("PEM-loaded key thumbprint mismatch")
			}
		})
	}
}

func verifyErr(t *testing.T, tok string, keys []*jwk.Key, p jws.Policy) (*jws.Result, error) {
	t.Helper()
	parsed, err := jws.Parse(tok)
	if err != nil {
		t.Fatal(err)
	}
	return jws.Verify(parsed, keys, p)
}

func TestNegativeCases(t *testing.T) {
	keys := testKeys(t)
	rsaKey := keys["RS256"].(*rsa.PrivateKey)
	rsaPub, _ := jwk.FromGoKey(&rsaKey.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: mustPKIX(t, &rsaKey.PublicKey)})
	hs := mustLookup(t, "HS256")

	t.Run("alg-confusion-hs256-with-rsa-public-key", func(t *testing.T) {
		tok := makeToken(t, hs, alg.HMACKey(pubPEM), `{"alg":"HS256"}`, `{}`)
		_, err := verifyErr(t, tok, []*jwk.Key{rsaPub}, jws.Policy{})
		if jws.KindOf(err) != jws.KindKey {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("none-refused", func(t *testing.T) {
		tok := b64.EncodeURL([]byte(`{"alg":"none"}`)) + "." + b64.EncodeURL([]byte(`{}`)) + "."
		if _, err := verifyErr(t, tok, nil, jws.Policy{}); jws.KindOf(err) != jws.KindPolicy {
			t.Fatalf("got %v", err)
		}
		res, err := verifyErr(t, tok, nil, jws.Policy{AllowNone: true})
		if err != nil || !strings.Contains(strings.Join(append(res.Warnings, res.HeaderWarnings...), " "), "UNSECURED") {
			t.Fatalf("allow-none: %v %v", res, err)
		}
	})
	t.Run("padded-base64", func(t *testing.T) {
		tok := makeToken(t, mustLookup(t, "RS256"), rsaKey, `{"alg":"RS256","x":1}`, `{"a":1}`)
		parts := strings.Split(tok, ".")
		tok = parts[0] + "=." + parts[1] + "." + parts[2] // header length is not a multiple of 3
		if _, err := verifyErr(t, tok, []*jwk.Key{rsaPub}, jws.Policy{}); jws.KindOf(err) != jws.KindParse {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("mldsa-parameter-mismatch", func(t *testing.T) {
		// Header claims ML-DSA-65; the only key is ML-DSA-44.
		k44, _ := jwk.FromGoKey(keys["ML-DSA-44"].(*mldsa.PrivateKey).PublicKey())
		tok := makeToken(t, mustLookup(t, "ML-DSA-44"), keys["ML-DSA-44"], `{"alg":"ML-DSA-65"}`, `{}`)
		if _, err := verifyErr(t, tok, []*jwk.Key{k44}, jws.Policy{}); jws.KindOf(err) != jws.KindKey {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("crit", func(t *testing.T) {
		tok := makeToken(t, mustLookup(t, "RS256"), rsaKey, `{"alg":"RS256","crit":["exp-x"],"exp-x":1}`, `{}`)
		if _, err := verifyErr(t, tok, []*jwk.Key{rsaPub}, jws.Policy{}); jws.KindOf(err) != jws.KindPolicy {
			t.Fatalf("got %v", err)
		}
		res, err := verifyErr(t, tok, []*jwk.Key{rsaPub}, jws.Policy{IgnoreUnknownCrit: true})
		if err != nil || !strings.Contains(strings.Join(append(res.Warnings, res.HeaderWarnings...), " "), `UNKNOWN CRIT "exp-x" IGNORED`) {
			t.Fatalf("ignore-unknown-crit: %v %v", res, err)
		}
		tok = makeToken(t, mustLookup(t, "RS256"), rsaKey, `{"alg":"RS256","crit":["alg"]}`, `{}`)
		if _, err := verifyErr(t, tok, []*jwk.Key{rsaPub}, jws.Policy{IgnoreUnknownCrit: true}); jws.KindOf(err) != jws.KindParse {
			t.Fatalf("crit listing a registered name: got %v", err)
		}
	})
	t.Run("b64-false", func(t *testing.T) {
		tok := makeToken(t, mustLookup(t, "RS256"), rsaKey, `{"alg":"RS256","b64":false,"crit":["b64"]}`, `{}`)
		if _, err := verifyErr(t, tok, []*jwk.Key{rsaPub}, jws.Policy{}); jws.KindOf(err) != jws.KindUnsupported {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("ecdsa-der-signature", func(t *testing.T) {
		p256 := keys["ES256"].(*ecdsa.PrivateKey)
		in := b64.EncodeURL([]byte(`{"alg":"ES256"}`)) + "." + b64.EncodeURL([]byte(`{}`))
		der, _ := ecdsa.SignASN1(rand.Reader, p256, digest256(in))
		k, _ := jwk.FromGoKey(&p256.PublicKey)
		if _, err := verifyErr(t, in+"."+b64.EncodeURL(der), []*jwk.Key{k}, jws.Policy{}); jws.KindOf(err) != jws.KindSignature {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("duplicate-header-member", func(t *testing.T) {
		tok := makeToken(t, mustLookup(t, "RS256"), rsaKey, `{"alg":"RS256","alg":"none"}`, `{}`)
		if _, err := verifyErr(t, tok, []*jwk.Key{rsaPub}, jws.Policy{}); jws.KindOf(err) != jws.KindParse {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("weak-rsa", func(t *testing.T) {
		t.Setenv("GODEBUG", "rsa1024min=0")
		small, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Skip("cannot generate RSA-1024:", err)
		}
		k, _ := jwk.FromGoKey(&small.PublicKey)
		tok := makeToken(t, mustLookup(t, "RS256"), small, `{"alg":"RS256"}`, `{}`)
		if _, err := verifyErr(t, tok, []*jwk.Key{k}, jws.Policy{}); jws.KindOf(err) != jws.KindPolicy {
			t.Fatalf("got %v", err)
		}
		res, err := verifyErr(t, tok, []*jwk.Key{k}, jws.Policy{AllowWeak: true})
		if err != nil || !strings.Contains(strings.Join(append(res.Warnings, res.HeaderWarnings...), " "), "WEAK:") {
			t.Fatalf("allow-weak: %v %v", res, err)
		}
	})
	t.Run("short-hmac-secret", func(t *testing.T) {
		k := &jwk.Key{Key: alg.HMACKey("short")}
		tok := makeToken(t, hs, alg.HMACKey("short"), `{"alg":"HS256"}`, `{}`)
		if _, err := verifyErr(t, tok, []*jwk.Key{k}, jws.Policy{}); jws.KindOf(err) != jws.KindPolicy {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("draft-alg-refusal", func(t *testing.T) {
		priv := keys["SLH-DSA-SHA2-128s"]
		k, _ := jwk.FromGoKey(alg.PublicOf(priv))
		tok := makeToken(t, mustLookup(t, "SLH-DSA-SHA2-128s"), priv, `{"alg":"SLH-DSA-SHA2-128s"}`, `{}`)
		res, err := verifyErr(t, tok, []*jwk.Key{k}, jws.Policy{})
		if err != nil || !strings.Contains(strings.Join(append(res.Warnings, res.HeaderWarnings...), " "), "DRAFT:") {
			t.Fatalf("draft accepted by default with warning: %v %v", res, err)
		}
		if _, err := verifyErr(t, tok, []*jwk.Key{k}, jws.Policy{NoDraftAlgs: true}); jws.KindOf(err) != jws.KindPolicy {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("kid-selection", func(t *testing.T) {
		other, _ := rsa.GenerateKey(rand.Reader, 2048)
		ko, _ := jwk.FromGoKey(&other.PublicKey)
		ko.KID = "other"
		kr, _ := jwk.FromGoKey(&rsaKey.PublicKey)
		kr.KID = "right"
		tok := makeToken(t, mustLookup(t, "RS256"), rsaKey, `{"alg":"RS256","kid":"right"}`, `{}`)
		res, err := verifyErr(t, tok, []*jwk.Key{ko, kr}, jws.Policy{})
		if err != nil || res.Key.KID != "right" {
			t.Fatalf("got %v %v", res, err)
		}
		tok = makeToken(t, mustLookup(t, "RS256"), rsaKey, `{"alg":"RS256","kid":"missing"}`, `{}`)
		if _, err := verifyErr(t, tok, []*jwk.Key{ko, kr}, jws.Policy{}); jws.KindOf(err) != jws.KindKey {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("jwk-alg-restricts", func(t *testing.T) {
		k, _ := jwk.FromGoKey(&rsaKey.PublicKey)
		k.Alg = "PS256"
		tok := makeToken(t, mustLookup(t, "RS256"), rsaKey, `{"alg":"RS256"}`, `{}`)
		if _, err := verifyErr(t, tok, []*jwk.Key{k}, jws.Policy{}); jws.KindOf(err) != jws.KindKey {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("deprecated-eddsa-warns", func(t *testing.T) {
		ed := keys["Ed25519"].(ed25519.PrivateKey)
		k, _ := jwk.FromGoKey(ed.Public())
		tok := makeToken(t, mustLookup(t, "EdDSA"), ed, `{"alg":"EdDSA"}`, `{}`)
		res, err := verifyErr(t, tok, []*jwk.Key{k}, jws.Policy{})
		if err != nil || !strings.Contains(strings.Join(append(res.Warnings, res.HeaderWarnings...), " "), "DEPRECATED:") {
			t.Fatalf("got %v %v", res, err)
		}
	})
}

func mustLookup(t *testing.T, name string) *alg.Algorithm {
	t.Helper()
	a, ok := alg.Lookup(name)
	if !ok {
		t.Fatalf("no alg %s", name)
	}
	return a
}

func mustPKIX(t *testing.T, k any) []byte {
	t.Helper()
	b, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func digest256(s string) []byte {
	a, _ := alg.Lookup("ES256")
	h := a.Hash.New()
	h.Write([]byte(s))
	return h.Sum(nil)
}
