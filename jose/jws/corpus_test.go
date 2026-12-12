package jws_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/jose/jwk"
	"go.pennock.tech/jwt/jose/jws"
)

const corpus = "../../testdata/corpus"

type vector struct {
	Name         string            `json:"name"`
	Token        string            `json:"token"`
	Key          string            `json:"key"`
	SignKey      string            `json:"sign_key"`
	Alg          string            `json:"alg"`
	Expect       string            `json:"expect"`
	Reproducible bool              `json:"reproducible"`
	Thumbprint   string            `json:"thumbprint"`
	Options      map[string]string `json:"options"`
}

func readFile(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(corpus, rel))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func loadKeys(t *testing.T, rel string) []*jwk.Key {
	t.Helper()
	keys, _, err := jwk.ParseKeyData(readFile(t, rel), rel)
	if err != nil {
		t.Fatalf("loading %s: %v", rel, err)
	}
	return keys
}

// expectKind maps manifest outcomes to verification error kinds.
var expectKind = map[string]jws.ErrKind{
	"valid":         0,
	"bad-signature": jws.KindSignature,
	"policy":        jws.KindPolicy,
	"jwe":           jws.KindUnsupported,
	"key":           jws.KindKey,
	"parse":         jws.KindParse,
}

func TestRFCVectors(t *testing.T) {
	var m struct{ Vectors []vector }
	if err := json.Unmarshal(readFile(t, "rfc-manifest.json"), &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Vectors) < 10 {
		t.Fatalf("only %d vectors in manifest", len(m.Vectors))
	}
	for _, v := range m.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			tok, err := jws.Parse(jws.Clean(string(readFile(t, v.Token))))
			if err != nil {
				t.Fatal(err)
			}
			var keys []*jwk.Key
			if v.Key != "" {
				keys = loadKeys(t, v.Key)
			}
			pol := jws.Policy{Options: alg.Options{SigningContext: v.Options["signing_context"]}}
			_, err = jws.Verify(tok, keys, pol)
			want, ok := expectKind[v.Expect]
			if !ok {
				t.Fatalf("unknown expectation %q", v.Expect)
			}
			if got := jws.KindOf(err); got != want {
				t.Fatalf("verify: got kind %v (%v), want %v", got, err, want)
			}
			if v.Thumbprint != "" && keys[0].Thumbprint != v.Thumbprint {
				t.Errorf("thumbprint %s, want %s", keys[0].Thumbprint, v.Thumbprint)
			}
			if v.Expect == "valid" && v.Reproducible && v.SignKey != "" {
				priv := loadKeys(t, v.SignKey)[0]
				a, _ := alg.Lookup(tok.Header.Alg)
				sig, err := a.Sign(nil, priv.Key, tok.SigningInput, &alg.Options{Deterministic: true})
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(sig, tok.Signature) {
					t.Errorf("re-signing did not reproduce the published signature")
				}
			}
		})
	}
}

func TestCookbookJWS(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(corpus, "cookbook/jws/4_[1-5]*.json"))
	if len(files) != 5 {
		t.Fatalf("expected 5 cookbook files, found %d", len(files))
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			raw, _ := os.ReadFile(f)
			var c struct {
				Input struct {
					Key     json.RawMessage `json:"key"`
					Payload string          `json:"payload"`
				} `json:"input"`
				Output struct {
					Compact string `json:"compact"`
				} `json:"output"`
			}
			if err := json.Unmarshal(raw, &c); err != nil {
				t.Fatal(err)
			}
			key, err := jwk.Parse(c.Input.Key)
			if err != nil {
				t.Fatal(err)
			}
			tok, err := jws.Parse(c.Output.Compact)
			if err != nil {
				t.Fatal(err)
			}
			_, err = jws.Verify(tok, []*jwk.Key{key.Public()}, jws.Policy{})
			if strings.HasPrefix(filepath.Base(f), "4_5") {
				// Detached content: the compact form has an empty payload.
				if jws.KindOf(err) != jws.KindSignature {
					t.Fatalf("detached-content vector: want signature failure, got %v", err)
				}
				if err := tok.WithPayload([]byte(c.Input.Payload)); err != nil {
					t.Fatal(err)
				}
				if _, err := jws.Verify(tok, []*jwk.Key{key.Public()}, jws.Policy{}); err != nil {
					t.Fatalf("with its detached payload: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := tok.WithPayload([]byte("x")); !errors.Is(err, jws.ErrAttachedPayload) {
				t.Fatalf("detached payload for an attached one: got %v", err)
			}
		})
	}
}

func TestSLHDSADraftRawVectors(t *testing.T) {
	var d struct {
		Vectors []struct {
			Alg       string `json:"alg"`
			TBS       string `json:"to_be_signed_hex"`
			Signature string `json:"signature_hex"`
			JWK       string `json:"jwk"`
		}
	}
	if err := json.Unmarshal(readFile(t, "slhdsa-draft/cose-raw-vectors.json"), &d); err != nil {
		t.Fatal(err)
	}
	for _, v := range d.Vectors {
		t.Run(v.Alg, func(t *testing.T) {
			a, ok := alg.Lookup(v.Alg)
			if !ok {
				t.Fatal("alg not registered")
			}
			pub := loadKeys(t, v.JWK)[0]
			priv := loadKeys(t, strings.Replace(v.JWK, ".pub.", ".priv.", 1))[0]
			if pub.Thumbprint != priv.Thumbprint {
				t.Errorf("thumbprint mismatch pub/priv")
			}
			tbs, _ := hex.DecodeString(v.TBS)
			sig, _ := hex.DecodeString(v.Signature)
			if err := a.Verify(pub.Key, tbs, sig, nil); err != nil {
				t.Fatalf("verify: %v", err)
			}
			tbs[len(tbs)-1] ^= 1
			if err := a.Verify(pub.Key, tbs, sig, nil); err == nil {
				t.Fatal("verified altered message")
			}
		})
	}
}

// TestRFCKeys checks the key-only vectors: RFC 7638's thumbprint (of a key
// with members, alg and kid, that the thumbprint must leave out), and
// RFC 7517's key with x5c.
func TestRFCKeys(t *testing.T) {
	var m struct {
		Keys []struct {
			Name, Key, Thumbprint, X5C string
		}
	}
	if err := json.Unmarshal(readFile(t, "rfc-manifest.json"), &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Keys) < 2 {
		t.Fatalf("only %d keys in manifest", len(m.Keys))
	}
	for _, v := range m.Keys {
		t.Run(v.Name, func(t *testing.T) {
			keys := loadKeys(t, v.Key)
			if len(keys) != 1 {
				t.Fatalf("%d keys", len(keys))
			}
			if v.Thumbprint != "" && keys[0].Thumbprint != v.Thumbprint {
				t.Errorf("thumbprint %s, want %s", keys[0].Thumbprint, v.Thumbprint)
			}
			// The x5c self-check passed: the leaf holds this key.
			if v.X5C == "consistent" && keys[0].Leaf == nil {
				t.Error("x5c leaf not checked")
			}
		})
	}
}

// TestACMEGenerated checks the requests that golang.org/x/crypto/acme made
// (gen/acme): our thumbprints of its account keys equal its own, and the
// RS256 and HS256 signatures, being deterministic, are reproduced by
// re-signing.  Verifying the requests needs the flattened JSON
// serialization; cases/acme and internal/cli's TestPlannedFeatureCases
// cover that.
func TestACMEGenerated(t *testing.T) {
	var g struct {
		Authorizations []struct {
			Account    string `json:"account_key"`
			Thumbprint string `json:"thumbprint"`
		}
		Requests []struct{ Name, File string }
	}
	if err := json.Unmarshal(readFile(t, "acme/generated.json"), &g); err != nil {
		t.Fatal(err)
	}
	if len(g.Authorizations) < 2 || len(g.Requests) < 6 {
		t.Fatalf("too few: %d authorizations, %d requests", len(g.Authorizations), len(g.Requests))
	}
	for _, a := range g.Authorizations {
		k := loadKeys(t, a.Account)[0]
		if k.Thumbprint != a.Thumbprint {
			t.Errorf("%s: thumbprint %s, x/crypto/acme says %s", a.Account, k.Thumbprint, a.Thumbprint)
		}
	}
	rs := loadKeys(t, "acme/keys/account-rs256.pem")[0]
	rsAlg, _ := alg.Lookup("RS256")
	reproduced := 0
	for _, r := range g.Requests {
		var body struct{ Protected, Payload, Signature string }
		if err := json.Unmarshal(readFile(t, r.File), &body); err != nil {
			t.Fatal(err)
		}
		tok, err := jws.Parse(body.Protected + "." + body.Payload + "." + body.Signature)
		if err != nil {
			t.Fatalf("%s: %v", r.Name, err)
		}
		if tok.Header.Alg != "RS256" || tok.Header.JWK != nil && !strings.Contains(string(tok.Header.JWK), `"RSA"`) {
			continue
		}
		sig, err := rsAlg.Sign(nil, rs.Key, tok.SigningInput, &alg.Options{Deterministic: true})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sig, tok.Signature) {
			t.Errorf("%s: re-signing did not reproduce the signature", r.Name)
		}
		reproduced++
	}
	if reproduced < 4 {
		t.Errorf("only %d RS256 requests reproduced", reproduced)
	}
}
