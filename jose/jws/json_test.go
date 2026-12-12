package jws_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"go.pennock.tech/jwt/internal/b64"
	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/jose/jwk"
	"go.pennock.tech/jwt/jose/jws"
)

// TestCookbookJSON verifies every JSON serialization in RFC 7520 §4,
// including 4.6 (an unprotected header member), 4.7 (only the payload
// protected) and 4.8 (three signatures by different keys).
func TestCookbookJSON(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(corpus, "cookbook/jws/4_*.json"))
	if len(files) != 8 {
		t.Fatalf("expected 8 cookbook files, found %d", len(files))
	}
	for _, f := range files {
		name := filepath.Base(f)
		var c struct {
			Input struct {
				Key     json.RawMessage `json:"key"`
				Payload string          `json:"payload"`
			} `json:"input"`
			Output map[string]json.RawMessage `json:"output"`
		}
		if err := json.Unmarshal(readFile(t, "cookbook/jws/"+name), &c); err != nil {
			t.Fatal(err)
		}
		var keyDocs []json.RawMessage
		if json.Unmarshal(c.Input.Key, &keyDocs) != nil {
			keyDocs = []json.RawMessage{c.Input.Key}
		}
		var keys []*jwk.Key
		for _, d := range keyDocs {
			k, err := jwk.Parse(d)
			if err != nil {
				t.Fatal(err)
			}
			keys = append(keys, k.Public())
		}
		for _, form := range []string{"json", "json_flat"} {
			out, ok := c.Output[form]
			if !ok {
				continue
			}
			t.Run(name+"/"+form, func(t *testing.T) {
				toks, err := jws.ParseAll(string(out))
				if err != nil {
					t.Fatal(err)
				}
				wantForm := jws.FormGeneral
				if form == "json_flat" {
					wantForm = jws.FormFlattened
				}
				if len(toks) != len(keys) {
					t.Fatalf("%d signatures, %d keys", len(toks), len(keys))
				}
				if len(toks) > 1 {
					if _, err := jws.Parse(string(out)); !errors.Is(err, jws.ErrMultipleSignatures) {
						t.Errorf("Parse of %d signatures: got %v", len(toks), err)
					}
				}
				for i, tok := range toks {
					if tok.Form != wantForm || tok.SigIndex != i+1 || tok.SigCount != len(toks) {
						t.Errorf("form %q, signature %d of %d", tok.Form, tok.SigIndex, tok.SigCount)
					}
					_, err := jws.Verify(tok, keys[i:i+1], jws.Policy{})
					if strings.HasPrefix(name, "4_5") {
						if jws.KindOf(err) != jws.KindParse || !strings.Contains(err.Error(), "detached") {
							t.Fatalf("no payload member: want a detached-payload parse error, got %v", err)
						}
						if err := tok.WithPayload([]byte(c.Input.Payload)); err != nil {
							t.Fatal(err)
						}
						_, err = jws.Verify(tok, keys[i:i+1], jws.Policy{})
					} else if err := tok.WithPayload(nil); !errors.Is(err, jws.ErrAttachedPayload) {
						t.Errorf("detached payload for an attached one: got %v", err)
					}
					if err != nil {
						t.Fatalf("signature %d: %v", i+1, err)
					}
					// With another signature's key it must fail.
					if len(keys) > 1 {
						other := keys[(i+1)%len(keys)]
						if _, err := jws.Verify(tok, []*jwk.Key{other}, jws.Policy{}); err == nil {
							t.Errorf("signature %d verified with key %d", i+1, (i+1)%len(keys)+1)
						}
					}
				}
				if strings.HasPrefix(name, "4_6") || strings.HasPrefix(name, "4_7") {
					h := &toks[0].Header
					if !h.Has("kid") || h.Protected("kid") {
						t.Errorf("kid: present %v, protected %v; want present and unprotected", h.Has("kid"), h.Protected("kid"))
					}
					if !h.Has("alg") || h.Protected("alg") != strings.HasPrefix(name, "4_6") {
						t.Errorf("alg: protected %v", h.Protected("alg"))
					}
				}
			})
		}
	}
}

// TestJSONMalformed checks that each defect in a JSON serialization is
// found, with a reason, rather than being ignored.
func TestJSONMalformed(t *testing.T) {
	key, err := jwk.Parse([]byte(`{"kty":"oct","k":"` + b64.EncodeURL([]byte("0123456789abcdef0123456789abcdef")) + `","alg":"HS256"}`))
	if err != nil {
		t.Fatal(err)
	}
	hs, _ := alg.Lookup("HS256")
	enc := func(s string) string { return b64.EncodeURL([]byte(s)) }
	sign := func(prot, payload string) string {
		sig, err := hs.Sign(nil, key.Key, []byte(prot+"."+payload), nil)
		if err != nil {
			t.Fatal(err)
		}
		return b64.EncodeURL(sig)
	}
	prot := enc(`{"alg":"HS256"}`)
	pay := enc(`{"sub":"x"}`)
	sig := sign(prot, pay)
	flat := func(extra string) string {
		return fmt.Sprintf(`{"protected":%q,"payload":%q,"signature":%q%s}`, prot, pay, sig, extra)
	}
	noAlgProt := enc(`{"kid":"k1"}`)
	critProt := enc(`{"alg":"HS256","crit":["exp"]}`)
	tests := []struct {
		name, raw string
		want      string // "" for ok, else "parse-error", or a kind then a reason
	}{
		{"flattened ok", flat(""), ""},
		{"unprotected kid", flat(`,"header":{"kid":"k1"}`), ""},
		{"ignored member", flat(`,"other":1`), ""},
		{"general ok", fmt.Sprintf(`{"payload":%q,"signatures":[{"protected":%q,"signature":%q}]}`, pay, prot, sig), ""},
		{"alg only unprotected", fmt.Sprintf(`{"payload":%q,"header":{"alg":"HS256"},"signature":%q}`, pay, sign("", pay)), ""},
		{"pretty-printed", "{\n  \"protected\": \"" + prot + "\",\n  \"payload\": \"" + pay + "\",\n  \"signature\": \"" + sig + "\"\n}\n", ""},

		{"unprotected header changed is still signed", flat(`,"header":{"kid":"changed"}`), ""},
		{"payload changed", fmt.Sprintf(`{"protected":%q,"payload":%q,"signature":%q}`, prot, enc(`{"sub":"y"}`), sig), "signature"},
		{"duplicate member", strings.Replace(flat(""), `{"protected"`, `{"protected":"x","protected"`, 1), "parse:duplicate"},
		{"signatures beside flattened", flat(`,"signatures":[{"signature":"AA"}]`), "parse:beside"},
		{"member in both headers", flat(`,"header":{"alg":"HS256"}`), "parse:both"},
		{"crit unprotected", flat(`,"header":{"crit":["exp"],"exp":1}`), "parse:crit"},
		{"crit protected names an unprotected member", fmt.Sprintf(`{"protected":%q,"header":{"exp":1},"payload":%q,"signature":%q}`, critProt, pay, sign(critProt, pay)), "policy:exp"},
		{"header not an object", flat(`,"header":"kid"`), "parse:object"},
		{"duplicate in unprotected", flat(`,"header":{"kid":"a","kid":"b"}`), "parse:duplicate"},
		{"no alg anywhere", fmt.Sprintf(`{"protected":%q,"payload":%q,"signature":%q}`, noAlgProt, pay, sign(noAlgProt, pay)), "parse:alg"},
		{"no header at all", fmt.Sprintf(`{"payload":%q,"signature":%q}`, pay, sig), "parse:header"},
		{"empty protected", fmt.Sprintf(`{"protected":"","header":{"alg":"HS256"},"payload":%q,"signature":%q}`, pay, sign("", pay)), "parse:empty"},
		{"no signature", fmt.Sprintf(`{"protected":%q,"payload":%q}`, prot, pay), "parse:signature"},
		{"no payload", fmt.Sprintf(`{"protected":%q,"signature":%q}`, prot, sig), "parse:detached"},
		{"padded payload", fmt.Sprintf(`{"protected":%q,"payload":%q,"signature":%q}`, prot, enc("{}")+"=", sig), "parse:"},
		{"payload not a string", fmt.Sprintf(`{"protected":%q,"payload":{},"signature":%q}`, prot, sig), "parse-error"},
		{"signatures empty", fmt.Sprintf(`{"payload":%q,"signatures":[]}`, pay), "parse-error"},
		{"signatures not an array", fmt.Sprintf(`{"payload":%q,"signatures":{}}`, pay), "parse-error"},
		{"not an object", `["x"]`, "parse-error"},
		{"truncated", flat("")[:40], "parse-error"},
		{"trailing garbage", flat("") + "x", "parse-error"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			toks, perr := jws.ParseAll(tc.raw)
			if tc.want == "parse-error" {
				if perr == nil {
					t.Fatalf("parsed: %+v", toks[0].Problems)
				}
				return
			}
			if perr != nil {
				t.Fatal(perr)
			}
			_, err := jws.Verify(toks[0], []*jwk.Key{key}, jws.Policy{})
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			kind, reason, _ := strings.Cut(tc.want, ":")
			if err == nil {
				t.Fatalf("verified; want %s (%s)", kind, reason)
			}
			if jws.KindOf(err).String() != kind || !strings.Contains(err.Error(), reason) {
				t.Fatalf("got %s: %v; want %s containing %q", jws.KindOf(err), err, kind, reason)
			}
		})
	}
}
