// Command cases writes the negative (and matching positive) test cases for
// the features planned in FUTURE.md: detached payloads, JWK certificate
// self-checks, future iat, expected jti, and ACME requests (RFC 8555).
//
// Usage: go run . CORPUS_DIR
//
// It uses only the standard library, never this repository's JOSE code,
// so a case cannot agree with a bug in what it tests.  Every case is
// signed correctly apart from the one fault it names, so that it cannot
// fail for some other reason.  Only deterministic algorithms are used
// (RS256, HS256), and certificate templates are fixed, so regenerating
// reproduces every file byte for byte.
//
// Inputs: the ACME keys made by gen/acme, and the JOSE Cookbook's HMAC key.
package main

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // x5t is SHA-1 by definition
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// now is the clock the claims cases are written for: the fixed clock of
// the CLI tests (internal/cli fixedNow).
var now = time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)

type outcome struct {
	// Outcome names a jwt exit status: ok (0), parse (2), signature (3),
	// claims (4), key (5), unsupported (6), policy (7), untrusted (8),
	// usage (64).  An ACME inner JWS that does not bind the outer one is
	// a signature failure (3).
	Outcome string `json:"outcome"`
	// Reason says why, for a test to match against the message.
	Reason string `json:"reason,omitempty"`
}

type tcase struct {
	Name    string            `json:"name"`
	Feature string            `json:"feature"`
	What    string            `json:"what"`
	Input   map[string]string `json:"input"`
	Expect  outcome           `json:"expect"`
	// Today is what jwt does now, where that differs from Expect or the
	// feature is not there yet; absent when Expect already holds.
	Today *outcome `json:"today,omitempty"`
	// Decision marks an expectation that is a proposal, not settled.
	Decision string `json:"decision,omitempty"`
}

// written is a case as written to the manifest.
type written struct {
	tcase
	// Binding marks a signature outcome in which every signature verifies
	// but an ACME inner JWS does not bind the outer one.
	Binding bool `json:"binding,omitempty"`
}

var (
	out   string
	cases []written
)

func add(c tcase) {
	for _, o := range cases {
		if o.Name == c.Name {
			log.Fatalf("duplicate case %s", c.Name)
		}
	}
	w := written{tcase: c}
	if c.Expect.Outcome == "binding" {
		w.Expect.Outcome, w.Binding = "signature", true
	}
	cases = append(cases, w)
}

func today(o, why string) *outcome { return &outcome{o, why} }

// binding is the outcome of an ACME failure in which every signature
// verifies but the inner JWS does not bind the outer one: exit 3, decided
// 2026-12-12.  add makes it a signature outcome and marks the case.
func binding(why string) outcome { return outcome{"binding", why} }

func write(rel string, b []byte) string {
	p := filepath.Join(out, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		log.Fatal(err)
	}
	return rel
}

func writeText(rel, s string) string { return write(rel, []byte(s+"\n")) }

func writeJSON(rel string, v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		log.Fatal(err)
	}
	return write(rel, buf.Bytes())
}

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// js marshals v without HTML escaping and without a trailing newline.
func js(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		log.Fatal(err)
	}
	return bytes.TrimRight(buf.Bytes(), "\n")
}

type signer func(in []byte) []byte

func rs256(k *rsa.PrivateKey) signer {
	return func(in []byte) []byte {
		h := sha256.Sum256(in)
		return must(rsa.SignPKCS1v15(nil, k, crypto.SHA256, h[:]))
	}
}

func hs256(k []byte) signer {
	return func(in []byte) []byte {
		m := hmac.New(sha256.New, k)
		m.Write(in)
		return m.Sum(nil)
	}
}

// compact signs header and payload JSON (or raw bytes) in compact form.
func compact(hdr, payload []byte, s signer) string {
	in := b64u(hdr) + "." + b64u(payload)
	return in + "." + b64u(s([]byte(in)))
}

// flat is a flattened JSON serialization, as an ordered set of members.
type flat struct {
	Protected   string         `json:"protected,omitempty"`
	Header      map[string]any `json:"header,omitempty"`
	Payload     *string        `json:"payload,omitempty"`
	Signature   string         `json:"signature"`
	signingFrom string
}

func flatten(hdr, payload []byte, s signer) flat {
	p := b64u(payload)
	f := flat{Protected: b64u(hdr), Payload: &p}
	f.Signature = b64u(s([]byte(f.Protected + "." + p)))
	return f
}

func loadRSA(rel string) *rsa.PrivateKey {
	b := must(os.ReadFile(filepath.Join(out, rel)))
	blk, _ := pem.Decode(b)
	return must(x509.ParsePKCS8PrivateKey(blk.Bytes)).(*rsa.PrivateKey)
}

func rsaJWK(k *rsa.PublicKey) map[string]any {
	// Members in lexicographic order, as RFC 7638 thumbprints use them.
	return map[string]any{"e": b64u(big.NewInt(int64(k.E)).Bytes()), "kty": "RSA", "n": b64u(k.N.Bytes())}
}

func thumbprint(k *rsa.PublicKey) string {
	h := sha256.Sum256(js(rsaJWK(k)))
	return b64u(h[:])
}

func selfSigned(k *rsa.PrivateKey, cn string, notAfter time.Time) []byte {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
	}
	// RSA PKCS #1 v1.5 signing reads no randomness, so this is stable.
	return must(x509.CreateCertificate(nil, tmpl, tmpl, &k.PublicKey, k))
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: cases CORPUS_DIR")
	}
	out = os.Args[1]
	acct := loadRSA("acme/keys/account-rs256.pem")
	other := loadRSA("acme/keys/rollover-new-rs256.pem")
	eabKey := sha256.Sum256([]byte("go.pennock.tech/jwt test corpus: ACME EAB HMAC key"))
	var cb struct{ K string }
	if err := json.Unmarshal(must(os.ReadFile(filepath.Join(out, "cookbook/jwk/3_5.symmetric_key_mac_computation.json"))), &cb); err != nil {
		log.Fatal(err)
	}
	cbKey := must(base64.RawURLEncoding.DecodeString(cb.K))

	writeJSON("cases/keys/account-rs256.pub.jwk", rsaJWK(&acct.PublicKey))
	writeJSON("cases/keys/other-rs256.pub.jwk", rsaJWK(&other.PublicKey))

	detached(cbKey)
	x5c(acct, other)
	claims(cbKey)
	acmeCases(acct, other, eabKey[:])

	writeJSON("cases/manifest.json", map[string]any{
		"generated_by": "gen/cases",
		"now":          now.Format(time.RFC3339),
		"cases":        cases,
	})
}

func detached(key []byte) {
	const cbKey = "cookbook/jwk/3_5.symmetric_key_mac_computation.json"
	var c struct {
		Input  struct{ Payload string }
		Output struct {
			Compact  string
			JSON     json.RawMessage
			JSONFlat json.RawMessage `json:"json_flat"`
		}
	}
	if err := json.Unmarshal(must(os.ReadFile(filepath.Join(out, "cookbook/jws/4_5.signature_with_detached_content.json"))), &c); err != nil {
		log.Fatal(err)
	}
	pay := c.Input.Payload
	tok := writeText("cases/detached/cookbook-4.5.jws", c.Output.Compact)
	flatTok := write("cases/detached/cookbook-4.5.flattened.json", append(c.Output.JSONFlat, '\n'))
	genTok := write("cases/detached/cookbook-4.5.general.json", append(c.Output.JSON, '\n'))
	good := write("cases/detached/payload.txt", []byte(pay)) // exactly, no newline
	add(tcase{"detached-compact", "detached", "Cookbook 4.5 compact form with its detached payload",
		map[string]string{"token": tok, "key": cbKey, "payload": good}, outcome{"ok", ""}, nil, ""})
	add(tcase{"detached-flattened", "detached", "Cookbook 4.5 flattened JSON, which has no payload member",
		map[string]string{"token": flatTok, "key": cbKey, "payload": good}, outcome{"ok", ""}, nil, ""})
	add(tcase{"detached-general", "detached", "Cookbook 4.5 general JSON serialization (signatures array)",
		map[string]string{"token": genTok, "key": cbKey, "payload": good}, outcome{"ok", ""}, nil,
		"read, as jwt reads what it can: only --profile=acme refuses the general form"})
	wrong := write("cases/detached/payload-altered.txt", []byte(strings.Replace(pay, "Frodo", "Frodi", 1)))
	add(tcase{"detached-wrong-payload", "detached", "payload with one letter changed",
		map[string]string{"token": tok, "key": cbKey, "payload": wrong}, outcome{"signature", ""}, nil, ""})
	nl := write("cases/detached/payload-newline.txt", []byte(pay+"\n"))
	add(tcase{"detached-payload-newline", "detached", "payload file with a trailing newline (--diagnose should say so)",
		map[string]string{"token": tok, "key": cbKey, "payload": nl, "diagnose": "true"}, outcome{"signature", "trailing newline"}, nil, ""})
	enc := write("cases/detached/payload-base64url.txt", []byte(b64u([]byte(pay))))
	add(tcase{"detached-payload-encoded", "detached", "payload given base64url-encoded instead of raw",
		map[string]string{"token": tok, "key": cbKey, "payload": enc, "diagnose": "true"}, outcome{"signature", "base64url-decoded"}, nil, ""})
	add(tcase{"detached-no-payload", "detached", "empty payload segment and no payload given: must still fail",
		map[string]string{"token": tok, "key": cbKey}, outcome{"signature", ""}, nil, ""})
	var c44 struct{ Output struct{ Compact string } }
	if err := json.Unmarshal(must(os.ReadFile(filepath.Join(out, "cookbook/jws/4_4.hmac-sha2_integrity_protection.json"))), &c44); err != nil {
		log.Fatal(err)
	}
	attached := writeText("cases/detached/cookbook-4.4-attached.jws", c44.Output.Compact)
	add(tcase{"detached-payload-for-attached", "detached", "a payload given for a token that has its own payload",
		map[string]string{"token": attached, "key": cbKey, "payload": good}, outcome{"usage", "already has a payload"}, nil,
		"refuse rather than silently use either payload"})
	// RFC 7797 unencoded detached payload, signed correctly: still refused.
	hdr := js(map[string]any{"alg": "HS256", "b64": false, "crit": []string{"b64"}})
	in := b64u(hdr) + "." + pay
	b64f := writeText("cases/detached/b64-false.jws", b64u(hdr)+".."+b64u(hs256(key)([]byte(in))))
	add(tcase{"detached-b64-false", "detached", `RFC 7797 "b64": false detached payload, correctly signed`,
		map[string]string{"token": b64f, "key": cbKey, "payload": good}, outcome{"unsupported", "b64"}, nil,
		"FUTURE.md: no current plans for b64=false"})
}

func x5c(acct, other *rsa.PrivateKey) {
	tok := writeText("cases/x5c/token.jws", compact(js(map[string]any{"alg": "RS256"}), js(map[string]any{"sub": "x5c-test"}), rs256(acct)))
	leaf := selfSigned(acct, "account key", time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC))
	otherCert := selfSigned(other, "other key", time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC))
	expired := selfSigned(acct, "account key, expired", time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	std := base64.StdEncoding.EncodeToString
	t1 := func(d []byte) string { h := sha1.Sum(d); return b64u(h[:]) } //nolint:gosec
	t256 := func(d []byte) string { h := sha256.Sum256(d); return b64u(h[:]) }
	jwkWith := func(name string, extra map[string]any) string {
		k := rsaJWK(&acct.PublicKey)
		for m, v := range extra {
			k[m] = v
		}
		return writeJSON("cases/x5c/"+name+".jwk", k)
	}
	key := func(name, what string, extra map[string]any, exp outcome, td *outcome, dec string) {
		add(tcase{"x5c-" + name, "x5c", what, map[string]string{"token": tok, "key": jwkWith(name, extra)}, exp, td, dec})
	}
	key("consistent", "x5c leaf holds the JWK's key", map[string]any{"x5c": []string{std(leaf)}}, outcome{"ok", ""}, nil, "")
	key("other-key", "x5c leaf holds a different key from the JWK's",
		map[string]any{"x5c": []string{std(otherCert)}}, outcome{"key", "x5c"}, nil, "")
	key("x5t-ok", "x5c with matching x5t and x5t#S256",
		map[string]any{"x5c": []string{std(leaf)}, "x5t": t1(leaf), "x5t#S256": t256(leaf)}, outcome{"ok", ""}, nil, "")
	key("x5t-wrong", "x5t is the thumbprint of another certificate",
		map[string]any{"x5c": []string{std(leaf)}, "x5t": t1(otherCert)}, outcome{"key", "x5t"}, nil, "")
	key("x5t-s256-wrong", "x5t#S256 is the thumbprint of another certificate",
		map[string]any{"x5c": []string{std(leaf)}, "x5t#S256": t256(otherCert)}, outcome{"key", "x5t#S256"}, nil, "")
	key("x5t-s256-is-sha1", "x5t#S256 holds the SHA-1 thumbprint",
		map[string]any{"x5c": []string{std(leaf)}, "x5t#S256": t1(leaf)}, outcome{"key", "x5t#S256"}, nil, "")
	key("x5t-second-cert", "x5t names the second certificate in x5c, not the leaf",
		map[string]any{"x5c": []string{std(leaf), std(otherCert)}, "x5t#S256": t256(otherCert)}, outcome{"key", "x5t#S256"}, nil, "")
	key("leaf-not-first", "x5c lists the matching certificate second: the leaf must be first",
		map[string]any{"x5c": []string{std(otherCert), std(leaf)}}, outcome{"key", "x5c"}, nil, "")
	key("base64url", "x5c entry in base64url, not the standard base64 RFC 7517 requires",
		map[string]any{"x5c": []string{b64u(leaf)}}, outcome{"key", "base64"}, nil, "")
	key("empty", "x5c is an empty array", map[string]any{"x5c": []string{}}, outcome{"key", "x5c"}, nil, "")
	key("not-der", "x5c entry is base64 of something that is not a certificate",
		map[string]any{"x5c": []string{std([]byte("not a certificate"))}}, outcome{"key", "x5c"}, nil, "")
	key("x5t-only", "x5t#S256 without x5c: nothing to check it against",
		map[string]any{"x5t#S256": t256(otherCert)}, outcome{"ok", ""}, nil,
		"accept; --verbose notes that the thumbprint was not checked")
	key("expired-leaf", "x5c leaf matches but expired before the test clock",
		map[string]any{"x5c": []string{std(expired)}}, outcome{"ok", ""}, nil,
		"key load checks the key match only; --verbose notes the expiry (Phil, 2026-12-12)")
	// A key set: one key with a bad x5c beside a good one.
	good := rsaJWK(&acct.PublicKey)
	good["kid"] = "good"
	good["x5c"] = []string{std(leaf)}
	bad := rsaJWK(&acct.PublicKey)
	bad["kid"] = "bad"
	bad["x5c"] = []string{std(otherCert)}
	set := writeJSON("cases/x5c/set-one-bad.jwks", map[string]any{"keys": []any{bad, good}})
	kidTok := func(kid string) string {
		return writeText("cases/x5c/token-kid-"+kid+".jws", compact(js(map[string]any{"alg": "RS256", "kid": kid}), js(map[string]any{"sub": "x5c-test"}), rs256(acct)))
	}
	add(tcase{"x5c-set-good-kid", "x5c", "key set: the token's kid names the good key; the bad one is skipped with a note",
		map[string]string{"token": kidTok("good"), "key": set}, outcome{"ok", ""}, nil,
		"the skipped key is noted on failure or with --verbose, as other skipped keys are"})
	add(tcase{"x5c-set-bad-kid", "x5c", "key set: the token's kid names the key whose x5c does not match",
		map[string]string{"token": kidTok("bad"), "key": set}, outcome{"key", "x5c"}, nil, ""})
}

func claims(key []byte) {
	const cbKey = "cookbook/jwk/3_5.symmetric_key_mac_computation.json"
	hdr := js(map[string]any{"alg": "HS256", "kid": "018c0ae5-4d9b-471b-bfd6-eef314bc7037"})
	n := now.Unix()
	tok := func(dir, name string, payload []byte) string {
		return writeText("cases/"+dir+"/"+name+".jwt", compact(hdr, payload, hs256(key)))
	}
	iat := func(name, what, iatJSON, leeway string, extra map[string]string, exp outcome, td *outcome, dec string) {
		in := map[string]string{"token": tok("iat", name, []byte(`{"sub":"iat-test","iat":`+iatJSON+`}`)), "key": cbKey}
		if leeway != "" {
			in["leeway"] = leeway
		}
		for k, v := range extra {
			in[k] = v
		}
		add(tcase{"iat-" + name, "iat", what, in, exp, td, dec})
	}
	iat("now", "iat equal to now", fmt.Sprint(n), "", nil, outcome{"ok", ""}, nil, "")
	iat("past", "iat a second ago", fmt.Sprint(n-1), "", nil, outcome{"ok", ""}, nil, "")
	iat("future-1s", "iat one second ahead, no leeway", fmt.Sprint(n+1), "", nil, outcome{"claims", "iat"}, nil, "")
	iat("future-half-second", "iat half a second ahead (fractional NumericDate), no leeway", fmt.Sprintf("%d.5", n), "", nil,
		outcome{"claims", "iat"}, nil, "")
	iat("at-leeway", "iat exactly the leeway ahead", fmt.Sprint(n+30), "30s", nil, outcome{"ok", ""}, nil, "")
	iat("past-leeway", "iat one second beyond the leeway", fmt.Sprint(n+31), "30s", nil, outcome{"claims", "iat"}, nil, "")
	iat("future-ignore-exp", "iat in the future with --ignore-exp, which must not hide it", fmt.Sprint(n+3600), "",
		map[string]string{"ignore_exp": "true"}, outcome{"claims", "iat"}, nil, "")
	iat("not-number", "iat is a string", `"`+fmt.Sprint(n)+`"`, "", nil, outcome{"claims", "NumericDate"}, nil, "")
	iat("negative-leeway", "a negative --leeway would make every check stricter, or pass a future iat backwards",
		fmt.Sprint(n), "-1s", nil, outcome{"usage", "leeway"}, nil, "")

	jti := func(name, what, payload, want string, exp outcome, td *outcome, dec string) {
		add(tcase{"jti-" + name, "jti", what,
			map[string]string{"token": tok("jti", name, []byte(payload)), "key": cbKey, "jti": want}, exp, td, dec})
	}
	jti("match", "jti equals the expected value", `{"jti":"a1b2c3"}`, "a1b2c3", outcome{"ok", ""}, nil, "")
	jti("mismatch", "jti differs in the last character", `{"jti":"a1b2c4"}`, "a1b2c3", outcome{"claims", "jti"}, nil, "")
	jti("absent", "no jti claim", `{"sub":"x"}`, "a1b2c3", outcome{"claims", "jti is absent"}, nil, "")
	jti("case", "jti differs only in case", `{"jti":"A1B2C3"}`, "a1b2c3", outcome{"claims", "jti"}, nil, "")
	jti("number", "jti is the number 123, expected the string 123", `{"jti":123}`, "123", outcome{"claims", "not a string"}, nil, "")
	jti("unicode-normalization", "jti is NFC (é as one code point); expected NFD (e and a combining accent)",
		`{"jti":"café"}`, "café", outcome{"claims", "jti"}, nil, "exact code points, no normalization")
	jti("empty-expected", "an empty expected jti, which would otherwise check nothing", `{"jti":""}`, "",
		outcome{"usage", "non-empty"}, nil, "")
	jti("duplicate", "two jti members", `{"jti":"a1b2c3","jti":"zzz"}`, "a1b2c3", outcome{"claims", "duplicate"}, nil, "")
}

// acmeReq builds a flattened JWS from a protected header and payload.
func acmeReq(hdr map[string]any, payload []byte, s signer) flat {
	return flatten(js(hdr), payload, s)
}

func acmeCases(acct, other *rsa.PrivateKey, eab []byte) {
	const base = "https://acme.example"
	acctJWK := rsaJWK(&acct.PublicKey)
	otherJWK := rsaJWK(&other.PublicKey)
	acctPub := "cases/keys/account-rs256.pub.jwk"
	otherPub := "cases/keys/other-rs256.pub.jwk"
	nonce := b64u([]byte("nonce-case"))
	kid := base + "/acct/1"
	order := js(map[string]any{"identifiers": []any{map[string]any{"type": "dns", "value": "www.example.org"}}})
	jwkHdr := func() map[string]any {
		return map[string]any{"alg": "RS256", "jwk": acctJWK, "nonce": nonce, "url": base + "/new-acct"}
	}
	kidHdr := func() map[string]any {
		return map[string]any{"alg": "RS256", "kid": kid, "nonce": nonce, "url": base + "/new-order"}
	}
	save := func(name string, v any) string { return writeJSON("cases/acme/"+name+".json", v) }
	// What verify does today, without the ACME features: JSON is read,
	// but an embedded jwk is never used, and no ACME rule is applied.
	noKeys := today("usage", "the embedded jwk is not used")
	noRules := today("ok", "verifies as an ordinary JWS")
	todayOf := map[string]*outcome{
		"jwk-ok": noKeys, "jwk-private": noKeys, "jwk-not-signer": noKeys,
		"alg-mac": today("key", "the kid is the account URL, not the EAB key's"),
	}
	// Cases for the rules of RFC 8555 that only --profile=acme applies.
	profiled := map[string]bool{}
	for _, n := range []string{"general-json", "unprotected-header", "nonce-unprotected", "no-nonce", "no-url",
		"kid-and-jwk", "neither-kid-nor-jwk", "alg-mac"} {
		profiled[n] = true
	}
	acmeCase := func(name, feature, what string, in map[string]string, exp outcome, dec string) {
		if profiled[name] || feature != "acme" {
			in["acme"] = "true"
		}
		t := todayOf[name]
		if t == nil && in["acme"] == "true" {
			t = noRules
		}
		add(tcase{"acme-" + name, feature, what, in, exp, t, dec})
	}
	req := func(name, what string, body any, key string, exp outcome, dec string) {
		in := map[string]string{"token": save(name, body)}
		if key != "" {
			in["key"] = key
		}
		acmeCase(name, "acme", what, in, exp, dec)
	}
	newAcct := js(map[string]any{"termsOfServiceAgreed": true})

	// Good requests made here (the x/crypto/acme ones are in acme/).
	req("jwk-ok", "new account signed by the key in its jwk header", acmeReq(jwkHdr(), newAcct, rs256(acct)), "",
		outcome{"untrusted", "jwk"}, "")
	req("jwk-ok-pinned", "the same, with the account key given", acmeReq(jwkHdr(), newAcct, rs256(acct)), acctPub, outcome{"ok", ""}, "")
	req("kid-ok", "new order signed by the account (kid)", acmeReq(kidHdr(), order, rs256(acct)), acctPub, outcome{"ok", ""}, "")
	req("kid-no-key", "kid request with no key given: nothing to verify against",
		acmeReq(kidHdr(), order, rs256(acct)), "", outcome{"usage", "no keys"}, "")
	pag := kidHdr()
	pag["url"] = base + "/order/1"
	req("post-as-get", "POST-as-GET: an empty payload that is not a detached one", acmeReq(pag, nil, rs256(acct)), acctPub, outcome{"ok", ""}, "")

	// Serialization faults.
	c := compact(js(kidHdr()), order, rs256(acct))
	add(tcase{"acme-compact", "acme", "an ACME request in compact form, which RFC 8555 §6.2 does not allow",
		map[string]string{"token": writeText("cases/acme/compact.jws", c), "key": acctPub, "acme": "true"},
		outcome{"parse", "flattened JSON"}, noRules, "only under --profile=acme"})
	g := acmeReq(kidHdr(), order, rs256(acct))
	req("general-json", "general JSON serialization (signatures array)",
		map[string]any{"payload": g.Payload, "signatures": []any{map[string]any{"protected": g.Protected, "signature": g.Signature}}},
		acctPub, outcome{"parse", "flattened"}, "")
	u := acmeReq(kidHdr(), order, rs256(acct))
	u.Header = map[string]any{"x-note": "unprotected"}
	req("unprotected-header", "an unprotected header member beside a good protected header", u, acctPub, outcome{"parse", "unprotected"}, "")
	h := kidHdr()
	delete(h, "nonce")
	un := acmeReq(h, order, rs256(acct))
	un.Header = map[string]any{"nonce": nonce}
	req("nonce-unprotected", "the nonce in the unprotected header instead of the protected one", un, acctPub, outcome{"parse", "nonce"}, "")
	req("no-nonce", "no nonce", acmeReq(h, order, rs256(acct)), acctPub, outcome{"parse", "nonce"}, "")
	h = kidHdr()
	delete(h, "url")
	req("no-url", "no url", acmeReq(h, order, rs256(acct)), acctPub, outcome{"parse", "url"}, "")
	h = kidHdr()
	h["jwk"] = acctJWK
	req("kid-and-jwk", "both kid and jwk", acmeReq(h, order, rs256(acct)), acctPub, outcome{"parse", "kid"}, "")
	h = kidHdr()
	delete(h, "kid")
	req("neither-kid-nor-jwk", "neither kid nor jwk", acmeReq(h, order, rs256(acct)), acctPub, outcome{"parse", "kid"}, "")
	h = kidHdr()
	h["alg"] = "none"
	nf := acmeReq(h, order, func([]byte) []byte { return nil })
	req("alg-none", `alg "none" with an empty signature`, nf, acctPub, outcome{"policy", "none"}, "")
	h = kidHdr()
	h["alg"] = "HS256"
	req("alg-mac", "an outer request MACed with the EAB key: RFC 8555 §6.2 forbids MACs",
		acmeReq(h, order, hs256(eab)), "acme/keys/eab-hs256.jwk", outcome{"policy", "MAC"}, "")
	h = jwkHdr()
	priv := rsaJWK(&acct.PublicKey)
	priv["d"] = b64u(acct.D.Bytes())
	h["jwk"] = priv
	req("jwk-private", "the jwk header carries the private exponent d", acmeReq(h, newAcct, rs256(acct)), "",
		outcome{"parse", "private"}, "refuse, and never print d")
	req("jwk-not-signer", "the jwk header names one key, another key signed",
		acmeReq(jwkHdr(), newAcct, rs256(other)), "", outcome{"signature", ""}, "")
	req("jwk-pin-mismatch", "a good jwk-signed request, verified with another account key given",
		acmeReq(jwkHdr(), newAcct, rs256(acct)), otherPub, outcome{"signature", ""},
		"a given key pins the signer: never fall back to exit 8 with the jwk")
	req("kid-wrong-key", "kid request verified with another key", acmeReq(kidHdr(), order, rs256(acct)), otherPub, outcome{"signature", ""}, "")
	f := acmeReq(kidHdr(), order, rs256(acct))
	req("padded", "protected header with base64 padding", map[string]any{"protected": f.Protected + "=", "payload": f.Payload, "signature": f.Signature},
		acctPub, outcome{"parse", "padding"}, "")
	h = kidHdr()
	h["b64"] = false
	h["crit"] = []string{"b64"}
	req("b64-false", `"b64": false with crit`, acmeReq(h, order, rs256(acct)), acctPub, outcome{"unsupported", "b64"}, "")
	dup := fmt.Sprintf(`{"protected":%q,"protected":%q,"payload":%q,"signature":%q}`+"\n",
		f.Protected, b64u(js(jwkHdr())), *f.Payload, f.Signature)
	acmeCase("duplicate-member", "acme", "the request object has two protected members",
		map[string]string{"token": write("cases/acme/duplicate-member.json", []byte(dup)), "key": acctPub},
		outcome{"parse", "duplicate"}, "")
	req("extra-member", "a signatures member beside the flattened members",
		map[string]any{"protected": f.Protected, "payload": f.Payload, "signature": f.Signature, "signatures": []any{}},
		acctPub, outcome{"parse", "signatures"}, "")

	// External account binding (§7.3.4).
	eabInner := func(hdr map[string]any, payload []byte, s signer) flat { return flatten(js(hdr), payload, s) }
	eabHdr := func() map[string]any {
		return map[string]any{"alg": "HS256", "kid": "kid-eab-1", "url": base + "/new-acct"}
	}
	withEAB := func(inner any) []byte {
		return js(map[string]any{"termsOfServiceAgreed": true, "externalAccountBinding": inner})
	}
	eabCase := func(name, what string, inner any, exp outcome, dec string) {
		body := acmeReq(jwkHdr(), withEAB(inner), rs256(acct))
		acmeCase("eab-"+name, "acme-eab", what,
			map[string]string{"token": save("eab-"+name, body), "key": acctPub, "eab_key": "acme/keys/eab-hs256.jwk"},
			exp, dec)
	}
	eabCase("ok", "a good binding", eabInner(eabHdr(), js(acctJWK), hs256(eab)), outcome{"ok", ""}, "")
	eabCase("other-key", "the binding names another account key", eabInner(eabHdr(), js(otherJWK), hs256(eab)), binding("jwk"), "")
	h = eabHdr()
	h["url"] = base + "/new-order"
	eabCase("url", "inner url differs from the outer url", eabInner(h, js(acctJWK), hs256(eab)), binding("url"), "")
	h = eabHdr()
	h["nonce"] = nonce
	eabCase("nonce", "inner JWS has a nonce, which §7.3.4 forbids", eabInner(h, js(acctJWK), hs256(eab)), outcome{"parse", "nonce"}, "")
	h = eabHdr()
	h["alg"] = "RS256"
	eabCase("not-mac", "inner JWS signed with RS256, not a MAC", eabInner(h, js(acctJWK), rs256(acct)), outcome{"policy", "MAC"}, "")
	wrongMAC := sha256.Sum256([]byte("not the EAB key"))
	eabCase("wrong-mac-key", "inner MAC made with another key", eabInner(eabHdr(), js(acctJWK), hs256(wrongMAC[:])), outcome{"signature", ""}, "")
	h = eabHdr()
	h["kid"] = "kid-eab-2"
	eabCase("kid", "inner kid is not the EAB key's kid", eabInner(h, js(acctJWK), hs256(eab)), outcome{"key", "kid-eab-2"}, "")
	in := eabInner(eabHdr(), js(acctJWK), hs256(eab))
	in.Header = map[string]any{"x-note": "unprotected"}
	eabCase("unprotected", "inner JWS has an unprotected header", in, outcome{"parse", "unprotected"}, "")
	body := acmeReq(kidHdr(), withEAB(eabInner(eabHdr(), js(acctJWK), hs256(eab))), rs256(acct))
	acmeCase("eab-on-kid-request", "acme-eab", "a binding inside a kid-signed request (only new-account carries one)",
		map[string]string{"token": save("eab-on-kid-request", body), "key": acctPub, "eab_key": "acme/keys/eab-hs256.jwk"},
		outcome{"parse", "externalAccountBinding"}, "")

	// Key rollover (§7.3.5): inner signed by the new key, carrying its jwk.
	kcURL := base + "/key-change"
	innerHdr := func() map[string]any { return map[string]any{"alg": "RS256", "jwk": otherJWK, "url": kcURL} }
	kcPayload := func(account string, old map[string]any) []byte {
		return js(map[string]any{"account": account, "oldKey": old})
	}
	kcCase := func(name, what string, inner flat, exp outcome) {
		outer := map[string]any{"alg": "RS256", "kid": kid, "nonce": nonce, "url": kcURL}
		body := acmeReq(outer, js(inner), rs256(acct))
		acmeCase("keychange-"+name, "acme-keychange", what,
			map[string]string{"token": save("keychange-"+name, body), "key": acctPub}, exp, "")
	}
	kcCase("ok", "a good rollover", flatten(js(innerHdr()), kcPayload(kid, acctJWK), rs256(other)), outcome{"ok", ""})
	kcCase("inner-not-signer", "inner jwk is the new key but the old key signed",
		flatten(js(innerHdr()), kcPayload(kid, acctJWK), rs256(acct)), outcome{"signature", ""})
	h = innerHdr()
	h["url"] = base + "/new-order"
	kcCase("url", "inner url differs from the outer url", flatten(js(h), kcPayload(kid, acctJWK), rs256(other)), binding("url"))
	h = innerHdr()
	h["nonce"] = nonce
	kcCase("nonce", "inner JWS has a nonce, which §7.3.5 forbids", flatten(js(h), kcPayload(kid, acctJWK), rs256(other)), outcome{"parse", "nonce"})
	h = innerHdr()
	delete(h, "jwk")
	h["kid"] = kid
	kcCase("inner-kid", "inner JWS uses kid instead of jwk", flatten(js(h), kcPayload(kid, acctJWK), rs256(other)), outcome{"parse", "jwk"})
	kcCase("account", "payload account differs from the outer kid",
		flatten(js(innerHdr()), kcPayload(base+"/acct/2", acctJWK), rs256(other)), binding("account"))
	kcCase("old-key", "payload oldKey is not the key that signed the outer JWS",
		flatten(js(innerHdr()), kcPayload(kid, otherJWK), rs256(other)), binding("oldKey"))

	// Key authorizations (§8.1): data, checked against gen/acme's values.
	writeJSON("cases/acme/thumbprints.json", map[string]any{
		"account-rs256": thumbprint(&acct.PublicKey),
		"note":          "computed here independently; must equal acme/generated.json and jwt's own",
	})
}
