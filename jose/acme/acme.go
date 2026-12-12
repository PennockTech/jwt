// Package acme checks JWS requests against the rules of RFC 8555 (ACME):
// the request form of §6.2, and the nested JWSs of external account
// binding (§7.3.4) and key rollover (§7.3.5).  It is for debugging what a
// client sends; it is not an ACME client.
package acme

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"slices"
	"strings"

	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/jose/jwk"
	"go.pennock.tech/jwt/jose/jws"
)

func failf(k jws.ErrKind, format string, args ...any) error {
	return &jws.Error{Kind: k, Err: fmt.Errorf(format, args...)}
}

// bindingf is a nested JWS that verifies but does not bind the outer one:
// a signature failure (exit 3), since the request as a whole is not
// authenticated.
func bindingf(format string, args ...any) error {
	return failf(jws.KindSignature, "ACME binding: "+format, args...)
}

// CheckRequest applies the request rules of RFC 8555 §6.2 to t, before
// any signature is checked: flattened JSON only, a protected header only,
// with nonce and url, and exactly one of jwk and kid; no MAC.  (Verify
// refuses alg "none" itself.)
func CheckRequest(t *jws.Token) error {
	if err := checkJWS(t, "", true); err != nil {
		return err
	}
	h := &t.Header
	switch {
	case h.Has("jwk") && h.Has("kid"):
		return failf(jws.KindParse, `ACME: the protected header has both "kid" and "jwk": exactly one is allowed (RFC 8555 §6.2)`)
	case !h.Has("jwk") && !h.Has("kid"):
		return failf(jws.KindParse, `ACME: the protected header has neither "kid" nor "jwk": one is required (RFC 8555 §6.2)`)
	}
	if h.Has("kid") {
		var p map[string]jsontext.Value
		if json.Unmarshal(t.PayloadBytes, &p) == nil {
			if _, ok := p["externalAccountBinding"]; ok {
				return failf(jws.KindParse, `ACME: "externalAccountBinding" in a request signed with "kid": only a new-account request, signed with "jwk", carries one (RFC 8555 §7.3.4)`)
			}
		}
	}
	return nil
}

// checkJWS applies the rules every ACME JWS shares.  inner names a nested
// JWS ("" for the request itself), which must have no nonce.
func checkJWS(t *jws.Token, inner string, nonce bool) error {
	what := "ACME"
	if inner != "" {
		what = "ACME " + inner
	}
	switch {
	case !t.IsJSON():
		return failf(jws.KindParse, "%s: a request must be in the flattened JSON serialization, not compact (RFC 8555 §6.2)", what)
	case t.Form != jws.FormFlattened:
		return failf(jws.KindParse, "%s: a request must be in the flattened JSON serialization, not %s (RFC 8555 §6.2)", what, t.Form)
	case t.Unprotected != nil:
		var names map[string]jsontext.Value
		_ = json.Unmarshal(t.Unprotected, &names, jsontext.AllowDuplicateNames(true))
		var ns []string
		for n := range names {
			ns = append(ns, fmt.Sprintf("%q", n))
		}
		slices.Sort(ns)
		return failf(jws.KindParse, "%s: an unprotected header is forbidden (RFC 8555 §6.2); it has %s", what, strings.Join(ns, ", "))
	}
	h := &t.Header
	if a, ok := alg.Lookup(h.Alg); ok && (a.Family == alg.FamHMAC) && inner == "" {
		return failf(jws.KindPolicy, "%s: alg %s is a MAC, which RFC 8555 §6.2 forbids for requests", what, h.Alg)
	}
	if nonce && !h.Has("nonce") {
		return failf(jws.KindParse, `%s: no "nonce" in the protected header (RFC 8555 §6.2)`, what)
	}
	if !nonce && h.Has("nonce") {
		return failf(jws.KindParse, `%s: a "nonce" is forbidden in a nested JWS (RFC 8555 §7.3.4, §7.3.5)`, what)
	}
	if !h.Has("url") {
		return failf(jws.KindParse, `%s: no "url" in the protected header (RFC 8555 §6.4)`, what)
	}
	return nil
}

// headerString returns a string member of t's header.
func headerString(t *jws.Token, name string) string {
	var m map[string]jsontext.Value
	if json.Unmarshal(t.HeaderBytes, &m, jsontext.AllowDuplicateNames(true)) != nil {
		return ""
	}
	var s string
	_ = json.Unmarshal(m[name], &s)
	return s
}

// Nested is what CheckNested found.
type Nested struct {
	// Notes say what was checked, or could not be.
	Notes []string
	// EAB is true when the request has an external account binding.
	EAB bool
}

// CheckNested checks the nested JWS of a verified request, if it has one:
// the external account binding of a new-account request, verified with
// eabKeys (if any), or the inner JWS of a key rollover.  signer is the key
// that verified the outer JWS.
func CheckNested(t *jws.Token, signer *jwk.Key, eabKeys []*jwk.Key, pol jws.Policy) (*Nested, error) {
	var p map[string]jsontext.Value
	if json.Unmarshal(t.PayloadBytes, &p) != nil {
		return &Nested{}, nil
	}
	if eab, ok := p["externalAccountBinding"]; ok {
		return checkEAB(t, eab, eabKeys, pol)
	}
	if _, ok := p["signature"]; ok {
		if _, ok := p["protected"]; ok {
			return checkKeyChange(t, signer, pol)
		}
	}
	return &Nested{}, nil
}

func parseInner(raw []byte, what string) (*jws.Token, error) {
	ts, err := jws.ParseAll(string(raw))
	if err != nil {
		return nil, failf(jws.KindParse, "ACME %s: %v", what, err)
	}
	t := ts[0]
	if err := checkJWS(t, what, false); err != nil {
		return nil, err
	}
	if len(ts) > 1 {
		return nil, failf(jws.KindParse, "ACME %s: a request must be in the flattened JSON serialization (RFC 8555 §6.2)", what)
	}
	return t, nil
}

// checkEAB checks an external account binding (RFC 8555 §7.3.4): a
// MAC-signed JWS, with the outer url, over the account key.
func checkEAB(outer *jws.Token, raw jsontext.Value, keys []*jwk.Key, pol jws.Policy) (*Nested, error) {
	const what = "external account binding"
	if outer.Header.Has("kid") {
		return nil, failf(jws.KindParse, `ACME: "externalAccountBinding" in a request signed with "kid": only a new-account request, signed with "jwk", carries one (RFC 8555 §7.3.4)`)
	}
	t, err := parseInner(raw, what)
	if err != nil {
		return nil, err
	}
	if a, ok := alg.Lookup(t.Header.Alg); !ok || !(a.Family == alg.FamHMAC) {
		return nil, failf(jws.KindPolicy, "ACME %s: alg %s is not a MAC (RFC 8555 §7.3.4 requires one)", what, t.Header.Alg)
	}
	if t.Header.Has("jwk") {
		return nil, failf(jws.KindParse, `ACME %s: a "jwk" in its header; it must name the MAC key by "kid" (RFC 8555 §7.3.4)`, what)
	}
	if u, ou := headerString(t, "url"), headerString(outer, "url"); u != ou {
		return nil, bindingf("the %s url %q is not the request's url %q", what, u, ou)
	}
	if err := sameKey(t.PayloadBytes, outer.Header.JWK); err != nil {
		return nil, bindingf("the %s payload is not the request's jwk, the account key: %v", what, err)
	}
	n := &Nested{EAB: true}
	if len(keys) == 0 {
		n.Notes = append(n.Notes, fmt.Sprintf("WARNING: ACME %s NOT VERIFIED: give the MAC key with --eab-key; its url and account key match the request", what))
		return n, nil
	}
	pol.AllowEmptySecret = true // the key's loading already decided
	res, err := jws.Verify(t, keys, pol)
	if err != nil {
		return nil, &jws.Error{Kind: jws.KindOf(err), Err: fmt.Errorf("ACME %s: %w", what, err)}
	}
	n.Notes = append(n.Notes, fmt.Sprintf("ACME %s VERIFIED: alg %s with %s; it binds the account key and url", what, res.Alg.Name, res.Key.Label()))
	if t.Header.KID == "" {
		n.Notes = append(n.Notes, fmt.Sprintf(`WARNING: the ACME %s has no "kid": RFC 8555 §7.3.4 requires the key identifier`, what))
	}
	return n, nil
}

// checkKeyChange checks a key rollover (RFC 8555 §7.3.5): the payload is
// a JWS signed by the new key, carried in its jwk, with the outer url,
// over {account, oldKey}: the account URL (the outer kid) and the old key
// (the one that signed the outer JWS).
func checkKeyChange(outer *jws.Token, signer *jwk.Key, pol jws.Policy) (*Nested, error) {
	const what = "key change"
	t, err := parseInner(outer.PayloadBytes, what)
	if err != nil {
		return nil, err
	}
	if !t.Header.Has("jwk") || t.Header.Has("kid") {
		return nil, failf(jws.KindParse, `ACME %s: the inner JWS must carry the new key in "jwk", and no "kid" (RFC 8555 §7.3.5)`, what)
	}
	newKey, err := jwk.Parse(t.Header.JWK)
	if err != nil {
		return nil, failf(jws.KindParse, "ACME %s: the inner jwk: %v", what, err)
	}
	if alg.IsPrivate(newKey.Key) {
		return nil, failf(jws.KindParse, "ACME %s: the inner jwk holds a private key", what)
	}
	newKey.Source = "the key change's inner jwk"
	res, err := jws.Verify(t, []*jwk.Key{newKey}, pol)
	if err != nil {
		return nil, &jws.Error{Kind: jws.KindOf(err), Err: fmt.Errorf("ACME %s: the inner JWS is not signed by the new key in its jwk: %w", what, err)}
	}
	if u, ou := headerString(t, "url"), headerString(outer, "url"); u != ou {
		return nil, bindingf("the %s url %q is not the request's url %q", what, u, ou)
	}
	var p struct {
		Account string         `json:"account"`
		OldKey  jsontext.Value `json:"oldKey"`
	}
	if err := json.Unmarshal(t.PayloadBytes, &p); err != nil {
		return nil, failf(jws.KindParse, "ACME %s: the inner payload: %v", what, err)
	}
	if p.Account != outer.Header.KID {
		return nil, bindingf("the %s account %q is not the request's kid %q", what, p.Account, outer.Header.KID)
	}
	if signer == nil {
		return nil, bindingf("the %s oldKey cannot be checked: no key verified the request", what)
	}
	old, err := jwk.Parse(p.OldKey)
	if err != nil {
		return nil, bindingf("the %s oldKey: %v", what, err)
	}
	if old.Thumbprint == "" || old.Thumbprint != signer.Thumbprint {
		return nil, bindingf("the %s oldKey (thumbprint %s) is not the key that signed the request (thumbprint %s)", what, old.Thumbprint, signer.Thumbprint)
	}
	return &Nested{Notes: []string{fmt.Sprintf("ACME %s VERIFIED: the new key (%s) signed it; it binds the account, the old key and the url", what, res.Key.Label())}}, nil
}

// sameKey reports whether two JWKs hold the same key, by RFC 7638
// thumbprint.
func sameKey(a, b []byte) error {
	ka, err := jwk.Parse(a)
	if err != nil {
		return err
	}
	kb, err := jwk.Parse(b)
	if err != nil {
		return err
	}
	if ka.Thumbprint == "" || ka.Thumbprint != kb.Thumbprint {
		return fmt.Errorf("thumbprint %s, not %s", ka.Thumbprint, kb.Thumbprint)
	}
	return nil
}
