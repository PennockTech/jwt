// Package nats understands NATS JWTs (github.com/nats-io/jwt/v2): finding
// the issuer's verification key from nkeys, the NATS identity binding
// rules, and annotations for nkey strings.
//
// Ed25519 NATS JWTs (alg "ed25519-nkey", or legacy "ed25519") carry the
// issuer's public key as iss, so they verify themselves.  A v1 JWT (alg
// "ed25519" over v1 claims, from nats-io/jwt before v2) signs only its
// payload segment, not header.payload: see V1.  Post-quantum
// (ML-DSA) NATS JWTs carry only a hash ID as iss; the full public key must
// come from the token itself (an operator's or account's own public_key,
// or an authorization request's server_id.public_key) or from the caller,
// and in every case must hash to iss.
//
// The binding checks here are diagnostic.  nats-server and nsc remain
// authoritative for what NATS accepts.
package nats

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/nats-io/nkeys"

	"go.pennock.tech/jwt/internal/jsonc"
	"go.pennock.tech/jwt/jose/claims"
	"go.pennock.tech/jwt/jose/jwk"
	"go.pennock.tech/jwt/jose/jws"
)

// MLDSAContext is the FIPS 204 context string that nats-io/jwt v2.9.0
// signs ML-DSA JWTs with (nkeys.ContextJWTV2).  RFC 9964 requires the
// empty context; this package never applies it implicitly.
const MLDSAContext = nkeys.ContextJWTV2

type serverID struct {
	ID        string `json:"id"`
	PublicKey string `json:"public_key"`
}

type natsSection struct {
	Type      string    `json:"type"`
	Version   int       `json:"version"`
	PublicKey string    `json:"public_key"`
	Server    *serverID `json:"server_id"`
	// SigningKeys is a list of public keys (operators), or of public keys
	// and scoped-key objects with a "key" member (accounts).
	SigningKeys []jsontext.Value `json:"signing_keys"`
}

// signingKeys returns the keys listed in nats.signing_keys.
func (n *natsSection) signingKeys() []string {
	var out []string
	for _, raw := range n.SigningKeys {
		var k string
		if json.Unmarshal(raw, &k) == nil {
			out = append(out, k)
			continue
		}
		var scoped struct {
			Key string `json:"key"`
		}
		if json.Unmarshal(raw, &scoped) == nil && scoped.Key != "" {
			out = append(out, scoped.Key)
		}
	}
	return out
}

// principalID is an account's principal: the ID of nats.public_key when
// present (a migrated account), else the subject.
func (c *natsClaims) principalID() string {
	if c.Nats.PublicKey != "" {
		id, err := nkeys.IDFromPublicKey(c.Nats.PublicKey)
		if err != nil {
			return ""
		}
		return id
	}
	return c.Sub
}

// issuerRoles are the roles that may issue each typed claim, as
// nats-io/jwt v2.9.0's ExpectedPrefixes give them.
var issuerRoles = map[string][]nkeys.PrefixByte{
	"operator":               {nkeys.PrefixByteOperator},
	"account":                {nkeys.PrefixByteAccount, nkeys.PrefixByteOperator},
	"activation":             {nkeys.PrefixByteAccount, nkeys.PrefixByteOperator},
	"user":                   {nkeys.PrefixByteAccount},
	"authorization_request":  {nkeys.PrefixByteServer},
	"authorization_response": {nkeys.PrefixByteAccount},
}

type natsClaims struct {
	Iss  string       `json:"iss"`
	Sub  string       `json:"sub"`
	Type string       `json:"type"` // v1 claims only
	Nats *natsSection `json:"nats"`
}

func parse(payload []byte) (*natsClaims, bool) {
	var c natsClaims
	if json.Unmarshal(payload, &c) != nil || c.Nats == nil {
		return nil, false
	}
	return &c, true
}

// libVersion is the claims version nats-io/jwt v2 writes.
const libVersion = 2

// version is the claims version as nats-io/jwt determines it: 1 for v1
// claims, which have a top-level "type", else nats.version, which is 0 when
// absent.
func (c *natsClaims) version() int {
	if c.Type != "" {
		return 1
	}
	return c.Nats.Version
}

// kind is the claim type: the v1 top-level "type", else nats.type.
func (c *natsClaims) kind() string {
	if c.Type != "" {
		return c.Type
	}
	return c.Nats.Type
}

// V1 reports whether t is a NATS v1 JWT, as nats-io/jwt v2.9.0 decides it:
// the legacy alg "ed25519" (in any case) over claims of version 1 or less.
// A v1 signature covers the base64url payload segment alone, so the header
// is not signed.  The legacy alg over version 2 claims is an ordinary v2
// token, signed over header.payload.
//
// The RFC 9864 spelling "Ed25519" is never v1: nats-io/jwt v1 wrote
// "ed25519", and an ordinary JOSE token must not lose its header's
// protection because its payload has a "nats" member.  Callers apply V1
// only to keys from IssuerKeys.
func V1(t *jws.Token) bool {
	c, ok := parse(t.PayloadBytes)
	return ok && t.Header.Alg != "Ed25519" && strings.EqualFold(t.Header.Alg, "ed25519") && c.version() <= 1
}

// V1Warning describes a NATS v1 JWT's weaker signature.
const V1Warning = "WARNING: NATS v1 JWT: the signature covers the payload alone; the header is not signed"

// V1SigningInput is what a NATS v1 JWT's signature covers.
func V1SigningInput(t *jws.Token) []byte {
	return []byte(t.Segments[1])
}

// Detect reports whether payload is a NATS claims set (it has a "nats"
// object).
func Detect(payload []byte) bool {
	_, ok := parse(payload)
	return ok
}

// headerAlg maps a JOSE alg to the nkeys algorithm NATS pairs it with.
func headerAlg(name string) (nkeys.Alg, bool) {
	switch {
	case strings.EqualFold(name, "ed25519-nkey"), strings.EqualFold(name, "ed25519"):
		return nkeys.AlgEd25519, true
	case name == "ML-DSA-44":
		return nkeys.AlgMLDSA44, true
	case name == "ML-DSA-65":
		return nkeys.AlgMLDSA65, true
	case name == "ML-DSA-87":
		return nkeys.AlgMLDSA87, true
	}
	return nkeys.AlgUnknown, false
}

// AlgName names an nkeys algorithm as JOSE and the RFCs do.
func AlgName(a nkeys.Alg) string {
	switch a {
	case nkeys.AlgEd25519:
		return "Ed25519"
	case nkeys.AlgX25519:
		return "X25519"
	case nkeys.AlgMLDSA44:
		return "ML-DSA-44"
	case nkeys.AlgMLDSA65:
		return "ML-DSA-65"
	case nkeys.AlgMLDSA87:
		return "ML-DSA-87"
	case nkeys.AlgXWingMLDSA44:
		return "X-Wing+ML-DSA-44"
	}
	return a.String()
}

// Abbrev shortens an nkey for messages: PQ public keys run to thousands of
// characters.
//
// Anything shaped like an nkey seed or encoded private key, valid or not,
// is never shown: a seed with one wrong character is still a seed.
func Abbrev(k string) string {
	if LooksLikeSeed(k) {
		return "(an nkey seed or private key, not shown)"
	}
	if len(k) <= 64 {
		return k
	}
	return k[:24] + "…" + k[len(k)-8:]
}

// LooksLikeSeed reports whether s has the shape of an nkey seed (S…) or
// encoded private key (P…): the prefix letter, then at least 40 base32
// characters.  It ignores the checksum on purpose, so near-misses count.
func LooksLikeSeed(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 41 || (s[0] != 'S' && s[0] != 'P') {
		return false
	}
	for _, r := range s[1:] {
		if (r < 'A' || r > 'Z') && (r < '2' || r > '7') {
			return false
		}
	}
	return true
}

// describeNKey describes s for a message without ever showing a seed:
// "an account key ABC…", or "not an nkey".
func describeNKey(s string) string {
	if LooksLikeSeed(s) {
		return Abbrev(s)
	}
	info, err := nkeys.Inspect(s)
	if err != nil {
		return "not an nkey"
	}
	return fmt.Sprintf("%s %s key %s", article(info.Role.String()), AlgName(info.Alg), Abbrev(s))
}

// keyFromNKey converts a full public nkey to a jwk.Key.
func keyFromNKey(pub, source string) (*jwk.Key, error) {
	kp, err := nkeys.FromPublicKey(pub)
	if err != nil {
		return nil, err
	}
	ck, err := nkeys.CryptoPublicKey(kp)
	if err != nil {
		return nil, err
	}
	kty := "AKP"
	if nkeys.Algorithm(pub) == nkeys.AlgEd25519 {
		kty = "OKP"
	}
	k := &jwk.Key{Key: ck, KTY: kty, Source: source}
	if tp, err := jwk.ThumbprintOf(ck); err == nil {
		k.Thumbprint = tp
	}
	return k, nil
}

// bindsTo reports whether full public key pub belongs to iss: equal for
// Ed25519, hashing to the ID for post-quantum keys.
func bindsTo(pub, iss string) bool {
	if pub == iss {
		return true
	}
	return nkeys.MatchPublicKeyToID(pub, iss) == nil
}

// IssuerKey is a full public nkey the caller offers as a token's issuer
// key.  Source says where it came from, for messages; it never holds key
// material beyond a public key.
type IssuerKey struct {
	Key    string
	Source string
}

// IssuerKeys returns the keys that may verify t: each of explicit that
// binds to iss, else the issuer key the token carries.  status describes
// where the key came from.
func IssuerKeys(t *jws.Token, explicit []IssuerKey) (keys []*jwk.Key, status []string, err error) {
	c, ok := parse(t.PayloadBytes)
	if !ok {
		return nil, nil, errors.New("not a NATS JWT (no \"nats\" claims object)")
	}
	if c.Iss == "" {
		return nil, nil, errors.New("NATS JWT has no iss")
	}
	info, err := nkeys.Inspect(c.Iss)
	if err != nil {
		return nil, nil, fmt.Errorf("NATS iss %q is not an nkey: %w", Abbrev(c.Iss), err)
	}
	if info.Kind == nkeys.KindSeed || info.Kind == nkeys.KindPrivate {
		return nil, nil, errors.New("NATS: WARNING: iss holds an nkey seed or private key (not shown), not a public key; this token leaks a private key")
	}
	if len(explicit) > 0 {
		var notes, sources []string
		for _, e := range explicit {
			if !bindsTo(e.Key, c.Iss) {
				note := fmt.Sprintf("%s gives key %s, which does not match iss %s", e.Source, Abbrev(e.Key), Abbrev(c.Iss))
				if ei, err := nkeys.Inspect(e.Key); err == nil && ei.Role != info.Role {
					note += fmt.Sprintf(" (that is %s key; iss is %s key)", article(ei.Role.String()), article(info.Role.String()))
				}
				notes = append(notes, note)
				continue
			}
			k, err := keyFromNKey(e.Key, e.Source)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %w", e.Source, err)
			}
			keys = append(keys, k)
			sources = append(sources, e.Source)
		}
		if len(keys) == 0 {
			return nil, nil, errors.New(strings.Join(notes, "; "))
		}
		return keys, []string{fmt.Sprintf("NATS: issuer key from %s, bound to iss %s", strings.Join(sources, ", "), Abbrev(c.Iss))}, nil
	}

	if info.Kind == nkeys.KindPublic && info.Alg == nkeys.AlgEd25519 {
		k, err := keyFromNKey(c.Iss, "NATS iss "+c.Iss)
		if err != nil {
			return nil, nil, err
		}
		return []*jwk.Key{k}, []string{fmt.Sprintf("NATS: self-verifying %s issuer (iss is the Ed25519 public key); shows that %s signed it, not that it is trusted", info.Role, c.Iss)}, nil
	}

	// Post-quantum: some tokens carry their issuer's full key, as
	// nats-io/jwt v2.9.0's selfVerifyKey allows: a self-signed operator, an
	// account signed by its principal, and an authorization request's
	// server key.  Any other token needs the key from the caller.
	var cands []struct{ ptr, key string }
	switch kind := c.kind(); {
	case kind == "operator" && c.Nats.PublicKey != "" && c.Iss == c.Sub:
		cands = append(cands, struct{ ptr, key string }{"/nats/public_key", c.Nats.PublicKey})
	case kind == "account" && c.Nats.PublicKey != "" && c.Iss == c.principalID():
		cands = append(cands, struct{ ptr, key string }{"/nats/public_key", c.Nats.PublicKey})
	case kind == "authorization_request" && c.Nats.Server != nil && c.Nats.Server.PublicKey != "":
		cands = append(cands, struct{ ptr, key string }{"/nats/server_id/public_key", c.Nats.Server.PublicKey})
	}
	for _, cand := range cands {
		if !bindsTo(cand.key, c.Iss) {
			continue
		}
		k, err := keyFromNKey(cand.key, "NATS "+cand.ptr)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", cand.ptr, err)
		}
		return []*jwk.Key{k}, []string{fmt.Sprintf("NATS: self-verifying %s issuer (%s hashes to iss); shows that %s signed it, not that it is trusted", info.Role, cand.ptr, Abbrev(c.Iss))}, nil
	}
	return nil, nil, fmt.Errorf("NATS: %s issuer %s is a %s hash ID and the token does not carry its key; give its full public key with --issuer-nkey, or its seed with --issuer-nkey-seed", info.Role, Abbrev(c.Iss), AlgName(info.Alg))
}

// typedKinds are the claim types nats-io/jwt decodes into typed claims; any
// other type decodes as generic claims, which carry no version rule.
var typedKinds = map[string]bool{
	"operator": true, "account": true, "user": true, "activation": true,
	"authorization_request": true, "authorization_response": true,
}

// article prefixes a or an to an nkey role name ("an account", "a user").
func article(s string) string {
	if strings.HasPrefix(s, "a") || strings.HasPrefix(s, "o") {
		return "an " + s
	}
	return "a " + s
}

// Check applies the NATS identity binding rules that nats-io/jwt v2.9.0
// enforces on decode, returning failures prefixed "NATS:".
func Check(t *jws.Token) []claims.Failure {
	c, ok := parse(t.PayloadBytes)
	if !ok {
		return nil
	}
	var out []claims.Failure
	add := func(ptr, format string, args ...any) {
		out = append(out, claims.Failure{Pointer: ptr, Msg: "NATS: " + fmt.Sprintf(format, args...)})
	}
	signer, known := headerAlg(t.Header.Alg)
	if !known {
		add("/header/alg", "alg %q is not one NATS uses", t.Header.Alg)
		return out
	}
	if c.Iss != "" && nkeys.Algorithm(c.Iss) != signer {
		add("/payload/iss", "header alg %q does not match the issuer's algorithm (%s)", t.Header.Alg, AlgName(nkeys.Algorithm(c.Iss)))
	}

	// The issuer's role must fit the claim type.
	if roles, ok := issuerRoles[c.kind()]; ok && c.Iss != "" {
		if !nkeys.IsValidID(c.Iss) || !slices.Contains(roles, nkeys.Prefix(c.Iss)) {
			var names []string
			for _, r := range roles {
				names = append(names, article(r.String()))
			}
			add("/payload/iss", "a %s JWT must be issued by %s key; iss is %s", c.kind(), strings.Join(names, " or "), describeNKey(c.Iss))
		}
	}

	// Claims version rules.
	ver := c.version()
	switch kind := c.kind(); {
	case ver > libVersion:
		add("/payload/nats/version", "claims version %d is newer than nats-io/jwt v2.9.0 understands", ver)
	case signer.IsPostQuantum() && ver < libVersion:
		add("/payload/nats/version", "a post-quantum JWT requires claims version %d, got %d", libVersion, ver)
	case strings.EqualFold(t.Header.Alg, "ed25519-nkey") && ver <= 1 && typedKinds[kind]:
		add("/header/alg", "a version %d %s JWT cannot use alg %q (v1 JWTs use \"ed25519\")", ver, kind, t.Header.Alg)
	case kind == "cluster" || kind == "server":
		add("/payload", "nats-io/jwt v2 does not support %s claims", kind)
	}

	// Subject and public_key binding.
	pub := c.Nats.PublicKey
	subPQ := nkeys.Algorithm(c.Sub).IsPostQuantum()
	pubPQ := pub != "" && nkeys.Algorithm(pub).IsPostQuantum()
	switch c.kind() {
	case "operator", "user":
		switch {
		case subPQ && pub == "":
			add("/payload", "post-quantum subject %s requires nats.public_key", Abbrev(c.Sub))
		case subPQ && nkeys.MatchPublicKeyToID(pub, c.Sub) != nil:
			add("/payload/nats/public_key", "public_key does not match subject ID")
		case !subPQ && pub != "" && pub != c.Sub:
			add("/payload/nats/public_key", "public_key does not match classical subject")
		}
	case "account":
		// An account may migrate: a classical subject with a post-quantum
		// principal public_key.
		switch {
		case subPQ && pub == "":
			add("/payload", "post-quantum subject %s requires nats.public_key", Abbrev(c.Sub))
		case subPQ && (!nkeys.IsValidPublicAccountKey(pub) || !pubPQ):
			add("/payload/nats/public_key", "public_key must be a valid post-quantum account public key")
		case !subPQ && pub != "" && pub != c.Sub && (!nkeys.IsValidPublicAccountKey(pub) || !pubPQ):
			add("/payload/nats/public_key", "public_key on a classical account subject must be a valid post-quantum account public key")
		}
	}
	// Signing keys.
	switch c.kind() {
	case "operator":
		for _, sk := range c.Nats.signingKeys() {
			if !nkeys.Algorithm(sk).IsPostQuantum() {
				continue
			}
			if !subPQ {
				add("/payload/nats/signing_keys", "a classical operator cannot have post-quantum signing keys")
			} else if !nkeys.IsValidPublicOperatorKey(sk) {
				add("/payload/nats/signing_keys", "%s is not a valid operator public signing key", describeNKey(sk))
			}
		}
	case "account":
		pid := c.principalID()
		hasPQPrincipal := subPQ || pubPQ
		for _, sk := range c.Nats.signingKeys() {
			skPQ := nkeys.Algorithm(sk).IsPostQuantum()
			if (hasPQPrincipal || skPQ) && pid != "" && (sk == pid || nkeys.MatchPublicKeyToID(sk, pid) == nil) {
				add("/payload/nats/signing_keys", "the account principal %s cannot also be a signing key", Abbrev(pid))
			}
			if skPQ && !nkeys.IsValidPublicAccountKey(sk) {
				add("/payload/nats/signing_keys", "%s is not a valid account public signing key", describeNKey(sk))
			}
			if skPQ && !signer.IsPostQuantum() {
				add("/payload/nats/signing_keys", "a classical issuer cannot sign an account with post-quantum signing keys")
			}
		}
	}

	switch c.kind() {
	case "operator", "account", "user":
		// Monotonic rule: a classical signer cannot vouch for PQ identities.
		if !signer.IsPostQuantum() && (subPQ || (c.Nats.Type == "account" && pubPQ)) {
			add("/payload/sub", "classical issuer cannot sign a post-quantum %s", c.Nats.Type)
		}
	case "authorization_request":
		s := c.Nats.Server
		if signer.IsPostQuantum() {
			switch {
			case s == nil || s.PublicKey == "":
				add("/payload/nats", "post-quantum authorization request requires server_id.public_key")
			case s.ID != c.Iss:
				add("/payload/nats/server_id/id", "post-quantum authorization request requires server_id.id to match iss")
			case nkeys.MatchPublicKeyToID(s.PublicKey, c.Iss) != nil:
				add("/payload/nats/server_id/public_key", "server_id.public_key does not match iss")
			}
		} else if s != nil && s.PublicKey != "" && s.PublicKey != c.Iss {
			add("/payload/nats/server_id/public_key", "server_id.public_key does not match classical server issuer")
		}
	}
	return out
}

// Annotate comments on nkey strings in a NATS payload: what kind of key,
// whose, which algorithm; and a loud warning for seeds or private keys.
func Annotate(_ jsonc.Path, raw jsontext.Value) []string {
	if raw == nil || raw.Kind() != '"' || len(raw) < 58 {
		return nil
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return nil
	}
	info, err := nkeys.Inspect(s)
	if err != nil {
		return nil
	}
	switch info.Kind {
	case nkeys.KindSeed, nkeys.KindPrivate:
		return []string{"WARNING: NKEY " + strings.ToUpper(info.Kind.String()) + ": private key material in a token"}
	case nkeys.KindID:
		return []string{fmt.Sprintf("nkey: %s ID (%s, hash of the public key)", info.Role, AlgName(info.Alg))}
	case nkeys.KindPublic:
		if info.Alg == nkeys.AlgEd25519 || info.Alg == nkeys.AlgX25519 {
			return []string{fmt.Sprintf("nkey: %s public key (%s)", info.Role, AlgName(info.Alg))}
		}
		id, _ := nkeys.IDFromPublicKey(s)
		return []string{fmt.Sprintf("nkey: %s public key (%s), ID %s", info.Role, AlgName(info.Alg), id)}
	}
	return nil
}
