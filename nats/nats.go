// Package nats understands NATS JWTs (github.com/nats-io/jwt/v2): finding
// the issuer's verification key from nkeys, the NATS identity binding
// rules, and annotations for nkey strings.
//
// Ed25519 NATS JWTs (alg "ed25519-nkey", or legacy "ed25519") carry the
// issuer's public key as iss, so they verify themselves.  Post-quantum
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
	PublicKey string    `json:"public_key"`
	Server    *serverID `json:"server_id"`
}

type natsClaims struct {
	Iss  string       `json:"iss"`
	Sub  string       `json:"sub"`
	Nats *natsSection `json:"nats"`
}

func parse(payload []byte) (*natsClaims, bool) {
	var c natsClaims
	if json.Unmarshal(payload, &c) != nil || c.Nats == nil {
		return nil, false
	}
	return &c, true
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
func Abbrev(k string) string {
	if len(k) <= 64 {
		return k
	}
	return k[:24] + "…" + k[len(k)-8:]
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

// IssuerKeys returns the keys that may verify t: each of explicit (full
// public nkeys from the caller) that binds to iss, else the issuer key
// the token carries.  status describes where the key came from.
func IssuerKeys(t *jws.Token, explicit []string) (keys []*jwk.Key, status []string, err error) {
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
	if len(explicit) > 0 {
		var notes []string
		for _, e := range explicit {
			if !bindsTo(e, c.Iss) {
				notes = append(notes, fmt.Sprintf("--issuer-key %s does not match iss %s", Abbrev(e), Abbrev(c.Iss)))
				continue
			}
			k, err := keyFromNKey(e, "--issuer-key "+Abbrev(e))
			if err != nil {
				return nil, nil, fmt.Errorf("--issuer-key %s: %w", Abbrev(e), err)
			}
			keys = append(keys, k)
		}
		if len(keys) == 0 {
			return nil, nil, errors.New(strings.Join(notes, "; "))
		}
		return keys, []string{"NATS: issuer key from --issuer-key, bound to iss " + Abbrev(c.Iss)}, nil
	}

	if info.Kind == nkeys.KindPublic && info.Alg == nkeys.AlgEd25519 {
		k, err := keyFromNKey(c.Iss, "NATS iss "+c.Iss)
		if err != nil {
			return nil, nil, err
		}
		return []*jwk.Key{k}, []string{fmt.Sprintf("NATS: self-verifying %s issuer (iss is the Ed25519 public key); shows that %s signed it, not that it is trusted", info.Role, c.Iss)}, nil
	}

	// Post-quantum: the token may carry its issuer's full key.
	var cands []struct{ ptr, key string }
	if c.Nats.PublicKey != "" {
		cands = append(cands, struct{ ptr, key string }{"/nats/public_key", c.Nats.PublicKey})
	}
	if c.Nats.Server != nil && c.Nats.Server.PublicKey != "" {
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
	return nil, nil, fmt.Errorf("NATS: %s issuer %s is a %s hash ID and the token does not carry its key; give the full public key with --issuer-key", info.Role, Abbrev(c.Iss), AlgName(info.Alg))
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

	// Subject and public_key binding.
	pub := c.Nats.PublicKey
	subPQ := nkeys.Algorithm(c.Sub).IsPostQuantum()
	pubPQ := pub != "" && nkeys.Algorithm(pub).IsPostQuantum()
	switch c.Nats.Type {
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
	switch c.Nats.Type {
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
