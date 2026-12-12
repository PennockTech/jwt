// Package jwk parses and produces JSON Web Keys (RFC 7517), including the
// AKP key type used by ML-DSA (RFC 9964) and SLH-DSA, and computes JWK
// thumbprints (RFC 7638).
package jwk

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"go.pennock.tech/jwt/internal/b64"
	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/jose/x5c"
)

// Key is a parsed key plus the JWK metadata that matters for selection.
type Key struct {
	// Key is a Go key: a public key, a private key, or alg.HMACKey.
	Key    any
	KTY    string
	KID    string
	Alg    string
	Use    string
	KeyOps []string
	// Thumbprint is the RFC 7638 SHA-256 thumbprint, base64url.  Empty for
	// key types without a defined thumbprint input.
	Thumbprint string
	// Source describes where the key came from, for messages.
	Source string
	// Leaf is the first certificate of the JWK's x5c, whose key Parse
	// has checked is this key (and x5t, x5t#S256 its thumbprints).  Its
	// validity dates are not checked: callers may note them.
	Leaf *x509.Certificate
	// Notes are things worth saying about the key that are not errors.
	Notes []string
}

// Format shows k's Label for every verb, never its key material: a Go
// private key printed with %v shows its private numbers.  It has a value
// receiver so that it guards a Key value too, not only a *Key (fmt prints
// a nil *Key as <nil>).
func (k Key) Format(f fmt.State, _ rune) {
	fmt.Fprintf(f, "jwk.Key{%s}", k.Label())
}

// MarshalJSON refuses: use Marshal, which leaves out private material
// unless asked.  A value receiver, as for Format.
func (k Key) MarshalJSON() ([]byte, error) {
	return nil, errors.New("jwk.Key is not serialized directly; use jwk.Marshal")
}

// Label describes k for messages: kid, type and size, and source.
func (k *Key) Label() string {
	var parts []string
	if k.KID != "" {
		parts = append(parts, fmt.Sprintf("kid=%q", k.KID))
	} else if k.Thumbprint != "" {
		parts = append(parts, "thumbprint "+k.Thumbprint)
	}
	parts = append(parts, k.Describe())
	return strings.Join(parts, " ")
}

// Describe is Label without the kid or thumbprint: type, size and source.
func (k *Key) Describe() string {
	d := alg.Describe(k.Key)
	if k.Source != "" {
		d += " from " + k.Source
	}
	return d
}

// Public returns a copy of k holding only the public key.
func (k *Key) Public() *Key {
	c := *k
	c.Key = alg.PublicOf(k.Key)
	return &c
}

// raw mirrors the JWK members we understand.  json/v2 matches names
// case-sensitively and rejects duplicate members, as RFC 7517 requires.
type raw struct {
	KTY    string   `json:"kty"`
	KID    string   `json:"kid,omitempty"`
	Alg    string   `json:"alg,omitempty"`
	Use    string   `json:"use,omitempty"`
	KeyOps []string `json:"key_ops,omitempty"`
	CRV    string   `json:"crv,omitempty"`
	// RSA
	N  string `json:"n,omitempty"`
	E  string `json:"e,omitempty"`
	D  string `json:"d,omitempty"`
	P  string `json:"p,omitempty"`
	Q  string `json:"q,omitempty"`
	DP string `json:"dp,omitempty"`
	DQ string `json:"dq,omitempty"`
	QI string `json:"qi,omitempty"`
	// EC / OKP
	X string `json:"x,omitempty"`
	Y string `json:"y,omitempty"`
	// oct
	K string `json:"k,omitempty"`
	// AKP
	Pub  string `json:"pub,omitempty"`
	Priv string `json:"priv,omitempty"`

	X5C     jsontext.Value `json:"x5c,omitzero"`
	X5T     string         `json:"x5t,omitempty"`
	X5TS256 string         `json:"x5t#S256,omitempty"`
}

// ErrUnsupportedKeyType is wrapped by Parse for key types we do not handle
// (eg encryption-only keys); JWKS parsing skips such keys.
var ErrUnsupportedKeyType = errors.New("unsupported JWK key type")

// Parse parses one JWK.
func Parse(data []byte) (*Key, error) {
	var r raw
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("JWK: %w", opaque(err))
	}
	return r.toKey()
}

// Set is a parsed JWK Set, with the keys we could not use.
type Set struct {
	Keys    []*Key
	Skipped []string // human-readable reasons, one per unusable key
}

// ParseSet parses a JWK Set ({"keys":[...]}).  Keys which cannot be used
// (unknown kty, bad members) are reported in Skipped, not treated as fatal:
// a key set legitimately mixes key types, including future ones.
func ParseSet(data []byte) (*Set, error) {
	var s struct {
		Keys []jsontext.Value `json:"keys"`
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("JWK Set: %w", opaque(err))
	}
	if s.Keys == nil {
		return nil, errors.New(`JWK Set: no "keys" member`)
	}
	set := &Set{}
	for i, v := range s.Keys {
		k, err := Parse(v)
		if err != nil {
			set.Skipped = append(set.Skipped, fmt.Sprintf("keys[%d]: %v", i, err))
			continue
		}
		set.Keys = append(set.Keys, k)
	}
	return set, nil
}

func dec(member, v string) ([]byte, error) {
	b, err := b64.DecodeStrict(v)
	if err != nil {
		return nil, fmt.Errorf("JWK member %q: %w", member, err)
	}
	return b, nil
}

func decInt(member, v string) (*big.Int, error) {
	b, err := dec(member, v)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("JWK member %q is empty", member)
	}
	return new(big.Int).SetBytes(b), nil
}

func (r *raw) toKey() (*Key, error) {
	k := &Key{KTY: r.KTY, KID: r.KID, Alg: r.Alg, Use: r.Use, KeyOps: r.KeyOps}
	var err error
	var members map[string]string
	switch r.KTY {
	case "oct":
		var secret []byte
		if secret, err = dec("k", r.K); err == nil {
			k.Key = alg.HMACKey(secret)
			members = map[string]string{"k": r.K}
		}
	case "RSA":
		k.Key, err = r.rsaKey()
		members = map[string]string{"e": r.E, "n": r.N}
	case "EC":
		k.Key, err = r.ecKey()
		members = map[string]string{"crv": r.CRV, "x": r.X, "y": r.Y}
	case "OKP":
		k.Key, err = r.okpKey()
		members = map[string]string{"crv": r.CRV, "x": r.X}
	case "AKP":
		k.Key, err = r.akpKey()
		members = map[string]string{"alg": r.Alg, "pub": r.Pub}
	case "":
		return nil, errors.New(`JWK: missing "kty"`)
	default:
		return nil, fmt.Errorf("%w %q", ErrUnsupportedKeyType, r.KTY)
	}
	if err != nil {
		return nil, err
	}
	members["kty"] = r.KTY
	if r.KTY != "oct" {
		// An oct thumbprint would be a hash of the secret.
		k.Thumbprint = thumbprint(members)
	}
	if err := r.checkCerts(k); err != nil {
		return nil, err
	}
	return k, nil
}

// checkCerts checks the JWK's own certificate members against its key
// (RFC 7517 §4.7-4.9): the x5c leaf must hold the same key, and x5t and
// x5t#S256 must be the leaf's thumbprints.  A key whose members disagree
// contradicts itself, so it is refused.
func (r *raw) checkCerts(k *Key) error {
	if r.X5C == nil {
		if r.X5T != "" || r.X5TS256 != "" {
			k.Notes = append(k.Notes, "x5t/x5t#S256 not checked: the JWK has no x5c")
		}
		return nil
	}
	var list []string
	if err := json.Unmarshal(r.X5C, &list); err != nil {
		return fmt.Errorf("JWK x5c: must be an array of strings: %w", opaque(err))
	}
	chain, err := x5c.Parse(list)
	if err != nil {
		return fmt.Errorf("JWK %w", err)
	}
	leaf := chain[0]
	if _, ok := k.Key.(alg.HMACKey); ok {
		return errors.New("JWK x5c: an HMAC (oct) key cannot have a certificate")
	}
	pub, ok := alg.PublicOf(k.Key).(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(leaf.PublicKey) {
		return errors.New("JWK x5c: the leaf (first) certificate holds a different key from the JWK's")
	}
	if err := x5c.CheckThumbprints(r.X5T, r.X5TS256, leaf); err != nil {
		return fmt.Errorf("JWK %w", err)
	}
	k.Leaf = leaf
	return nil
}

func (r *raw) rsaKey() (any, error) {
	n, err := decInt("n", r.N)
	if err != nil {
		return nil, err
	}
	e, err := decInt("e", r.E)
	if err != nil {
		return nil, err
	}
	if !e.IsInt64() || e.Int64() > 1<<31-1 || e.Int64() < 3 {
		return nil, errors.New("JWK: unreasonable RSA exponent")
	}
	pub := &rsa.PublicKey{N: n, E: int(e.Int64())}
	if r.D == "" {
		return pub, nil
	}
	d, err := decInt("d", r.D)
	if err != nil {
		return nil, err
	}
	priv := &rsa.PrivateKey{PublicKey: *pub, D: d}
	if r.P != "" && r.Q != "" {
		p, err1 := decInt("p", r.P)
		q, err2 := decInt("q", r.Q)
		if err := errors.Join(err1, err2); err != nil {
			return nil, err
		}
		priv.Primes = []*big.Int{p, q}
	} else {
		return nil, errors.New(`JWK: RSA private key without "p"/"q" is not supported`)
	}
	if err := priv.Validate(); err != nil {
		return nil, fmt.Errorf("JWK: RSA private key: %w", err)
	}
	priv.Precompute()
	return priv, nil
}

var curves = map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()}

func coordSize(crv string) int {
	switch crv {
	case "P-256", "secp256k1":
		return 32
	case "P-384":
		return 48
	case "P-521":
		return 66
	}
	return 0
}

func (r *raw) ecKey() (any, error) {
	size := coordSize(r.CRV)
	if size == 0 {
		return nil, fmt.Errorf("%w: EC curve %q", ErrUnsupportedKeyType, r.CRV)
	}
	x, err := dec("x", r.X)
	if err != nil {
		return nil, err
	}
	y, err := dec("y", r.Y)
	if err != nil {
		return nil, err
	}
	// RFC 7518 §6.2.1.2: the coordinate MUST be the full size of the field.
	if len(x) != size || len(y) != size {
		return nil, fmt.Errorf("JWK: EC %s coordinates must be %d bytes", r.CRV, size)
	}
	point := append(append([]byte{4}, x...), y...)
	if r.CRV == "secp256k1" {
		pub, err := secp256k1.ParsePubKey(point)
		if err != nil {
			return nil, fmt.Errorf("JWK: %w", err)
		}
		if r.D == "" {
			return pub, nil
		}
		d, err := dec("d", r.D)
		if err != nil {
			return nil, err
		}
		if len(d) != size {
			return nil, fmt.Errorf("JWK: EC d must be %d bytes", size)
		}
		priv := secp256k1.PrivKeyFromBytes(d)
		if !priv.PubKey().IsEqual(pub) {
			return nil, errors.New("JWK: EC private key does not match public key")
		}
		return priv, nil
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(curves[r.CRV], point)
	if err != nil {
		return nil, fmt.Errorf("JWK: %w", err)
	}
	if r.D == "" {
		return pub, nil
	}
	d, err := dec("d", r.D)
	if err != nil {
		return nil, err
	}
	priv, err := ecdsa.ParseRawPrivateKey(curves[r.CRV], d)
	if err != nil {
		return nil, fmt.Errorf("JWK: %w", err)
	}
	if !priv.PublicKey.Equal(pub) {
		return nil, errors.New("JWK: EC private key does not match public key")
	}
	return priv, nil
}

func (r *raw) okpKey() (any, error) {
	x, err := dec("x", r.X)
	if err != nil {
		return nil, err
	}
	var d []byte
	if r.D != "" {
		if d, err = dec("d", r.D); err != nil {
			return nil, err
		}
	}
	switch r.CRV {
	case "Ed25519":
		if len(x) != ed25519.PublicKeySize {
			return nil, errors.New("JWK: Ed25519 x must be 32 bytes")
		}
		if d == nil {
			return ed25519.PublicKey(x), nil
		}
		if len(d) != ed25519.SeedSize {
			return nil, errors.New("JWK: Ed25519 d must be 32 bytes")
		}
		priv := ed25519.NewKeyFromSeed(d)
		if !priv.Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(x)) {
			return nil, errors.New("JWK: Ed25519 private key does not match public key")
		}
		return priv, nil
	case "Ed448":
		if len(x) != ed448.PublicKeySize {
			return nil, errors.New("JWK: Ed448 x must be 57 bytes")
		}
		if d == nil {
			return ed448.PublicKey(x), nil
		}
		if len(d) != ed448.SeedSize {
			return nil, errors.New("JWK: Ed448 d must be 57 bytes")
		}
		priv := ed448.NewKeyFromSeed(d)
		if !priv.Public().(ed448.PublicKey).Equal(ed448.PublicKey(x)) {
			return nil, errors.New("JWK: Ed448 private key does not match public key")
		}
		return priv, nil
	case "X25519", "X448":
		return nil, fmt.Errorf("%w: OKP %s is for key agreement, not signatures", ErrUnsupportedKeyType, r.CRV)
	}
	return nil, fmt.Errorf("%w: OKP curve %q", ErrUnsupportedKeyType, r.CRV)
}

func (r *raw) akpKey() (any, error) {
	// RFC 9964 §3: "alg" is REQUIRED for AKP keys; it selects the parameters.
	if r.Alg == "" {
		return nil, errors.New(`JWK: AKP key without the required "alg" member`)
	}
	pubBytes, err := dec("pub", r.Pub)
	if err != nil {
		return nil, err
	}
	if params, ok := alg.MLDSAParameters(r.Alg); ok {
		pub, err := mldsa.NewPublicKey(params, pubBytes)
		if err != nil {
			return nil, fmt.Errorf("JWK: %s pub: %w", r.Alg, err)
		}
		if r.Priv == "" {
			return pub, nil
		}
		seed, err := dec("priv", r.Priv)
		if err != nil {
			return nil, err
		}
		if len(seed) != mldsa.PrivateKeySize {
			return nil, fmt.Errorf("JWK: %s priv must be the %d-byte seed (RFC 9964 §4)", r.Alg, mldsa.PrivateKeySize)
		}
		priv, err := mldsa.NewPrivateKey(params, seed)
		if err != nil {
			return nil, fmt.Errorf("JWK: %w", err)
		}
		// RFC 9964 §7.4: detect mismatched public/private parameters.
		if !priv.PublicKey().Equal(pub) {
			return nil, fmt.Errorf("JWK: %s priv does not match pub", r.Alg)
		}
		return priv, nil
	}
	if id, ok := alg.SLHDSAID(r.Alg); ok {
		pub := &slhdsa.PublicKey{ID: id}
		if err := pub.UnmarshalBinary(pubBytes); err != nil {
			return nil, fmt.Errorf("JWK: %s pub: %w", r.Alg, err)
		}
		if r.Priv == "" {
			return pub, nil
		}
		sk, err := dec("priv", r.Priv)
		if err != nil {
			return nil, err
		}
		priv := &slhdsa.PrivateKey{ID: id}
		if err := priv.UnmarshalBinary(sk); err != nil {
			return nil, fmt.Errorf("JWK: %s priv: %w", r.Alg, err)
		}
		if derived := priv.PublicKey(); !derived.Equal(*pub) {
			return nil, fmt.Errorf("JWK: %s priv does not match pub", r.Alg)
		}
		return priv, nil
	}
	return nil, fmt.Errorf("%w: AKP with alg %q", ErrUnsupportedKeyType, r.Alg)
}

// thumbprint computes the RFC 7638 SHA-256 thumbprint from the required
// members (including "kty"): JSON with members in lexicographic order and no
// whitespace.
func thumbprint(members map[string]string) string {
	names := make([]string, 0, len(members))
	for n := range members {
		names = append(names, n)
	}
	slices.Sort(names)
	var sb strings.Builder
	sb.WriteByte('{')
	for i, n := range names {
		if i > 0 {
			sb.WriteByte(',')
		}
		kb, _ := jsontext.AppendQuote(nil, n)
		vb, _ := jsontext.AppendQuote(nil, members[n])
		sb.Write(kb)
		sb.WriteByte(':')
		sb.Write(vb)
	}
	sb.WriteByte('}')
	sum := sha256.Sum256([]byte(sb.String()))
	return b64.EncodeURL(sum[:])
}
