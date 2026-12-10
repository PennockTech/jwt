package jwk

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math/big"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"go.pennock.tech/jwt/internal/b64"
	"go.pennock.tech/jwt/jose/alg"
)

// out is the JWK we emit; field order is the output order.
type out struct {
	KTY  string `json:"kty"`
	CRV  string `json:"crv,omitempty"`
	Alg  string `json:"alg,omitempty"`
	KID  string `json:"kid,omitempty"`
	Use  string `json:"use,omitempty"`
	N    string `json:"n,omitempty"`
	E    string `json:"e,omitempty"`
	X    string `json:"x,omitempty"`
	Y    string `json:"y,omitempty"`
	Pub  string `json:"pub,omitempty"`
	K    string `json:"k,omitempty"`
	D    string `json:"d,omitempty"`
	P    string `json:"p,omitempty"`
	Q    string `json:"q,omitempty"`
	DP   string `json:"dp,omitempty"`
	DQ   string `json:"dq,omitempty"`
	QI   string `json:"qi,omitempty"`
	Priv string `json:"priv,omitempty"`
}

func encInt(i *big.Int) string { return b64.EncodeURL(i.Bytes()) }

// publicOut fills the public members for key, plus the alg that AKP keys
// require.
func publicOut(key any) (*out, error) {
	switch k := alg.PublicOf(key).(type) {
	case alg.HMACKey:
		return &out{KTY: "oct", K: b64.EncodeURL(k)}, nil
	case *rsa.PublicKey:
		return &out{KTY: "RSA", N: encInt(k.N), E: encInt(big.NewInt(int64(k.E)))}, nil
	case *ecdsa.PublicKey:
		crv := k.Curve.Params().Name
		raw, err := k.Bytes()
		if err != nil {
			return nil, err
		}
		size := coordSize(crv)
		return &out{KTY: "EC", CRV: crv, X: b64.EncodeURL(raw[1 : 1+size]), Y: b64.EncodeURL(raw[1+size:])}, nil
	case *secp256k1.PublicKey:
		raw := k.SerializeUncompressed()
		return &out{KTY: "EC", CRV: "secp256k1", X: b64.EncodeURL(raw[1:33]), Y: b64.EncodeURL(raw[33:])}, nil
	case ed25519.PublicKey:
		return &out{KTY: "OKP", CRV: "Ed25519", X: b64.EncodeURL(k)}, nil
	case ed448.PublicKey:
		return &out{KTY: "OKP", CRV: "Ed448", X: b64.EncodeURL(k)}, nil
	case *mldsa.PublicKey:
		return &out{KTY: "AKP", Alg: k.Parameters().String(), Pub: b64.EncodeURL(k.Bytes())}, nil
	case *slhdsa.PublicKey:
		raw, err := k.MarshalBinary()
		if err != nil {
			return nil, err
		}
		return &out{KTY: "AKP", Alg: "SLH-DSA-" + slhName(k.ID), Pub: b64.EncodeURL(raw)}, nil
	}
	return nil, fmt.Errorf("cannot represent %s as a JWK", alg.Describe(key))
}

// slhName maps circl IDs back to the JOSE name suffix.
func slhName(id slhdsa.ID) string {
	for _, a := range alg.All() {
		if got, ok := alg.SLHDSAID(a.Name); ok && got == id {
			return a.Name[len("SLH-DSA-"):]
		}
	}
	return id.String()
}

// ErrSecretThumbprint refuses the thumbprint of an HMAC key: it would be
// an unsalted hash of the secret, against which guesses can be tested.
var ErrSecretThumbprint = errors.New("an HMAC (oct) key has no thumbprint here: it would be a hash of the secret")

// members returns the RFC 7638 required members for key (public part).
// HMAC keys are refused with ErrSecretThumbprint.
func members(key any) (map[string]string, error) {
	if _, ok := key.(alg.HMACKey); ok {
		return nil, ErrSecretThumbprint
	}
	o, err := publicOut(key)
	if err != nil {
		return nil, err
	}
	m := map[string]string{"kty": o.KTY}
	switch o.KTY {
	case "RSA":
		m["e"], m["n"] = o.E, o.N
	case "EC":
		m["crv"], m["x"], m["y"] = o.CRV, o.X, o.Y
	case "OKP":
		m["crv"], m["x"] = o.CRV, o.X
	case "AKP":
		m["alg"], m["pub"] = o.Alg, o.Pub
	}
	return m, nil
}

// ThumbprintOf computes the RFC 7638 thumbprint of key.
func ThumbprintOf(key any) (string, error) {
	m, err := members(key)
	if err != nil {
		return "", err
	}
	return thumbprint(m), nil
}

// Marshal renders key as a JWK.  Private material is included only when
// includePrivate is set and key is private.  kid, algName and use are
// optional metadata (AKP keys always carry their alg).
func Marshal(key any, kid, algName, use string, includePrivate bool) ([]byte, error) {
	o, err := publicOut(key)
	if err != nil {
		return nil, err
	}
	if o.KTY == "oct" && !includePrivate {
		return nil, fmt.Errorf("an HMAC secret has no public form")
	}
	if o.Alg == "" {
		o.Alg = algName
	}
	o.KID, o.Use = kid, use
	if includePrivate {
		switch k := key.(type) {
		case *rsa.PrivateKey:
			k.Precompute()
			o.D = encInt(k.D)
			if len(k.Primes) == 2 {
				o.P, o.Q = encInt(k.Primes[0]), encInt(k.Primes[1])
				o.DP, o.DQ, o.QI = encInt(k.Precomputed.Dp), encInt(k.Precomputed.Dq), encInt(k.Precomputed.Qinv)
			}
		case *ecdsa.PrivateKey:
			raw, err := k.Bytes()
			if err != nil {
				return nil, err
			}
			o.D = b64.EncodeURL(raw)
		case *secp256k1.PrivateKey:
			o.D = b64.EncodeURL(k.Serialize())
		case ed25519.PrivateKey:
			o.D = b64.EncodeURL(k.Seed())
		case ed448.PrivateKey:
			o.D = b64.EncodeURL(k.Seed())
		case *mldsa.PrivateKey:
			o.Priv = b64.EncodeURL(k.Bytes())
		case *slhdsa.PrivateKey:
			raw, err := k.MarshalBinary()
			if err != nil {
				return nil, err
			}
			o.Priv = b64.EncodeURL(raw)
		}
	}
	return json.Marshal(o)
}
