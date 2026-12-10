package alg

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"fmt"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// HMACKey is a shared secret for the HS* algorithms.  It is a distinct type
// so that raw bytes can never be mistaken for, or confused with, a public key.
type HMACKey []byte

// PublicOf returns the public half of a private key, or the key unchanged if
// it is already public (or symmetric).
func PublicOf(key any) any {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	case ed25519.PrivateKey:
		return k.Public()
	case ed448.PrivateKey:
		return k.Public()
	case *secp256k1.PrivateKey:
		return k.PubKey()
	case *mldsa.PrivateKey:
		return k.PublicKey()
	case *slhdsa.PrivateKey:
		p := k.PublicKey()
		return &p
	case slhdsa.PublicKey:
		return &k
	}
	return key
}

// IsPrivate reports whether key holds private (or secret) material.
func IsPrivate(key any) bool {
	switch key.(type) {
	case *rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey, ed448.PrivateKey,
		*secp256k1.PrivateKey, *mldsa.PrivateKey, *slhdsa.PrivateKey, HMACKey:
		return true
	}
	return false
}

// Describe gives a short human description of a key, eg "RSA-2048 public key".
func Describe(key any) string {
	priv := IsPrivate(key)
	kind := "public key"
	if priv {
		kind = "private key"
	}
	switch k := PublicOf(key).(type) {
	case HMACKey:
		return fmt.Sprintf("%d-byte HMAC secret", len(k))
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d %s", k.N.BitLen(), kind)
	case *ecdsa.PublicKey:
		return fmt.Sprintf("EC %s %s", k.Curve.Params().Name, kind)
	case *secp256k1.PublicKey:
		return "EC secp256k1 " + kind
	case ed25519.PublicKey:
		return "Ed25519 " + kind
	case ed448.PublicKey:
		return "Ed448 " + kind
	case *mldsa.PublicKey:
		return k.Parameters().String() + " " + kind
	case *slhdsa.PublicKey:
		return k.String() + " " + kind
	case nil:
		return "no key"
	}
	return fmt.Sprintf("unsupported key type %T", key)
}
