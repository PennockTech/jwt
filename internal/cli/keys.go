package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"strings"

	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/jose/jwk"
)

// keyOpts are the ways of supplying verification keys.  Secrets are never
// taken from the command line: argv is visible to other users via ps(1).
type keyOpts struct {
	keyFiles   stringList
	secretFile string
	secretEnv  string
	secretEnc  string
}

func (k *keyOpts) register(fs *flag.FlagSet) {
	fs.Var(&k.keyFiles, "key", "key `FILE`: JWK, JWK Set, PEM (public key, private key or certificate) or DER (repeatable)")
	fs.Var(&k.keyFiles, "k", "shorthand for --key")
	fs.StringVar(&k.secretFile, "secret-file", "", "HMAC secret from `FILE` (exact bytes; see --secret-encoding)")
	fs.StringVar(&k.secretEnv, "secret-env", "", "HMAC secret from environment variable `VAR`")
	fs.StringVar(&k.secretEnc, "secret-encoding", "raw", "how the HMAC secret is written: raw, base64, base64url or hex")
}

func (k *keyOpts) any() bool {
	return len(k.keyFiles) > 0 || k.secretFile != "" || k.secretEnv != ""
}

// errNoKeys means no key source was given: a usage error.
var errNoKeys = errors.New("no keys: give --key, --secret-file, --secret-env, --jwks or --issuer")

// load reads every key source, keeping only public halves (verification
// needs no more).  notes are non-fatal problems (eg keys in a JWK Set that
// this tool cannot use).
func (k *keyOpts) load(env *Env) (keys []*jwk.Key, notes []string, err error) {
	return k.loadKeys(env, true)
}

// loadPrivate is load keeping private keys, for signing.
func (k *keyOpts) loadPrivate(env *Env) (keys []*jwk.Key, notes []string, err error) {
	return k.loadKeys(env, false)
}

func (k *keyOpts) loadKeys(env *Env, publicOnly bool) (keys []*jwk.Key, notes []string, err error) {
	for _, f := range k.keyFiles {
		data, err := env.ReadFile(f)
		if err != nil {
			return nil, notes, err
		}
		ks, n, err := jwk.ParseKeyData(data, f)
		for _, s := range n {
			notes = append(notes, f+": "+s)
		}
		if err != nil {
			return nil, notes, fmt.Errorf("%s: %w", f, err)
		}
		for _, key := range ks {
			if key.KTY == "oct" || !publicOnly {
				keys = append(keys, key)
				continue
			}
			keys = append(keys, key.Public())
		}
	}
	addSecret := func(raw []byte, source string) error {
		s, err := decodeSecret(raw, k.secretEnc)
		if err != nil {
			return fmt.Errorf("%s: %w", source, err)
		}
		if len(s) == 0 {
			return fmt.Errorf("%s: empty secret", source)
		}
		keys = append(keys, &jwk.Key{Key: alg.HMACKey(s), KTY: "oct", Source: source})
		return nil
	}
	if k.secretFile != "" {
		raw, err := env.ReadFile(k.secretFile)
		if err != nil {
			return nil, notes, err
		}
		if err := addSecret(raw, k.secretFile); err != nil {
			return nil, notes, err
		}
	}
	if k.secretEnv != "" {
		v := env.Getenv(k.secretEnv)
		if v == "" {
			return nil, notes, fmt.Errorf("environment variable %s is empty or unset", k.secretEnv)
		}
		if err := addSecret([]byte(v), "$"+k.secretEnv); err != nil {
			return nil, notes, err
		}
	}
	if len(keys) == 0 && len(notes) == 0 {
		return nil, nil, errNoKeys
	}
	return keys, notes, nil
}

// decodeSecret decodes an HMAC secret.  A raw secret is used exactly,
// including any trailing newline; encoded forms ignore surrounding space.
func decodeSecret(b []byte, enc string) ([]byte, error) {
	t := strings.TrimSpace(string(b))
	switch enc {
	case "raw", "":
		return b, nil
	case "base64":
		return base64.StdEncoding.DecodeString(t)
	case "base64url":
		if strings.HasSuffix(t, "=") {
			return base64.URLEncoding.DecodeString(t)
		}
		return base64.RawURLEncoding.DecodeString(t)
	case "hex":
		return hex.DecodeString(t)
	}
	return nil, fmt.Errorf("unknown --secret-encoding %q (want raw, base64, base64url or hex)", enc)
}

// trimNewline strips one trailing LF or CRLF, for --diagnose.
func trimNewline(b []byte) ([]byte, bool) {
	if c, ok := bytes.CutSuffix(b, []byte("\r\n")); ok {
		return c, true
	}
	return bytes.CutSuffix(b, []byte("\n"))
}
