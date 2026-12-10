package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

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

func (k *keyOpts) register(fs *optSet) {
	fs.Var(&k.keyFiles, "key", "key `FILE`: JWK, JWK Set, PEM (public key, private key or certificate) or DER (repeatable)")
	fs.alias('k', "key")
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
		data, err := readNamed(env, f)
		if err != nil {
			return nil, notes, fmt.Errorf("--key %w", err)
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
		raw, err := readNamed(env, k.secretFile)
		if err != nil {
			// The one option where the secret itself is a likely mistake.
			return nil, notes, fmt.Errorf("--secret-file: the file named is not readable (name not shown, in case it is the secret itself): %w", errors.Unwrap(err))
		}
		defer clear(raw)
		if err := addSecret(raw, k.secretFile); err != nil {
			return nil, notes, err
		}
	}
	if k.secretEnv != "" {
		v, err := getenvNamed(env, k.secretEnv)
		if err != nil {
			return nil, notes, fmt.Errorf("--secret-env: %w", err)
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

// decodeSecret decodes an HMAC secret into a new slice.  A raw secret is
// used exactly, including any trailing newline; encoded forms ignore
// surrounding space.  Errors never quote the secret: the library errors
// can (hex quotes the offending character), so they are replaced.
func decodeSecret(b []byte, enc string) ([]byte, error) {
	t := bytes.TrimSpace(b)
	var out []byte
	var err error
	switch enc {
	case "raw", "":
		return bytes.Clone(b), nil
	case "base64":
		out, err = decodeWith(base64.StdEncoding, t)
	case "base64url":
		if bytes.HasSuffix(t, []byte("=")) {
			out, err = decodeWith(base64.URLEncoding, t)
		} else {
			out, err = decodeWith(base64.RawURLEncoding, t)
		}
	case "hex":
		out = make([]byte, hex.DecodedLen(len(t)))
		if _, err = hex.Decode(out, t); err != nil {
			clear(out)
			return nil, errors.New("the secret is not valid hex (contents not shown)")
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unknown --secret-encoding %q (want raw, base64, base64url or hex)", enc)
	}
	if err != nil {
		return nil, fmt.Errorf("the secret is not valid %s (contents not shown)", enc)
	}
	return out, nil
}

func decodeWith(e *base64.Encoding, t []byte) ([]byte, error) {
	out := make([]byte, e.DecodedLen(len(t)))
	n, err := e.Decode(out, t)
	if err != nil {
		clear(out)
		return nil, err
	}
	return out[:n], nil
}

// trimNewline strips one trailing LF or CRLF, for --diagnose.
func trimNewline(b []byte) ([]byte, bool) {
	if c, ok := bytes.CutSuffix(b, []byte("\r\n")); ok {
		return c, true
	}
	return bytes.CutSuffix(b, []byte("\n"))
}
