package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/nats-io/nkeys"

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
	// publicSecret allows an HMAC secret that is a public key.
	publicSecret bool
	// allowEmpty allows a 0-byte HMAC secret, for building and debugging
	// test cases; by default it is taken as a failed lookup.
	allowEmpty bool
}

func (k *keyOpts) register(fs *optSet) {
	fs.Var(&k.keyFiles, "key", "key `FILE`: JWK, JWK Set, PEM (public key, private key or certificate) or DER (repeatable)")
	fs.alias('k', "key")
	fs.StringVar(&k.secretFile, "secret-file", "", "HMAC secret from `FILE` (exact bytes; see --secret-encoding)")
	fs.StringVar(&k.secretEnv, "secret-env", "", "HMAC secret from environment variable `VAR`")
	fs.StringVar(&k.secretEnc, "secret-encoding", "raw", "how the HMAC secret is written (`ENCODING`): raw, base64, base64url or hex")
	fs.choices("secret-encoding", "", plainChoices(secretEncodings...))
	fs.complete("key", "key-files")
	fs.complete("secret-file", "secret-files")
	fs.BoolVar(&k.publicSecret, "dangerous-public-key-secret", false, "allow an HMAC secret that is a public key or certificate (the algorithm-confusion attack)")
	fs.BoolVar(&k.allowEmpty, "allow-empty-secret", false, "allow an empty HMAC secret from --secret-file or a JWK (for test cases: anyone can make its signatures)")
}

// check refuses --secret-encoding with no secret to decode.
func (k *keyOpts) check(fs *optSet) error {
	return fs.needs("secret-encoding", "it says how an HMAC secret is written", "secret-file", "secret-env")
}

func (k *keyOpts) any() bool {
	return len(k.keyFiles) > 0 || k.secretFile != "" || k.secretEnv != ""
}

// errNoKeys means verify was given no key source: a usage error.
var errNoKeys = errors.New("no keys: give --key, --secret-file, --secret-env, --jwks or --issuer")

// load reads every key source.  With publicOnly, only the public halves
// are kept (verification needs no more; an HMAC key stays as it is).
// notes are non-fatal problems (eg keys in a JWK Set that this tool cannot
// use).
func (k *keyOpts) load(env *Env, publicOnly bool) (keys []*jwk.Key, notes []string, err error) {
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
			if hk, ok := key.Key.(alg.HMACKey); ok && len(hk) == 0 {
				if !k.allowEmpty {
					return nil, notes, fmt.Errorf("%s: the HMAC secret is empty (a failed lookup?); use --allow-empty-secret to test with it", key.Label())
				}
				warnf(env, "WARNING: %s: the HMAC secret is empty (--allow-empty-secret)", f)
			}
			notes = append(notes, keyNotes(env, key)...)
			if publicOnly {
				key = key.Public()
			}
			keys = append(keys, key)
		}
	}
	addSecret := func(raw []byte, source string) error {
		s, err := decodeSecret(raw, k.secretEnc)
		if err != nil {
			return fmt.Errorf("%s: %w", source, err)
		}
		if len(s) == 0 {
			if !k.allowEmpty {
				return fmt.Errorf("%s: the HMAC secret is empty (a failed lookup?); use --allow-empty-secret to test with it", source)
			}
			warnf(env, "WARNING: %s: the HMAC secret is empty (--allow-empty-secret)", source)
		}
		if publicKeyLike(raw) || publicKeyLike(s) {
			if !k.publicSecret {
				clear(s)
				return policyError{fmt.Errorf("%s: the HMAC secret is a public key or certificate, which anyone can read: whoever has it could forge tokens (the algorithm-confusion attack); give HMAC keys their own secret, or --dangerous-public-key-secret to test this", source)}
			}
			warnf(env, "WARNING: %s: the HMAC secret is a public key (--dangerous-public-key-secret)", source)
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
		return nil, nil, errors.New("the key files given hold no keys")
	}
	return keys, notes, nil
}

// keyNotes are what is worth saying about a loaded key: its own notes, and
// an expired x5c leaf certificate, which is noted, not refused: only the
// key match matters for a key file, and key sets keep old certificates.
func keyNotes(env *Env, k *jwk.Key) []string {
	var out []string
	for _, n := range k.Notes {
		out = append(out, fmt.Sprintf("%s: %s", k.Label(), n))
	}
	if k.Leaf != nil && env.Now().After(k.Leaf.NotAfter) {
		out = append(out, fmt.Sprintf("%s: x5c leaf certificate expired %s (the key match is checked; expiry is not enforced)",
			k.Label(), k.Leaf.NotAfter.UTC().Format(time.RFC3339)))
	}
	return out
}

// publicKeyLike reports whether b, given as an HMAC secret, is a public
// key or certificate: PEM armour, an asymmetric JWK or a JWK Set, or a
// public nkey.
func publicKeyLike(b []byte) bool {
	t := bytes.TrimSpace(b)
	switch {
	case bytes.Contains(t, []byte("-----BEGIN ")) && (bytes.Contains(t, []byte("PUBLIC KEY-----")) || bytes.Contains(t, []byte("CERTIFICATE-----"))):
		return true
	case bytes.HasPrefix(t, []byte("{")):
		var probe struct {
			KTY  string           `json:"kty"`
			Keys []jsontext.Value `json:"keys"`
		}
		return json.Unmarshal(t, &probe, json.RejectUnknownMembers(false)) == nil &&
			(probe.KTY != "" && probe.KTY != "oct" || len(probe.Keys) > 0)
	}
	return nkeys.IsValidPublicKey(string(t))
}

// secretEncodings are the --secret-encoding values decodeSecret takes.
var secretEncodings = []string{"raw", "base64", "base64url", "hex"}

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
