package cli

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strconv"
	"strings"

	"github.com/nats-io/nkeys"

	"go.pennock.tech/jwt/nats"
)

// The rule for showing values in messages:
//
//   - A value typed on the command line is already on the user's screen,
//     in their shell history and visible to ps(1), so it may be echoed,
//     unless it looks like key material.  Then it is not shown, and the
//     user is told that it is now in their shell history.
//   - A value read from a file, an environment variable or stdin is never
//     echoed if it looks like key material.
//
// readNamed is the way to read a file named on the command line.

// jwkPrivateRE matches the private members of a JWK.
var jwkPrivateRE = regexp.MustCompile(`"(d|k|p|q|dp|dq|qi|priv)"\s*:`)

// keyLike reports whether s looks like private key material, or holds
// some: an nkey seed or encoded private key (even with a typo in it, or
// among other text), PEM armour for a private key or a seed (as in a NATS
// creds file), a JWK with private members (at any depth of a JSON value),
// or base64 of a DER private key.
func keyLike(s string) bool {
	t := strings.TrimSpace(s)
	if strings.Contains(t, "PRIVATE KEY") || strings.Contains(t, "NKEY SEED") {
		return true
	}
	if (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) && jsonHoldsPrivateJWK(t) {
		return true
	}
	// A seed among other words: a creds file pasted with "$(cat …)".  A
	// word with the shape of a seed counts even with a typo in it.
	for w := range strings.FieldsSeq(t) {
		if nats.LooksLikeSeed(w) {
			return true
		}
	}
	// A seed run into other text: SEED=SU… in a config file, or "SU…", in
	// JSON.  This must be a valid encoding (checksum and all): base64 can
	// hold runs of the same letters.
	notBase32 := func(r rune) bool { return (r < 'A' || r > 'Z') && (r < '2' || r > '7') }
	for w := range strings.FieldsFuncSeq(t, notBase32) {
		if nats.LooksLikeSeed(w) && nkeys.IsValidEncoding([]byte(w)) {
			return true
		}
	}
	notBase64 := func(r rune) bool {
		return (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') && (r < '0' || r > '9') && !strings.ContainsRune("+/=_-", r)
	}
	for w := range strings.FieldsFuncSeq(t, notBase64) {
		if derPrivateKey(w) {
			return true
		}
	}
	return false
}

// jsonHoldsPrivateJWK reports whether the JSON text s holds a JWK with
// private members, at any depth: a JWK, a JWK Set, a header with a "jwk"
// member.  An object counts as a JWK when it has a private member and a
// member that only keys have (kty, crv, n, x, pub), so that a JWT claim
// named "d" or "k" alone is no JWK.  Text that is not valid JSON (a
// partial paste) is matched by member names alone.
func jsonHoldsPrivateJWK(s string) bool {
	var v any
	if json.Unmarshal([]byte(s), &v) != nil {
		return jwkPrivateRE.MatchString(s)
	}
	var walk func(any) bool
	walk = func(v any) bool {
		switch v := v.(type) {
		case map[string]any:
			priv, key := false, false
			for name, m := range v {
				switch name {
				case "d", "k", "p", "q", "dp", "dq", "qi", "priv":
					priv = true
				case "kty", "crv", "n", "x", "pub":
					key = true
				}
				if walk(m) {
					return true
				}
			}
			return priv && key
		case []any:
			for _, m := range v {
				if walk(m) {
					return true
				}
			}
		}
		return false
	}
	return walk(v)
}

// derPrivateKey reports whether w is base64 (either alphabet, padded or
// not) of a DER private key: PKCS #8, SEC 1 or PKCS #1.
func derPrivateKey(w string) bool {
	if len(w) < 40 || len(w) > 16<<10 {
		return false // shorter than any DER private key; longer than RSA-8192's
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		der, err := enc.DecodeString(w)
		if err != nil {
			continue
		}
		_, e1 := x509.ParsePKCS8PrivateKey(der)
		_, e2 := x509.ParseECPrivateKey(der)
		_, e3 := x509.ParsePKCS1PrivateKey(der)
		clear(der)
		if e1 == nil || e2 == nil || e3 == nil {
			return true
		}
	}
	return false
}

// plainWordRE matches a command-line word that is safe to echo: a name
// (a sub-command, a role, an algorithm), not a pasted token or key.
var plainWordRE = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,40}$`)

// shown quotes a command-line word for a message, or says that it is not
// shown, when it is not a plain word: a pasted token or key.
func shown(s string) string {
	if plainWordRE.MatchString(s) && !keyLike(s) {
		return strconv.Quote(s)
	}
	return "(value not shown)"
}

// userinfoLike reports whether s looks like a URL, perhaps without its
// scheme, that holds a user name and password: user:pass@host.
var userinfoLike = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*://)?[^/@:\s]+:[^/@\s]*@`).MatchString

// errKeyLikeArg reports a command-line value that looks like key material.
var errKeyLikeArg = errors.New("that looks like private key material, so it is not shown; it is now in your shell history and was visible to ps(1): if it is a real key, replace it.  Give a FILE or - instead")

// readNamed reads the file named by a command-line value.  It refuses a
// value that looks like key material, unechoed, and its errors name the
// file as typed, without the operation ("open") that fs.PathError adds.
func readNamed(env *Env, name string) ([]byte, error) {
	if keyLike(name) {
		return nil, fmt.Errorf("(value not shown): %w", errKeyLikeArg)
	}
	b, err := env.ReadFile(name)
	if err != nil {
		if pe, ok := errors.AsType[*fs.PathError](err); ok {
			err = pe.Err
		}
		if userinfoLike(name) {
			return nil, fmt.Errorf("(name not shown: it looks like it holds a password): %w", err)
		}
		if plain := strings.TrimPrefix(name, "@"); plain != name && plain != "" && errors.Is(err, fs.ErrNotExist) {
			// "@FILE" is for token arguments; here a name is a name.
			if b, err2 := env.ReadFile(plain); err2 == nil {
				clear(b)
				return nil, fmt.Errorf("%s: %w (this takes a plain file name, %s: @FILE is only for token arguments)", name, err, plain)
			}
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return b, nil
}

// readInput reads the file named by a command-line value, or stdin for
// "-", and returns a label for it: the name, or "stdin".
func readInput(env *Env, name string) ([]byte, string, error) {
	if name == "-" {
		b, err := readStdin(env)
		return b, "stdin", err
	}
	b, err := readNamed(env, name)
	return b, name, err
}

// oneOperand returns a command's single optional FILE|- operand: "-" when
// there is none.
func oneOperand(pos []string, what string) (string, error) {
	switch len(pos) {
	case 0:
		return "-", nil
	case 1:
		return pos[0], nil
	}
	return "", usageError{fmt.Errorf("at most one %s", what)}
}

// usageError marks a mistake in how a command was used, as opposed to a
// problem with its input.
type usageError struct{ error }

func (e usageError) Unwrap() error { return e.error }

// policyError marks a refusal on policy: input that would work, but is
// dangerous, and that an option can allow.
type policyError struct{ error }

func (e policyError) Unwrap() error { return e.error }

// exitCode is the exit code for err: ExitUsage for a usage error, a
// command-line value refused as key material, or no key source;
// ExitPolicy for a policy refusal; else code.
func exitCode(err error, code int) int {
	if _, ok := errors.AsType[usageError](err); ok || errors.Is(err, errKeyLikeArg) || errors.Is(err, errNoKeys) {
		return ExitUsage
	}
	if _, ok := errors.AsType[policyError](err); ok {
		return ExitPolicy
	}
	return code
}

// MaxInput is the most that any input (a file, stdin) may hold.
const MaxInput = 64 << 20

// ErrTooLarge reports input over MaxInput.
var ErrTooLarge = fmt.Errorf("larger than %d MiB", MaxInput>>20)

// readStdin reads stdin, failing rather than truncating past MaxInput.
func readStdin(env *Env) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(env.Stdin, MaxInput+1))
	if err != nil {
		return nil, fmt.Errorf("stdin: %w", err)
	}
	if len(b) > MaxInput {
		clear(b)
		return nil, fmt.Errorf("stdin: %w", ErrTooLarge)
	}
	return b, nil
}

// writeOut writes data to the file named by an --out option, created 0600
// and never overwriting, or to stdout if path is empty.  A failure is
// ExitIOErr.
func writeOut(env *Env, path string, data []byte) error {
	if path == "" {
		_, err := env.Stdout.Write(data)
		return err
	}
	if err := env.WriteFile(path, data); err != nil {
		if pe, ok := errors.AsType[*fs.PathError](err); ok {
			err = pe.Err
		}
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// envNameRE matches a portable environment variable name.
var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// getenvNamed returns the value of the environment variable named by a
// command-line value.  A value that is not a valid name may be the secret
// itself, so it is not shown.
func getenvNamed(env *Env, name string) (string, error) {
	if keyLike(name) {
		return "", fmt.Errorf("(value not shown): %w", errKeyLikeArg)
	}
	if !envNameRE.MatchString(name) {
		return "", errors.New("that is not a valid environment variable name, so it is not shown in case it is the value itself (if it is, it is now in your shell history)")
	}
	v := env.Getenv(name)
	if v == "" {
		return "", fmt.Errorf("environment variable %s is empty or unset", name)
	}
	return v, nil
}
