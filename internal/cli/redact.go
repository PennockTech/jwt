package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strings"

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

// keyLike reports whether s looks like private key material: an nkey seed
// or encoded private key (even with a typo in it), PEM armour for a
// private key, or a JWK with private members.
func keyLike(s string) bool {
	t := strings.TrimSpace(s)
	return nats.LooksLikeSeed(t) ||
		strings.Contains(t, "PRIVATE KEY") ||
		strings.HasPrefix(t, "{") && jwkPrivateRE.MatchString(t)
}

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
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return b, nil
}

// envNameRE matches a portable environment variable name.
var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// getenvNamed returns the value of the environment variable named by a
// command-line value.  A value that is not a valid name may be the secret
// itself, so it is not shown.
func getenvNamed(env *Env, flag, name string) (string, error) {
	if !envNameRE.MatchString(name) {
		return "", fmt.Errorf("%s takes the name of an environment variable; that is not a valid name, so it is not shown in case it is the value itself (if it is, it is now in your shell history)", flag)
	}
	v := env.Getenv(name)
	if v == "" {
		return "", fmt.Errorf("%s: environment variable %s is empty or unset", flag, name)
	}
	return v, nil
}
