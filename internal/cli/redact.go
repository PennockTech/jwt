package cli

import (
	"errors"
	"fmt"
	"io"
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

// keyLike reports whether s looks like private key material, or holds
// some: an nkey seed or encoded private key (even with a typo in it), PEM
// armour for a private key or a seed (as in a NATS creds file), or a JWK
// with private members.
func keyLike(s string) bool {
	t := strings.TrimSpace(s)
	if strings.Contains(t, "PRIVATE KEY") || strings.Contains(t, "NKEY SEED") ||
		strings.HasPrefix(t, "{") && jwkPrivateRE.MatchString(t) {
		return true
	}
	// A seed among other words: a creds file pasted with "$(cat …)".
	for w := range strings.FieldsSeq(t) {
		if nats.LooksLikeSeed(w) {
			return true
		}
	}
	return false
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

// exitCode is the exit code for err: ExitUsage for a usage error, a
// command-line value refused as key material, or no key source; else code.
func exitCode(err error, code int) int {
	if _, ok := errors.AsType[usageError](err); ok || errors.Is(err, errKeyLikeArg) || errors.Is(err, errNoKeys) {
		return ExitUsage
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
