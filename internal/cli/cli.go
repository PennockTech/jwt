// Package cli implements the jwt command's sub-commands.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"runtime/debug"
	"slices"
	"strings"
	"time"
)

// Exit codes.  1 is deliberately unused: too many things exit 1 without
// meaning anything.  64 is EX_USAGE from sysexits.h.
const (
	ExitOK          = 0
	ExitParse       = 2  // malformed token or input
	ExitSignature   = 3  // signature did not verify
	ExitClaims      = 4  // claims failed validation (exp, nbf, aud, ...)
	ExitKey         = 5  // no usable key; key load or fetch failure
	ExitUnsupported = 6  // JWE, unknown alg, unsupported feature
	ExitPolicy      = 7  // refused by policy: weak crypto, unknown crit, none, draft
	ExitUsage       = 64 // EX_USAGE
	ExitIOErr       = 74 // EX_IOERR: writing output failed
)

// Env is everything the commands touch outside themselves, so tests can
// substitute it.
type Env struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Getenv         func(string) string
	Now            func() time.Time
	// StdoutIsTTY selects JSONC output by default.
	StdoutIsTTY bool
	// StdinIsTTY: bare "jwt" with no arguments prints usage when stdin is a
	// terminal, and decodes stdin otherwise.
	StdinIsTTY bool
	HTTPClient *http.Client
	ReadFile   func(string) ([]byte, error)
	// CacheDir returns the user cache directory (os.UserCacheDir); nil
	// disables the HTTP cache.
	CacheDir  func() (string, error)
	WriteFile func(string, []byte) error
}

type command struct {
	name    string
	aliases []string
	summary string
	run     func(env *Env, args []string) int
}

func commands() []command {
	return []command{
		{name: "decode", aliases: []string{"show"}, summary: "show a token's header and claims (never verifies)", run: runDecode},
		{name: "verify", summary: "verify a token's signature and claims", run: runVerify},
		{name: "sign", summary: "sign a JSON payload (stdin or file) and print the token", run: runSign},
		{name: "keygen", summary: "generate a signing key (JWK or PEM)", run: runKeygen},
		{name: "jwk", summary: "thumbprint, public, convert: work with JWKs and PEM keys", run: runJWK},
		{name: "jwks", summary: "show a JWK Set (file, URL or issuer) with annotations", run: runJWKS},
		{name: "base64url", aliases: []string{"b64u"}, summary: "base64url (or base64/PEM) encode and decode", run: runBase64},
		{name: "version", summary: "show version", run: runVersion},
		{name: "help", summary: "show help", run: runHelp},
	}
}

func findCommand(name string) (command, bool) {
	for _, c := range commands() {
		if c.name == name || slices.Contains(c.aliases, name) {
			return c, true
		}
	}
	return command{}, false
}

// stickyWriter remembers the first write error so that individual writes
// need not be checked; Main turns it into ExitIOErr.
type stickyWriter struct {
	w   io.Writer
	err error
}

func (s *stickyWriter) Write(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	n, err := s.w.Write(p)
	if err != nil {
		s.err = err
	}
	return n, err
}

// Main runs the jwt command with args (excluding the program name).
func Main(args []string, env *Env) int {
	out := &stickyWriter{w: env.Stdout}
	e := *env
	e.Stdout = out
	rc := run(args, &e)
	if out.err != nil {
		warnf(env, "writing output: %v", out.err)
		return ExitIOErr
	}
	return rc
}

func run(args []string, env *Env) int {
	if len(args) == 0 {
		if !env.StdinIsTTY {
			return runDecode(env, nil)
		}
		usage(env.Stderr)
		return ExitUsage
	}
	if c, ok := findCommand(args[0]); ok {
		return c.run(env, args[1:])
	}
	if args[0] == "-h" || args[0] == "--help" {
		usage(env.Stdout)
		return ExitOK
	}
	// Anything else is a token (or decode flags): jwt TOKEN == jwt decode TOKEN.
	return runDecode(env, args)
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "Usage: jwt <command> [options] [args]\n       jwt [decode options] TOKEN|-|@FILE ...\n\nCommands:")
	for _, c := range commands() {
		name := c.name
		if len(c.aliases) > 0 {
			name += " (" + strings.Join(c.aliases, ", ") + ")"
		}
		fmt.Fprintf(w, "  %-20s %s\n", name, c.summary)
	}
	fmt.Fprintln(w, "\nRun 'jwt <command> -h' for a command's options.")
}

func runHelp(env *Env, args []string) int {
	if len(args) > 0 {
		if c, ok := findCommand(args[0]); ok {
			return c.run(env, []string{"-h"})
		}
	}
	usage(env.Stdout)
	return ExitOK
}

func runVersion(env *Env, _ []string) int {
	v := "(devel)"
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		v = bi.Main.Version
	}
	fmt.Fprintf(env.Stdout, "jwt %s\n", v)
	return ExitOK
}

// parseArgs parses flags interleaved with positional arguments; "--" ends
// flag parsing.  -h/--help prints usage and returns errHelp.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos, rest []string
	if i := slices.Index(args, "--"); i >= 0 {
		args, rest = args[:i], args[i+1:]
	}
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	return append(pos, rest...), nil
}

var errHelp = flag.ErrHelp

// newFlags creates a FlagSet whose errors go to env.Stderr.
func newFlags(env *Env, name, synopsis string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: jwt %s %s\n\nOptions:\n", name, synopsis)
		fs.PrintDefaults()
	}
	return fs
}

// usageExit maps a flag parsing error to an exit code.
func usageExit(err error) int {
	if errors.Is(err, errHelp) {
		return ExitOK
	}
	return ExitUsage
}

// stringList is a repeatable string flag.
type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func warnf(env *Env, format string, args ...any) {
	fmt.Fprintf(env.Stderr, "jwt: "+format+"\n", args...)
}
