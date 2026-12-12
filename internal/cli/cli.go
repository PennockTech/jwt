// Package cli implements the jwt command's sub-commands.
package cli

import (
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"go.pennock.tech/jwt/internal/safetext"
	"go.pennock.tech/jwt/internal/secretmem"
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
	ExitUntrusted   = 8  // verified, but against a key the token itself chose
	ExitDiffer      = 9  // jwt diff: the tokens differ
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
	// StdinIsTTY: a command that would read stdin by default (sign with
	// no payload file) prints usage instead when stdin is a terminal.
	StdinIsTTY bool
	HTTPClient *http.Client
	ReadFile   func(string) ([]byte, error)
	// CacheDir returns the user cache directory (os.UserCacheDir); nil
	// disables the HTTP cache.
	CacheDir  func() (string, error)
	WriteFile func(string, []byte) error

	// describe, when set, makes commands describe themselves for
	// completion instead of running: see complete.go.
	describe *cmdSpec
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
		{name: "diff", summary: "compare two tokens, with the path to each difference", run: runDiff},
		{name: "extract", summary: "find tokens in HTTP headers, cookies, curl output, URLs, JSON", run: runExtract},
		{name: "sign", summary: "sign a JSON payload (stdin or file) and print the token", run: runSign},
		{name: "keygen", summary: "generate a signing key (JWK or PEM)", run: runKeygen},
		{name: "jwk", summary: "thumbprint, public, convert: work with JWKs and PEM keys", run: runJWK},
		{name: "jwks", summary: "show a JWK Set (file, URL or issuer) with annotations", run: runJWKS},
		{name: "nkey", summary: "gen, public, inspect, export, import: work with NATS nkeys", run: runNKey},
		{name: "hmac", summary: "compute or check an HMAC (webhooks: GitHub, Stripe, Slack)", run: runHMAC},
		{name: "acme", summary: "keyauth: ACME key authorizations and challenge values", run: runACME},
		{name: "cert", summary: "show certificates (PEM, DER, x5c) with thumbprints and pins", run: runCert},
		{name: "time", summary: "convert times: epoch seconds, RFC 3339, durations from now", run: runTime},
		{name: "base64url", aliases: []string{"b64u"}, summary: "base64url (or base64/PEM) encode and decode", run: runBase64},
		{name: "completion", summary: "completion zsh|bash|fish: write a shell completion script", run: runCompletion},
		{name: "version", summary: "show the version (--json for tools, --sbom for an SBOM)", run: runVersion},
		{name: "help", summary: "help [COMMAND|TOPIC]: a command's options, or a topic (jwt help topics)", run: runHelp},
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

// runSubcommand runs the sub-command of cmd that args[0] names.  Without
// one it writes usage: to stdout when asked for help, else to stderr as a
// usage error.
func runSubcommand(env *Env, cmd string, args []string, usage string, subs map[string]func(*Env, []string) int) int {
	if env.describe != nil {
		describeSubcommands(env, subs)
		return ExitOK
	}
	if len(args) > 0 {
		if run, ok := subs[args[0]]; ok {
			return run(env, args[1:])
		}
		switch a := args[0]; {
		case a == "-h" || a == "--help" || a == "help":
			fmt.Fprint(env.Stdout, usage)
			return ExitOK
		case keyLike(a):
			warnf(env, "%s: unknown sub-command (value not shown): %v", cmd, errKeyLikeArg)
		case len(subs) == 1:
			for only := range subs {
				warnf(env, "%s: unknown sub-command %s: use 'jwt %s %s'", cmd, shown(a), cmd, only)
			}
		default:
			warnf(env, "%s: unknown sub-command %s", cmd, shown(a))
		}
	}
	fmt.Fprint(env.Stderr, usage)
	return ExitUsage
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
	// Any command may handle a secret (a seed, a private key, an HMAC key,
	// a creds file), so every command runs under secretmem: in a build
	// with GOEXPERIMENT=runtimesecret, the memory it used is erased.
	var rc int
	secretmem.Do(func() { rc = run(args, &e) })
	secretmem.Flush()
	if out.err != nil {
		warnf(env, "writing output: %v", out.err)
		return ExitIOErr
	}
	return rc
}

func run(args []string, env *Env) int {
	if len(args) == 0 {
		usage(env.Stderr)
		return ExitUsage
	}
	if c, ok := findCommand(args[0]); ok {
		return c.run(env, args[1:])
	}
	switch a := args[0]; {
	case a == "-h" || a == "--help":
		usage(env.Stdout)
		return ExitOK
	case a == "--version":
		// Undocumented: what people try first.  It is only "jwt version"
		// with no options, so anything after it is an error rather than
		// silently dropped.
		if len(args) > 1 {
			warnf(env, "--version takes nothing after it; for options, use 'jwt version' (see 'jwt help version')")
			return ExitUsage
		}
		return runVersion(env, nil)
	case keyLike(a):
		warnf(env, "unknown command (value not shown): %v", errKeyLikeArg)
	case strings.HasPrefix(a, "-") || strings.HasPrefix(a, "@") || strings.Count(a, ".") >= 2:
		// A token, a file or an option: the command was left out.
		warnf(env, "no command given: to show a token, use 'jwt decode' (or 'jwt show'); to verify one, 'jwt verify'")
	default:
		warnf(env, "unknown command %s", shown(a))
	}
	fmt.Fprintln(env.Stderr, "Run 'jwt help' for the commands.")
	return ExitUsage
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "Usage: jwt <command> [options] [args]\n\nCommands:")
	for _, c := range commands() {
		name := c.name
		if len(c.aliases) > 0 {
			name += " (" + strings.Join(c.aliases, ", ") + ")"
		}
		fmt.Fprintf(w, "  %-20s %s\n", name, c.summary)
	}
	fmt.Fprintf(w, "\nRun 'jwt help COMMAND' (or 'jwt COMMAND -h') for a command's options,\nand 'jwt help TOPIC' for a topic:\n  %s.\n", topicNames())
}

// stringList is a repeatable string flag.
type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

// warnf writes a message to stderr.  Messages carry text from tokens,
// files and servers, so any control characters are shown as escapes.
func warnf(env *Env, format string, args ...any) {
	fmt.Fprintln(env.Stderr, safetext.Text("jwt: "+fmt.Sprintf(format, args...)))
}
