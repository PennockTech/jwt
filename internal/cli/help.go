package cli

import (
	"embed"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/nats"
)

// exitCodes documents the exit codes; it is the one source for the help
// topics, and a test holds the README's table to it.
var exitCodes = []struct {
	code    int
	meaning string
}{
	{ExitOK, "OK: for verify, the signature verified against a key you chose, and the claims are valid"},
	{ExitParse, "Malformed token or input"},
	{ExitSignature, "The signature did not verify (or, with --profile=acme, a nested JWS does not bind the request)"},
	{ExitClaims, "The claims are invalid (expired, wrong audience, …)"},
	{ExitKey, "No usable key, or loading or fetching a key failed"},
	{ExitUnsupported, "Unsupported (JWE, unknown algorithm, …)"},
	{ExitPolicy, "Refused by policy (weak key, unknown crit, none, draft algorithm)"},
	{ExitUntrusted, "The signature verified, but against a key the token itself chose (--issuer-from-token, NATS without --issuer-nkey, a jwk header with no key given); pin the issuer or key for 0"},
	{ExitDiffer, "jwt diff: the tokens differ"},
	{ExitUsage, "Usage error (EX_USAGE)"},
	{ExitIOErr, "Writing the output failed (EX_IOERR), including an --out file that already exists"},
}

//go:embed help/input.txt help/secrets.txt help/skill.md
var helpFiles embed.FS

// helpTopic is a "jwt help TOPIC" page.
type helpTopic struct {
	name, summary string
	text          func() string
}

func helpTopics() []helpTopic {
	file := func(name string) func() string {
		return func() string {
			b, err := helpFiles.ReadFile("help/" + name)
			if err != nil {
				panic(err) // embedded: cannot happen
			}
			return string(b)
		}
	}
	return []helpTopic{
		{"topics", "this list", func() string {
			var b strings.Builder
			b.WriteString("Help topics (jwt help TOPIC):\n\n")
			for _, t := range helpTopics() {
				fmt.Fprintf(&b, "  %-12s %s\n", t.name, t.summary)
			}
			b.WriteString("\nAnd jwt help COMMAND, the same as jwt COMMAND --help.\n")
			return b.String()
		}},
		{"algorithms", "the algorithms jwt signs and verifies, and nkey algorithms", algorithmsText},
		{"exit-codes", "what each exit status means", exitCodesText},
		{"input", "ways to give jwt a token", file("input.txt")},
		{"secrets", "how secrets are read, kept out of output, and erased", file("secrets.txt")},
		{"skill", "an Agent Skill (SKILL.md) for AI agents that use jwt", skillText(file("skill.md"))},
	}
}

func algorithmsText() string {
	var b strings.Builder
	b.WriteString("Algorithms\n\n" +
		"JWS algorithms, the \"alg\" a token's header names.  jwt verify checks\n" +
		"each (\"none\" only with --allow-none); sign and keygen use those marked\n" +
		"sign.\n\n")
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "  ALG\tKEY\tSTATUS\tUSE\n")
	for _, a := range alg.All() {
		key := a.Family.String()
		switch {
		case a.Curve != "":
			key += " " + a.Curve
		case a.Hash != 0:
			key += " " + a.Hash.String()
		}
		use := "verify"
		if a.CanSign() {
			use = "sign, verify"
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", a.Name, key, a.Status, use)
	}
	_ = tw.Flush() // to a strings.Builder: cannot fail
	b.WriteString("\nStatus:\n" +
		"  standard    registered in the IANA JOSE registry\n" +
		"  deprecated  registered, but marked deprecated: jwt says why when used\n" +
		"  draft       specified only in an Internet-Draft, which may change\n" +
		"  private     a name only one ecosystem uses (NATS), not registered\n" +
		"\nNATS nkey algorithms (jwt nkey gen --alg):\n\n")
	for _, a := range nkeyAlgs {
		use := "signing"
		if !a.CanVerify() {
			use = "curve (encryption)"
		}
		fmt.Fprintf(&b, "  %-20s %s\n", nats.AlgName(a), use)
	}
	return b.String()
}

func exitCodesText() string {
	var b strings.Builder
	b.WriteString("Exit codes\n\n")
	for _, e := range exitCodes {
		fmt.Fprintf(&b, "  %3d  %s\n", e.code, wrap(e.meaning, 66, "\n       "))
	}
	b.WriteString("\n1 is never used: too many things exit 1 for no particular reason.\n")
	b.WriteString("With several tokens, the exit code is the first failure's, except that\n8 gives way to any other failure.\n")
	return b.String()
}

// skillText fills in the skill template: the version that wrote it, and
// the exit codes as a Markdown table.
func skillText(tmpl func() string) func() string {
	return func() string {
		var t strings.Builder
		t.WriteString("| Code | Meaning |\n|---|---|\n")
		for _, e := range exitCodes {
			fmt.Fprintf(&t, "| %d | %s |\n", e.code, e.meaning)
		}
		r := strings.NewReplacer("{{VERSION}}", version(), "{{EXIT_CODES}}", strings.TrimSuffix(t.String(), "\n"))
		return r.Replace(tmpl())
	}
}

// wrap breaks s into lines of at most width bytes, joined by sep.
func wrap(s string, width int, sep string) string {
	var lines []string
	line := ""
	for w := range strings.FieldsSeq(s) {
		if line != "" && len(line)+1+len(w) > width {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += w
	}
	return strings.Join(append(lines, line), sep)
}

func findTopic(name string) (helpTopic, bool) {
	for _, t := range helpTopics() {
		if t.name == name {
			return t, true
		}
	}
	return helpTopic{}, false
}

// runHelp: "jwt help" is the usage; "jwt help COMMAND [SUB]" is that
// command's --help; "jwt help TOPIC" is a topic.
func runHelp(env *Env, args []string) int {
	if len(args) == 0 {
		usage(env.Stdout)
		return ExitOK
	}
	if c, ok := findCommand(args[0]); ok && c.name != "help" {
		return c.run(env, append(append([]string(nil), args[1:]...), "-h"))
	}
	if t, ok := findTopic(args[0]); ok && len(args) == 1 {
		_, _ = io.WriteString(env.Stdout, t.text())
		return ExitOK
	}
	warnf(env, "help: no command or topic %s; see jwt help topics", shown(args[0]))
	return ExitUsage
}

func topicNames() string {
	var names []string
	for _, t := range helpTopics() {
		names = append(names, t.name)
	}
	return strings.Join(names, ", ")
}
