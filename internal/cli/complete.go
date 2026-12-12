package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/nats"
)

// Shell completion.  "jwt completion zsh|bash|fish" writes a script with
// everything it needs generated into it: pressing TAB never runs jwt, so
// nothing typed on a command line reaches another process's arguments,
// and completion never touches the network.
//
// The script is generated from the commands themselves.  Each command
// runs once in describe mode (Env.describe set): its optSet records the
// options it defined, and parse returns errDescribe before any operand is
// read.  What a value is comes from the placeholder in its usage text,
// the `FILE` that help shows as "--key FILE": argKinds maps each
// placeholder word to a kind, and a test fails on a value option whose
// placeholder is missing or unknown, so help and completion agree.  A
// command refines a kind beside the option's definition with
// fs.complete, attaches the values an enumerated option accepts with
// fs.choices (from the list its validator uses), and declares its
// operands with fs.operands.

// kindAct is how a kind of value completes.
type kindAct int

const (
	actText    kindAct = iota // free text: only a description of what is wanted
	actFiles                  // file names (alt: what else is accepted)
	actEnv                    // environment variable names
	actZones                  // UTC, local, and IANA time zone names
	actChoices                // a fixed list, from the option or operand
	actTokens                 // TOKEN, - or @FILE: see the tokens kind
	actHelp                   // commands and help topics
	actURL                    // a URL: zsh's _urls, with the schemes jwt fetches
)

// argKind is one kind of value.  Its tag names it in the scripts: the zsh
// tag (for zstyle) and the hook function _jwt_type_TAG that completes it.
type argKind struct {
	tag  string
	what string // the description shown while completing
	act  kindAct
	alt  string // for files: what else is accepted, such as a public nkey
	url  bool   // for files: a URL is accepted too
}

// kinds are all the kinds of value, by tag.
var kinds = func() map[string]argKind {
	m := map[string]argKind{}
	for _, k := range []argKind{
		{tag: "files", what: "file", act: actFiles},
		{tag: "key-files", what: "key file (JWK, JWK Set, PEM or DER)", act: actFiles},
		{tag: "cert-files", what: "certificate file (PEM or DER, a JWK or JWK Set with x5c, or a token)", act: actFiles},
		{tag: "ca-files", what: "PEM certificates to trust", act: actFiles},
		{tag: "secret-files", what: "file holding a secret", act: actFiles},
		{tag: "json-files", what: "JSON file", act: actFiles},
		{tag: "output-files", what: "new file to write (created 0600; never overwritten)", act: actFiles},
		{tag: "token-files", what: "file holding tokens", act: actFiles},
		{tag: "nkey-files", what: "file of nkeys or seeds", act: actFiles, alt: "or a public nkey"},
		{tag: "nkeys", what: "file of public nkeys", act: actFiles, alt: "or a public nkey (never a seed: those only in files)"},
		{tag: "jwks-sources", what: "JWK Set file", act: actFiles, url: true},
		{tag: "env-vars", what: "environment variable", act: actEnv},
		{tag: "time-zones", what: "time zone: UTC, local, or an IANA zone name", act: actZones},
		{tag: "tokens", what: "token", act: actTokens},
		{tag: "help-topics", what: "command or help topic", act: actHelp},
		{tag: "algorithms", what: "algorithm", act: actChoices},
		{tag: "formats", what: "format", act: actChoices},
		{tag: "hashes", what: "hash", act: actChoices},
		{tag: "encodings", what: "encoding", act: actChoices},
		{tag: "profiles", what: "profile", act: actChoices},
		{tag: "roles", what: "nkey role", act: actChoices},
		{tag: "bits", what: "RSA modulus size in bits", act: actChoices},
		{tag: "shells", what: "shell", act: actChoices},
		{tag: "urls", what: "https URL", act: actURL},
		{tag: "issuer-urls", what: "OIDC/OAuth issuer URL", act: actURL},
		{tag: "token-urls", what: "URL to fetch tokens from", act: actURL},
		{tag: "times", what: "time: RFC 3339, epoch seconds, or a duration from now such as -2h", act: actText},
		{tag: "timestamps", what: "timestamp: epoch seconds, or now", act: actText},
		{tag: "durations", what: "duration such as 30s, 5m or 1h", act: actText},
		{tag: "kids", what: "key ID (kid)", act: actText},
		{tag: "audiences", what: "audience (aud)", act: actText},
		{tag: "issuers", what: "issuer (iss)", act: actText},
		{tag: "subjects", what: "subject (sub)", act: actText},
		{tag: "jwt-ids", what: "JWT ID (jti)", act: actText},
		{tag: "acme-tokens", what: "ACME challenge token", act: actText},
		{tag: "claims", what: "claim name", act: actText},
		{tag: "names", what: "name: DNS name, IP address, URI or email address", act: actText},
		{tag: "types", what: "typ value such as JWT or at+jwt", act: actText},
		{tag: "signatures", what: "signature: hex or base64, or the service's header", act: actText},
		{tag: "labels", what: "PEM label such as CERTIFICATE", act: actText},
		{tag: "pointers", what: "JSON Pointer such as /nats/expires ('*' matches any member)", act: actText},
		{tag: "numbers", what: "number", act: actText},
	} {
		m[k.tag] = k
	}
	return m
}()

// sortedKinds returns the tags of all kinds, sorted.
func sortedKinds() []string {
	return slices.Sorted(maps.Keys(kinds))
}

// subSummaries are one-line summaries of the sub-commands, for completion
// (each command's usage text has them in prose).
var subSummaries = map[string]string{
	"acme keyauth":   "key authorization and challenge values for a token",
	"cert show":      "describe certificates: thumbprints, pins, the chain",
	"jwk convert":    "convert keys between JWK and PEM",
	"jwk public":     "strip private material from keys",
	"jwk thumbprint": "print each key's RFC 7638 thumbprint",
	"jwks show":      "show a JWK Set with each key annotated",
	"nkey export":    "write signing nkeys as JWK or PEM",
	"nkey gen":       "make an nkey pair",
	"nkey import":    "turn a JWK, PEM or DER key into an nkey",
	"nkey inspect":   "describe each key: kind, role, algorithm, ID",
	"nkey public":    "print the full public key of each nkey",
}

// placeholderKinds maps the placeholder of a value option's usage text to
// the tag of its kind.
var placeholderKinds = map[string]string{
	"FILE":      "files",
	"VAR":       "env-vars",
	"URL":       "urls",
	"NKEY":      "nkeys",
	"ALG":       "algorithms",
	"ZONE":      "time-zones",
	"FORMAT":    "formats",
	"HASH":      "hashes",
	"ENCODING":  "encodings",
	"PROFILE":   "profiles",
	"ROLE":      "roles",
	"BITS":      "bits",
	"TIME":      "times",
	"TIMESTAMP": "timestamps",
	"DURATION":  "durations",
	"KID":       "kids",
	"AUD":       "audiences",
	"ISS":       "issuers",
	"SUB":       "subjects",
	"JTI":       "jwt-ids",
	"TOKEN":     "acme-tokens",
	"CLAIM":     "claims",
	"NAME":      "names",
	"TYP":       "types",
	"SIGNATURE": "signatures",
	"LABEL":     "labels",
	"POINTER":   "pointers",
	"N":         "numbers",
}

// choice is one value of an enumerated option or operand.
type choice struct{ value, desc string }

// operandSpec says what a command's operands are.
type operandSpec struct {
	kind    string // tag of their kind
	max     int    // how many at most; -1 for any number
	stdin   bool   // "-" reads stdin
	choices []choice
}

// optSpec describes one option for completion.
type optSpec struct {
	long    string
	short   rune
	value   bool // takes a value
	repeat  bool
	kind    string // tag; "" for a boolean option
	sep     string // the value may be a list joined by sep
	choices []choice
	desc    string
}

// cmdSpec describes a command or sub-command.
type cmdSpec struct {
	name     string // "decode", or "show" under "cert"
	path     string // "decode", "cert show"
	aliases  []string
	summary  string
	synopsis string
	opts     []optSpec
	operand  operandSpec
	subs     []*cmdSpec
}

// errDescribe is what parse returns in describe mode.
var errDescribe = errors.New("described")

// complete sets the kind of the value option name, more precisely than its
// placeholder does.
func (s *optSet) complete(name, tag string) {
	if s.Lookup(name) == nil || kinds[tag].tag == "" {
		panic(fmt.Sprintf("optSet.complete(%q, %q): no such option or kind", name, tag))
	}
	s.kinds[name] = tag
}

// choices sets the values the option name accepts, for completion; sep,
// if not empty, joins several.
func (s *optSet) choices(name, sep string, cs []choice) {
	if s.Lookup(name) == nil {
		panic(fmt.Sprintf("optSet.choices(%q): no such option", name))
	}
	s.choiceFor[name] = cs
	s.sepFor[name] = sep
}

// operands declares the command's operands.
func (s *optSet) operands(o operandSpec) {
	if o.kind != "" && kinds[o.kind].tag == "" {
		panic(fmt.Sprintf("optSet.operands: no kind %q", o.kind))
	}
	s.operand = o
}

// placeholder returns the placeholder word of a value option's usage
// text, as help shows it, and the rest of the text.
func placeholder(f *flag.Flag) (string, string) {
	arg, text := flag.UnquoteUsage(f)
	if !strings.Contains(f.Usage, "`") {
		arg = ""
	}
	return arg, text
}

// describeOpts records the options of s in its spec.
func (s *optSet) describeOpts() {
	spec := s.spec
	spec.synopsis = s.synopsis
	spec.operand = s.operand
	s.VisitAll(func(f *flag.Flag) {
		o := optSpec{long: f.Name, short: s.shortFor[f.Name], value: !isBoolFlag(f)}
		_, o.repeat = f.Value.(*stringList)
		ph, text := placeholder(f)
		o.desc = shortDesc(text)
		if o.value {
			o.kind = placeholderKinds[ph]
			if t := s.kinds[f.Name]; t != "" {
				o.kind = t
			}
			o.choices = s.choiceFor[f.Name]
			o.sep = s.sepFor[f.Name]
		}
		spec.opts = append(spec.opts, o)
	})
}

// shortDesc shortens an option's usage text for completion: its first
// clause, without parenthetical remarks.
func shortDesc(text string) string {
	var b strings.Builder
	depth := 0
	for i, r := range text {
		switch {
		case r == '(':
			depth++
		case r == ')' && depth > 0:
			depth--
		case depth == 0 && strings.HasPrefix(text[i:], "; ") && b.Len() >= 12:
			return tidyDesc(b.String())
		case depth == 0:
			b.WriteRune(r)
		}
	}
	if depth != 0 {
		return text
	}
	return tidyDesc(b.String())
}

func tidyDesc(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	text = strings.NewReplacer(" ,", ",", " :", ":").Replace(text)
	text = strings.TrimRight(text, " ,:")
	if i := strings.Index(text, ": "); len(text) > 60 && i >= 12 {
		text = text[:i]
	}
	return text
}

// describeEnv is an Env for describe mode: nothing a command could reach
// before parse does anything.
func describeEnv(spec *cmdSpec) *Env {
	return &Env{
		Stdin:     strings.NewReader(""),
		Stdout:    io.Discard,
		Stderr:    io.Discard,
		Getenv:    func(string) string { return "" },
		Now:       func() time.Time { return time.Unix(0, 0) },
		ReadFile:  func(string) ([]byte, error) { return nil, errDescribe },
		WriteFile: func(string, []byte) error { return errDescribe },
		describe:  spec,
	}
}

// describeCommand fills spec by running a command in describe mode.
func describeCommand(spec *cmdSpec, run func(*Env, []string) int) {
	run(describeEnv(spec), nil)
}

// describeSubcommands, in describe mode, describes each sub-command.
func describeSubcommands(env *Env, subs map[string]func(*Env, []string) int) {
	names := make([]string, 0, len(subs))
	for n := range subs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		child := &cmdSpec{name: n, path: env.describe.path + " " + n}
		describeCommand(child, subs[n])
		env.describe.subs = append(env.describe.subs, child)
	}
}

// describeAll describes every command.
func describeAll() []*cmdSpec {
	var out []*cmdSpec
	for _, c := range commands() {
		spec := &cmdSpec{name: c.name, path: c.name, aliases: c.aliases, summary: c.summary}
		if c.name == "help" {
			spec.synopsis = "[COMMAND [SUB-COMMAND]|TOPIC]"
			spec.operand = operandSpec{kind: "help-topics", max: 2}
		} else {
			describeCommand(spec, c.run)
		}
		out = append(out, spec)
	}
	return out
}

// Choice lists, each from what the option's validator accepts.

func algChoices(keep func(*alg.Algorithm) bool) []choice {
	var out []choice
	for _, a := range alg.All() {
		if !keep(a) {
			continue
		}
		desc := a.Family.String()
		switch {
		case a.Curve != "":
			desc += " " + a.Curve
		case a.Hash != 0:
			desc += " " + a.Hash.String()
		}
		switch a.Status {
		case alg.Deprecated:
			desc += " (deprecated)"
		case alg.Draft:
			desc += " (draft)"
		case alg.Private:
			desc += " (private use)"
		}
		out = append(out, choice{a.Name, desc})
	}
	return out
}

func nkeyAlgChoices() []choice {
	var out []choice
	for _, a := range nkeyAlgs {
		out = append(out, choice{nats.AlgName(a), a.String()})
	}
	return out
}

func roleChoices(curve bool) []choice {
	var out []choice
	for _, r := range slices.Sorted(maps.Keys(nkeyRoles)) {
		if r == "curve" && !curve {
			continue
		}
		desc := r + " key"
		if r == "curve" {
			desc = "curve (encryption) key"
		}
		out = append(out, choice{r, desc})
	}
	return out
}

func plainChoices(values ...string) []choice {
	out := make([]choice, len(values))
	for i, v := range values {
		out[i] = choice{value: v}
	}
	return out
}

// shells are the shells "jwt completion" writes scripts for.
var shells = []choice{
	{"zsh", "native zsh completion (_arguments)"},
	{"bash", "bash 4.2 or later"},
	{"fish", "fish 3 or later"},
}

const completionHelp = `Writes a completion script for SHELL (zsh, bash or fish) to stdout.

The script is generated: it holds every command, option and value list,
so pressing TAB never runs jwt.

zsh: put it in a directory on $fpath as _jwt, before compinit runs:

  jwt completion zsh > ~/.zfunc/_jwt      # with fpath=(~/.zfunc $fpath)

or load it in a running shell: source <(jwt completion zsh)

Each kind of value completes through a function _jwt_type_TAG, defined
only if it is not defined already, so you can replace one; and through
tags of the same names, for zstyle:

  zstyle ':completion:*:*:jwt*:*:key-files' file-patterns \
      '*.(pem|jwk|json|der|key)(-.):key-files *(-/):directories'

bash (4.2 or later):

  jwt completion bash > ~/.local/share/bash-completion/completions/jwt

or: source <(jwt completion bash)

fish:

  jwt completion fish > ~/.config/fish/completions/jwt.fish

or: jwt completion fish | source

fish shows a description beside each option and value; as in zsh, a
function __jwt_type_TAG defined before the script loads replaces the one
for that kind of value.`

func runCompletion(env *Env, args []string) int {
	fs := newFlags(env, "completion", "SHELL\n\n"+completionHelp)
	fs.operands(operandSpec{kind: "shells", max: 1, choices: shells})
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	if len(pos) != 1 {
		return fs.failf(ExitUsage, "give one SHELL: zsh, bash or fish")
	}
	specs := describeAll()
	switch pos[0] {
	case "zsh":
		_, _ = io.WriteString(env.Stdout, zshScript(specs))
	case "bash":
		_, _ = io.WriteString(env.Stdout, bashScript(specs))
	case "fish":
		_, _ = io.WriteString(env.Stdout, fishScript(specs))
	default:
		return fs.failf(ExitUsage, "no completion for %s: want zsh, bash or fish", shown(pos[0]))
	}
	return ExitOK
}

// validName reports whether s is safe as part of a shell function name
// or an unquoted word: commands, options and choice values are.
func validName(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		alnum := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
		if !alnum && !strings.ContainsRune("-_+.#", r) {
			return false
		}
	}
	return true
}

// funcName turns a command path or tag into part of a function name.
func funcName(s string) string {
	return strings.NewReplacer(" ", "_", "-", "_", "+", "_", ".", "_", "#", "_").Replace(s)
}
