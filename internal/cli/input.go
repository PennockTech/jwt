package cli

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"go.pennock.tech/jwt/internal/extract"
	"go.pennock.tech/jwt/jose/jws"
)

// inputOpts selects how positional arguments are interpreted.
type inputOpts struct {
	files, urls, creds bool
	extract            bool
	envVar             string
	insecureHTTP       bool
	verbose            bool
}

func (o *inputOpts) register(fs *optSet) {
	fs.BoolVar(&o.files, "files", false, "arguments are files containing tokens")
	fs.BoolVar(&o.urls, "urls", false, "arguments are URLs to fetch tokens from")
	fs.BoolVar(&o.extract, "extract", false, "find the tokens in any text (HTTP headers, curl -v output, cookies, URLs, JSON), each labelled with where it was found; see 'jwt help extract'")
	fs.alias('x', "extract")
	fs.BoolVar(&o.creds, "creds", false, "arguments are NATS-style creds files; use their JWT block")
	fs.StringVar(&o.envVar, "env", "", "read a token from the environment variable `VAR`")
	fs.BoolVar(&o.insecureHTTP, "insecure-http", false, "allow http:// URLs")
	fs.BoolVar(&o.verbose, "verbose", false, "report fetches and other actions on stderr")
	fs.alias('f', "files")
	fs.alias('u', "urls")
	fs.alias('v', "verbose")
}

// eachToken gathers the tokens that pos names and calls do for each one
// that parses, with its label (empty when there is only one token) and
// whether a blank line must separate it from a token already shown.  do
// returns the token's exit code and whether it showed the token.  The
// result combines their exit codes with firstFailure.
func eachToken(fs *optSet, env *Env, in *inputOpts, pos []string, do func(t *jws.Token, label string, notes []string, sep bool) (int, bool)) int {
	sources := in.gather(env, pos)
	code, shown, failed, total := ExitOK, 0, 0, 0
	result := func(rc int) {
		total++
		if rc != ExitOK {
			failed++
		}
		code = firstFailure(code, rc)
	}
	for _, src := range sources {
		if src.err != nil {
			fs.warnf("%s: %v", src.label, src.err)
			result(ExitParse)
			continue
		}
		ts, err := jws.ParseAll(src.token)
		if err != nil {
			fs.warnf("%s: %v", src.label, err)
			result(ExitParse)
			continue
		}
		for _, t := range ts {
			label := ""
			if len(sources) > 1 || in.extract {
				label = src.label
			}
			if t.SigCount > 1 {
				label = strings.TrimPrefix(fmt.Sprintf("%s signature %d of %d", label, t.SigIndex, t.SigCount), " ")
			}
			rc, ok := do(t, label, src.notes, shown > 0)
			if ok {
				shown++
			}
			result(rc)
		}
	}
	if total > 1 && failed > 0 {
		fs.warnf("of %d tokens, %d failed", total, failed)
	}
	return code
}

// tokenSource is one token to process, with a label for messages.
type tokenSource struct {
	label string
	token string
	notes []string // from --extract: where the token was found
	err   error
}

// gather resolves arguments to tokens.  A plain argument is a token; "-" is
// stdin; "@path" is a file.  With -f every argument is a file, with -u a URL.
func (o *inputOpts) gather(env *Env, args []string) []tokenSource {
	var out []tokenSource
	if o.envVar != "" {
		v, err := getenvNamed(env, o.envVar)
		if err != nil {
			out = append(out, tokenSource{label: "--env", err: err})
		} else {
			out = append(out, o.split(env, "$"+o.envVar, []byte(v))...)
		}
	}
	if len(args) == 0 && o.envVar == "" {
		args = []string{"-"}
	}
	for _, a := range args {
		switch {
		case o.urls:
			label := a
			if u, err := url.Parse(a); err == nil && u.User != nil {
				label = "URL (user name or password not shown)"
			}
			body, err := fetch(env, a, o.insecureHTTP, o.verbose)
			if err != nil {
				out = append(out, tokenSource{label: label, err: err})
				continue
			}
			out = append(out, o.split(env, label, body)...)
		case a == "-":
			b, err := readStdin(env)
			if err != nil {
				out = append(out, tokenSource{label: "input", err: err})
				continue
			}
			out = append(out, o.split(env, "stdin", b)...)
		case o.files || o.creds || strings.HasPrefix(a, "@"):
			path := strings.TrimPrefix(a, "@")
			if o.files || o.creds {
				path = a
			}
			b, err := readNamed(env, path)
			if err != nil {
				out = append(out, tokenSource{label: "file", err: err})
				continue
			}
			out = append(out, o.split(env, path, b)...)
		case keyLike(a):
			out = append(out, tokenSource{label: "argument", err: errKeyLikeArg})
		case o.extract:
			out = append(out, o.split(env, "argument", []byte(a))...)
		default:
			out = append(out, tokenSource{label: "argument", token: jws.Clean(a)})
		}
	}
	return out
}

// split finds the tokens in content: with --extract anywhere in it, else
// as splitContent does.
func (o *inputOpts) split(env *Env, label string, b []byte) []tokenSource {
	if !o.extract || o.creds {
		return splitContent(label, b, o.creds)
	}
	var out []tokenSource
	for _, it := range extract.Scan(string(b), extract.Options{Now: env.Now()}) {
		if it.Token == "" {
			// A cookie with problems but no token: report it, without its value.
			for _, n := range it.Notes {
				warnf(env, "%s: %s: %s", label, it.Label, n)
			}
			continue
		}
		out = append(out, tokenSource{label: label + ": " + it.Label, token: it.Token, notes: extractNotes(it)})
	}
	if len(out) == 0 {
		out = append(out, tokenSource{label: label, err: errors.New("no token found")})
	}
	return out
}

// extractNotes are the notes for a token that --extract found.
func extractNotes(it extract.Item) []string {
	n := slices.Clone(it.Notes)
	for _, a := range it.Also {
		n = append(n, "also found: "+a)
	}
	return n
}

// credsJWT matches the JWT block in NATS-style pseudo-PEM creds files.  The
// END line may have more dashes than the BEGIN line.
var credsJWT = regexp.MustCompile(`(?m)^-----BEGIN[^-\n]*\bJWT\b[^-\n]*-----\r?\n\s*([A-Za-z0-9_.=-]+)\s*\r?\n-+END[^-\n]*\bJWT\b[^-\n]*-+\r?$`)

// splitContent extracts tokens from file/stdin content: JWT blocks of a
// creds file if present, else the whole of a JSON serialization, else one
// token per non-empty line.
func splitContent(label string, b []byte, credsOnly bool) []tokenSource {
	if m := credsJWT.FindAllSubmatch(b, -1); len(m) > 0 {
		var out []tokenSource
		for i, sm := range m {
			l := label
			if len(m) > 1 {
				l = fmt.Sprintf("%s (JWT block %d)", label, i+1)
			}
			out = append(out, tokenSource{label: l, token: string(sm[1])})
		}
		return out
	}
	if credsOnly {
		return []tokenSource{{label: label, err: errors.New("no JWT block found in creds file")}}
	}
	if jws.IsJSON(string(b)) {
		// A JSON serialization (RFC 7515 §7.2) may span lines, or there
		// may be one on each line.
		if out := jsonLines(label, b); out != nil {
			return out
		}
		return []tokenSource{{label: label, token: strings.TrimSpace(string(b))}}
	}
	var out []tokenSource
	lines := bytes.Split(b, []byte("\n"))
	var nonEmpty []string
	for _, l := range lines {
		if s := jws.Clean(string(l)); s != "" {
			nonEmpty = append(nonEmpty, s)
		}
	}
	for i, s := range nonEmpty {
		l := label
		if len(nonEmpty) > 1 {
			l = fmt.Sprintf("%s line %d", label, i+1)
		}
		out = append(out, tokenSource{label: l, token: s})
	}
	if len(out) == 0 {
		out = append(out, tokenSource{label: label, err: errors.New("no token found (empty input)")})
	}
	return out
}

// jsonLines splits content that is not one JSON value into lines, if each
// non-empty line is one, else returns nil.
func jsonLines(label string, b []byte) []tokenSource {
	if jsontext.Value(bytes.TrimSpace(b)).IsValid(jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true)) {
		return nil
	}
	var out []tokenSource
	for i, l := range bytes.Split(b, []byte("\n")) {
		l = bytes.TrimSpace(l)
		if len(l) == 0 {
			continue
		}
		if !jsontext.Value(l).IsValid(jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true)) {
			return nil
		}
		out = append(out, tokenSource{label: fmt.Sprintf("%s line %d", label, i+1), token: string(l)})
	}
	if len(out) < 2 {
		return nil
	}
	return out
}

// fetch GETs a token URL: https only unless allowed, size-capped, never
// cached.
func fetch(env *Env, url string, insecureHTTP, verbose bool) ([]byte, error) {
	d, err := newFetcher(env, insecureHTTP, verbose, true).Get(context.Background(), url, true)
	if err != nil {
		return nil, err
	}
	return d.Body, nil
}

// check refuses input options that would have no effect.  remote reports
// whether verify fetches keys (--jwks URL, --issuer, --issuer-from-token),
// where --insecure-http also applies.
func (o *inputOpts) check(fs *optSet, verifying, remote bool) error {
	err := firstErr(
		fs.noneWith("files", "--urls reads every argument as a URL", "urls"),
		fs.noneWith("creds", "--creds reads the JWT block of a creds file, --extract finds tokens in any text: give one", "extract"),
	)
	if err != nil || remote {
		return err
	}
	where := "it allows http:// for --urls"
	if verifying {
		where = "it allows http:// for --urls, --jwks URL, --issuer and --issuer-from-token"
	}
	err = fs.needs("insecure-http", where, "urls")
	if err == nil && !verifying {
		err = fs.needs("verbose", "it reports what --urls fetches", "urls")
	}
	return err
}
