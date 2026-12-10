package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"go.pennock.tech/jwt/jose/jws"
)

// inputOpts selects how positional arguments are interpreted.
type inputOpts struct {
	files, urls, creds bool
	envVar             string
	insecureHTTP       bool
	verbose            bool
}

func (o *inputOpts) register(fs *optSet) {
	fs.BoolVar(&o.files, "files", false, "arguments are files containing tokens")
	fs.BoolVar(&o.urls, "urls", false, "arguments are URLs to fetch tokens from")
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
func eachToken(fs *optSet, env *Env, in *inputOpts, pos []string, do func(t *jws.Token, label string, sep bool) (int, bool)) int {
	sources := in.gather(env, pos)
	code, shown, failed := ExitOK, 0, 0
	for _, src := range sources {
		rc, ok := ExitParse, false
		if src.err != nil {
			fs.warnf("%s: %v", src.label, src.err)
		} else if t, err := jws.Parse(src.token); err != nil {
			fs.warnf("%s: %v", src.label, err)
		} else {
			label := ""
			if len(sources) > 1 {
				label = src.label
			}
			rc, ok = do(t, label, shown > 0)
		}
		if ok {
			shown++
		}
		if rc != ExitOK {
			failed++
		}
		code = firstFailure(code, rc)
	}
	if len(sources) > 1 && failed > 0 {
		fs.warnf("of %d tokens, %d failed", len(sources), failed)
	}
	return code
}

// tokenSource is one token to process, with a label for messages.
type tokenSource struct {
	label string
	token string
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
			out = append(out, splitContent("$"+o.envVar, []byte(v), o.creds)...)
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
			out = append(out, splitContent(label, body, o.creds)...)
		case a == "-":
			b, err := readStdin(env)
			if err != nil {
				out = append(out, tokenSource{label: "input", err: err})
				continue
			}
			out = append(out, splitContent("stdin", b, o.creds)...)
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
			out = append(out, splitContent(path, b, o.creds)...)
		case keyLike(a):
			out = append(out, tokenSource{label: "argument", err: errKeyLikeArg})
		default:
			out = append(out, tokenSource{label: "argument", token: jws.Clean(a)})
		}
	}
	return out
}

// credsJWT matches the JWT block in NATS-style pseudo-PEM creds files.  The
// END line may have more dashes than the BEGIN line.
var credsJWT = regexp.MustCompile(`(?m)^-----BEGIN[^-\n]*\bJWT\b[^-\n]*-----\r?\n\s*([A-Za-z0-9_.=-]+)\s*\r?\n-+END[^-\n]*\bJWT\b[^-\n]*-+\r?$`)

// splitContent extracts tokens from file/stdin content: JWT blocks of a
// creds file if present, else one token per non-empty line.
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

// fetch GETs a token URL: https only unless allowed, size-capped, never
// cached.
func fetch(env *Env, url string, insecureHTTP, verbose bool) ([]byte, error) {
	d, err := newFetcher(env, insecureHTTP, verbose, true).Get(context.Background(), url, true)
	if err != nil {
		return nil, err
	}
	return d.Body, nil
}
