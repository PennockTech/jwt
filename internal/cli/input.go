package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"go.pennock.tech/jwt/jose/jws"
)

// inputOpts selects how positional arguments are interpreted.
type inputOpts struct {
	files, urls, creds bool
	envVar             string
	insecureHTTP       bool
	verbose            bool
}

// tokenSource is one token to process, with a label for messages.
type tokenSource struct {
	label string
	token string
	err   error
}

const maxFetch = 1 << 20

// gather resolves arguments to tokens.  A plain argument is a token; "-" is
// stdin; "@path" is a file.  With -f every argument is a file, with -u a URL.
func (o *inputOpts) gather(env *Env, args []string) []tokenSource {
	var out []tokenSource
	if o.envVar != "" {
		v := env.Getenv(o.envVar)
		if v == "" {
			out = append(out, tokenSource{label: "$" + o.envVar, err: fmt.Errorf("environment variable %s is empty or unset", o.envVar)})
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
			body, err := fetch(env, a, o.insecureHTTP, o.verbose)
			if err != nil {
				out = append(out, tokenSource{label: a, err: err})
				continue
			}
			out = append(out, splitContent(a, body, o.creds)...)
		case a == "-":
			b, err := io.ReadAll(io.LimitReader(env.Stdin, 64<<20))
			if err != nil {
				out = append(out, tokenSource{label: "stdin", err: err})
				continue
			}
			out = append(out, splitContent("stdin", b, o.creds)...)
		case o.files || o.creds || strings.HasPrefix(a, "@"):
			path := strings.TrimPrefix(a, "@")
			if o.files || o.creds {
				path = a
			}
			b, err := env.ReadFile(path)
			if err != nil {
				out = append(out, tokenSource{label: path, err: err})
				continue
			}
			out = append(out, splitContent(path, b, o.creds)...)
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

// fetch GETs a URL with a timeout and size cap; https only unless allowed.
func fetch(env *Env, url string, insecureHTTP, verbose bool) ([]byte, error) {
	if allowed := strings.HasPrefix(url, "https://") || (insecureHTTP && strings.HasPrefix(url, "http://")); !allowed {
		return nil, fmt.Errorf("refusing non-https URL %q (use --insecure-http to allow http)", url)
	}
	if verbose {
		warnf(env, "fetching <%s>", url)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "jwt-cli (go.pennock.tech/jwt)")
	client := env.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFetch+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxFetch {
		return nil, fmt.Errorf("GET %s: response larger than %d bytes", url, maxFetch)
	}
	return body, nil
}
