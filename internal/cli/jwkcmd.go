package cli

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"go.pennock.tech/jwt/internal/b64"
	"go.pennock.tech/jwt/internal/jsonc"
	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/jose/jwk"
)

// readKeyInput reads keys from a file argument or stdin.
func readKeyInput(env *Env, pos []string) ([]*jwk.Key, string, error) {
	var data []byte
	var err error
	src := "stdin"
	switch {
	case len(pos) > 1:
		return nil, "", fmt.Errorf("at most one key file")
	case len(pos) == 0 || pos[0] == "-":
		data, err = readStdin(env)
	default:
		src = pos[0]
		data, err = readNamed(env, src)
	}
	if err != nil {
		return nil, src, err // readNamed's errors name the file
	}
	keys, notes, err := jwk.ParseKeyData(data, src)
	for _, n := range notes {
		warnf(env, "%s: %s", src, n)
	}
	if err != nil {
		return nil, src, fmt.Errorf("%s: %w", src, err)
	}
	return keys, src, nil
}

func runJWK(env *Env, args []string) int {
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "thumbprint", "public", "convert":
	default:
		help := sub == "-h" || sub == "--help" || sub == "help"
		w := env.Stderr
		if help {
			w = env.Stdout
		}
		fmt.Fprint(w, `Usage: jwt jwk thumbprint [FILE|-]
       jwt jwk public  [--format jwk|pem] [--out FILE] [FILE|-]
       jwt jwk convert [--format jwk|pem] [--private] [--out FILE] [FILE|-]

Keys may be JWK, JWK Set, PEM or DER.  thumbprint prints each key's
RFC 7638 SHA-256 thumbprint; public strips private material; convert
changes format (keeping private material only with --private).  --out
writes a new file, created 0600, instead of stdout.
`)
		if help {
			return ExitOK
		}
		return ExitUsage
	}
	fs := newFlags(env, "jwk "+sub, "[options] [FILE|-]")
	format := "jwk"
	private := false
	out := ""
	if sub != "thumbprint" {
		fs.StringVar(&format, "format", "jwk", "output format: jwk or pem")
		fs.StringVar(&out, "out", "", "write to `FILE` (created 0600; never overwritten) instead of stdout")
	}
	if sub == "convert" {
		fs.BoolVar(&private, "private", false, "keep private key material")
	}
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	if format != "jwk" && format != "pem" {
		warnf(env, "jwk: --format must be jwk or pem")
		return ExitUsage
	}
	keys, _, err := readKeyInput(env, pos)
	if err != nil {
		warnf(env, "jwk: %v", err)
		return ExitKey
	}

	if sub == "thumbprint" {
		for _, k := range keys {
			if k.KTY == "oct" {
				warnf(env, "jwk: skipping an HMAC secret: %v", jwk.ErrSecretThumbprint)
				continue
			}
			tp, err := jwk.ThumbprintOf(k.Key)
			if err != nil {
				warnf(env, "jwk: %s: %v", k.Label(), err)
				return ExitUnsupported
			}
			line := tp
			if k.KID != "" && k.KID != tp {
				line += "  kid=" + strconv.Quote(k.KID)
			}
			fmt.Fprintln(env.Stdout, line)
		}
		return ExitOK
	}

	var jwks [][]byte
	var buf []byte
	defer func() {
		clear(buf)
		for _, b := range jwks {
			clear(b)
		}
	}()
	for _, k := range keys {
		if !private && k.KTY == "oct" {
			warnf(env, "jwk: skipping an HMAC secret: it has no public form")
			continue
		}
		if format == "pem" {
			b, err := jwk.MarshalPEM(k.Key, private)
			if err != nil {
				warnf(env, "jwk: %s: %v", k.Label(), err)
				return ExitUnsupported
			}
			buf = append(buf, b...)
			clear(b)
			continue
		}
		b, err := jwk.Marshal(k.Key, k.KID, k.Alg, k.Use, private)
		if err != nil {
			warnf(env, "jwk: %s: %v", k.Label(), err)
			return ExitUnsupported
		}
		jwks = append(jwks, b)
	}
	switch {
	case format == "pem":
	case len(jwks) == 1:
		buf = append(jwks[0], '\n')
	case len(jwks) > 1:
		buf = append(append([]byte(`{"keys":[`), bytes.Join(jwks, []byte(","))...), "]}\n"...)
	}
	if err := writeOut(env, out, buf); err != nil {
		warnf(env, "jwk: %v", err)
		return ExitIOErr
	}
	return ExitOK
}

// redactPrivate replaces every string within a private member, at any
// depth (so the members of "oth" too), with a note of its decoded size.
func redactPrivate(path jsonc.Path, raw jsontext.Value) jsontext.Value {
	if raw.Kind() != '"' || !slices.ContainsFunc(path, func(seg string) bool { return privateMembers[seg] }) {
		return raw
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return raw
	}
	n := len(s)
	if b, err := b64.DecodeStrict(s); err == nil {
		n = len(b)
		clear(b)
	}
	return jsontext.Value(fmt.Sprintf(`"<redacted: %d bytes>"`, n))
}

// privateMembers are JWK members that hold private or secret material.
var privateMembers = map[string]bool{"d": true, "p": true, "q": true, "dp": true, "dq": true, "qi": true, "oth": true, "k": true, "priv": true}

func runJWKS(env *Env, args []string) int {
	if len(args) > 0 && args[0] == "show" {
		args = args[1:]
	}
	fs := newFlags(env, "jwks", "[show] [options] URL|FILE|-  |  jwt jwks [show] [options] --issuer URL")
	var (
		d                       displayOpts
		issuer                  string
		insecure, verbose, noCC bool
		showPrivate             bool
	)
	d.register(fs)
	fs.StringVar(&issuer, "issuer", "", "discover the key set of this OIDC/OAuth issuer `URL`")
	fs.BoolVar(&insecure, "insecure-http", false, "allow http:// URLs")
	fs.BoolVar(&verbose, "verbose", false, "report fetches on stderr")
	fs.alias('v', "verbose")
	fs.BoolVar(&noCC, "no-cache", false, "do not read or write the HTTP cache")
	fs.BoolVar(&showPrivate, "show-private", false, "show private key members (d, k, priv, ...) instead of redacting them")
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	if err := d.resolve(env); err != nil {
		warnf(env, "%v", err)
		return ExitUsage
	}
	if (issuer != "") == (len(pos) == 1) || len(pos) > 1 {
		warnf(env, "jwks: give one URL or FILE, or --issuer URL")
		return ExitUsage
	}
	f := newFetcher(env, insecure, verbose, noCC)
	var leading []string
	var data []byte
	switch {
	case issuer != "":
		m, err := f.Discover(context.Background(), issuer, false)
		if err != nil {
			warnf(env, "jwks: %v", err)
			return ExitKey
		}
		leading = append(leading, "issuer "+m.Issuer+": metadata from "+m.URL)
		if len(m.SigningAlgs) > 0 {
			leading = append(leading, "id_token signing algs: "+strings.Join(m.SigningAlgs, " "))
		}
		pos = []string{m.JWKSURI}
		fallthrough
	case isURL(pos[0]):
		doc, err := f.Get(context.Background(), pos[0], false)
		if err != nil {
			warnf(env, "jwks: %v", err)
			return ExitKey
		}
		how := "fetched"
		if doc.Cached {
			how = "cached, fetched " + doc.Fetched.UTC().Format("2006-01-02T15:04:05Z")
		}
		leading = append(leading, fmt.Sprintf("JWK Set <%s> (%s)", pos[0], how))
		data = doc.Body
	case pos[0] == "-":
		data, err = readStdin(env)
	default:
		data, err = readNamed(env, pos[0])
		leading = append(leading, "JWK Set "+pos[0])
	}
	if err != nil {
		warnf(env, "jwks: %v", err)
		return ExitKey
	}

	var set struct {
		Keys []jsontext.Value `json:"keys"`
	}
	if err := json.Unmarshal(data, &set, json.RejectUnknownMembers(false)); err != nil {
		warnf(env, "jwks: not a JWK Set: %v", err)
		return ExitParse
	}
	if set.Keys == nil {
		warnf(env, `jwks: not a JWK Set: no "keys" array (for a single key, use jwt jwk public)`)
		return ExitParse
	}
	type info struct {
		key *jwk.Key
		err error
	}
	infos := make([]info, len(set.Keys))
	kids := map[string]int{}
	usable := 0
	for i, raw := range set.Keys {
		k, err := jwk.Parse(raw)
		infos[i] = info{k, err}
		if err == nil {
			usable++
			if k.KID != "" {
				kids[k.KID]++
			}
		}
	}
	leading = append(leading, fmt.Sprintf("%d keys, %d usable by this tool", len(set.Keys), usable))

	ann := func(path jsonc.Path, raw jsontext.Value) []string {
		if len(path) != 3 || path[0] != "keys" {
			return nil
		}
		i, err := strconv.Atoi(path[1])
		if err != nil || i >= len(infos) {
			return nil
		}
		in := infos[i]
		member := path[2]
		if privateMembers[member] {
			if showPrivate {
				return []string{"WARNING: PRIVATE KEY MATERIAL in a key set"}
			}
			return []string{"WARNING: PRIVATE KEY MATERIAL in a key set (redacted; --show-private shows it)"}
		}
		switch member {
		case "kty":
			if in.err != nil {
				return []string{"SKIPPED: " + in.err.Error()}
			}
			out := []string{alg.Describe(alg.PublicOf(in.key.Key))}
			if in.key.KTY == "oct" {
				out[0] = alg.Describe(in.key.Key)
			}
			for _, a := range alg.ForKey(in.key.Key) {
				if in.key.Alg != "" && a.Name != in.key.Alg {
					continue
				}
				if as := alg.Assess(a, in.key.Key); as.Weak {
					out = append(out, "WEAK: "+as.Reason)
					break
				}
			}
			return out
		case "kid":
			var out []string
			if in.key != nil {
				if kids[in.key.KID] > 1 {
					out = append(out, "WARNING: DUPLICATE kid in this set")
				}
				if in.key.Thumbprint != "" {
					if in.key.Thumbprint == in.key.KID {
						out = append(out, "the RFC 7638 thumbprint")
					} else {
						out = append(out, "thumbprint "+in.key.Thumbprint)
					}
				}
			}
			return out
		case "alg":
			var name string
			if json.Unmarshal(raw, &name) == nil {
				if a, ok := alg.Lookup(name); ok {
					switch a.Status {
					case alg.Deprecated:
						return []string{"DEPRECATED: " + a.Note}
					case alg.Draft:
						return []string{a.Note}
					}
				} else {
					return []string{"WARNING: UNKNOWN ALG"}
				}
			}
		case "use":
			if string(raw) != `"sig"` {
				return []string{"not for signatures: never used to verify"}
			}
		}
		return nil
	}
	p := &jsonc.Printer{Comments: d.comments, Annotate: ann}
	if !showPrivate {
		p.Replace = redactPrivate
	}
	var out bytes.Buffer
	if err := p.Print(&out, data, leading...); err != nil {
		warnf(env, "jwks: %v", err)
		return ExitParse
	}
	_, _ = env.Stdout.Write(out.Bytes())
	if !d.comments {
		for _, n := range p.Notes {
			if isWarning(n.Text) || strings.HasPrefix(n.Text, "SKIPPED") {
				warnf(env, "%s: %s", n.Path.Pointer(), n.Text)
			}
		}
	}
	return ExitOK
}
