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

// readKeyInput reads keys from the FILE|- operand.
func readKeyInput(fs *optSet, env *Env, pos []string) ([]*jwk.Key, string, error) {
	name, err := oneOperand(pos, "key file")
	if err != nil {
		return nil, "", err
	}
	data, src, err := readInput(env, name)
	if err != nil {
		return nil, src, err // readNamed's errors name the file
	}
	keys, notes, err := jwk.ParseKeyData(data, src)
	for _, n := range notes {
		fs.warnf("%s: %s", src, n)
	}
	if err != nil {
		return nil, src, fmt.Errorf("%s: %w", src, err)
	}
	return keys, src, nil
}

const jwkUsage = `Usage: jwt jwk thumbprint [FILE|-]
       jwt jwk public  [--format jwk|pem] [--out FILE] [FILE|-]
       jwt jwk convert [--format jwk|pem] [--private] [--out FILE] [FILE|-]

Keys may be JWK, JWK Set, PEM or DER.  thumbprint prints each key's
RFC 7638 SHA-256 thumbprint; public strips private material; convert
changes format (keeping private material only with --private).  Several
keys are written as a JWK Set, or as PEM blocks one after another.  --out
writes a new file, created 0600, instead of stdout.
`

func runJWK(env *Env, args []string) int {
	return runSubcommand(env, "jwk", args, jwkUsage, map[string]func(*Env, []string) int{
		"thumbprint": runJWKThumbprint,
		"public":     func(env *Env, args []string) int { return runJWKWrite(env, "public", args) },
		"convert":    func(env *Env, args []string) int { return runJWKWrite(env, "convert", args) },
	})
}

func runJWKThumbprint(env *Env, args []string) int {
	fs := newFlags(env, "jwk thumbprint", "[FILE|-]")
	fs.operands(operandSpec{kind: "key-files", max: 1, stdin: true})
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	keys, _, err := readKeyInput(fs, env, pos)
	if err != nil {
		return fs.failf(exitCode(err, ExitKey), "%v", err)
	}
	for _, k := range keys {
		if k.Thumbprint == "" {
			fs.warnf("skipping an HMAC secret: %v", jwk.ErrSecretThumbprint)
			continue
		}
		line := k.Thumbprint
		if k.KID != "" && k.KID != k.Thumbprint {
			line += "  kid=" + strconv.Quote(k.KID)
		}
		fmt.Fprintln(env.Stdout, line)
	}
	return ExitOK
}

// runJWKWrite runs jwk public and jwk convert.
func runJWKWrite(env *Env, sub string, args []string) int {
	fs := newFlags(env, "jwk "+sub, "[options] [FILE|-]")
	var format formatFlag
	var out string
	private := false
	format.register(fs)
	fs.StringVar(&out, "out", "", "write to `FILE` (created 0600; never overwritten) instead of stdout")
	if sub == "convert" {
		fs.BoolVar(&private, "private", false, "keep private key material")
	}
	fs.complete("out", "output-files")
	fs.operands(operandSpec{kind: "key-files", max: 1, stdin: true})
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	keys, _, err := readKeyInput(fs, env, pos)
	if err != nil {
		return fs.failf(exitCode(err, ExitKey), "%v", err)
	}
	var outs []outKey
	for _, k := range keys {
		if !private && k.KTY == "oct" {
			fs.warnf("skipping an HMAC secret: it has no public form")
			continue
		}
		outs = append(outs, outKey{key: k.Key, kid: k.KID, alg: k.Alg, use: k.Use, label: k.Label()})
	}
	buf, err := encodeKeys(outs, format, private)
	if err != nil {
		return fs.failf(ExitUnsupported, "%v", err)
	}
	defer clear(buf)
	if err := writeOut(env, out, buf); err != nil {
		return fs.failf(ExitIOErr, "%v", err)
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

const jwksUsage = `Usage: jwt jwks show [options] URL|FILE|-
       jwt jwks show [options] --issuer URL

show prints a JWK Set with each key annotated; see 'jwt help jwks show'.
`

func runJWKS(env *Env, args []string) int {
	return runSubcommand(env, "jwks", args, jwksUsage, map[string]func(*Env, []string) int{
		"show": runJWKSShow,
	})
}

func runJWKSShow(env *Env, args []string) int {
	fs := newFlags(env, "jwks show", "[options] URL|FILE|-  |  jwt jwks show [options] --issuer URL")
	var (
		d                       displayOpts
		issuer                  string
		insecure, verbose, noCC bool
		showPrivate             bool
	)
	d.registerFormat(fs)
	fs.StringVar(&issuer, "issuer", "", "discover the key set of this OIDC/OAuth issuer `URL`")
	fs.complete("issuer", "issuer-urls")
	fs.BoolVar(&insecure, "insecure-http", false, "allow http:// URLs")
	fs.BoolVar(&verbose, "verbose", false, "report fetches on stderr")
	fs.alias('v', "verbose")
	fs.BoolVar(&noCC, "no-cache", false, "do not read or write the HTTP cache")
	fs.BoolVar(&showPrivate, "show-private", false, "show private key members (d, k, priv, ...) instead of redacting them")
	fs.operands(operandSpec{kind: "jwks-sources", max: 1, stdin: true})
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	if err := d.resolve(env); err != nil {
		return fs.failf(ExitUsage, "%v", err)
	}
	if (issuer != "") == (len(pos) == 1) || len(pos) > 1 {
		return fs.failf(ExitUsage, "give one URL or FILE, or --issuer URL")
	}
	local := issuer == "" && !isURL(pos[0])
	if err := firstErr(
		noEffect(fs, "insecure-http", local, "it allows http:// URLs, and a file is read"),
		noEffect(fs, "verbose", local, "it reports fetches, and a file is read"),
		noEffect(fs, "no-cache", local, "it is for fetched key sets, and a file is read"),
	); err != nil {
		return fs.failf(ExitUsage, "%v", err)
	}
	f := newFetcher(env, insecure, verbose, noCC)
	var leading []string
	var data []byte
	switch {
	case issuer != "":
		m, err := f.DiscoverGiven(context.Background(), issuer, false)
		if err != nil {
			return fs.failf(ExitKey, "%v", err)
		}
		if m.Given != "" {
			warnf(env, "%s", respelled(m))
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
			return fs.failf(ExitKey, "%v", err)
		}
		how := "fetched"
		if doc.Cached {
			how = "cached, fetched " + doc.Fetched.UTC().Format("2006-01-02T15:04:05Z")
		}
		leading = append(leading, fmt.Sprintf("JWK Set <%s> (%s)", pos[0], how))
		data = doc.Body
	default:
		var src string
		if data, src, err = readInput(env, pos[0]); err != nil {
			return fs.failf(exitCode(err, ExitKey), "%v", err)
		}
		leading = append(leading, "JWK Set "+src)
	}

	var set struct {
		Keys []jsontext.Value `json:"keys"`
	}
	if err := json.Unmarshal(data, &set, json.RejectUnknownMembers(false)); err != nil {
		return fs.failf(ExitParse, "not a JWK Set: %v", err)
	}
	if set.Keys == nil {
		return fs.failf(ExitParse, `not a JWK Set: no "keys" array (for a single key, use jwt jwk public)`)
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
				a, ok := alg.Lookup(name)
				if !ok {
					return []string{"WARNING: UNKNOWN ALG"}
				}
				if n := a.StatusNote(); n != "" {
					return []string{n}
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
		return fs.failf(ExitParse, "%v", err)
	}
	_, _ = env.Stdout.Write(out.Bytes())
	if !d.comments {
		for _, n := range p.Notes {
			if isWarning(n.Text) || strings.HasPrefix(n.Text, "SKIPPED") {
				fs.warnf("%s: %s", n.Path.Pointer(), n.Text)
			}
		}
	}
	return ExitOK
}
