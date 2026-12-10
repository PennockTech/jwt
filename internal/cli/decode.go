package cli

import (
	"fmt"

	"go.pennock.tech/jwt/internal/describe"
	"go.pennock.tech/jwt/jose/jws"
	"go.pennock.tech/jwt/nats"
)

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

func runDecode(env *Env, args []string) int {
	fs := newFlags(env, "decode", "[options] [TOKEN|-|@FILE ...]")
	var in inputOpts
	var d displayOpts
	in.register(fs)
	d.register(fs)
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	if err := d.resolve(env); err != nil {
		warnf(env, "%v", err)
		return ExitUsage
	}
	sources := in.gather(env, pos)
	code, shown := ExitOK, 0
	for _, src := range sources {
		if src.err != nil {
			warnf(env, "%s: %v", src.label, src.err)
			code = firstFailure(code, ExitParse)
			continue
		}
		t, err := jws.Parse(src.token)
		if err != nil {
			warnf(env, "%s: %v", src.label, err)
			code = firstFailure(code, ExitParse)
			continue
		}
		if shown > 0 {
			fmt.Fprintln(env.Stdout)
		}
		v := &view{clock: describe.Clock{Now: env.Now(), Loc: d.loc}}
		if len(sources) > 1 {
			v.label = src.label
		}
		summary := "signature NOT verified (decode only)"
		if v.label != "" {
			summary = v.label + ": " + summary
		}
		v.leading = []string{summary}
		if !t.JWE && nats.V1(t) {
			v.status = append(v.status, nats.V1Warning)
		}
		if err := d.show(env, t, v); err != nil {
			warnf(env, "%s: %v", src.label, err)
			code = firstFailure(code, ExitParse)
			continue
		}
		shown++
	}
	if len(sources) > 1 && code != ExitOK {
		warnf(env, "of %d tokens: %d shown, %d failed", len(sources), shown, len(sources)-shown)
	}
	return code
}

// firstFailure keeps the first non-zero exit code.
func firstFailure(cur, next int) int {
	if cur != ExitOK {
		return cur
	}
	return next
}
