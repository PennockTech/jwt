package cli

import (
	"go.pennock.tech/jwt/internal/describe"
	"go.pennock.tech/jwt/jose/jws"
	"go.pennock.tech/jwt/nats"
)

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
		return fs.failf(ExitUsage, "%v", err)
	}
	return eachToken(fs, env, &in, pos, func(t *jws.Token, label string, sep bool) (int, bool) {
		v := &view{label: label, clock: describe.Clock{Now: env.Now(), Loc: d.loc}}
		summary := "signature NOT verified (decode only)"
		if label != "" {
			summary = label + ": " + summary
		}
		v.leading = []string{summary}
		if !t.JWE && nats.V1(t) {
			v.status = append(v.status, nats.V1Warning)
		}
		return d.showOne(env, t, v, sep, ExitOK)
	})
}

// firstFailure keeps the first non-zero exit code.
func firstFailure(cur, next int) int {
	if cur != ExitOK {
		return cur
	}
	return next
}
