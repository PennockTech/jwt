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
	fs.operands(operandSpec{kind: "tokens", max: -1, stdin: true})
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	if err := firstErr(in.check(fs, false, false), d.check(fs, false, false), d.resolve(env)); err != nil {
		return fs.failf(ExitUsage, "%v", err)
	}
	return eachToken(fs, env, &in, pos, func(t *jws.Token, label string, notes []string, sep bool) (int, bool) {
		v := &view{label: label, clock: describe.Clock{Now: d.now(env), Loc: d.loc}}
		summary := "signature NOT verified (decode only)"
		if label != "" {
			summary = label + ": " + summary
		}
		v.leading = append(append([]string{summary}, d.atNote()...), notes...)
		if !t.JWE && nats.V1(t) {
			v.status = append(v.status, nats.V1Warning)
		}
		return d.showOne(env, t, v, sep, ExitOK)
	})
}

// firstFailure combines the exit codes of several tokens: the first
// failure's, except that ExitUntrusted (verified, but against keys the
// token chose) yields to any other failure, so that a forged token in a
// batch is never reported as merely untrusted.
func firstFailure(cur, next int) int {
	if cur == ExitOK || cur == ExitUntrusted && next != ExitOK {
		return next
	}
	return cur
}
