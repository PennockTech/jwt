package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"go.pennock.tech/jwt/internal/b64"
)

func runBase64(env *Env, args []string) int {
	fs := newFlags(env, "base64url", "[options] [FILE|-]")
	var decode, strict, std, pad bool
	var wrap int
	var pemLabel string
	fs.BoolVar(&decode, "decode", false, "decode instead of encode")
	fs.alias('d', "decode")
	fs.BoolVar(&strict, "strict", false, "decode: reject whitespace, the other alphabet and non-canonical endings, and padding unless --pad")
	fs.BoolVar(&std, "std", false, "use the standard base64 alphabet ('+', '/') instead of base64url")
	fs.BoolVar(&pad, "pad", false, "encode: add '=' padding")
	fs.IntVar(&wrap, "wrap", 0, "encode: wrap lines at `N` characters (0: one line)")
	fs.StringVar(&pemLabel, "pem", "", "encode: write PEM armour with this `LABEL`, such as CERTIFICATE (implies --std --pad --wrap 64)")
	fs.operands(operandSpec{kind: "files", max: 1, stdin: true})
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	err = firstErr(
		fs.needs("strict", "it is how strictly to decode", "decode"),
		fs.noneWith("decode", "they choose how to encode", "wrap", "pem"),
		fs.noneWith("pem", "PEM lines are 64 characters", "wrap"),
	)
	if err == nil && decode && !strict {
		for _, o := range []string{"std", "pad"} {
			if fs.given(o) {
				err = fmt.Errorf("%s with --decode needs --strict: without it, either alphabet and padding are accepted", optName(o))
				break
			}
		}
	}
	if err != nil {
		return fs.failf(ExitUsage, "%v", err)
	}
	name, err := oneOperand(pos, "input file")
	if err != nil {
		return fs.failf(ExitUsage, "%v", err)
	}
	in, _, err := readInput(env, name)
	if err != nil {
		return fs.failf(exitCode(err, ExitParse), "%v", err)
	}
	if decode {
		out, err := base64Decode(in, strict, std, pad)
		if err != nil {
			return fs.failf(ExitParse, "%v", err)
		}
		_, _ = env.Stdout.Write(out)
		return ExitOK
	}
	if pemLabel != "" {
		_ = pem.Encode(env.Stdout, &pem.Block{Type: pemLabel, Bytes: in})
		return ExitOK
	}
	enc := base64.RawURLEncoding
	switch {
	case std && pad:
		enc = base64.StdEncoding
	case std:
		enc = base64.RawStdEncoding
	case pad:
		enc = base64.URLEncoding
	}
	s := enc.EncodeToString(in)
	if wrap > 0 {
		var sb strings.Builder
		for len(s) > wrap {
			sb.WriteString(s[:wrap] + "\n")
			s = s[wrap:]
		}
		sb.WriteString(s)
		s = sb.String()
	}
	fmt.Fprintln(env.Stdout, s)
	return ExitOK
}

// base64Decode decodes in: the contents of PEM armour, strictly in the
// chosen alphabet and padding, or leniently.
func base64Decode(in []byte, strict, std, pad bool) ([]byte, error) {
	trimmed := bytes.TrimSpace(in)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		block, _ := pem.Decode(trimmed)
		if block == nil {
			return nil, errors.New("malformed PEM")
		}
		return block.Bytes, nil
	}
	if !strict {
		out, _, err := b64.DecodeLenient(string(trimmed))
		return out, err
	}
	enc := b64.Strict
	switch {
	case std && pad:
		enc = base64.StdEncoding.Strict()
	case std:
		enc = base64.RawStdEncoding.Strict()
	case pad:
		enc = base64.URLEncoding.Strict()
	}
	return enc.DecodeString(string(trimmed))
}
