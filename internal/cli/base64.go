package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"strings"

	"go.pennock.tech/jwt/internal/b64"
)

func runBase64(env *Env, args []string) int {
	fs := newFlags(env, "base64url", "[options] [FILE|-]")
	var decode, strict, std, pad bool
	var wrap int
	var pemLabel string
	fs.BoolVar(&decode, "d", false, "decode instead of encode")
	fs.BoolVar(&decode, "decode", false, "decode instead of encode")
	fs.BoolVar(&strict, "strict", false, "decode: reject whitespace, padding, the other alphabet and non-canonical endings")
	fs.BoolVar(&std, "std", false, "use the standard base64 alphabet ('+', '/') instead of base64url")
	fs.BoolVar(&pad, "pad", false, "encode: add '=' padding")
	fs.IntVar(&wrap, "wrap", 0, "encode: wrap lines at this many characters (0: one line)")
	fs.StringVar(&pemLabel, "pem", "", "encode: write PEM armour with this label (implies --std --pad --wrap 64)")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return usageExit(err)
	}
	if len(pos) > 1 {
		warnf(env, "base64url: at most one input file")
		return ExitUsage
	}
	var in []byte
	if len(pos) == 0 || pos[0] == "-" {
		in, err = io.ReadAll(env.Stdin)
	} else {
		in, err = env.ReadFile(pos[0])
	}
	if err != nil {
		warnf(env, "%v", err)
		return ExitParse
	}
	if decode {
		return base64Decode(env, in, strict, std, pad)
	}
	if pemLabel != "" {
		if err := pem.Encode(env.Stdout, &pem.Block{Type: pemLabel, Bytes: in}); err != nil {
			warnf(env, "%v", err)
			return ExitParse
		}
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

func base64Decode(env *Env, in []byte, strict, std, pad bool) int {
	trimmed := bytes.TrimSpace(in)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		block, _ := pem.Decode(trimmed)
		if block == nil {
			warnf(env, "base64url: malformed PEM")
			return ExitParse
		}
		env.Stdout.Write(block.Bytes)
		return ExitOK
	}
	if strict {
		enc := b64.Strict
		switch {
		case std && pad:
			enc = base64.StdEncoding.Strict()
		case std:
			enc = base64.RawStdEncoding.Strict()
		case pad:
			enc = base64.URLEncoding.Strict()
		}
		out, err := enc.DecodeString(string(trimmed))
		if err != nil {
			warnf(env, "base64url: %v", err)
			return ExitParse
		}
		env.Stdout.Write(out)
		return ExitOK
	}
	out, _, err := b64.DecodeLenient(string(trimmed))
	if err != nil {
		warnf(env, "base64url: %v", err)
		return ExitParse
	}
	env.Stdout.Write(out)
	return ExitOK
}
