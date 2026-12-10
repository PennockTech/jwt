package cli

import (
	"bytes"
	"crypto/rand"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"go.pennock.tech/jwt/internal/b64"
	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/jose/jwk"
	"go.pennock.tech/jwt/jose/jws"
)

// whenFlag is a time given as a duration from now ("1h", "-5m", "30d",
// "2w"), an RFC 3339 time, or seconds since the epoch.
type whenFlag struct {
	set bool
	s   string
}

func (w *whenFlag) String() string     { return w.s }
func (w *whenFlag) Set(s string) error { w.set, w.s = true, s; return nil }

func (w *whenFlag) resolve(now time.Time) (int64, error) {
	s := strings.TrimSpace(w.s)
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && len(s) >= 9 {
		return n, nil // epoch seconds; short integers are ambiguous
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.Unix(), nil
	}
	if d, err := parseDuration(s); err == nil {
		return now.Add(d).Unix(), nil
	}
	return 0, fmt.Errorf("%q is not a duration (eg 1h, -5m, 30d), RFC 3339 time, or epoch seconds", s)
}

// parseDuration extends time.ParseDuration with d (24h) and w (7d) units,
// for the leading component only ("30d", "1d12h").
func parseDuration(s string) (time.Duration, error) {
	neg := false
	switch {
	case strings.HasPrefix(s, "-"):
		neg, s = true, s[1:]
	case strings.HasPrefix(s, "+"):
		s = s[1:]
	}
	var total time.Duration
	if i := strings.IndexAny(s, "dw"); i > 0 {
		n, err := strconv.Atoi(s[:i])
		if err != nil {
			return 0, err
		}
		unit := 24 * time.Hour
		if s[i] == 'w' {
			unit *= 7
		}
		total = time.Duration(n) * unit
		s = s[i+1:]
	}
	if s != "" {
		d, err := time.ParseDuration(s)
		if err != nil {
			return 0, err
		}
		total += d
	}
	if neg {
		total = -total
	}
	return total, nil
}

// setTimes rewrites the named top-level members of a JSON object, replacing
// them in place or appending them, and returns the object compacted.  Other
// members' values are kept verbatim (numbers keep their exact text).
func setTimes(obj []byte, set map[string]int64, order []string) ([]byte, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(obj))
	var out bytes.Buffer
	enc := jsontext.NewEncoder(&out)
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
		return nil, errors.New("payload is not a JSON object")
	}
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		return nil, err
	}
	done := map[string]bool{}
	for dec.PeekKind() != '}' {
		tok, err := dec.ReadToken()
		if err != nil {
			return nil, err
		}
		name := tok.String() // tok is voided by the next read
		val, err := dec.ReadValue()
		if err != nil {
			return nil, err
		}
		if err := enc.WriteToken(jsontext.String(name)); err != nil {
			return nil, err
		}
		if v, ok := set[name]; ok {
			done[name] = true
			err = enc.WriteToken(jsontext.Int(v))
		} else {
			err = enc.WriteValue(val)
		}
		if err != nil {
			return nil, err
		}
	}
	for _, n := range order {
		if v, ok := set[n]; ok && !done[n] {
			if err := enc.WriteToken(jsontext.String(n)); err != nil {
				return nil, err
			}
			if err := enc.WriteToken(jsontext.Int(v)); err != nil {
				return nil, err
			}
		}
	}
	if err := enc.WriteToken(jsontext.EndObject); err != nil {
		return nil, err
	}
	return bytes.TrimSpace(out.Bytes()), nil
}

// header builds the protected header: alg, kid, typ, then any extra
// members from --header-file in their order.
func buildHeader(algName, kid, typ string, extra []byte) ([]byte, error) {
	var out bytes.Buffer
	enc := jsontext.NewEncoder(&out)
	write := func(toks ...jsontext.Token) error {
		for _, t := range toks {
			if err := enc.WriteToken(t); err != nil {
				return err
			}
		}
		return nil
	}
	if err := write(jsontext.BeginObject, jsontext.String("alg"), jsontext.String(algName)); err != nil {
		return nil, err
	}
	have := map[string]bool{"alg": true}
	var extras []struct {
		name string
		val  jsontext.Value
	}
	if len(extra) > 0 {
		dec := jsontext.NewDecoder(bytes.NewReader(extra))
		if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
			return nil, errors.New("--header-file: not a JSON object")
		}
		for dec.PeekKind() != '}' {
			tok, err := dec.ReadToken()
			if err != nil {
				return nil, fmt.Errorf("--header-file: %w", err)
			}
			n := tok.String()
			val, err := dec.ReadValue()
			if err != nil {
				return nil, fmt.Errorf("--header-file: %w", err)
			}
			switch n {
			case "alg":
				var a string
				if jsontextString(val, &a) != nil || a != algName {
					return nil, fmt.Errorf("--header-file: alg %s conflicts with the signing alg %q (use --alg)", val, algName)
				}
				continue
			case "b64":
				if string(val) == "false" {
					return nil, errors.New(`--header-file: "b64": false (RFC 7797) is not supported`)
				}
			}
			extras = append(extras, struct {
				name string
				val  jsontext.Value
			}{n, val.Clone()})
			have[n] = true
		}
	}
	if kid != "" && !have["kid"] {
		if err := write(jsontext.String("kid"), jsontext.String(kid)); err != nil {
			return nil, err
		}
	}
	if typ != "" && !have["typ"] {
		if err := write(jsontext.String("typ"), jsontext.String(typ)); err != nil {
			return nil, err
		}
	}
	for _, e := range extras {
		if err := enc.WriteToken(jsontext.String(e.name)); err != nil {
			return nil, err
		}
		if err := enc.WriteValue(e.val); err != nil {
			return nil, err
		}
	}
	if err := enc.WriteToken(jsontext.EndObject); err != nil {
		return nil, err
	}
	return bytes.TrimSpace(out.Bytes()), nil
}

func jsontextString(v jsontext.Value, s *string) error {
	tok, err := jsontext.NewDecoder(bytes.NewReader(v)).ReadToken()
	if err != nil || tok.Kind() != '"' {
		return errors.New("not a string")
	}
	*s = tok.String()
	return nil
}

func runSign(env *Env, args []string) int {
	fs := newFlags(env, "sign", "--key FILE|--secret-file FILE|--secret-env VAR [options] [PAYLOAD-FILE|-]\n\n"+
		"Signs the payload (a JSON object; default stdin) and prints the compact token.")
	var (
		ko                    keyOpts
		algName, kid, typ     string
		noKid, noTyp          bool
		headerFile            string
		iat                   bool
		exp, nbf              whenFlag
		deterministic         bool
		mldsaCtx              string
		natsCtx               bool
		allowWeak, anyPayload bool
		compact               bool
	)
	ko.register(fs)
	fs.StringVar(&algName, "alg", "", "signing `ALG` (default: the key's JWK alg, else the natural choice for the key type)")
	fs.StringVar(&kid, "kid", "", "header kid (default: the key's JWK kid, else its RFC 7638 thumbprint; never for HMAC)")
	fs.BoolVar(&noKid, "no-kid", false, "omit kid")
	fs.StringVar(&typ, "typ", "JWT", "header typ")
	fs.BoolVar(&noTyp, "no-typ", false, "omit typ")
	fs.StringVar(&headerFile, "header-file", "", "extra protected header members from this JSON object `FILE` (cannot change alg)")
	fs.BoolVar(&iat, "iat", false, "set iat to now")
	fs.Var(&exp, "exp", "set exp: duration from now (1h, 30d), RFC 3339 time, or epoch seconds")
	fs.Var(&nbf, "nbf", "set nbf: duration from now (-5m), RFC 3339 time, or epoch seconds")
	fs.BoolVar(&deterministic, "deterministic", false, "ML-DSA/SLH-DSA: deterministic rather than hedged signing (reproducible output)")
	fs.StringVar(&mldsaCtx, "mldsa-context", "", "ML-DSA context `STRING` (RFC 9964 requires empty, the default)")
	fs.BoolVar(&natsCtx, "nats-mldsa-context", false, fmt.Sprintf("use the ML-DSA context %q that nats-io/jwt uses (not RFC 9964)", natsMLDSAContext))
	fs.BoolVar(&allowWeak, "allow-weak-crypto", false, "sign with a key below the minimum strength")
	fs.BoolVar(&anyPayload, "any-payload", false, "sign the input bytes exactly, even if not a JSON object")
	fs.BoolVar(&compact, "compact", false, "minify the JSON payload before signing")
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	usage := func(format string, a ...any) int {
		warnf(env, "sign: "+format, a...)
		return ExitUsage
	}
	if len(pos) > 1 {
		return usage("at most one payload file")
	}
	if !ko.any() {
		return usage("%v", errNoKeys)
	}
	if natsCtx {
		if mldsaCtx != "" && mldsaCtx != natsMLDSAContext {
			return usage("--mldsa-context and --nats-mldsa-context conflict")
		}
		mldsaCtx = natsMLDSAContext
	}
	if anyPayload && (iat || exp.set || nbf.set || compact) {
		return usage("--any-payload cannot be combined with --iat, --exp, --nbf or --compact")
	}

	// Payload.
	var payload []byte
	switch {
	case len(pos) == 0 || pos[0] == "-":
		if len(pos) == 0 && env.StdinIsTTY {
			return usage("no payload: give a file, or pipe the JSON on stdin")
		}
		payload, err = readStdin(env)
	default:
		payload, err = readNamed(env, pos[0])
	}
	if err != nil {
		warnf(env, "sign: payload: %v", err)
		return ExitParse
	}
	if !anyPayload {
		payload = bytes.TrimSpace(payload)
		v := jsontext.Value(payload)
		if !v.IsValid() || v.Kind() != '{' {
			warnf(env, "sign: payload must be one JSON object (no duplicate names, valid UTF-8); use --any-payload to sign arbitrary bytes")
			return ExitParse
		}
		now := env.Now()
		set := map[string]int64{}
		if iat {
			set["iat"] = now.Unix()
		}
		for _, f := range []struct {
			name string
			w    *whenFlag
		}{{"nbf", &nbf}, {"exp", &exp}} {
			if f.w.set {
				n, err := f.w.resolve(now)
				if err != nil {
					return usage("--%s: %v", f.name, err)
				}
				set[f.name] = n
			}
		}
		if len(set) > 0 {
			if payload, err = setTimes(payload, set, []string{"iat", "nbf", "exp"}); err != nil {
				warnf(env, "sign: %v", err)
				return ExitParse
			}
		} else if compact {
			v := jsontext.Value(payload).Clone()
			if err := v.Compact(); err != nil {
				warnf(env, "sign: %v", err)
				return ExitParse
			}
			payload = v
		}
	}

	// Key.
	keys, notes, err := ko.loadPrivate(env)
	for _, n := range notes {
		warnf(env, "%s", n)
	}
	if err != nil {
		warnf(env, "sign: %v", err)
		return ExitKey
	}
	if len(keys) != 1 {
		warnf(env, "sign: need exactly one signing key, found %d", len(keys))
		return ExitKey
	}
	key := keys[0]
	if !alg.IsPrivate(key.Key) {
		warnf(env, "sign: %s is not a private key", key.Describe())
		return ExitKey
	}

	// Algorithm.
	var a *alg.Algorithm
	switch {
	case algName != "":
		var ok bool
		if a, ok = alg.Lookup(algName); !ok {
			return usage("unknown algorithm %q (known: %s)", algName, strings.Join(alg.Names(), " "))
		}
	case key.Alg != "":
		var ok bool
		if a, ok = alg.Lookup(key.Alg); !ok {
			warnf(env, "sign: the key's JWK alg %q is not supported", key.Alg)
			return ExitUnsupported
		}
	default:
		if a, err = alg.Default(key.Key); err != nil {
			warnf(env, "sign: %v", err)
			return ExitUnsupported
		}
	}
	if a.Family == alg.FamNone || a.NoSign {
		warnf(env, "sign: %s cannot be used to sign", a.Name)
		return ExitPolicy
	}
	if key.Alg != "" && key.Alg != a.Name {
		warnf(env, "sign: the key is restricted to alg %q", key.Alg)
		return ExitKey
	}
	if err := a.KeyCompatible(key.Key); err != nil {
		warnf(env, "sign: %v", err)
		return ExitKey
	}
	if as := alg.Assess(a, key.Key); as.Weak {
		if !allowWeak {
			warnf(env, "sign: WEAK: %s (use --allow-weak-crypto to override)", as.Reason)
			return ExitPolicy
		}
		warnf(env, "sign: WEAK: %s (accepted: --allow-weak-crypto)", as.Reason)
	}
	switch a.Status {
	case alg.Deprecated:
		warnf(env, "sign: DEPRECATED: %s", a.Note)
	case alg.Draft:
		warnf(env, "sign: %s", a.Note)
	}

	// Header.
	if noKid {
		kid = ""
	} else if kid == "" {
		kid = key.KID
		if kid == "" {
			kid, _ = jwk.ThumbprintOf(key.Key) // none for HMAC keys
		}
	}
	if noTyp {
		typ = ""
	}
	var extra []byte
	if headerFile != "" {
		if extra, err = readNamed(env, headerFile); err != nil {
			warnf(env, "sign: --header-file %v", err)
			return ExitParse
		}
	}
	header, err := buildHeader(a.Name, kid, typ, extra)
	if err != nil {
		warnf(env, "sign: %v", err)
		return ExitParse
	}

	input := b64.EncodeURL(header) + "." + b64.EncodeURL(payload)
	opts := &alg.Options{MLDSAContext: mldsaCtx, Deterministic: deterministic}
	sig, err := a.Sign(rand.Reader, key.Key, []byte(input), opts)
	if err != nil {
		warnf(env, "sign: %v", err)
		return ExitKey
	}
	token := input + "." + b64.EncodeURL(sig)

	// Self-check: parse and verify what we are about to print.
	t, err := jws.Parse(token)
	if err == nil {
		pub := key.Public()
		// The header's kid may come from --kid or --header-file, not the key.
		pub.Alg, pub.KID = a.Name, t.Header.KID
		_, err = jws.Verify(t, []*jwk.Key{pub}, jws.Policy{
			AllowWeak: true, IgnoreUnknownCrit: true, Options: alg.Options{MLDSAContext: mldsaCtx},
		})
	}
	if err != nil {
		warnf(env, "sign: internal error: the new token does not verify: %v", err)
		return ExitSignature
	}
	fmt.Fprintln(env.Stdout, token)
	return ExitOK
}
