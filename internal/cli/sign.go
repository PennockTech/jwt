package cli

import (
	"bytes"
	"crypto/rand"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"go.pennock.tech/jwt/internal/b64"
	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/jose/jwk"
	"go.pennock.tech/jwt/jose/jws"
	"go.pennock.tech/jwt/nats"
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

// member is one member of a JSON object, its value kept verbatim.
type member struct {
	name string
	val  jsontext.Value
}

// readObject reads the members of a JSON object, in order.
func readObject(b []byte) ([]member, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(b))
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
		return nil, errors.New("not a JSON object")
	}
	var out []member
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
		out = append(out, member{name, val.Clone()})
	}
	return out, nil
}

// writeObject writes members as a compact JSON object.
func writeObject(members []member) ([]byte, error) {
	var out bytes.Buffer
	enc := jsontext.NewEncoder(&out)
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		return nil, err
	}
	for _, m := range members {
		if err := enc.WriteToken(jsontext.String(m.name)); err != nil {
			return nil, err
		}
		if err := enc.WriteValue(m.val); err != nil {
			return nil, err
		}
	}
	if err := enc.WriteToken(jsontext.EndObject); err != nil {
		return nil, err
	}
	return bytes.TrimSpace(out.Bytes()), nil
}

// setTimes rewrites the named top-level members of a JSON object, replacing
// them in place or appending them in the given order, and returns the
// object compacted.  Other members' values are kept verbatim (numbers keep
// their exact text).
func setTimes(obj []byte, set map[string]int64, order []string) ([]byte, error) {
	members, err := readObject(obj)
	if err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	num := func(n int64) jsontext.Value { return jsontext.Value(strconv.FormatInt(n, 10)) }
	done := map[string]bool{}
	for i, m := range members {
		if v, ok := set[m.name]; ok {
			members[i].val = num(v)
			done[m.name] = true
		}
	}
	for _, n := range order {
		if v, ok := set[n]; ok && !done[n] {
			members = append(members, member{n, num(v)})
		}
	}
	return writeObject(members)
}

// buildHeader builds the protected header: alg, kid, typ, then any extra
// members from --header-file in their order.  A kid or typ there wins.
func buildHeader(algName, kid, typ string, extra []byte) ([]byte, error) {
	var extras []member
	if len(extra) > 0 {
		var err error
		if extras, err = readObject(extra); err != nil {
			return nil, fmt.Errorf("--header-file: %w", err)
		}
	}
	str := func(s string) jsontext.Value { v, _ := jsontext.AppendQuote(nil, s); return v }
	out := []member{{"alg", str(algName)}}
	have := map[string]bool{}
	for _, m := range extras {
		have[m.name] = true
		switch m.name {
		case "alg":
			var a string
			if json.Unmarshal(m.val, &a) != nil || a != algName {
				return nil, fmt.Errorf("--header-file: alg %s conflicts with the signing alg %q (use --alg)", m.val, algName)
			}
		case "b64":
			if string(m.val) == "false" {
				return nil, errors.New(`--header-file: "b64": false (RFC 7797) is not supported`)
			}
		}
	}
	if kid != "" && !have["kid"] {
		out = append(out, member{"kid", str(kid)})
	}
	if typ != "" && !have["typ"] {
		out = append(out, member{"typ", str(typ)})
	}
	for _, m := range extras {
		if m.name != "alg" {
			out = append(out, m)
		}
	}
	return writeObject(out)
}

// mldsaOpts are the ML-DSA context options of sign and verify.
type mldsaOpts struct {
	ctx  string
	nats bool
}

func (m *mldsaOpts) register(fs *optSet) {
	fs.StringVar(&m.ctx, "mldsa-context", "", "ML-DSA context `STRING` (RFC 9964 requires empty, the default)")
	fs.BoolVar(&m.nats, "nats-mldsa-context", false, fmt.Sprintf("use the ML-DSA context %q that nats-io/jwt uses (not RFC 9964)", nats.MLDSAContext))
}

// context is the ML-DSA context to use.  The NATS context is used only
// when asked for: RFC 9964 requires the empty one.
func (m *mldsaOpts) context() (string, error) {
	if !m.nats {
		return m.ctx, nil
	}
	if m.ctx != "" && m.ctx != nats.MLDSAContext {
		return "", usageError{errors.New("--mldsa-context and --nats-mldsa-context conflict")}
	}
	return nats.MLDSAContext, nil
}

// refuseEmbedded refuses to sign data (a payload or header) that holds
// private key material, unless allowed: the token would publish the key.
func refuseEmbedded(fs *optSet, what string, data []byte, allowed bool) int {
	if !keyLike(string(data)) {
		return ExitOK
	}
	if !allowed {
		return fs.failf(ExitPolicy, "%s: it looks like it holds private key material, which the token would publish (use --dangerous-embed-private if that is what you want)", what)
	}
	fs.warnf("WARNING: %s: the token holds private key material (--dangerous-embed-private)", what)
	return ExitOK
}

func runSign(env *Env, args []string) int {
	fs := newFlags(env, "sign", "--key FILE|--secret-file FILE|--secret-env VAR [options] [PAYLOAD-FILE|-]\n\n"+
		"Signs the payload (a JSON object; default stdin) and prints the compact token.")
	var (
		ko                    keyOpts
		mo                    mldsaOpts
		algName, kid, typ     string
		noKid, noTyp          bool
		headerFile            string
		iat                   bool
		exp, nbf              whenFlag
		deterministic         bool
		allowWeak, anyPayload bool
		compact, embedPrivate bool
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
	mo.register(fs)
	fs.BoolVar(&allowWeak, "allow-weak-crypto", false, "sign with a key below the minimum strength")
	fs.BoolVar(&anyPayload, "any-payload", false, "sign the input bytes exactly, even if not a JSON object")
	fs.BoolVar(&compact, "compact", false, "minify the JSON payload before signing")
	fs.BoolVar(&embedPrivate, "dangerous-embed-private", false, "sign a payload or header that holds private key material (refused by default: tokens get passed around)")
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	name, err := oneOperand(pos, "payload file")
	if err != nil {
		return fs.failf(ExitUsage, "%v", err)
	}
	if !ko.any() {
		return fs.failf(ExitUsage, "no key: give --key, --secret-file or --secret-env")
	}
	mldsaCtx, err := mo.context()
	if err != nil {
		return fs.failf(ExitUsage, "%v", err)
	}
	if anyPayload && (iat || exp.set || nbf.set || compact) {
		return fs.failf(ExitUsage, "--any-payload cannot be combined with --iat, --exp, --nbf or --compact")
	}

	// Payload.
	if len(pos) == 0 && env.StdinIsTTY {
		return fs.failf(ExitUsage, "no payload: give a file, or pipe the JSON on stdin")
	}
	payload, _, err := readInput(env, name)
	if err != nil {
		return fs.failf(exitCode(err, ExitParse), "payload: %v", err)
	}
	if rc := refuseEmbedded(fs, "payload", payload, embedPrivate); rc != ExitOK {
		return rc
	}
	if !anyPayload {
		payload = bytes.TrimSpace(payload)
		v := jsontext.Value(payload)
		if !v.IsValid() || v.Kind() != '{' {
			return fs.failf(ExitParse, "payload must be one JSON object (no duplicate names, valid UTF-8); use --any-payload to sign arbitrary bytes")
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
					return fs.failf(ExitUsage, "--%s: %v", f.name, err)
				}
				set[f.name] = n
			}
		}
		switch {
		case len(set) > 0:
			payload, err = setTimes(payload, set, []string{"iat", "nbf", "exp"})
		case compact:
			v := v.Clone()
			err = v.Compact()
			payload = v
		}
		if err != nil {
			return fs.failf(ExitParse, "%v", err)
		}
	}

	// Key.
	keys, notes, err := ko.load(env, false)
	for _, n := range notes {
		fs.warnf("%s", n)
	}
	if err != nil {
		return fs.failf(exitCode(err, ExitKey), "%v", err)
	}
	if len(keys) != 1 {
		return fs.failf(ExitKey, "need exactly one signing key, found %d", len(keys))
	}
	key := keys[0]
	if !alg.IsPrivate(key.Key) {
		return fs.failf(ExitKey, "%s is not a private key", key.Describe())
	}

	// Algorithm.
	var a *alg.Algorithm
	switch {
	case algName != "":
		var ok bool
		if a, ok = alg.Lookup(algName); !ok {
			return fs.failf(ExitUsage, "unknown algorithm %s (known: %s)", shown(algName), strings.Join(alg.Names(), " "))
		}
	case key.Alg != "":
		var ok bool
		if a, ok = alg.Lookup(key.Alg); !ok {
			return fs.failf(ExitUnsupported, "the key's JWK alg %q is not supported", key.Alg)
		}
	default:
		if a, err = alg.Default(key.Key); err != nil {
			return fs.failf(ExitUnsupported, "%v", err)
		}
	}
	if !a.CanSign() {
		return fs.failf(ExitPolicy, "%s cannot be used to sign", a.Name)
	}
	if key.Alg != "" && key.Alg != a.Name {
		return fs.failf(ExitKey, "the key is restricted to alg %q", key.Alg)
	}
	if err := a.KeyCompatible(key.Key); err != nil {
		return fs.failf(ExitKey, "%v", err)
	}
	if as := alg.Assess(a, key.Key); as.Weak {
		if !allowWeak {
			return fs.failf(ExitPolicy, "WEAK: %s (use --allow-weak-crypto to override)", as.Reason)
		}
		fs.warnf("WEAK: %s (accepted: --allow-weak-crypto)", as.Reason)
	}
	if n := a.StatusNote(); n != "" {
		fs.warnf("%s", n)
	}

	// Header.
	switch {
	case noKid:
		kid = ""
	case kid == "":
		kid = key.KID
		if kid == "" {
			kid = key.Thumbprint // none for HMAC keys
		}
	}
	if noTyp {
		typ = ""
	}
	var extra []byte
	if headerFile != "" {
		if extra, err = readNamed(env, headerFile); err != nil {
			return fs.failf(exitCode(err, ExitParse), "--header-file %v", err)
		}
		if rc := refuseEmbedded(fs, "--header-file", extra, embedPrivate); rc != ExitOK {
			return rc
		}
	}
	header, err := buildHeader(a.Name, kid, typ, extra)
	if err != nil {
		return fs.failf(ExitParse, "%v", err)
	}

	input := b64.EncodeURL(header) + "." + b64.EncodeURL(payload)
	opts := &alg.Options{MLDSAContext: mldsaCtx, Deterministic: deterministic}
	sig, err := a.Sign(rand.Reader, key.Key, []byte(input), opts)
	if err != nil {
		return fs.failf(ExitKey, "%v", err)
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
		return fs.failf(ExitSignature, "internal error: the new token does not verify: %v", err)
	}
	fmt.Fprintln(env.Stdout, token)
	return ExitOK
}
