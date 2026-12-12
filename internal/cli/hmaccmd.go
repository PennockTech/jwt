package cli

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // offered for legacy webhooks, with a WEAK note
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"fmt"
	"hash"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.pennock.tech/jwt/internal/describe"
	"go.pennock.tech/jwt/jose/alg"
)

// hmacFormats are the --format values jwt hmac writes.
var hmacFormats = []string{"hex", "base64", "base64url"}

// hmacHashes are the hashes jwt hmac offers.
var hmacHashes = map[string]func() hash.Hash{
	"sha1":   sha1.New,
	"sha256": sha256.New,
	"sha384": sha512.New384,
	"sha512": sha512.New,
}

// webhook describes how a service signs a webhook body.
type webhook struct {
	name      string
	hash      string
	timestamp bool // the signed input includes a timestamp
	// input builds the signed bytes from the timestamp and body.
	input func(ts string, body []byte) []byte
	// header renders the signature as the service sends it.
	header func(ts, hexMAC string) string
	// parse reads the service's header: the timestamp, if it carries one,
	// and the candidate signatures (hex).
	parse func(h string) (ts string, sigs []string, err error)
}

var webhooks = map[string]webhook{
	// GitHub: X-Hub-Signature-256: sha256=HEX over the body.
	"github": {
		name: "GitHub (X-Hub-Signature-256)", hash: "sha256",
		input:  func(_ string, body []byte) []byte { return body },
		header: func(_, mac string) string { return "sha256=" + mac },
		parse: func(h string) (string, []string, error) {
			v, ok := strings.CutPrefix(h, "sha256=")
			if !ok {
				if strings.HasPrefix(h, "sha1=") {
					return "", nil, fmt.Errorf("a sha1= signature is the legacy X-Hub-Signature header: use --hash sha1 without --github")
				}
				return "", nil, fmt.Errorf(`want "sha256=HEX", the X-Hub-Signature-256 header`)
			}
			return "", []string{v}, nil
		},
	},
	// Stripe: Stripe-Signature: t=TS,v1=HEX[,v1=HEX...] over "TS.body".
	"stripe": {
		name: "Stripe (Stripe-Signature)", hash: "sha256", timestamp: true,
		input:  func(ts string, body []byte) []byte { return append([]byte(ts+"."), body...) },
		header: func(ts, mac string) string { return "t=" + ts + ",v1=" + mac },
		parse: func(h string) (string, []string, error) {
			var ts string
			var sigs []string
			for _, part := range strings.Split(h, ",") {
				k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
				switch k {
				case "t":
					ts = v
				case "v1":
					sigs = append(sigs, v)
				}
			}
			if ts == "" || len(sigs) == 0 {
				return "", nil, fmt.Errorf(`want "t=TIMESTAMP,v1=HEX", the Stripe-Signature header`)
			}
			return ts, sigs, nil
		},
	},
	// Slack: X-Slack-Signature: v0=HEX over "v0:TS:body", with TS from
	// X-Slack-Request-Timestamp.
	"slack": {
		name: "Slack (X-Slack-Signature)", hash: "sha256", timestamp: true,
		input:  func(ts string, body []byte) []byte { return append([]byte("v0:"+ts+":"), body...) },
		header: func(_, mac string) string { return "v0=" + mac },
		parse: func(h string) (string, []string, error) {
			v, ok := strings.CutPrefix(h, "v0=")
			if !ok {
				return "", nil, fmt.Errorf(`want "v0=HEX", the X-Slack-Signature header`)
			}
			return "", []string{v}, nil
		},
	},
}

func runHMAC(env *Env, args []string) int {
	fs := newFlags(env, "hmac", "--secret-file FILE|--secret-env VAR [options] [FILE|-]\n\n"+
		"Computes an HMAC over a message (default stdin), as webhooks and some\n"+
		"API signatures use, or with --expect checks one in constant time: exit\n"+
		"0 if it matches, 3 if not.  The secret is never taken from the command\n"+
		"line, and never shown.\n\n"+
		"--github, --stripe and --slack build and read those services' webhook\n"+
		"signature headers; Stripe and Slack sign a timestamp too, which comes\n"+
		"from the header given to --expect (Stripe) or --timestamp (Slack, from\n"+
		"X-Slack-Request-Timestamp).  A matching signature whose timestamp is\n"+
		"outside --tolerance exits 4, as an expired token does.\n\n"+
		"--diagnose, when the signature does not match, tries the usual mistakes\n"+
		"(a newline in the secret or the body, CRLF, a re-serialized JSON body, a\n"+
		"secret that should be decoded, another hash) and reports what would\n"+
		"have matched.")
	var (
		ko                    keyOpts
		hashName, format      string
		expect, timestamp     string
		github, stripe, slack bool
		diagnose, quiet       bool
		tolerance             time.Duration
	)
	fs.StringVar(&ko.secretFile, "secret-file", "", "the secret, from `FILE` (exact bytes; see --secret-encoding)")
	fs.StringVar(&ko.secretEnv, "secret-env", "", "the secret, from environment variable `VAR`")
	fs.StringVar(&ko.secretEnc, "secret-encoding", "raw", "how the secret is written (`ENCODING`): raw, base64, base64url or hex")
	fs.BoolVar(&ko.allowEmpty, "allow-empty-secret", false, "allow an empty secret from --secret-file (for test cases: anyone can compute its HMACs)")
	fs.StringVar(&hashName, "hash", "sha256", "the `HASH`: sha256, sha384, sha512, or sha1 (weak; for legacy webhooks)")
	fs.StringVar(&format, "format", "hex", "output `FORMAT`: hex, base64 or base64url; with --expect, also print the HMAC computed, before MATCH or MISMATCH")
	fs.StringVar(&expect, "expect", "", "check against this `SIGNATURE` (hex or base64, or the service's header with --github etc.) rather than print one")
	fs.StringVar(&timestamp, "timestamp", "", "the signed `TIMESTAMP`, epoch seconds or now (--stripe, --slack)")
	fs.DurationVar(&tolerance, "tolerance", 5*time.Minute, "with a timestamp: how far from now it may be, a `DURATION` (0: not checked)")
	fs.BoolVar(&github, "github", false, "GitHub webhooks: X-Hub-Signature-256")
	fs.BoolVar(&stripe, "stripe", false, "Stripe webhooks: Stripe-Signature")
	fs.BoolVar(&slack, "slack", false, "Slack request signing: X-Slack-Signature")
	fs.BoolVar(&diagnose, "diagnose", false, "on a mismatch, try likely mistakes and report what would match")
	fs.BoolVar(&quiet, "quiet", false, "with --expect: print nothing; only the exit status")
	fs.alias('q', "quiet")
	fs.complete("secret-file", "secret-files")
	fs.choices("secret-encoding", "", plainChoices(secretEncodings...))
	fs.choices("hash", "", []choice{{"sha256", "SHA-256"}, {"sha384", "SHA-384"}, {"sha512", "SHA-512"}, {"sha1", "SHA-1: weak, for legacy webhooks"}})
	fs.choices("format", "", plainChoices(hmacFormats...))
	fs.operands(operandSpec{kind: "files", max: 1, stdin: true})
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}

	var wh *webhook
	presets := 0
	for name, on := range map[string]bool{"github": github, "stripe": stripe, "slack": slack} {
		if on {
			w := webhooks[name]
			wh = &w
			presets++
		}
	}
	switch {
	case presets > 1:
		return fs.failf(ExitUsage, "give one of --github, --stripe and --slack")
	case wh != nil && (fs.given("hash") || fs.given("format")):
		return fs.failf(ExitUsage, "--hash and --format are fixed by --%s", strings.Fields(strings.ToLower(wh.name))[0])
	case (ko.secretFile != "") == (ko.secretEnv != ""):
		return fs.failf(ExitUsage, "give one of --secret-file and --secret-env")
	case diagnose && expect == "":
		return fs.failf(ExitUsage, "--diagnose needs --expect")
	case len(pos) > 1:
		return fs.failf(ExitUsage, "one message FILE, or - for stdin")
	}
	if err := firstErr(
		fs.needs("quiet", "without it, the output is the HMAC itself", "expect"),
		fs.noneWith("quiet", "--format prints the HMAC computed", "format"),
		noEffect(fs, "tolerance", wh == nil || !wh.timestamp, "it limits the age of the timestamp that --stripe and --slack sign"),
	); err != nil {
		return fs.failf(ExitUsage, "%v", err)
	}
	if wh != nil {
		hashName = wh.hash
	}
	newHash, ok := hmacHashes[hashName]
	if !ok {
		return fs.failf(ExitUsage, "unknown --hash %q (want sha256, sha384, sha512 or sha1)", hashName)
	}
	if !slices.Contains(hmacFormats, format) {
		return fs.failf(ExitUsage, "unknown --format %q (want hex, base64 or base64url)", format)
	}
	if hashName == "sha1" {
		fs.warnf("WEAK: HMAC-SHA1: kept for legacy webhooks (GitHub's X-Hub-Signature); use sha256 where you can")
	}

	// The expected signature(s), and a timestamp from a header.
	var sigs [][]byte
	if expect != "" {
		var texts []string
		if wh != nil {
			ts, ss, err := wh.parse(strings.TrimSpace(expect))
			if err != nil {
				return fs.failf(ExitUsage, "--expect: %v", err)
			}
			if ts != "" {
				if timestamp != "" && timestamp != ts {
					return fs.failf(ExitUsage, "--timestamp %s differs from the header's t=%s", timestamp, ts)
				}
				timestamp = ts
			}
			texts = ss
		} else {
			texts = []string{expect}
		}
		for _, s := range texts {
			b, err := decodeSignature(s, hashName, newHash().Size())
			if err != nil {
				return fs.failf(ExitUsage, "--expect: %v", err)
			}
			sigs = append(sigs, b)
		}
	}
	if wh != nil && wh.timestamp {
		switch timestamp {
		case "":
			return fs.failf(ExitUsage, "--%s signs a timestamp: give --timestamp (or, for Stripe, the whole header to --expect)", strings.Fields(strings.ToLower(wh.name))[0])
		case "now":
			timestamp = strconv.FormatInt(env.Now().Unix(), 10)
		}
		if _, err := strconv.ParseInt(timestamp, 10, 64); err != nil {
			return fs.failf(ExitUsage, "--timestamp %q: want epoch seconds", timestamp)
		}
	} else if timestamp != "" {
		return fs.failf(ExitUsage, "--timestamp is for --stripe and --slack")
	}

	name, err := oneOperand(pos, "message")
	if err != nil {
		return fs.failf(ExitUsage, "%v", err)
	}
	body, _, err := readInput(env, name)
	if err != nil {
		return fs.failf(exitCode(err, ExitParse), "%v", err)
	}

	keys, _, err := ko.load(env, false)
	if err != nil {
		return fs.failf(exitCode(err, ExitKey), "%v", err)
	}
	secret := []byte(keys[0].Key.(alg.HMACKey))
	defer clear(secret)
	if ko.secretEnc == "raw" && bytes.HasSuffix(secret, []byte("\n")) {
		fs.warnf("the secret ends with a newline, which is part of it here (printf '%%s' writes one without; or --diagnose)")
	}

	input := func(ts string, b []byte) []byte {
		if wh != nil {
			return wh.input(ts, b)
		}
		return b
	}
	mac := hmacOf(newHash, secret, input(timestamp, body))

	// The HMAC computed is the output without --expect, and with it when
	// --format asks to see it too.
	if expect == "" || fs.given("format") {
		var out string
		switch {
		case wh != nil:
			out = wh.header(timestamp, hex.EncodeToString(mac))
		case format == "base64":
			out = base64.StdEncoding.EncodeToString(mac)
		case format == "base64url":
			out = base64.RawURLEncoding.EncodeToString(mac)
		default:
			out = hex.EncodeToString(mac)
		}
		fmt.Fprintln(env.Stdout, out)
		if expect == "" {
			return ExitOK
		}
	}

	if matchAny(mac, sigs) {
		rc := ExitOK
		msg := "MATCH"
		if wh != nil && wh.timestamp && tolerance > 0 {
			ts, _ := strconv.ParseInt(timestamp, 10, 64)
			if d := env.Now().Sub(time.Unix(ts, 0)); d > tolerance || -d > tolerance {
				rc = ExitClaims
				t := time.Unix(ts, 0)
				msg = fmt.Sprintf("MATCH, but the timestamp is %s (%s), beyond --tolerance %s: a replayed request?",
					describe.Relative(t, env.Now()), t.UTC().Format(time.RFC3339), tolerance)
			}
		}
		if !quiet {
			fmt.Fprintln(env.Stdout, msg)
		}
		return rc
	}
	if !quiet {
		fmt.Fprintln(env.Stdout, "MISMATCH")
	}
	if diagnose {
		for _, d := range hmacDiagnose(newHash, hashName, secret, ko.secretEnc, timestamp, body, input, sigs, wh) {
			fs.warnf("DIAGNOSIS: %s", d)
		}
	}
	return ExitSignature
}

func hmacOf(h func() hash.Hash, key, msg []byte) []byte {
	m := hmac.New(h, key)
	m.Write(msg)
	return m.Sum(nil)
}

// matchAny compares mac with each candidate in constant time.
func matchAny(mac []byte, sigs [][]byte) bool {
	ok := false
	for _, s := range sigs {
		if hmac.Equal(mac, s) {
			ok = true
		}
	}
	return ok
}

// decodeSignature reads a signature written as hex or base64 (either
// alphabet, padded or not), after an optional "HASH=" prefix.
func decodeSignature(s, hashName string, size int) ([]byte, error) {
	s = strings.TrimSpace(s)
	if p, rest, ok := strings.Cut(s, "="); ok && hmacHashes[strings.ToLower(p)] != nil {
		if strings.ToLower(p) != hashName {
			return nil, fmt.Errorf("the signature says %s, but --hash is %s", p, hashName)
		}
		s = rest
	}
	// Hex first: webhooks send hex, and a base64 HMAC is all hex digits
	// only by a rare chance.
	b, err := hex.DecodeString(s)
	if err != nil {
		for _, e := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
			if b, err = e.DecodeString(s); err == nil {
				break
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("the signature is neither hex nor base64")
	}
	if len(b) != size {
		return nil, fmt.Errorf("the signature is %d bytes; HMAC-%s gives %d", len(b), strings.ToUpper(hashName), size)
	}
	return b, nil
}

// hmacDiagnose tries the usual mistakes, alone and together, and says
// which would match.
func hmacDiagnose(newHash func() hash.Hash, hashName string, secret []byte, enc, ts string, body []byte,
	input func(string, []byte) []byte, sigs [][]byte, wh *webhook) []string {
	type variant[T any] struct {
		what string
		v    T
	}
	secrets := []variant[[]byte]{{"", secret}}
	bodies := []variant[[]byte]{{"", body}}
	hashes := []variant[string]{{"", hashName}}
	defer func() {
		for _, s := range secrets[1:] {
			clear(s.v)
		}
	}()

	if t, ok := trimNewline(secret); ok && enc == "raw" {
		secrets = append(secrets, variant[[]byte]{"the trailing newline were removed from the secret", bytes.Clone(t)})
	}
	if enc == "raw" {
		trimmed := bytes.TrimSpace(secret)
		if b, err := hex.DecodeString(string(trimmed)); err == nil && len(b) > 0 {
			secrets = append(secrets, variant[[]byte]{"the secret were decoded from hex (--secret-encoding hex)", b})
		}
		for _, e := range []struct {
			name string
			enc  *base64.Encoding
		}{{"base64", base64.StdEncoding}, {"base64url", base64.RawURLEncoding}} {
			if b, err := e.enc.DecodeString(string(trimmed)); err == nil && len(b) > 0 {
				secrets = append(secrets, variant[[]byte]{"the secret were decoded from " + e.name + " (--secret-encoding " + e.name + ")", b})
			}
		}
		if rest, ok := bytes.CutPrefix(trimmed, []byte("whsec_")); ok {
			secrets = append(secrets, variant[[]byte]{"the whsec_ prefix were removed from the secret", bytes.Clone(rest)})
			if b, err := base64.StdEncoding.DecodeString(string(rest)); err == nil {
				secrets = append(secrets, variant[[]byte]{"the secret were the base64 after whsec_ (the Standard Webhooks form, not Stripe's)", b})
			}
		}
	}

	if t, ok := trimNewline(body); ok {
		bodies = append(bodies, variant[[]byte]{"the message had no trailing newline", t})
	} else {
		bodies = append(bodies, variant[[]byte]{"the message ended with a newline", append(bytes.Clone(body), '\n')})
	}
	if bytes.Contains(body, []byte("\r\n")) {
		bodies = append(bodies, variant[[]byte]{"the message's CRLF line endings were LF", bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n"))})
	} else if bytes.Contains(body, []byte("\n")) {
		bodies = append(bodies, variant[[]byte]{"the message's LF line endings were CRLF", bytes.ReplaceAll(body, []byte("\n"), []byte("\r\n"))})
	}
	if v := jsontext.Value(bytes.TrimSpace(body)); v.IsValid() {
		const why = ": signatures are over the exact bytes received, not re-serialized JSON"
		compact := v.Clone()
		if compact.Compact() == nil && !bytes.Equal(compact, body) {
			bodies = append(bodies, variant[[]byte]{"the JSON body were compacted" + why, compact})
		}
		indented := v.Clone()
		if indented.Indent() == nil && !bytes.Equal(indented, body) {
			bodies = append(bodies, variant[[]byte]{"the JSON body were indented" + why, indented})
		}
	}

	if wh == nil && len(sigs) > 0 {
		for _, name := range []string{"sha1", "sha256", "sha384", "sha512"} {
			if name != hashName && hmacHashes[name]().Size() == len(sigs[0]) {
				hashes = append(hashes, variant[string]{"the hash were " + name + " (--hash " + name + ")", name})
			}
		}
	}

	var out []string
	for _, sv := range secrets {
		for _, bv := range bodies {
			for _, hv := range hashes {
				if sv.what == "" && bv.what == "" && hv.what == "" {
					continue
				}
				if matchAny(hmacOf(hmacHashes[hv.v], sv.v, input(ts, bv.v)), sigs) {
					var whats []string
					for _, w := range []string{sv.what, bv.what, hv.what} {
						if w != "" {
							whats = append(whats, w)
						}
					}
					out = append(out, "would match if "+strings.Join(whats, ", and "))
				}
			}
		}
	}
	if wh != nil && wh.timestamp && matchAny(hmacOf(newHash, secret, body), sigs) {
		out = append(out, "would match as an HMAC of the body alone: a "+wh.name+" signature covers the timestamp too")
	}
	if len(out) == 0 {
		out = append(out, "no common mistake explains it: the secret or the message is not the one signed")
	}
	return out
}
