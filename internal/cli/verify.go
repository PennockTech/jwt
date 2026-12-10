package cli

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/nats-io/nkeys"

	"go.pennock.tech/jwt/internal/describe"
	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/jose/claims"
	"go.pennock.tech/jwt/jose/jwk"
	"go.pennock.tech/jwt/jose/jws"
	"go.pennock.tech/jwt/nats"
)

// natsMLDSAContext is the FIPS 204 context string that nats-io/jwt v2.9.0
// uses for ML-DSA JWTs.  RFC 9964 requires the empty context, so this is
// only ever used when asked for.
const natsMLDSAContext = nats.MLDSAContext

// policyOpts are the verification policy flags.
type policyOpts struct {
	algs              stringList
	kid               string
	allowNone         bool
	allowWeak         bool
	ignoreUnknownCrit bool
	noDraftAlgs       bool
	mldsaContext      string
	natsContext       bool
	diagnose          bool
}

func (p *policyOpts) register(fs *optSet) {
	fs.Var(&p.algs, "alg", "accept only this `ALG` (repeatable or comma-separated); never widens what the key allows")
	fs.StringVar(&p.kid, "kid", "", "select keys by this `KID` instead of the header's kid")
	fs.BoolVar(&p.allowNone, "allow-none", false, `accept unsigned tokens (alg "none")`)
	fs.BoolVar(&p.allowWeak, "allow-weak-crypto", false, "accept keys below the minimum strength (eg RSA < 2048 bits, short HMAC secrets)")
	fs.BoolVar(&p.ignoreUnknownCrit, "ignore-unknown-crit", false, `accept "crit" header names this tool does not implement`)
	fs.BoolVar(&p.noDraftAlgs, "no-draft-algs", false, "refuse algorithms only defined in Internet-Drafts (SLH-DSA)")
	fs.StringVar(&p.mldsaContext, "mldsa-context", "", "ML-DSA context `STRING` (RFC 9964 requires empty, the default)")
	fs.BoolVar(&p.natsContext, "nats-mldsa-context", false, fmt.Sprintf("use the ML-DSA context %q that nats-io/jwt uses (not RFC 9964)", natsMLDSAContext))
	fs.BoolVar(&p.diagnose, "diagnose", false, "on failure, try likely mistakes (ML-DSA context, newline in secret, kid) and report what would have verified")
}

func (p *policyOpts) policy() (jws.Policy, error) {
	var algs []string
	for _, a := range p.algs {
		for n := range strings.SplitSeq(a, ",") {
			n = strings.TrimSpace(n)
			if n == "" {
				continue
			}
			al, ok := alg.Lookup(n)
			if !ok {
				return jws.Policy{}, fmt.Errorf("--alg: unknown algorithm %q (known: %s)", n, strings.Join(alg.Names(), " "))
			}
			algs = append(algs, al.Name)
		}
	}
	ctx := p.mldsaContext
	if p.natsContext {
		if ctx != "" && ctx != natsMLDSAContext {
			return jws.Policy{}, errors.New("--mldsa-context and --nats-mldsa-context conflict")
		}
		ctx = natsMLDSAContext
	}
	return jws.Policy{
		Algs:              algs,
		KID:               p.kid,
		AllowNone:         p.allowNone,
		AllowWeak:         p.allowWeak,
		IgnoreUnknownCrit: p.ignoreUnknownCrit,
		NoDraftAlgs:       p.noDraftAlgs,
		Options:           alg.Options{MLDSAContext: ctx},
	}, nil
}

// claimOpts are the claim expectation flags.
type claimOpts struct {
	leeway    time.Duration
	ignoreExp bool
	aud       stringList
	iss, sub  string
	typ       string
	require   stringList
}

func (c *claimOpts) register(fs *optSet) {
	fs.DurationVar(&c.leeway, "leeway", 0, "clock skew allowance for exp and nbf, eg 30s")
	fs.BoolVar(&c.ignoreExp, "ignore-exp", false, "do not fail expired tokens (debugging)")
	fs.Var(&c.aud, "aud", "require aud to contain `AUD` (repeatable: any one suffices)")
	fs.StringVar(&c.iss, "iss", "", "require iss to equal `ISS`")
	fs.StringVar(&c.sub, "sub", "", "require sub to equal `SUB`")
	fs.StringVar(&c.typ, "typ", "", `require the header typ, eg "at+jwt" (RFC 9068)`)
	fs.Var(&c.require, "require", "require `CLAIM` to be present (repeatable)")
}

func (c *claimOpts) expect(now time.Time) claims.Expect {
	return claims.Expect{
		Now: now, Leeway: c.leeway, IgnoreExp: c.ignoreExp,
		Audience: c.aud, Issuer: c.iss, Subject: c.sub, Type: c.typ, Require: c.require,
	}
}

func exitFor(k jws.ErrKind) int {
	switch k {
	case jws.KindParse:
		return ExitParse
	case jws.KindSignature:
		return ExitSignature
	case jws.KindKey:
		return ExitKey
	case jws.KindUnsupported:
		return ExitUnsupported
	case jws.KindPolicy:
		return ExitPolicy
	}
	return ExitSignature
}

func runVerify(env *Env, args []string) int {
	fs := newFlags(env, "verify", "KEY-SOURCE [options] [TOKEN|-|@FILE ...]\n\nKey sources: --key, --secret-file, --secret-env, --jwks, --issuer, --issuer-from-token.")
	var (
		in    inputOpts
		d     displayOpts
		ko    keyOpts
		po    policyOpts
		co    claimOpts
		ro    remoteOpts
		quiet bool

		natsIssuerKeys, natsIssuerSeeds stringList
	)
	in.register(fs)
	d.register(fs)
	ko.register(fs)
	po.register(fs)
	co.register(fs)
	ro.register(fs)
	fs.Var(&natsIssuerKeys, "issuer-nkey", "NATS: the issuer's full public `NKEY`, or a file of them (repeatable); must match iss")
	fs.Var(&natsIssuerSeeds, "issuer-nkey-seed", "NATS: derive the issuer's public key from the nkey seed in `FILE` (repeatable); the seed is never shown")
	fs.BoolVar(&quiet, "quiet", false, "no token output; only the exit status and errors on stderr")
	fs.alias('q', "quiet")
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	if err := d.resolve(env); err != nil {
		warnf(env, "%v", err)
		return ExitUsage
	}
	pol, err := po.policy()
	if err != nil {
		warnf(env, "%v", err)
		return ExitUsage
	}
	issuerKeys, err := resolveIssuerKeys(env, natsIssuerKeys, natsIssuerSeeds)
	if err != nil {
		warnf(env, "%v", err)
		return ExitUsage
	}
	// With no key source, only NATS tokens (which carry or name their
	// issuer key) and --allow-none tokens can be verified.
	noSources := !ko.any() && !ro.any()
	if ro.issuer != "" && ro.issuerFromToken {
		warnf(env, "verify: --issuer and --issuer-from-token conflict")
		return ExitUsage
	}
	ring := &keyring{
		f:        newFetcher(env, in.insecureHTTP, in.verbose, ro.noCache),
		byIssuer: map[string][]*remoteSet{},
		verbose:  in.verbose,
		env:      env,
	}
	issuer, setupStatus, err := ring.setup(&ko, &ro)
	reportNotes := func(always bool) {
		for _, n := range ring.notes {
			if always || in.verbose {
				warnf(env, "%s", n)
			}
		}
		ring.notes = nil
	}
	if err != nil {
		reportNotes(true)
		warnf(env, "%v", err)
		return ExitKey
	}
	reportNotes(len(ring.static)+len(ring.remotes) == 0 && !ro.issuerFromToken)
	if issuer != "" && co.iss == "" {
		co.iss = issuer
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
		v := &view{clock: describe.Clock{Now: env.Now(), Loc: d.loc, Leeway: co.leeway}}
		if len(sources) > 1 {
			v.label = src.label
		}
		v.status = append(v.status, setupStatus...)
		var (
			rc      int
			keys    []*jwk.Key
			sets    []*remoteSet
			kstatus []string
			kerr    error
			extra   []claims.Failure
		)
		isNATS := !t.JWE && nats.Detect(t.PayloadBytes)
		// natsPath: the key comes from the NATS issuer rules, not from
		// --key or a key set.  Only then do NATS v1 signing rules apply.
		natsPath := isNATS && (len(issuerKeys) > 0 || noSources)
		if isNATS {
			extra = nats.Check(t)
		}
		if natsPath && nats.V1(t) {
			t.SigningInput = nats.V1SigningInput(t)
			v.status = append(v.status, nats.V1Warning)
			if co.typ != "" {
				extra = append(extra, claims.Failure{Pointer: "/header/typ", Msg: "--typ cannot be checked: a NATS v1 header is not signed"})
			}
		}
		// selfAnchored: the token chose its own verification key.
		selfAnchored := (natsPath && len(issuerKeys) == 0) || ro.issuerFromToken
		switch {
		case natsPath:
			keys, kstatus, kerr = nats.IssuerKeys(t, issuerKeys)
		case noSources && t.Header.Alg != "none":
			kerr = errNoKeys
		default:
			keys, sets, kstatus, kerr = ring.keys(t, ro.issuerFromToken)
		}
		v.status = append(v.status, kstatus...)
		reportNotes(false)
		if kerr != nil {
			v.status = append(v.status, fmt.Sprintf("signature FAILED (key): %v", kerr))
			rc = ExitKey
			if errors.Is(kerr, errNoKeys) {
				rc = ExitUsage
			}
		} else {
			mark := len(v.status)
			rc = verifyOne(t, keys, pol, &po, &co, env.Now(), v, in.verbose, extra)
			if rc == ExitSignature && isNATS && pol.Options.MLDSAContext == "" && strings.HasPrefix(t.Header.Alg, "ML-DSA-") && !po.diagnose {
				v.status = append(v.status, fmt.Sprintf("hint: nats-io/jwt v2.9.0 signs ML-DSA JWTs with context %q, not RFC 9964's empty context; --diagnose checks, --nats-mldsa-context accepts", natsMLDSAContext))
			}
			// Key rotation: an unknown kid with cached keys earns one refetch.
			if rc == ExitKey && t.Header.KID != "" {
				did, rerr := ring.refresh(sets)
				if rerr != nil {
					v.status = append(v.status, fmt.Sprintf("refetch after unknown kid failed: %v", rerr))
				} else if did {
					v.status = v.status[:mark]
					v.status = append(v.status, fmt.Sprintf("kid %q not in cached keys: refetched", t.Header.KID))
					keys, _, _, _ = ring.keys(t, ro.issuerFromToken)
					rc = verifyOne(t, keys, pol, &po, &co, env.Now(), v, in.verbose, extra)
				}
			}
		}
		if rc == ExitOK && selfAnchored && co.iss == "" {
			rc = ExitUntrusted
			v.status = append(v.status, "UNTRUSTED ISSUER: the token named its own verification key, so this shows only that its iss signed it (exit 8); pin the issuer with --iss, or for NATS with --issuer-nkey or --issuer-nkey-seed, for exit 0")
		}
		code = firstFailure(code, rc)
		if quiet {
			if rc != ExitOK {
				lines := slices.Clone(v.status)
				for _, ptr := range slices.Sorted(maps.Keys(v.extra)) {
					for _, c := range v.extra[ptr] {
						lines = append(lines, ptr+": "+c)
					}
				}
				for _, l := range lines {
					if v.label != "" {
						warnf(env, "%s: %s", v.label, l)
					} else {
						warnf(env, "%s", l)
					}
				}
			}
			continue
		}
		if shown > 0 {
			fmt.Fprintln(env.Stdout)
		}
		if v.label != "" {
			v.leading = []string{v.label}
		}
		if err := d.show(env, t, v); err != nil {
			warnf(env, "%s: %v", src.label, err)
			code = firstFailure(code, ExitParse)
			continue
		}
		shown++
	}
	return code
}

// verifyOne verifies t, records the outcome in v, and returns the exit code.
func verifyOne(t *jws.Token, keys []*jwk.Key, pol jws.Policy, po *policyOpts, co *claimOpts, now time.Time, v *view, verbose bool, extra []claims.Failure) int {
	res, err := jws.Verify(t, keys, pol)
	if err != nil {
		kind := jws.KindOf(err)
		lines := strings.Split(err.Error(), "\n")
		v.status = append(v.status, fmt.Sprintf("signature FAILED (%s): %s", kind, lines[0]))
		for _, l := range lines[1:] {
			v.status = append(v.status, "  "+strings.TrimSpace(l))
		}
		if po.diagnose {
			v.status = append(v.status, diagnose(t, keys, pol, kind)...)
		}
		return exitFor(kind)
	}

	what := "alg " + res.Alg.Name
	if res.Key != nil {
		what += " with " + res.Key.Label()
		v.header.MatchedKey = res.Key.Describe()
	}
	v.status = append(v.status, "signature VERIFIED: "+what)
	if res.Strength.Reason != "" || res.Strength.Tier != 0 {
		v.status = append(v.status, "strength: "+res.Strength.Tier.String())
	}
	for _, w := range res.Warnings {
		// The alg member's own comment already carries these.
		if strings.HasPrefix(w, "DEPRECATED: alg ") || w == res.Alg.Note {
			continue
		}
		v.status = append(v.status, w)
	}
	if verbose {
		for _, r := range res.Rejected {
			v.status = append(v.status, "not used: "+r)
		}
	}

	fails := append(claims.Validate(t.Header.Typ, t.PayloadBytes, co.expect(now)), extra...)
	if len(fails) == 0 {
		msg := "claims OK"
		if co.ignoreExp {
			msg += " (exp not checked: --ignore-exp)"
		}
		v.status = append(v.status, msg)
		return ExitOK
	}
	v.status = append(v.status, fmt.Sprintf("claims INVALID: %d problem(s)", len(fails)))
	v.extra = map[string][]string{}
	for _, f := range fails {
		switch f.Pointer {
		case "/payload/exp", "/payload/nbf", "/payload/iat":
			// The time comment on the member already says EXPIRED etc.
			v.status = append(v.status, "INVALID: "+f.String())
		case "/header", "/payload":
			v.status = append(v.status, "INVALID: "+f.String())
		default:
			v.extra[f.Pointer] = append(v.extra[f.Pointer], "INVALID: "+f.Msg)
		}
	}
	return ExitClaims
}

// diagnose retries a failed verification with likely mistakes corrected,
// and says what would have worked.  Nothing here is ever accepted.  The
// retries allow weak keys, and say when that mattered.
func diagnose(t *jws.Token, keys []*jwk.Key, pol jws.Policy, kind jws.ErrKind) []string {
	var out []string
	pol.AllowWeak = true
	try := func(ks []*jwk.Key, p jws.Policy) (*jws.Result, string) {
		r, err := jws.Verify(t, ks, p)
		if err != nil {
			return nil, ""
		}
		if r.Strength.Weak {
			return r, " (and only with --allow-weak-crypto: " + r.Strength.Reason + ")"
		}
		return r, ""
	}
	say := func(format string, args ...any) {
		out = append(out, "DIAGNOSIS: "+fmt.Sprintf(format, args...)+"; NOT accepted")
	}
	a, _ := alg.Lookup(t.Header.Alg)
	if kind == jws.KindPolicy {
		if r, _ := try(keys, pol); r != nil && r.Strength.Weak {
			say("would verify with --allow-weak-crypto using %s", r.Key.Label())
		}
	}
	retry := kind == jws.KindSignature || kind == jws.KindPolicy
	if retry && a != nil && a.Family == alg.FamMLDSA {
		alt := natsMLDSAContext
		if pol.Options.MLDSAContext != "" {
			alt = ""
		}
		p := pol
		p.Options.MLDSAContext = alt
		if r, weak := try(keys, p); r != nil {
			how := fmt.Sprintf("ML-DSA context %q (--nats-mldsa-context, as nats-io/jwt signs; not RFC 9964)", alt)
			if alt == "" {
				how = "the empty ML-DSA context that RFC 9964 requires (omit the context flags)"
			}
			say("would verify with %s using %s%s", how, r.Key.Label(), weak)
		}
	}
	if retry && a != nil && a.Family == alg.FamHMAC {
		for _, k := range keys {
			h, ok := k.Key.(alg.HMACKey)
			if !ok {
				continue
			}
			if trimmed, ok := trimNewline(h); ok {
				c := *k
				c.Key = alg.HMACKey(trimmed)
				if r, weak := try([]*jwk.Key{&c}, pol); r != nil {
					say("would verify if the trailing newline were removed from the secret from %s%s", k.Source, weak)
				}
			}
			for _, enc := range []string{"base64", "base64url", "hex"} {
				dec, err := decodeSecret(h, enc)
				if err != nil || len(dec) == 0 {
					continue
				}
				c := *k
				c.Key = alg.HMACKey(dec)
				if r, weak := try([]*jwk.Key{&c}, pol); r != nil {
					say("would verify with --secret-encoding %s for the secret from %s%s", enc, k.Source, weak)
					break
				}
			}
		}
	}
	if kind == jws.KindKey && t.Header.KID != "" && pol.KID == "" {
		for _, k := range keys {
			if k.KID == t.Header.KID {
				continue
			}
			c := *k
			c.KID = ""
			if r, weak := try([]*jwk.Key{&c}, pol); r != nil {
				say("would verify with %s if the token's kid %q were ignored (--kid %q)%s", k.Label(), t.Header.KID, k.KID, weak)
			}
		}
	}
	if len(out) == 0 {
		out = append(out, "DIAGNOSIS: no alternative tried would have verified")
	}
	return out
}

// resolveIssuerKeys gathers the full public nkeys offered for NATS issuers.
//
// Each --issuer-nkey value is a public nkey, or a file whose
// whitespace-separated words include public nkeys.
//
// Each --issuer-nkey-seed value is a file holding nkey seeds: an nsc .nk
// file, or anything else with seeds among its words.  Only the public keys
// derived from them leave this function; the file contents and key pairs
// are wiped.  A seed given as the value itself is refused unechoed.
func resolveIssuerKeys(env *Env, pubs, seedFiles []string) ([]nats.IssuerKey, error) {
	var out []nats.IssuerKey
	for _, v := range pubs {
		if info, err := nkeys.Inspect(v); err == nil {
			switch info.Kind {
			case nkeys.KindSeed, nkeys.KindPrivate:
				// Never echo private material, even abbreviated.
				return nil, fmt.Errorf("--issuer-nkey: that is a %s (private key material, now visible in your shell history and ps(1)), not a public key; put a seed in a file for --issuer-nkey-seed", info.Kind)
			case nkeys.KindID:
				return nil, fmt.Errorf("--issuer-nkey: %s is a hash ID; the full public key is needed", nats.Abbrev(v))
			}
			k := strings.TrimSpace(v)
			out = append(out, nats.IssuerKey{Key: k, Source: "--issuer-nkey " + nats.Abbrev(k)})
			continue
		}
		data, err := env.ReadFile(v)
		if err != nil {
			return nil, fmt.Errorf("--issuer-nkey %s: not an nkey, and not readable as a file: %w", nats.Abbrev(v), err)
		}
		n, seeds := 0, 0
		for w := range strings.FieldsSeq(string(data)) {
			info, err := nkeys.Inspect(w)
			switch {
			case err != nil:
			case info.Kind == nkeys.KindPublic:
				out = append(out, nats.IssuerKey{Key: w, Source: "--issuer-nkey " + v})
				n++
			case info.Kind == nkeys.KindSeed:
				seeds++
			}
		}
		clear(data)
		switch {
		case n == 0 && seeds > 0:
			return nil, fmt.Errorf("--issuer-nkey %s: no public nkeys in file, only a seed; use --issuer-nkey-seed %s", v, v)
		case n == 0:
			return nil, fmt.Errorf("--issuer-nkey %s: no public nkeys in file", v)
		}
	}
	for _, v := range seedFiles {
		if looksLikeSeed(v) {
			return nil, errors.New("--issuer-nkey-seed takes a FILE; that is private key material, now visible in your shell history and ps(1)")
		}
		data, err := env.ReadFile(v)
		if err != nil {
			return nil, fmt.Errorf("--issuer-nkey-seed: %w", err)
		}
		n := 0
		for _, w := range bytes.Fields(data) {
			kp, err := nkeys.FromSeed(w)
			if err != nil {
				continue
			}
			pub, err := kp.PublicKey()
			kp.Wipe()
			if err != nil {
				clear(data)
				return nil, fmt.Errorf("--issuer-nkey-seed %s: deriving the public key: %w", v, err)
			}
			out = append(out, nats.IssuerKey{Key: pub, Source: "--issuer-nkey-seed " + v})
			n++
		}
		clear(data)
		if n == 0 {
			return nil, fmt.Errorf("--issuer-nkey-seed %s: no nkey seed in file", v)
		}
	}
	return out, nil
}

// looksLikeSeed reports whether s is itself an nkey seed or private key.
func looksLikeSeed(s string) bool {
	info, err := nkeys.Inspect(strings.TrimSpace(s))
	return err == nil && (info.Kind == nkeys.KindSeed || info.Kind == nkeys.KindPrivate)
}
