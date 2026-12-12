package cli

import (
	"bytes"
	"crypto/x509"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"go.pennock.tech/jwt/keysrc"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/nats-io/nkeys"

	"go.pennock.tech/jwt/internal/b64"
	"go.pennock.tech/jwt/internal/describe"
	"go.pennock.tech/jwt/jose/acme"
	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/jose/claims"
	"go.pennock.tech/jwt/jose/jwk"
	"go.pennock.tech/jwt/jose/jws"
	"go.pennock.tech/jwt/jose/x5c"
	"go.pennock.tech/jwt/nats"
)

// policyOpts are the verification policy flags.
type policyOpts struct {
	algs              stringList
	kid               string
	allowNone         bool
	allowWeak         bool
	ignoreUnknownCrit bool
	noDraftAlgs       bool
	diagnose          bool
}

func (p *policyOpts) register(fs *optSet) {
	fs.Var(&p.algs, "alg", "accept only this `ALG` (repeatable or comma-separated); never widens what the key allows; jwt help algorithms lists them")
	fs.choices("alg", ",", algChoices(func(*alg.Algorithm) bool { return true }))
	fs.StringVar(&p.kid, "kid", "", "select keys by this `KID` instead of the header's kid")
	fs.BoolVar(&p.allowNone, "allow-none", false, `accept unsigned tokens (alg "none")`)
	fs.BoolVar(&p.allowWeak, "allow-weak-crypto", false, "accept keys below the minimum strength (eg RSA < 2048 bits, short HMAC secrets)")
	fs.BoolVar(&p.ignoreUnknownCrit, "ignore-unknown-crit", false, `accept "crit" header names this tool does not implement`)
	fs.BoolVar(&p.noDraftAlgs, "no-draft-algs", false, "refuse algorithms only defined in Internet-Drafts (SLH-DSA)")
	fs.BoolVar(&p.diagnose, "diagnose", false, "on failure, try likely mistakes (newline in secret, secret encoding, kid) and report what would have verified")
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
				return jws.Policy{}, fmt.Errorf("--alg: unknown algorithm %s (known: %s)", shown(n), strings.Join(alg.Names(), " "))
			}
			algs = append(algs, al.Name)
		}
	}
	return jws.Policy{
		Algs:              algs,
		KID:               p.kid,
		AllowNone:         p.allowNone,
		AllowWeak:         p.allowWeak,
		IgnoreUnknownCrit: p.ignoreUnknownCrit,
		NoDraftAlgs:       p.noDraftAlgs,
	}, nil
}

// claimOpts are the claim expectation flags.
type claimOpts struct {
	leeway    time.Duration
	ignoreExp bool
	aud       stringList
	iss, sub  string
	jti       string
	typ       string
	require   stringList
}

func (c *claimOpts) register(fs *optSet) {
	fs.DurationVar(&c.leeway, "leeway", 0, "clock skew allowance for exp, nbf and iat, a non-negative `DURATION` such as 30s")
	fs.BoolVar(&c.ignoreExp, "ignore-exp", false, "do not fail expired tokens (debugging)")
	fs.Var(&c.aud, "aud", "require aud to contain `AUD` (repeatable: any one suffices)")
	fs.StringVar(&c.iss, "iss", "", "require iss to equal `ISS`")
	fs.StringVar(&c.sub, "sub", "", "require sub to equal `SUB`")
	fs.StringVar(&c.jti, "jti", "", "require jti to equal `JTI` exactly")
	fs.StringVar(&c.typ, "typ", "", "require the header `TYP`, eg at+jwt (RFC 9068)")
	fs.Var(&c.require, "require", "require `CLAIM` to be present (repeatable)")
}

func (c *claimOpts) expect(now time.Time) claims.Expect {
	return claims.Expect{
		Now: now, Leeway: c.leeway, IgnoreExp: c.ignoreExp,
		Audience: c.aud, Issuer: c.iss, Subject: c.sub, JTI: c.jti, Type: c.typ, Require: c.require,
	}
}

// check refuses option values that would invert a check: a negative
// leeway would make exp, nbf and iat stricter than the clock and pass an
// iat in the future backwards.
func (c *claimOpts) check() error {
	if c.leeway < 0 {
		return errors.New("option --leeway must not be negative")
	}
	return nil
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
	fs := newFlags(env, "verify", "KEY-SOURCE [options] [TOKEN|-|@FILE ...]\n\nKey sources: --key, --secret-file, --secret-env, --jwks, --issuer, --issuer-from-token;\n"+
		"for NATS, --issuer-nkey or --issuer-nkey-seed, or none (the token's iss, exit 8).")
	var (
		in    inputOpts
		d     displayOpts
		ko    keyOpts
		po    policyOpts
		co    claimOpts
		ro    remoteOpts
		quiet bool

		payloadFile string
		payload     []byte
		profileName string
		eabKeyFile  string

		natsIssuerKeys, natsIssuerSeeds stringList
		cas, caNames                    stringList
	)
	in.register(fs)
	d.register(fs)
	ko.register(fs)
	po.register(fs)
	co.register(fs)
	ro.register(fs)
	fs.Var(&natsIssuerKeys, "issuer-nkey", "NATS: the issuer's full public `NKEY`, or a file of them (repeatable); must match iss")
	fs.Var(&natsIssuerSeeds, "issuer-nkey-seed", "NATS: derive the issuer's public key from the nkey seed in `FILE` (repeatable); the seed is never shown")
	fs.Var(&cas, "ca", "trust anchors: PEM certificates in `FILE` (repeatable); the token's x5c chain must lead to one, and its leaf certificate's key verifies")
	fs.Var(&caNames, "ca-name", "with --ca: the leaf certificate must be for `NAME`, a DNS name, IP address, URI (such as a SPIFFE ID) or email address (repeatable: any one)")
	fs.StringVar(&payloadFile, "payload", "", "the detached payload (RFC 7515 Appendix F), exact bytes from `FILE`, for tokens whose payload segment is empty")
	fs.complete("payload", "files")
	fs.StringVar(&profileName, "profile", "", "apply the rules of `PROFILE`: acme (RFC 8555 requests: flattened JSON, protected header only, nonce, url, jwk or kid, no MAC; nested EAB and key-change JWSs)")
	fs.choices("profile", "", []choice{{"acme", "RFC 8555 ACME requests"}})
	fs.StringVar(&eabKeyFile, "eab-key", "", "with --profile=acme: the external account binding MAC key in `FILE`, a JWK (oct) or base64url as a CA gives it")
	fs.complete("eab-key", "secret-files")
	fs.BoolVar(&quiet, "quiet", false, "no token output; only the exit status and errors on stderr")
	fs.alias('q', "quiet")
	fs.complete("issuer-nkey-seed", "secret-files")
	fs.complete("ca", "ca-files")
	fs.operands(operandSpec{kind: "tokens", max: -1, stdin: true})
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	remote := ro.issuer != "" || ro.issuerFromToken || slices.ContainsFunc(ro.jwks, isURL)
	err = firstErr(
		co.check(),
		checkProfile(profileName),
		fs.needs("eab-key", "it verifies an ACME external account binding", "profile"),
		in.check(fs, true, remote),
		d.check(fs, true, quiet),
		ko.check(fs),
		noEffect(fs, "allow-private-hosts", !ro.issuerFromToken || co.iss != "", "it is for hosts chosen by --issuer-from-token, unpinned by --iss"),
		noEffect(fs, "no-cache", !remote, "only key sets fetched by --jwks URL, --issuer or --issuer-from-token are cached"),
		d.resolve(env),
	)
	if err != nil {
		return fs.failf(ExitUsage, "%v", err)
	}
	if ro.issuer != "" && ro.issuerFromToken {
		return fs.failf(ExitUsage, "--issuer and --issuer-from-token conflict")
	}
	if len(caNames) > 0 && len(cas) == 0 {
		return fs.failf(ExitUsage, "--ca-name needs --ca")
	}
	vr := &verifier{
		env:       env,
		now:       func() time.Time { return d.now(env) },
		co:        &co,
		diagnose:  po.diagnose,
		verbose:   in.verbose,
		fromToken: ro.issuerFromToken,
		// With no key source, only NATS tokens (which carry or name their
		// issuer key) and --allow-none tokens can be verified.
		noSources: !ko.any() && !ro.any() && len(cas) == 0,
		caNames:   caNames,
		ring: &keyring{
			f:        newFetcher(env, in.insecureHTTP, in.verbose, ro.noCache),
			byIssuer: map[string][]*remoteSet{},
			env:      env,
		},
	}
	if ro.issuerFromToken && !ro.allowPrivate {
		tf := *vr.ring.f
		tf.AddrFilter = keysrc.PublicAddr
		vr.ring.tf = &tf
	}
	if vr.pol, err = po.policy(); err != nil {
		return fs.failf(ExitUsage, "%v", err)
	}
	vr.pol.AllowEmptySecret = ko.allowEmpty
	if len(cas) > 0 {
		vr.roots = x509.NewCertPool()
		for _, f := range cas {
			data, err := readNamed(env, f)
			if err != nil {
				return fs.failf(exitCode(err, ExitKey), "--ca %v", err)
			}
			if _, err := x5c.LoadRoots(vr.roots, data, f); err != nil {
				return fs.failf(ExitKey, "--ca %v", err)
			}
		}
	}
	if vr.issuerKeys, err = resolveIssuerKeys(env, natsIssuerKeys, natsIssuerSeeds); err != nil {
		return fs.failf(exitCode(err, ExitKey), "%v", err)
	}
	issuer, setupStatus, err := vr.ring.setup(&ko, &ro)
	if err != nil {
		vr.reportNotes(true)
		return fs.failf(exitCode(err, ExitKey), "%v", err)
	}
	vr.reportNotes(len(vr.ring.static)+len(vr.ring.remotes) == 0 && !ro.issuerFromToken)
	if issuer != "" && co.iss == "" {
		co.iss = issuer
	}

	vr.acme = profileName == "acme"
	if eabKeyFile != "" {
		if vr.eabKeys, err = loadEABKey(env, eabKeyFile, ko.allowEmpty); err != nil {
			return fs.failf(exitCode(err, ExitKey), "--eab-key %v", err)
		}
	}
	if payloadFile != "" {
		if payload, err = readNamed(env, payloadFile); err != nil {
			return fs.failf(ExitUsage, "--payload %v", err)
		}
	}

	return eachToken(fs, env, &in, pos, func(t *jws.Token, label string, notes []string, sep bool) (int, bool) {
		if payloadFile != "" {
			if err := t.WithPayload(payload); err != nil {
				if label != "" {
					err = fmt.Errorf("%s: %w", label, err)
				}
				fs.warnf("%v (--payload)", err)
				return ExitUsage, false
			}
		}
		v := &view{label: label, clock: describe.Clock{Now: d.now(env), Loc: d.loc, Leeway: co.leeway}}
		v.header.Verifying, v.header.IgnoreUnknownCrit = true, po.ignoreUnknownCrit
		v.status = append(v.status, setupStatus...)
		v.status = append(v.status, d.atNote()...)
		v.status = append(v.status, notes...)
		rc := vr.check(t, v)
		if quiet {
			if rc != ExitOK {
				lines := slices.Clone(v.status)
				for _, ptr := range slices.Sorted(maps.Keys(v.extra)) {
					for _, c := range v.extra[ptr] {
						lines = append(lines, ptr+": "+c)
					}
				}
				v.warn(env, lines)
			}
			return rc, false
		}
		if label != "" {
			v.leading = []string{label}
		}
		return d.showOne(env, t, v, sep, rc)
	})
}

// verifier verifies tokens for one verify command.
type verifier struct {
	env        *Env
	now        func() time.Time // token time: --at, or now
	ring       *keyring
	pol        jws.Policy
	co         *claimOpts
	issuerKeys []nats.IssuerKey
	diagnose   bool
	verbose    bool
	fromToken  bool           // --issuer-from-token
	noSources  bool           // no --key, --secret-*, --jwks, --issuer or --ca
	roots      *x509.CertPool // --ca
	caNames    []string       // --ca-name
	unshown    []string       // key notes not yet shown (no --verbose)
	acme       bool           // --profile=acme
	eabKeys    []*jwk.Key     // --eab-key
}

// profiles are the --profile values.
var profiles = []string{"acme"}

func checkProfile(name string) error {
	if name != "" && !slices.Contains(profiles, name) {
		return fmt.Errorf("--profile: unknown profile %s (known: %s)", shown(name), strings.Join(profiles, " "))
	}
	return nil
}

// loadEABKey reads an ACME external account binding MAC key: a JWK or
// JWK Set, or the base64url string that CAs hand out.
func loadEABKey(env *Env, path string, allowEmpty bool) ([]*jwk.Key, error) {
	raw, err := readNamed(env, path)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	var keys []*jwk.Key
	if t := bytes.TrimSpace(raw); len(t) > 0 && t[0] == '{' {
		if keys, _, err = jwk.ParseKeyData(raw, path); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	} else {
		s, err := decodeSecret(raw, "base64url")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		keys = []*jwk.Key{{Key: alg.HMACKey(s), KTY: "oct", Source: path}}
	}
	for _, k := range keys {
		hk, ok := k.Key.(alg.HMACKey)
		if !ok {
			return nil, fmt.Errorf("%s: %s is not a MAC key", path, k.Label())
		}
		if len(hk) == 0 && !allowEmpty {
			return nil, fmt.Errorf("%s: the MAC key is empty (a failed lookup?); use --allow-empty-secret to test with it", path)
		}
	}
	return keys, nil
}

// reportNotes writes the key ring's notes to stderr: always, or only with
// --verbose.
//
// Notes not shown are kept, to explain a later failure to find a key.
func (vr *verifier) reportNotes(always bool) {
	if always || vr.verbose {
		for _, n := range vr.ring.notes {
			warnf(vr.env, "%s", n)
		}
	} else {
		vr.unshown = append(vr.unshown, vr.ring.notes...)
	}
	vr.ring.notes = nil
}

// check verifies t: it chooses the keys, verifies the signature and the
// claims, records the outcome in v and returns the exit code.
func (vr *verifier) check(t *jws.Token, v *view) int {
	var (
		rc      int
		keys    []*jwk.Key
		sets    []*remoteSet
		kstatus []string
		kerr    error
		extra   []claims.Failure
	)
	if vr.acme && !t.JWE && len(t.Problems) == 0 {
		if err := acme.CheckRequest(t); err != nil {
			kind := jws.KindOf(err)
			v.status = append(v.status, fmt.Sprintf("signature FAILED (%s): %v", kind, err))
			return exitFor(kind)
		}
	}
	isNATS := !t.JWE && nats.Detect(t.PayloadBytes)
	// natsPath: the key comes from the NATS issuer rules, not from --key or
	// a key set.  Only then do NATS v1 signing rules apply.
	natsPath := isNATS && (len(vr.issuerKeys) > 0 || vr.noSources)
	if isNATS {
		extra = nats.Check(t)
	}
	if natsPath && nats.V1(t) {
		t.SigningInput = nats.V1SigningInput(t)
		v.status = append(v.status, nats.V1Warning)
		if vr.co.typ != "" {
			extra = append(extra, claims.Failure{Pointer: "/header/typ", Msg: "--typ cannot be checked: a NATS v1 header is not signed"})
		}
	}
	// selfAnchored: the token chose its own verification key.
	selfAnchored := (natsPath && len(vr.issuerKeys) == 0) || vr.fromToken
	embedded := false
	switch {
	case natsPath:
		keys, kstatus, kerr = nats.IssuerKeys(t, vr.issuerKeys)
	case vr.noSources && t.Header.Has("jwk") && t.Header.Alg != "none":
		// The key the token carries (as ACME new-account requests do):
		// it shows only that its holder signed, so exit 8.
		var k *jwk.Key
		if k, kerr = headerJWK(t); kerr == nil {
			keys, selfAnchored, embedded = []*jwk.Key{k}, true, true
			kstatus = append(kstatus, "key: the token's own jwk header, as no key was given")
		}
	case vr.noSources && t.Header.Alg != "none":
		kerr = errNoKeys
	default:
		keys, sets, kstatus, kerr = vr.ring.keys(t, vr.fromToken, vr.co.iss)
		if kerr == nil && vr.roots != nil {
			var k *jwk.Key
			var st string
			k, st, kerr = vr.x5cKey(t)
			if kerr == nil && k != nil {
				keys = append(keys, k)
				kstatus = append(kstatus, st)
				v.header.X5CVerified = st
			}
		}
	}
	v.status = append(v.status, kstatus...)
	vr.reportNotes(false)
	if kerr != nil {
		kind, code := "key", exitCode(kerr, ExitKey)
		if k := jws.KindOf(kerr); k != 0 {
			kind, code = k.String(), exitFor(k)
		}
		v.status = append(v.status, fmt.Sprintf("signature FAILED (%s): %v", kind, kerr))
		return code
	}
	mark := len(v.status)
	rc = vr.verifyOne(t, keys, v, extra)
	// Key rotation: an unknown kid with cached keys earns one refetch.
	if rc == ExitKey && t.Header.KID != "" {
		did, rerr := vr.ring.refresh(sets)
		if rerr != nil {
			v.status = append(v.status, fmt.Sprintf("refetch after unknown kid failed: %v", rerr))
		} else if did {
			v.status = append(v.status[:mark], fmt.Sprintf("kid %q not in cached keys: refetched", t.Header.KID))
			keys, _, _, _ = vr.ring.keys(t, vr.fromToken, vr.co.iss)
			rc = vr.verifyOne(t, keys, v, extra)
		}
	}
	if rc == ExitOK && embedded {
		rc = ExitUntrusted
		v.status = append(v.status, "UNTRUSTED KEY: the token's jwk header chose its verification key, so this shows only that the holder of that key signed it (exit 8); give the expected key with --key for exit 0")
	} else if rc == ExitOK && selfAnchored && vr.co.iss == "" {
		rc = ExitUntrusted
		v.status = append(v.status, "UNTRUSTED ISSUER: the token named its own verification key, so this shows only that its iss signed it (exit 8); pin the issuer with --iss, or for NATS with --issuer-nkey or --issuer-nkey-seed, for exit 0")
	}
	return rc
}

// headerJWK returns the key in t's jwk header.  A private key there is
// refused: it is a leak, and no verifier needs it.
func headerJWK(t *jws.Token) (*jwk.Key, error) {
	parseErr := func(format string, args ...any) error {
		return &jws.Error{Kind: jws.KindParse, Err: fmt.Errorf(format, args...)}
	}
	var members map[string]jsontext.Value
	_ = json.Unmarshal(t.Header.JWK, &members, jsontext.AllowDuplicateNames(true))
	var private []string
	for _, m := range slices.Sorted(maps.Keys(members)) {
		if privateMembers[m] {
			private = append(private, m)
		}
	}
	if len(private) > 0 {
		return nil, parseErr("the jwk header holds private key material (%s): a leak of the key; a header jwk must be public", strings.Join(private, ", "))
	}
	k, err := jwk.Parse(t.Header.JWK)
	if err != nil {
		return nil, parseErr("the jwk header: %v", err)
	}
	k.Source = "the token's jwk header"
	if !t.Header.Protected("jwk") {
		k.Source += " (unprotected: not signed)"
	}
	return k, nil
}

// x5cKey verifies t's x5c chain against --ca and returns the leaf's key.
// With other key sources a token without x5c is not an error: they may
// verify it.
func (vr *verifier) x5cKey(t *jws.Token) (*jwk.Key, string, error) {
	keyErr := func(format string, args ...any) error {
		return &jws.Error{Kind: jws.KindKey, Err: fmt.Errorf(format, args...)}
	}
	if len(t.Header.X5C) == 0 {
		if len(vr.ring.static)+len(vr.ring.remotes) > 0 || vr.fromToken {
			return nil, "", nil
		}
		return nil, "", keyErr("--ca: the token has no x5c certificate chain")
	}
	certs, err := x5c.Parse(t.Header.X5C)
	if err != nil {
		return nil, "", keyErr("%v", err)
	}
	if err := x5c.CheckThumbprints(t.Header.X5T, t.Header.X5TS256, certs[0]); err != nil {
		return nil, "", keyErr("%v", err)
	}
	chain, err := x5c.Verify(certs, x5c.Options{Roots: vr.roots, Now: vr.now(), Names: vr.caNames})
	if err != nil {
		return nil, "", keyErr("x5c chain: %v", err)
	}
	k, err := jwk.FromGoKey(chain[0].PublicKey)
	if err != nil {
		return nil, "", keyErr("x5c leaf certificate: %v", err)
	}
	k.Source = "x5c leaf certificate " + chain[0].Subject.String()
	st := fmt.Sprintf("x5c chain VERIFIED to %s (--ca)", chain[len(chain)-1].Subject)
	if len(vr.caNames) > 0 {
		st += "; leaf for " + strings.Join(x5c.Names(chain[0]), ", ")
	} else {
		st += "; no --ca-name, so any leaf these CAs issued is accepted"
	}
	return k, st, nil
}

// verifyOne verifies t with keys, records the outcome in v, and returns
// the exit code.
func (vr *verifier) verifyOne(t *jws.Token, keys []*jwk.Key, v *view, extra []claims.Failure) int {
	res, err := jws.Verify(t, keys, vr.pol)
	if err != nil {
		kind := jws.KindOf(err)
		lines := strings.Split(err.Error(), "\n")
		v.status = append(v.status, fmt.Sprintf("signature FAILED (%s): %s", kind, lines[0]))
		for _, l := range lines[1:] {
			v.status = append(v.status, "  "+strings.TrimSpace(l))
		}
		if kind == jws.KindKey {
			// The key may be one that was skipped while loading.
			for _, n := range vr.unshown {
				v.status = append(v.status, "  note: "+n)
			}
		}
		if vr.diagnose {
			v.status = append(v.status, diagnose(t, keys, vr.pol, kind)...)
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
		v.status = append(v.status, "strength: "+res.Strength.Summary())
	}
	v.status = append(v.status, res.Warnings...)
	v.headerStatus = res.HeaderWarnings
	if vr.acme {
		n, err := acme.CheckNested(t, res.Key, vr.eabKeys, vr.pol)
		if err != nil {
			kind := jws.KindOf(err)
			v.status = append(v.status, fmt.Sprintf("signature FAILED (%s): %v", kind, err))
			return exitFor(kind)
		}
		v.status = append(v.status, n.Notes...)
		if len(vr.eabKeys) > 0 && !n.EAB {
			v.status = append(v.status, "WARNING: --eab-key not used: the request has no external account binding")
		}
	}
	if vr.verbose {
		for _, r := range res.Rejected {
			v.status = append(v.status, "not used: "+r)
		}
	}

	typ := t.Header.Typ
	if vr.co.typ != "" && t.Header.Has("typ") && !t.Header.Protected("typ") {
		// Nothing signs an unprotected typ: anyone could have added it.
		typ = ""
		extra = append(extra, claims.Failure{Pointer: "/header/typ", Msg: "typ is in the unprotected header, which is not signed, so it cannot satisfy --typ"})
	}
	fails := append(claims.Validate(typ, t.PayloadBytes, vr.co.expect(vr.now())), extra...)
	if len(fails) == 0 {
		msg := "claims OK"
		if !claims.IsClaimsSet(t.PayloadBytes) {
			msg = "WARNING: NO CLAIMS CHECKED: the payload is not a JSON object, so this is a JWS but not a JWT"
		} else if vr.co.ignoreExp {
			msg += " (exp not checked: --ignore-exp)"
		}
		v.status = append(v.status, msg)
		return ExitOK
	}
	v.status = append(v.status, fmt.Sprintf("claims INVALID: %d problem(s)", len(fails)))
	v.extra = map[string][]string{}
	for _, f := range fails {
		switch f.Pointer {
		case "/payload/exp", "/payload/nbf", "/payload/iat",
			// The time comment on the member already says EXPIRED etc.
			"/header", "/payload":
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
	tryOn := func(tk *jws.Token, ks []*jwk.Key, p jws.Policy) (*jws.Result, string) {
		r, err := jws.Verify(tk, ks, p)
		if err != nil {
			return nil, ""
		}
		if r.Strength.Weak {
			return r, " (and only with --allow-weak-crypto: " + r.Strength.Reason + ")"
		}
		return r, ""
	}
	try := func(ks []*jwk.Key, p jws.Policy) (*jws.Result, string) { return tryOn(t, ks, p) }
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
	if t.Detached && kind == jws.KindSignature {
		retryPayload := func(p []byte, what string) {
			c := *t
			if c.WithPayload(p) == nil {
				if r, weak := tryOn(&c, keys, pol); r != nil {
					say("would verify %s%s", what, weak)
				}
			}
		}
		if trimmed, ok := trimNewline(t.PayloadBytes); ok {
			retryPayload(trimmed, "if the trailing newline were removed from the --payload file")
		}
		if dec, err := b64.DecodeStrict(string(bytes.TrimSpace(t.PayloadBytes))); err == nil && len(dec) > 0 {
			retryPayload(dec, "with the --payload file base64url-decoded: give the payload itself, not its encoding")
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
		if keyLike(v) {
			return nil, fmt.Errorf("--issuer-nkey: %w; for a seed, use --issuer-nkey-seed FILE", errKeyLikeArg)
		}
		if info, err := nkeys.Inspect(v); err == nil {
			switch info.Kind {
			case nkeys.KindID:
				return nil, usageError{fmt.Errorf("--issuer-nkey: %s is a hash ID; the full public key is needed", nats.Abbrev(v))}
			}
			k := strings.TrimSpace(v)
			out = append(out, nats.IssuerKey{Key: k, Source: "--issuer-nkey " + nats.Abbrev(k)})
			continue
		}
		data, err := readNamed(env, v)
		if err != nil {
			return nil, fmt.Errorf("--issuer-nkey: not an nkey, and not readable as a file: %w", err)
		}
		n, seeds := 0, 0
		// Words are examined as bytes, and only public keys become
		// strings, so that clearing data wipes any seed in the file.
		for _, w := range bytes.Fields(data) {
			if w[0] == 'S' || w[0] == 'P' {
				// Seed and private-key prefixes: never a public key.
				if len(w) > 40 {
					seeds++
				}
				continue
			}
			info, err := nkeys.Inspect(string(w))
			if err == nil && info.Kind == nkeys.KindPublic {
				out = append(out, nats.IssuerKey{Key: string(w), Source: "--issuer-nkey " + v})
				n++
			}
		}
		clear(data)
		switch {
		case n == 0 && seeds > 0:
			return nil, usageError{fmt.Errorf("--issuer-nkey %s: no public nkeys in file, only a seed; use --issuer-nkey-seed %s", v, v)}
		case n == 0:
			return nil, fmt.Errorf("--issuer-nkey %s: no public nkeys in file", v)
		}
	}
	for _, v := range seedFiles {
		data, err := readNamed(env, v)
		if err != nil {
			return nil, fmt.Errorf("--issuer-nkey-seed %w", err)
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
