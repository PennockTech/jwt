package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json/v2"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/nats-io/nkeys"

	"go.pennock.tech/jwt/internal/b64"
	"go.pennock.tech/jwt/jose/jws"
	"go.pennock.tech/jwt/nats"
)

type natsVectors struct {
	MLDSAContext string `json:"mldsa_context"`
	Valid        []struct {
		Name            string `json:"name"`
		SelfVerifying   bool   `json:"self_verifying"`
		IssuerPublicKey string `json:"issuer_public_key"`
		Token           string `json:"token"`
	} `json:"valid"`
	Invalid []struct {
		Name        string   `json:"name"`
		Token       string   `json:"token"`
		IssuerKey   string   `json:"issuer_key"`
		AllowedAlgs []string `json:"allowed_algs"`
	} `json:"invalid"`
}

func loadNATSVectors(t *testing.T) *natsVectors {
	t.Helper()
	data, err := os.ReadFile(corpus + "nats/jwt_pq_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v natsVectors
	if err := json.Unmarshal(data, &v, json.RejectUnknownMembers(false)); err != nil {
		t.Fatal(err)
	}
	if v.MLDSAContext != nats.MLDSAContext {
		t.Fatalf("vectors use context %q, code has %q", v.MLDSAContext, nats.MLDSAContext)
	}
	return &v
}

// TestNATSVectors runs nats-io/jwt v2.9.0's cross-language vectors.  They
// are signed with the "NATS jwt v2" ML-DSA context, so by default (RFC 9964,
// empty context) they fail; --nats-mldsa-context accepts them.
func TestNATSVectors(t *testing.T) {
	v := loadNATSVectors(t)
	for _, c := range v.Valid {
		t.Run(c.Name, func(t *testing.T) {
			var ik []string
			if !c.SelfVerifying {
				ik = []string{"--issuer-nkey", c.IssuerPublicKey}
			}
			r := runCLI(t, "", false, nil, append(append([]string{"verify", "-q"}, ik...), c.Token)...)
			if r.code != ExitSignature || !strings.Contains(r.stderr, `hint: nats-io/jwt v2.9.0 signs ML-DSA JWTs with context "NATS jwt v2"`) {
				t.Errorf("default context: got %d\n%s", r.code, r.stderr)
			}
			// A token that carries its own issuer key is only self-anchored.
			want := ExitOK
			if c.SelfVerifying {
				want = ExitUntrusted
			}
			r = runCLI(t, "", false, nil, append(append([]string{"verify", "-q", "--nats-mldsa-context"}, ik...), c.Token)...)
			if r.code != want {
				t.Errorf("NATS context: got %d\n%s", r.code, r.stderr)
			}
			if c.SelfVerifying {
				return
			}
			// Without the issuer key, a hash-ID issuer cannot be verified.
			r = runCLI(t, "", false, nil, "verify", "-q", "--nats-mldsa-context", c.Token)
			if r.code != ExitKey || !strings.Contains(r.stderr, "give its full public key with --issuer-nkey, or its seed with --issuer-nkey-seed") {
				t.Errorf("no issuer key: got %d\n%s", r.code, r.stderr)
			}
		})
	}

	want := map[string]struct {
		code int
		msg  string
	}{
		"mldsa44-empty-context-rejected":                {ExitSignature, "signature verification failed"},
		"lowercase-mldsa44-header":                      {ExitUnsupported, `unknown or unsupported alg "ml-dsa-44"`},
		"unsupported-crit-header":                       {ExitParse, `"crit"`},
		"unsupported-b64-false-header":                  {ExitUnsupported, `"b64": false`},
		"crlf-in-signature":                             {ExitOK, ""}, // the CLI trims surrounding whitespace: see below
		"non-canonical-base64url-trailing-bits":         {ExitParse, "non-zero trailing bits"},
		"truncated-mldsa44-signature":                   {ExitSignature, "signature"},
		"cross-parameter-mldsa65-header-mldsa44-issuer": {ExitKey, "key not usable"},
		"alg-confusion-ed25519-header-mldsa-issuer":     {ExitKey, "key not usable"},
		"unbound-subject-public-key":                    {ExitKey, "does not carry its key"},
		"monotonic-ed25519-issuer-pq-user":              {ExitClaims, "NATS: classical issuer cannot sign a post-quantum user"},
		"auth-request-server-id-mismatch":               {ExitKey, "does not carry its key"},
		"policy-mldsa44-rejected-under-mldsa87-only":    {ExitPolicy, "not in the allowed set"},
	}
	for _, c := range v.Invalid {
		t.Run(c.Name, func(t *testing.T) {
			w, ok := want[c.Name]
			if !ok {
				t.Fatalf("no expectation for new vector %q", c.Name)
			}
			args := []string{"verify", "-q", "--nats-mldsa-context"}
			if c.IssuerKey != "" {
				args = append(args, "--issuer-nkey", c.IssuerKey)
			}
			if len(c.AllowedAlgs) > 0 {
				args = append(args, "--alg", strings.Join(c.AllowedAlgs, ","))
			}
			r := runCLI(t, "", false, nil, append(args, c.Token)...)
			if r.code != w.code || !strings.Contains(r.stderr, w.msg) {
				t.Errorf("got %d, want %d with %q\n%s", r.code, w.code, w.msg, r.stderr)
			}
		})
	}

	// The CRLF vector's token ends in a newline.  The CLI treats that as
	// line framing; the library, given the exact string, refuses it.
	for _, c := range v.Invalid {
		if c.Name != "crlf-in-signature" {
			continue
		}
		tok, err := jws.Parse(c.Token)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := jws.Verify(tok, nil, jws.Policy{}); jws.KindOf(err) != jws.KindParse {
			t.Errorf("library accepted a token with a trailing newline: %v", err)
		}
	}

	// The one invalid-for-NATS vector signed with the empty context is
	// exactly what RFC 9964 specifies, so it verifies by default.
	for _, c := range v.Invalid {
		if c.Name == "mldsa44-empty-context-rejected" {
			if r := runCLI(t, "", false, nil, "verify", "-q", "--issuer-nkey", c.IssuerKey, c.Token); r.code != ExitOK {
				t.Errorf("RFC 9964 context: got %d\n%s", r.code, r.stderr)
			}
		}
	}
}

// natsEd25519 makes an Ed25519 NATS user JWT signed by a fixed account key.
func natsEd25519(t *testing.T, alg, payloadExtra string) (token, account string) {
	t.Helper()
	acct, err := nkeys.FromRawSeed(nkeys.PrefixByteAccount, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	user, err := nkeys.FromRawSeed(nkeys.PrefixByteUser, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	apub, _ := acct.PublicKey()
	upub, _ := user.PublicKey()
	payload := `{"jti":"X","iat":1765000000,"iss":"` + apub + `","name":"u","sub":"` + upub + `","nats":{"type":"user","version":2` + payloadExtra + `}}`
	in := b64.EncodeURL([]byte(`{"typ":"JWT","alg":"`+alg+`"}`)) + "." + b64.EncodeURL([]byte(payload))
	sig, err := acct.Sign([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + b64.EncodeURL(sig), apub
}

func TestNATSEd25519(t *testing.T) {
	tok, acct := natsEd25519(t, "ed25519-nkey", "")
	r := runCLI(t, "", false, nil, "verify", tok)
	if r.code != ExitUntrusted || !strings.Contains(r.stderr, "NATS: self-verifying account issuer") || !strings.Contains(r.stderr, "UNTRUSTED ISSUER") {
		t.Fatalf("got %d\n%s", r.code, r.stderr)
	}
	// Pinning the issuer anchors it.
	if r := runCLI(t, "", false, nil, "verify", "-q", "--iss", acct, tok); r.code != ExitOK {
		t.Errorf("--iss: got %d\n%s", r.code, r.stderr)
	}
	if !strings.Contains(r.stdout, `"iat": 1765000000`) {
		t.Errorf("stdout: %s", r.stdout)
	}
	// The legacy alg name, matched case-insensitively, over version 2
	// claims: a v2 token signed over header.payload, as nats-io/jwt accepts.
	legacy, _ := natsEd25519(t, "ED25519", "")
	if r := runCLI(t, "", false, nil, "verify", legacy); r.code != ExitUntrusted || strings.Contains(r.stderr, "NATS v1") {
		t.Errorf("legacy alg on v2 claims: got %d\n%s", r.code, r.stderr)
	}
	// --issuer-nkey must match iss.
	if r := runCLI(t, "", false, nil, "verify", "-q", "--issuer-nkey", acct, tok); r.code != ExitOK {
		t.Errorf("issuer-nkey: got %d\n%s", r.code, r.stderr)
	}
	other, _ := nkeys.CreateAccount()
	opub, _ := other.PublicKey()
	if r := runCLI(t, "", false, nil, "verify", "-q", "--issuer-nkey", opub, tok); r.code != ExitKey || !strings.Contains(r.stderr, "does not match iss") {
		t.Errorf("wrong issuer-nkey: got %d\n%s", r.code, r.stderr)
	}
	// A seed is not an issuer key, and never echoed.
	seed, _ := other.Seed()
	if r := runCLI(t, "", false, nil, "verify", "-q", "--issuer-nkey", string(seed), tok); r.code != ExitUsage || strings.Contains(r.stderr, string(seed)) {
		t.Errorf("seed as issuer-nkey: got %d\n%s", r.code, r.stderr)
	}
	// Tampered payload.
	parts := strings.Split(tok, ".")
	parts[1] = b64.EncodeURL([]byte(`{"iss":"` + acct + `","nats":{"type":"user"}}`))
	if r := runCLI(t, "", false, nil, "verify", "-q", strings.Join(parts, ".")); r.code != ExitSignature {
		t.Errorf("tampered: got %d\n%s", r.code, r.stderr)
	}
	// A non-NATS token with no key source is a usage error.
	if r := runCLI(t, "", false, nil, "verify", "-q", "@"+corpus+"rfc7515/a2-rs256.jws"); r.code != ExitUsage {
		t.Errorf("non-NATS without keys: got %d\n%s", r.code, r.stderr)
	}
	// A seed inside a token is flagged on decode.
	leak, _ := natsEd25519(t, "ed25519-nkey", `,"oops":"`+string(seed)+`"`)
	if r := runCLI(t, "", false, nil, "-c", leak); !strings.Contains(r.stdout, "WARNING: NKEY SEED: private key material in a token") {
		t.Errorf("seed annotation missing:\n%s", r.stdout)
	}
}

func TestNATSDecodeGolden(t *testing.T) {
	v := loadNATSVectors(t)
	for _, c := range v.Valid {
		if c.Name != "user-ed25519-by-mldsa44" {
			continue
		}
		r := runCLI(t, "", false, nil, "-c", c.Token)
		if r.code != ExitOK {
			t.Fatalf("got %d\n%s", r.code, r.stderr)
		}
		golden(t, "nats-user-mldsa44.jsonc", r.stdout)
		r = runCLI(t, "", false, nil, "verify", "-c", "--nats-mldsa-context", "--issuer-nkey", c.IssuerPublicKey, c.Token)
		if r.code != ExitOK {
			t.Fatalf("got %d\n%s", r.code, r.stderr)
		}
		golden(t, "nats-user-mldsa44-verify.jsonc", strings.ReplaceAll(r.stdout, c.IssuerPublicKey, "ISSUER-KEY"))
	}
}

// TestNATSV1 checks NATS v1 JWTs, whose signature covers the payload
// segment alone.  The corpus tokens come from nats-io/jwt v1.2.2
// (testdata/corpus/gen/natsv1).
func TestNATSV1(t *testing.T) {
	for _, name := range []string{"account.jwt", "user.jwt"} {
		r := runCLI(t, "", false, nil, "verify", "@"+corpus+"nats/v1/"+name)
		if r.code != ExitUntrusted || !strings.Contains(r.stderr, "WARNING: NATS v1 JWT") || !strings.Contains(r.stderr, "signature VERIFIED") {
			t.Errorf("%s: got %d\n%s", name, r.code, r.stderr)
		}
	}
	if r := runCLI(t, "", true, nil, "decode", "@"+corpus+"nats/v1/user.jwt"); !strings.Contains(r.stdout, "// WARNING: NATS v1 JWT") {
		t.Errorf("decode: no v1 warning\n%s", r.stdout)
	}

	raw, err := os.ReadFile(corpus + "nats/v1/account.jwt")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(strings.TrimSpace(string(raw)), ".")

	// The header is not signed: changing typ leaves the token valid.
	parts2 := slices.Clone(parts)
	parts2[0] = b64.EncodeURL([]byte(`{"typ":"JWT","alg":"ed25519","x":"unsigned"}`))
	if r := runCLI(t, "", false, nil, "verify", "-q", strings.Join(parts2, ".")); r.code != ExitUntrusted {
		t.Errorf("v1 with edited header: got %d\n%s", r.code, r.stderr)
	}
	// ... so --typ cannot be checked on one.
	if r := runCLI(t, "", false, nil, "verify", "-q", "--typ", "JWT", strings.Join(parts2, ".")); r.code != ExitClaims || !strings.Contains(r.stderr, "a NATS v1 header is not signed") {
		t.Errorf("v1 with --typ: got %d\n%s", r.code, r.stderr)
	}

	// The payload is signed.
	payload, _ := b64.DecodeStrict(parts[1])
	parts2 = slices.Clone(parts)
	parts2[1] = b64.EncodeURL(bytes.Replace(payload, []byte("v1-account"), []byte("v1-accounX"), 1))
	if r := runCLI(t, "", false, nil, "verify", "-q", strings.Join(parts2, ".")); r.code != ExitSignature {
		t.Errorf("v1 with edited payload: got %d\n%s", r.code, r.stderr)
	}

	// v1 claims signed the v2 way, over header.payload, do not verify.
	op, err := nkeys.FromRawSeed(nkeys.PrefixByteOperator, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	sign := func(header string) string {
		in := b64.EncodeURL([]byte(header)) + "." + parts[1]
		sig, err := op.Sign([]byte(in))
		if err != nil {
			t.Fatal(err)
		}
		return in + "." + b64.EncodeURL(sig)
	}
	if r := runCLI(t, "", false, nil, "verify", "-q", sign(`{"typ":"jwt","alg":"ed25519"}`)); r.code != ExitSignature {
		t.Errorf("v1 claims signed over header.payload: got %d\n%s", r.code, r.stderr)
	}

	// v1 claims under the v2 alg name are refused, as nats-io/jwt does.
	r := runCLI(t, "", false, nil, "verify", "-q", sign(`{"typ":"JWT","alg":"ed25519-nkey"}`))
	if r.code != ExitClaims || !strings.Contains(r.stderr, `a version 1 account JWT cannot use alg "ed25519-nkey"`) {
		t.Errorf("v1 claims with ed25519-nkey: got %d\n%s", r.code, r.stderr)
	}
}

// TestNATSIssuerSeed checks --issuer-nkey-seed: the issuer's public key is
// derived from a seed file, and the seed is never shown.
func TestNATSIssuerSeed(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := dir + "/" + name
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	noSeed := func(t *testing.T, r result, seed []byte) {
		t.Helper()
		if strings.Contains(r.stdout+r.stderr, string(seed)) {
			t.Errorf("seed echoed:\n%s\n%s", r.stdout, r.stderr)
		}
	}

	// Ed25519: the account seed signs a user JWT.
	tok, _ := natsEd25519(t, "ed25519-nkey", "")
	acct, err := nkeys.FromRawSeed(nkeys.PrefixByteAccount, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	aseed, _ := acct.Seed()
	nk := write("account.nk", string(aseed)+"\n")
	r := runCLI(t, "", false, nil, "verify", "--issuer-nkey-seed", nk, tok)
	if r.code != ExitOK || !strings.Contains(r.stderr, "NATS: issuer key from --issuer-nkey-seed "+nk) {
		t.Errorf("account seed: got %d\n%s", r.code, r.stderr)
	}
	noSeed(t, r, aseed)

	// A seed as the value itself is refused, unechoed.
	r = runCLI(t, "", false, nil, "verify", "-q", "--issuer-nkey-seed", string(aseed), tok)
	if r.code != ExitUsage || !strings.Contains(r.stderr, "(value not shown): that looks like private key material") {
		t.Errorf("seed in argv: got %d\n%s", r.code, r.stderr)
	}
	noSeed(t, r, aseed)

	// A seed file given to --issuer-nkey points at --issuer-nkey-seed.
	r = runCLI(t, "", false, nil, "verify", "-q", "--issuer-nkey", nk, tok)
	if r.code != ExitUsage || !strings.Contains(r.stderr, "use --issuer-nkey-seed") {
		t.Errorf("seed file as --issuer-nkey: got %d\n%s", r.code, r.stderr)
	}
	noSeed(t, r, aseed)

	// A creds file holds the user's seed, not the issuer's: say so.
	user, err := nkeys.FromRawSeed(nkeys.PrefixByteUser, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	useed, _ := user.Seed()
	creds := write("user.creds", "-----BEGIN NATS USER JWT-----\n"+tok+"\n------END NATS USER JWT------\n\n"+
		"-----BEGIN USER NKEY SEED-----\n"+string(useed)+"\n------END USER NKEY SEED------\n")
	r = runCLI(t, "", false, nil, "verify", "-q", "--issuer-nkey-seed", creds, "@"+creds)
	if r.code != ExitKey || !strings.Contains(r.stderr, "(that is a user key; iss is an account key)") {
		t.Errorf("user seed: got %d\n%s", r.code, r.stderr)
	}
	noSeed(t, r, useed)

	if r := runCLI(t, "", false, nil, "verify", "-q", "--issuer-nkey-seed", write("empty", "nothing here\n"), tok); r.code != ExitUsage || !strings.Contains(r.stderr, "no nkey seed in file") {
		t.Errorf("no seed: got %d\n%s", r.code, r.stderr)
	}

	// ML-DSA: iss is a hash ID, so the seed must yield the full public key.
	pq, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := pq.ID()
	upub, _ := user.PublicKey()
	in := b64.EncodeURL([]byte(`{"typ":"JWT","alg":"ML-DSA-44"}`)) + "." +
		b64.EncodeURL([]byte(`{"jti":"X","iat":1765000000,"iss":"`+id+`","name":"u","sub":"`+upub+`","nats":{"type":"user","version":2}}`))
	sig, err := pq.Sign([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	pqTok := in + "." + b64.EncodeURL(sig)
	pqSeed, _ := pq.Seed()
	pqFile := write("pq-account.nk", string(pqSeed)+"\n")
	if r := runCLI(t, "", false, nil, "verify", "-q", pqTok); r.code != ExitKey || !strings.Contains(r.stderr, "--issuer-nkey-seed") {
		t.Errorf("ML-DSA without key: got %d\n%s", r.code, r.stderr)
	}
	r = runCLI(t, "", false, nil, "verify", "-q", "--issuer-nkey-seed", pqFile, pqTok)
	if r.code != ExitOK {
		t.Errorf("ML-DSA seed: got %d\n%s", r.code, r.stderr)
	}
	noSeed(t, r, pqSeed)
}

// natsToken signs header.payload (or, if v1, the payload alone) with kp.
func natsToken(t *testing.T, kp nkeys.KeyPair, header, payload string, v1 bool) string {
	t.Helper()
	h, p := b64.EncodeURL([]byte(header)), b64.EncodeURL([]byte(payload))
	in := h + "." + p
	if v1 {
		in = p
	}
	sig, err := kp.Sign([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	return h + "." + p + "." + b64.EncodeURL(sig)
}

// TestNATSBindingRules covers the nats-io/jwt v2.9.0 rules on who may
// issue what, and which tokens may carry their own issuer key.
func TestNATSBindingRules(t *testing.T) {
	acct, _ := nkeys.CreateAccount()
	apub, _ := acct.PublicKey()
	user, _ := nkeys.CreateUser()
	upub, _ := user.PublicKey()
	hdr := `{"typ":"JWT","alg":"ed25519-nkey"}`

	// A user cannot issue its own JWT: users are issued by accounts.
	self := natsToken(t, user, hdr, `{"iss":"`+upub+`","sub":"`+upub+`","nats":{"type":"user","version":2}}`, false)
	if r := runCLI(t, "", false, nil, "verify", "-q", self); r.code != ExitClaims || !strings.Contains(r.stderr, "a user JWT must be issued by an account key; iss is a user Ed25519 key") {
		t.Errorf("self-issued user: got %d\n%s", r.code, r.stderr)
	}

	// A classical issuer cannot vouch for post-quantum account signing keys.
	pqsk, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	pqskPub, _ := pqsk.PublicKey()
	op, _ := nkeys.CreateOperator()
	opub, _ := op.PublicKey()
	acctJWT := natsToken(t, op, hdr, `{"iss":"`+opub+`","sub":"`+apub+`","nats":{"type":"account","version":2,"signing_keys":["`+pqskPub+`"]}}`, false)
	if r := runCLI(t, "", false, nil, "verify", "-q", acctJWT); r.code != ExitClaims || !strings.Contains(r.stderr, "a classical issuer cannot sign an account with post-quantum signing keys") {
		t.Errorf("PQ signing key under classical issuer: got %d\n%s", r.code, r.stderr)
	}

	// A post-quantum user JWT does not carry its issuer's key, even if it
	// names its own public_key and claims to be self-issued.
	pqUser, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	pqUserPub, _ := pqUser.PublicKey()
	pqUserID, _ := pqUser.ID()
	pqSelf := natsToken(t, pqUser, `{"typ":"JWT","alg":"ML-DSA-44"}`, `{"iss":"`+pqUserID+`","sub":"`+pqUserID+`","nats":{"type":"user","version":2,"public_key":"`+pqUserPub+`"}}`, false)
	if r := runCLI(t, "", false, nil, "verify", "-q", pqSelf); r.code != ExitKey || !strings.Contains(r.stderr, "the token does not carry its key") {
		t.Errorf("PQ user carrying its own key: got %d\n%s", r.code, r.stderr)
	}

	// A seed in iss is reported, never shown.
	aseed, _ := acct.Seed()
	leak := natsToken(t, acct, hdr, `{"iss":"`+string(aseed)+`","sub":"`+upub+`","nats":{"type":"user","version":2}}`, false)
	if r := runCLI(t, "", false, nil, "verify", "-q", leak); r.code == ExitOK || strings.Contains(r.stdout+r.stderr, string(aseed)) || !strings.Contains(r.stderr, "leaks a private key") {
		t.Errorf("seed as iss: got %d\n%s", r.code, r.stderr)
	}
}

// TestNATSV1NotForJOSE checks that the NATS v1 rule (payload-only
// signature) never applies to an RFC 9864 "Ed25519" token, nor to keys
// given with --key, so a NATS-looking payload cannot strip the header's
// protection from an ordinary JOSE token.
func TestNATSV1NotForJOSE(t *testing.T) {
	kp, _ := nkeys.CreateAccount()
	pub, _ := kp.PublicKey()
	payload := `{"iss":"` + pub + `","sub":"x","nats":{}}`
	signed := natsToken(t, kp, `{"alg":"Ed25519","typ":"JWT"}`, payload, true)
	parts := strings.Split(signed, ".")
	parts[0] = b64.EncodeURL([]byte(`{"alg":"Ed25519","typ":"at+jwt","kid":"attacker-chosen"}`))
	forged := strings.Join(parts, ".")

	jwkFile := t.TempDir() + "/k.jwk"
	ck, _ := nkeys.CryptoPublicKey(kp)
	if err := os.WriteFile(jwkFile, []byte(`{"kty":"OKP","crv":"Ed25519","x":"`+b64.EncodeURL(ck.(ed25519.PublicKey))+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"verify", "-q", "--key", jwkFile, "--typ", "at+jwt", forged},
		{"verify", "-q", forged},
	} {
		if r := runCLI(t, "", false, nil, args...); r.code != ExitSignature {
			t.Errorf("%v: got %d\n%s", args[:len(args)-1], r.code, r.stderr)
		}
	}
	// With "ed25519-nkey" and --key, v1 rules do not apply either.
	nkeyHdr := natsToken(t, kp, `{"alg":"ed25519","typ":"JWT"}`, payload, true)
	if r := runCLI(t, "", false, nil, "verify", "-q", "--key", jwkFile, nkeyHdr); r.code != ExitSignature {
		t.Errorf("v1 token with --key: got %d\n%s", r.code, r.stderr)
	}
}
