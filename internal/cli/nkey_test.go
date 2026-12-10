package cli

import (
	"encoding/json/v2"
	"slices"
	"strings"
	"testing"

	"github.com/nats-io/nkeys"
)

func TestNKeyRoundTrips(t *testing.T) {
	for _, a := range []string{"Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		t.Run(a, func(t *testing.T) {
			files := map[string][]byte{}
			r := runMem(t, files, "", "nkey", "gen", "account", "--alg", a, "--out", "a.nk", "--public-out", "a.pub")
			seed := strings.TrimSpace(string(files["a.nk"]))
			pub := strings.TrimSpace(string(files["a.pub"]))
			if r.code != ExitOK || r.stdout != "" || !strings.HasPrefix(seed, "SA") || !nkeys.IsValidPublicAccountKey(pub) {
				t.Fatalf("gen: %d %q %q", r.code, r.stdout, r.stderr)
			}
			noEcho := func(step string, r result) {
				t.Helper()
				if strings.Contains(r.stdout+r.stderr, seed) {
					t.Errorf("%s: seed echoed", step)
				}
			}
			noEcho("gen", r)

			r = runMem(t, files, "", "nkey", "public", "a.nk")
			if r.code != ExitOK || strings.TrimSpace(r.stdout) != pub {
				t.Errorf("public: %d %q", r.code, r.stderr)
			}
			r = runMem(t, files, string(files["a.nk"]), "nkey", "inspect")
			if r.code != ExitOK || !strings.Contains(r.stdout, "kind:       seed (not shown)") || !strings.Contains(r.stdout, "algorithm:  "+a) || !strings.Contains(r.stdout, "public key: "+pub) {
				t.Errorf("inspect: %d\n%s%s", r.code, r.stdout, r.stderr)
			}
			noEcho("inspect", r)

			// The ID is what NATS puts in iss and sub.
			r = runMem(t, files, "", "nkey", "public", "--id", pub)
			id, _ := nkeys.IDFromPublicKey(pub)
			if r.code != ExitOK || strings.TrimSpace(r.stdout) != id {
				t.Errorf("public --id: %d %q %q", r.code, r.stdout, r.stderr)
			}

			// nkey -> private JWK -> nkey reproduces the seed; public likewise.
			r = runMem(t, files, string(files["a.nk"]), "nkey", "export", "--private")
			if r.code != ExitOK {
				t.Fatalf("export --private: %d %q", r.code, r.stderr)
			}
			files["a.jwk"] = []byte(r.stdout)
			r = runMem(t, files, "", "nkey", "import", "--role", "account", "--private", "a.jwk")
			if r.code != ExitOK || strings.TrimSpace(r.stdout) != seed {
				t.Errorf("import --private: %d %q", r.code, r.stderr)
			}
			r = runMem(t, files, "", "nkey", "import", "--role", "account", "a.jwk")
			if r.code != ExitOK || strings.TrimSpace(r.stdout) != pub {
				t.Errorf("import: %d %q", r.code, r.stderr)
			}
			r = runMem(t, files, "", "nkey", "export", "--format", "pem", "a.pub")
			if r.code != ExitOK || !strings.HasPrefix(r.stdout, "-----BEGIN PUBLIC KEY-----") {
				t.Errorf("export pem: %d %q", r.code, r.stderr)
			}
			files["a.pem"] = []byte(r.stdout)
			r = runMem(t, files, "", "nkey", "import", "--role", "account", "a.pem")
			if r.code != ExitOK || strings.TrimSpace(r.stdout) != pub {
				t.Errorf("import pem: %d %q", r.code, r.stderr)
			}
		})
	}
}

// TestNKeySignVerify makes a NATS user JWT with only this tool: nkey gen,
// nkey export, sign, then verify against the token's own issuer.
func TestNKeySignVerify(t *testing.T) {
	files := map[string][]byte{}
	if r := runMem(t, files, "", "nkey", "gen", "account", "--out", "a.nk", "--public-out", "a.pub"); r.code != ExitOK {
		t.Fatal(r.stderr)
	}
	r := runMem(t, files, "", "nkey", "export", "--private", "a.nk")
	if r.code != ExitOK {
		t.Fatal(r.stderr)
	}
	files["a.jwk"] = []byte(r.stdout)
	user, _ := nkeys.CreateUser()
	upub, _ := user.PublicKey()
	payload := `{"jti":"X","iat":1765000000,"iss":"` + strings.TrimSpace(string(files["a.pub"])) + `","sub":"` + upub + `","nats":{"type":"user","version":2}}`
	r = runMem(t, files, payload, "sign", "-k", "a.jwk", "--alg", "ed25519-nkey", "--no-kid")
	if r.code != ExitOK {
		t.Fatalf("sign: %d %q", r.code, r.stderr)
	}
	tok := strings.TrimSpace(r.stdout)
	if r := runMem(t, files, "", "verify", "-q", tok); r.code != ExitUntrusted {
		t.Errorf("verify: %d %q", r.code, r.stderr)
	}
	if r := runMem(t, files, "", "verify", "-q", "--issuer-nkey-seed", "a.nk", tok); r.code != ExitOK {
		t.Errorf("verify with seed: %d %q", r.code, r.stderr)
	}
}

func TestNKeyRefusals(t *testing.T) {
	kp, _ := nkeys.CreateAccount()
	seed, _ := kp.Seed()
	pq, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	pqID, _ := pq.ID()
	priv, _ := kp.PrivateKey()
	curve, _ := nkeys.CreateCurveKeys()
	cseed, _ := curve.Seed()
	files := map[string][]byte{
		"exists":     []byte("x"),
		"priv.txt":   priv,
		"curve.nk":   cseed,
		"empty.txt":  []byte("hello\n"),
		"rsa.pub":    []byte(readFile(t, corpus+"rfc7515/a2-rs256.pub.jwk")),
		"account.nk": seed,
	}
	cases := []struct {
		args []string
		code int
		msg  string
	}{
		{[]string{"nkey", "inspect", string(seed)}, ExitUsage, "private key material"},
		{[]string{"nkey", "public", string(seed)}, ExitUsage, "private key material"},
		{[]string{"nkey", "export", string(seed)}, ExitUsage, "private key material"},
		{[]string{"nkey", "public", pqID}, ExitKey, "is a hash ID"},
		{[]string{"nkey", "public", "--id", pqID}, ExitOK, ""},
		{[]string{"nkey", "inspect", pqID}, ExitOK, ""},
		{[]string{"nkey", "public", "priv.txt"}, ExitKey, "encoded private key"},
		{[]string{"nkey", "public", "empty.txt"}, ExitKey, "no nkeys in empty.txt"},
		{[]string{"nkey", "export", "curve.nk"}, ExitUnsupported, "curve (encryption) key"},
		{[]string{"nkey", "import", "--role", "account", "rsa.pub"}, ExitUnsupported, "has no nkey form"},
		{[]string{"nkey", "import", "rsa.pub"}, ExitUsage, "--role is required"},
		{[]string{"nkey", "import", "--role", "curve", "rsa.pub"}, ExitUsage, "curve keys cannot be imported"},
		{[]string{"nkey", "gen", "curve", "--alg", "ML-DSA-44"}, ExitUsage, "cannot make"},
		{[]string{"nkey", "gen", "account", "--alg", "RS256"}, ExitUsage, "unknown nkey algorithm"},
		{[]string{"nkey", "gen", "wizard"}, ExitUsage, "unknown role"},
		{[]string{"nkey", "gen", "account", "--out", "exists"}, ExitIOErr, "exist"},
		{[]string{"nkey"}, ExitUsage, "Usage: jwt nkey"},
		{[]string{"nkey", "frob"}, ExitUsage, "unknown sub-command \"frob\""},
		{[]string{"nkey", string(seed)}, ExitUsage, "unknown sub-command (value not shown)"},
		{[]string{"nkey", "--help"}, ExitOK, ""},
	}
	for _, c := range cases {
		r := runMem(t, files, "", c.args...)
		if r.code != c.code || !strings.Contains(r.stderr, c.msg) {
			t.Errorf("%q: got %d %q", c.args, r.code, r.stderr)
		}
		if strings.Contains(r.stdout+r.stderr, string(seed)) || strings.Contains(r.stdout+r.stderr, string(priv)) {
			t.Errorf("%q: private material echoed", c.args)
		}
	}
}

// Several keys are written as one JWK Set, by nkey export as by jwk public.
func TestExportSeveralKeys(t *testing.T) {
	files := map[string][]byte{}
	for _, name := range []string{"a.nk", "b.nk"} {
		if r := runMem(t, files, "", "nkey", "gen", "account", "--out", name); r.code != ExitOK {
			t.Fatalf("gen: %d %q", r.code, r.stderr)
		}
	}
	both := string(files["a.nk"]) + string(files["b.nk"])
	for _, args := range [][]string{
		{"nkey", "export"},
		{"nkey", "export", "--private"},
	} {
		r := runMem(t, files, both, args...)
		var set struct {
			Keys []map[string]any `json:"keys"`
		}
		if r.code != ExitOK || json.Unmarshal([]byte(r.stdout), &set) != nil || len(set.Keys) != 2 {
			t.Errorf("%q: %d %q %q", args, r.code, r.stdout, r.stderr)
			continue
		}
		if _, ok := set.Keys[0]["d"]; ok != slices.Contains(args, "--private") {
			t.Errorf("%q: private member d present: %v", args, ok)
		}
	}
	r := runMem(t, files, both, "nkey", "export", "--format", "der")
	if r.code != ExitUsage || !strings.Contains(r.stderr, "option --format: want jwk or pem") {
		t.Errorf("--format der: %d %q", r.code, r.stderr)
	}
}
