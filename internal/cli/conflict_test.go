package cli

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

// TestNoSilentOptions: an option that another option, or the lack of one,
// would make meaningless is a usage error, never quietly ignored.
func TestNoSilentOptions(t *testing.T) {
	tok := mkTok(`{"alg":"HS256"}`, `{"sub":"x"}`, "s")
	files := map[string][]byte{
		"k": []byte("0123456789abcdef0123456789abcdef"), "p.json": []byte(`{"a": 1}`),
		"in": []byte("hello"), "set.json": []byte(`{"keys":[]}`),
		"ca.pem": []byte("x"), "c.pem": []byte("x"),
	}
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"decode", "--raw", "--json", tok}, "--raw cannot be combined with --json"},
		{[]string{"decode", "--raw", "--envelope", tok}, "--raw cannot be combined with --envelope"},
		{[]string{"decode", "--raw", "--tz", "local", tok}, "--raw cannot be combined with --tz"},
		{[]string{"decode", "--raw", "--time-field", "/x", tok}, "--raw cannot be combined with --time-field"},
		{[]string{"decode", "--raw", "--at", "-1h", tok}, "in decode, --at only changes the time comments"},
		{[]string{"decode", "--files", "--urls", "x"}, "--files cannot be combined with --urls"},
		{[]string{"decode", "--creds", "--extract", "x"}, "--creds cannot be combined with --extract"},
		{[]string{"decode", "--insecure-http", tok}, "--insecure-http needs --urls"},
		{[]string{"decode", "-v", tok}, "--verbose needs --urls"},
		{[]string{"verify", "-q", "--jsonc", "--secret-file", "k", tok}, "--quiet cannot be combined with --jsonc"},
		{[]string{"verify", "-q", "-H", "--secret-file", "k", tok}, "--quiet cannot be combined with --no-header"},
		{[]string{"verify", "-q", "--envelope", "--secret-file", "k", tok}, "--quiet cannot be combined with --envelope"},
		{[]string{"verify", "--no-cache", "--secret-file", "k", tok}, "--no-cache has no effect here"},
		{[]string{"verify", "--insecure-http", "--secret-file", "k", tok}, "--insecure-http needs --urls"},
		{[]string{"verify", "--secret-encoding", "hex", "--key", "k", tok}, "--secret-encoding needs --secret-file or --secret-env"},
		{[]string{"diff", "-q", "--json", tok, tok}, "--quiet cannot be combined with --json"},
		{[]string{"diff", "-q", "--jq-paths", tok, tok}, "--quiet cannot be combined with --jq-paths"},
		{[]string{"base64url", "--strict", "in"}, "--strict needs --decode"},
		{[]string{"base64url", "-d", "--wrap", "10", "in"}, "--decode cannot be combined with --wrap"},
		{[]string{"base64url", "-d", "--pem", "X", "in"}, "--decode cannot be combined with --pem"},
		{[]string{"base64url", "--pem", "X", "--wrap", "76", "in"}, "--pem cannot be combined with --wrap"},
		{[]string{"base64url", "-d", "--std", "in"}, "--std with --decode needs --strict"},
		{[]string{"sign", "--secret-file", "k", "--kid", "a", "--no-kid", "p.json"}, "--no-kid cannot be combined with --kid"},
		{[]string{"sign", "--secret-file", "k", "--typ", "at+jwt", "--no-typ", "p.json"}, "--no-typ cannot be combined with --typ"},
		{[]string{"sign", "--secret-file", "k", "--secret-encoding", "hex", "--no-typ", "p.json"}, ""}, // allowed: a secret is given
		{[]string{"keygen", "--alg", "ES256", "--bits", "4096"}, "--bits has no effect here"},
		{[]string{"keygen", "--alg", "ES256", "--format", "pem", "--kid", "x"}, "--kid has no effect here"},
		{[]string{"nkey", "export", "--format", "pem", "--kid", "x", "in"}, "--kid has no effect here"},
		{[]string{"time", "--epoch", "--tz", "local", "now"}, "--tz cannot be combined with --epoch"},
		{[]string{"hmac", "--secret-file", "k", "-q", "in"}, "--quiet needs --expect"},
		{[]string{"hmac", "--secret-file", "k", "--tolerance", "1m", "in"}, "--tolerance has no effect here"},
		{[]string{"hmac", "--github", "--secret-file", "k", "--tolerance", "1m", "in"}, "--tolerance has no effect here"},
		{[]string{"cert", "show", "--pem", "--tz", "local", "c.pem"}, "--tz has no effect here"},
		{[]string{"jwks", "show", "--no-cache", "set.json"}, "--no-cache has no effect here"},
		{[]string{"jwks", "show", "-v", "set.json"}, "--verbose has no effect here"},
		{[]string{"cert", "c.pem"}, `unknown sub-command "c.pem": use 'jwt cert show'`},
		{[]string{"jwks", "set.json"}, `unknown sub-command "set.json": use 'jwt jwks show'`},
	}
	for _, c := range cases {
		t.Run(strings.Join(c.args, " ")[:min(60, len(strings.Join(c.args, " ")))], func(t *testing.T) {
			r := runMem(t, files, "", c.args...)
			if c.want == "" {
				if r.code == ExitUsage {
					t.Errorf("usage error: %s", r.stderr)
				}
				return
			}
			if r.code != ExitUsage || !strings.Contains(r.stderr, c.want) {
				t.Errorf("exit %d, stderr %q; want usage error %q", r.code, r.stderr, c.want)
			}
		})
	}
}

// TestOptionsCombine: options that were once quietly dropped together
// now both apply.
func TestOptionsCombine(t *testing.T) {
	tok := mkTok(`{"alg":"HS256"}`, `{"sub":"x"}`, "s")
	t.Run("envelope with -H", func(t *testing.T) {
		r := runCLI(t, "", false, nil, "decode", "--envelope", "-H", tok)
		if strings.Join(strings.Fields(r.stdout), "") != `{"payload":{"sub":"x"}}` {
			t.Errorf("got %q", r.stdout)
		}
	})
	t.Run("sign --compact with --iat", func(t *testing.T) {
		files := map[string][]byte{"k": []byte("0123456789abcdef0123456789abcdef"), "p.json": []byte("{\n  \"a\": 1\n}\n")}
		r := runMem(t, files, "", "sign", "--secret-file", "k", "--compact", "--iat", "p.json")
		r2 := runMem(t, files, "", "decode", "--raw", "-H", strings.TrimSpace(r.stdout))
		want := `{"a":1,"iat":` + itoa(fixedNow.Unix()) + `}`
		if strings.TrimSpace(r2.stdout) != want {
			t.Errorf("payload %q, want %q (%s)", r2.stdout, want, r.stderr)
		}
	})
	t.Run("hmac --format with --expect", func(t *testing.T) {
		files := map[string][]byte{"gh": []byte(ghSecret), "body": []byte(ghBody)}
		r := runMem(t, files, "", "hmac", "--secret-file", "gh", "--format", "hex", "--expect", ghSig, "body")
		if r.code != ExitOK || r.stdout != ghHexOnly+"\nMATCH\n" {
			t.Errorf("exit %d stdout %q", r.code, r.stdout)
		}
	})
	t.Run("cert show --pem with --jsonc and --json", func(t *testing.T) {
		p := newTestPKI(t, fixedNow.Add(time.Hour))
		files := map[string][]byte{"chain.pem": pemOf(p.leaf, p.inter)}

		r := runMem(t, files, "", "cert", "show", "--pem", "--jsonc", "chain.pem")
		if !strings.Contains(r.stdout, `"subject": "CN=signer"`) || !strings.Contains(r.stdout, "// chain.pem [1]") {
			t.Errorf("no description:\n%s", r.stdout)
		}
		// Still a PEM bundle: readers skip the text outside the armour.
		var n int
		rest := []byte(r.stdout)
		for {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				break
			}
			n++
		}
		if n != 2 {
			t.Errorf("%d PEM blocks, want 2:\n%s", n, r.stdout)
		}

		r = runMem(t, files, "", "cert", "show", "--pem", "--json", "chain.pem")
		dec := jsontext.NewDecoder(strings.NewReader(r.stdout))
		var got []string
		for {
			var v struct {
				PEM string `json:"pem"`
			}
			if err := json.UnmarshalDecode(dec, &v); err != nil {
				break
			}
			got = append(got, v.PEM)
		}
		if strings.Join(got, "") != string(pemOf(p.leaf, p.inter)) {
			t.Errorf("--json --pem members: %q", got)
		}

		r = runMem(t, files, "", "cert", "show", "--pem", "chain.pem")
		if r.stdout != string(pemOf(p.leaf, p.inter)) {
			t.Errorf("--pem alone: %q", r.stdout)
		}
	})
}
