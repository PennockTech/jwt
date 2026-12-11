package cli

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"go.pennock.tech/jwt/internal/b64"
)

// idp is a fake identity provider serving discovery metadata and a JWKS
// whose content the test can change.
type idp struct {
	srv  *httptest.Server
	mu   sync.Mutex
	jwks string
	hits map[string]int
}

func newIDP(t *testing.T) *idp {
	p := &idp{hits: map[string]int{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		p.count(r)
		_, _ = w.Write([]byte(`{"issuer":"` + p.srv.URL + `","jwks_uri":"` + p.srv.URL + `/jwks"}`))
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		p.count(r)
		p.mu.Lock()
		body := p.jwks
		p.mu.Unlock()
		w.Header().Set("Cache-Control", "max-age=3600")
		_, _ = w.Write([]byte(body))
	})
	p.srv = httptest.NewTLSServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func (p *idp) count(r *http.Request) {
	p.mu.Lock()
	p.hits[r.URL.Path]++
	p.mu.Unlock()
}

func (p *idp) set(keys ...string) {
	p.mu.Lock()
	p.jwks = `{"keys":[` + strings.Join(keys, ",") + `]}`
	p.mu.Unlock()
}

func runRemote(t *testing.T, p *idp, cache string, args ...string) result {
	t.Helper()
	te := newTestEnv("")
	te.HTTPClient = p.srv.Client()
	te.CacheDir = func() (string, error) { return cache, nil }
	return te.run(args...)
}

func TestVerifyRemote(t *testing.T) {
	p := newIDP(t)
	mldsa := readFile(t, corpus+"rfc9964/ML-DSA-44.pub.jwk")
	ed := readFile(t, corpus+"rfc8037/a2-ed25519.pub.jwk")
	unknownKty := `{"kty":"QUANTUM","kid":"future"}`
	p.set(ed, unknownKty, mldsa)

	tok := mldsaToken(t, "", `{"iss":"`+p.srv.URL+`","sub":"s"}`)
	otherIss := mldsaToken(t, "", `{"iss":"https://elsewhere.example","sub":"s"}`)

	t.Run("jwks url", func(t *testing.T) {
		r := runRemote(t, p, t.TempDir(), "verify", "--jwks", p.srv.URL+"/jwks", "@"+corpus+"rfc9964/ML-DSA-44.jws")
		if r.code != ExitOK || !strings.Contains(r.stderr, "keys: 2 from JWKS <"+p.srv.URL+"/jwks> (fetched)") ||
			!strings.Contains(r.stderr, "from JWKS <"+p.srv.URL+"/jwks>") {
			t.Fatalf("got %d\n%s", r.code, r.stderr)
		}
	})
	t.Run("jwks url verbose notes skipped key", func(t *testing.T) {
		r := runRemote(t, p, t.TempDir(), "verify", "-v", "-q", "--jwks", p.srv.URL+"/jwks", "@"+corpus+"rfc9964/ML-DSA-44.jws")
		if r.code != ExitOK || !strings.Contains(r.stderr, "skipped") || !strings.Contains(r.stderr, "fetching <") {
			t.Fatalf("got %d\n%s", r.code, r.stderr)
		}
	})
	t.Run("jwks file", func(t *testing.T) {
		f := t.TempDir() + "/set.json"
		if err := os.WriteFile(f, []byte(p.jwks), 0o600); err != nil {
			t.Fatal(err)
		}
		if r := runRemote(t, p, t.TempDir(), "verify", "-q", "--jwks", f, "@"+corpus+"rfc9964/ML-DSA-44.jws"); r.code != ExitOK {
			t.Fatalf("got %d\n%s", r.code, r.stderr)
		}
	})
	t.Run("issuer", func(t *testing.T) {
		r := runRemote(t, p, t.TempDir(), "verify", "--issuer", p.srv.URL, tok)
		if r.code != ExitOK || !strings.Contains(r.stderr, "issuer "+p.srv.URL+": metadata from") {
			t.Fatalf("got %d\n%s", r.code, r.stderr)
		}
	})
	t.Run("issuer with trailing slash", func(t *testing.T) {
		// The metadata's spelling is adopted, with a note, and the token's
		// iss is still matched against it exactly.
		r := runRemote(t, p, t.TempDir(), "verify", "--issuer", p.srv.URL+"/", tok)
		if r.code != ExitOK || !strings.Contains(r.stderr, "its metadata spells it \""+p.srv.URL+"\"") ||
			!strings.Contains(r.stderr, "issuer "+p.srv.URL+": metadata from") {
			t.Fatalf("got %d\n%s", r.code, r.stderr)
		}
		slashed := mldsaToken(t, "", `{"iss":"`+p.srv.URL+`/","sub":"s"}`)
		r = runRemote(t, p, t.TempDir(), "verify", "-q", "--issuer", p.srv.URL+"/", slashed)
		if r.code != ExitClaims || !strings.Contains(r.stderr, "ISS MISMATCH") {
			t.Fatalf("token iss spelled as given: got %d\n%s", r.code, r.stderr)
		}
	})
	t.Run("issuer with upper-case scheme", func(t *testing.T) {
		r := runRemote(t, p, t.TempDir(), "verify", "-q", "--issuer", "HTTPS"+strings.TrimPrefix(p.srv.URL, "https"), tok)
		if r.code != ExitOK || !strings.Contains(r.stderr, "its metadata spells it") {
			t.Fatalf("got %d\n%s", r.code, r.stderr)
		}
	})
	t.Run("issuer from token is not respelled", func(t *testing.T) {
		slashed := mldsaToken(t, "", `{"iss":"`+p.srv.URL+`/","sub":"s"}`)
		r := runRemote(t, p, t.TempDir(), "verify", "-q", "--issuer-from-token", "--allow-private-hosts", slashed)
		if r.code != ExitKey || !strings.Contains(r.stderr, "spelled differently") {
			t.Fatalf("got %d\n%s", r.code, r.stderr)
		}
	})
	t.Run("jwks show issuer with trailing slash", func(t *testing.T) {
		r := runRemote(t, p, t.TempDir(), "jwks", "show", "--issuer", p.srv.URL+"/")
		if r.code != ExitOK || !strings.Contains(r.stderr, "its metadata spells it") {
			t.Fatalf("got %d\n%s", r.code, r.stderr)
		}
	})
	t.Run("jwks url with upper-case scheme", func(t *testing.T) {
		r := runRemote(t, p, t.TempDir(), "jwks", "show", "HTTPS"+strings.TrimPrefix(p.srv.URL, "https")+"/jwks")
		if r.code != ExitOK {
			t.Fatalf("got %d\n%s", r.code, r.stderr)
		}
	})
	t.Run("issuer mismatch with token iss", func(t *testing.T) {
		r := runRemote(t, p, t.TempDir(), "verify", "-q", "--issuer", p.srv.URL, otherIss)
		if r.code != ExitClaims || !strings.Contains(r.stderr, "ISS MISMATCH") {
			t.Fatalf("got %d\n%s", r.code, r.stderr)
		}
	})
	t.Run("issuer from token", func(t *testing.T) {
		r := runRemote(t, p, t.TempDir(), "verify", "--issuer-from-token", "--allow-private-hosts", tok)
		if r.code != ExitUntrusted || !strings.Contains(r.stderr, "WARNING: KEYS CHOSEN BY THE TOKEN") {
			t.Fatalf("got %d\n%s", r.code, r.stderr)
		}
		if r := runRemote(t, p, t.TempDir(), "verify", "-q", "--issuer-from-token", "--iss", p.srv.URL, tok); r.code != ExitOK {
			t.Fatalf("pinned with --iss: got %d\n%s", r.code, r.stderr)
		}
	})
	t.Run("issuer from token refuses private hosts", func(t *testing.T) {
		// The test server is on 127.0.0.1: a token may not send us there
		// unless --iss pins it or --allow-private-hosts allows it.
		p.mu.Lock()
		before := p.hits["/.well-known/openid-configuration"]
		p.mu.Unlock()
		r := runRemote(t, p, t.TempDir(), "verify", "-q", "--issuer-from-token", tok)
		p.mu.Lock()
		after := p.hits["/.well-known/openid-configuration"]
		p.mu.Unlock()
		if r.code != ExitKey || !strings.Contains(r.stderr, "refusing non-public address 127.0.0.1") || after != before {
			t.Fatalf("got %d, %d discovery requests\n%s", r.code, after-before, r.stderr)
		}
		if r := runRemote(t, p, t.TempDir(), "verify", "-q", "--issuer-from-token", "--iss", p.srv.URL, "--allow-private-hosts", tok); r.code != ExitUsage {
			t.Fatalf("--allow-private-hosts with --iss: got %d\n%s", r.code, r.stderr)
		}
		if r := runRemote(t, p, t.TempDir(), "verify", "-q", "--issuer", p.srv.URL, "--allow-private-hosts", tok); r.code != ExitUsage {
			t.Fatalf("--allow-private-hosts with --issuer: got %d\n%s", r.code, r.stderr)
		}
	})
	t.Run("issuer from token ruled out by iss", func(t *testing.T) {
		p.mu.Lock()
		before := p.hits["/.well-known/openid-configuration"]
		p.mu.Unlock()
		r := runRemote(t, p, t.TempDir(), "verify", "-q", "--issuer-from-token", "--iss", "https://elsewhere.example", tok)
		p.mu.Lock()
		after := p.hits["/.well-known/openid-configuration"]
		p.mu.Unlock()
		if r.code != ExitKey || !strings.Contains(r.stderr, "not fetched") || after != before {
			t.Fatalf("got %d, %d discovery requests\n%s", r.code, after-before, r.stderr)
		}
	})
	t.Run("issuer from token without iss", func(t *testing.T) {
		r := runRemote(t, p, t.TempDir(), "verify", "-q", "--issuer-from-token", "@"+corpus+"rfc9964/ML-DSA-44.jws")
		if r.code != ExitKey || !strings.Contains(r.stderr, "--issuer-from-token") {
			t.Fatalf("got %d\n%s", r.code, r.stderr)
		}
	})
	t.Run("issuer conflicts", func(t *testing.T) {
		if r := runRemote(t, p, t.TempDir(), "verify", "--issuer", p.srv.URL, "--issuer-from-token", tok); r.code != ExitUsage {
			t.Fatalf("got %d\n%s", r.code, r.stderr)
		}
	})
	t.Run("http issuer refused", func(t *testing.T) {
		r := runRemote(t, p, t.TempDir(), "verify", "--issuer", "http://idp.example", tok)
		if r.code != ExitKey || !strings.Contains(r.stderr, "refusing non-https") {
			t.Fatalf("got %d\n%s", r.code, r.stderr)
		}
	})
	t.Run("rotation refetch", func(t *testing.T) {
		cache := t.TempDir()
		p.set(ed) // ML-DSA key not yet published
		before := p.hits["/jwks"]
		r := runRemote(t, p, cache, "verify", "-q", "--jwks", p.srv.URL+"/jwks", tok)
		if r.code != ExitKey {
			t.Fatalf("before rotation: got %d\n%s", r.code, r.stderr)
		}
		p.set(ed, mldsa) // rotated in; the cached copy is still "fresh"
		r = runRemote(t, p, cache, "verify", "--jwks", p.srv.URL+"/jwks", tok)
		if r.code != ExitOK || !strings.Contains(r.stderr, "not in cached keys: refetched") {
			t.Fatalf("after rotation: got %d\n%s", r.code, r.stderr)
		}
		if got := p.hits["/jwks"] - before; got != 2 {
			t.Errorf("JWKS fetched %d times, want 2 (initial, refetch)", got)
		}
		// Now cached with the key: no further fetch.
		if r = runRemote(t, p, cache, "verify", "-q", "--jwks", p.srv.URL+"/jwks", tok); r.code != ExitOK || p.hits["/jwks"]-before != 2 {
			t.Fatalf("cached: got %d hits=%d\n%s", r.code, p.hits["/jwks"]-before, r.stderr)
		}
		// --no-cache always fetches.
		if r = runRemote(t, p, cache, "verify", "-q", "--no-cache", "--jwks", p.srv.URL+"/jwks", tok); r.code != ExitOK || p.hits["/jwks"]-before != 3 {
			t.Fatalf("no-cache: got %d hits=%d", r.code, p.hits["/jwks"]-before)
		}
	})
	t.Run("token url", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(tok + "\n")) })
		s := httptest.NewTLSServer(mux)
		defer s.Close()
		te := newTestEnv("")
		te.HTTPClient = s.Client()
		r := te.run("decode", "--json", "-u", s.URL+"/token")
		if r.code != ExitOK || !strings.Contains(r.stdout, `"sub": "s"`) {
			t.Fatalf("got %d %s %s", r.code, r.stdout, r.stderr)
		}
	})
}

// TestJWKSSkipsOct checks that an HMAC key in a key set is never used: a
// key set is public, so a secret in it is no secret.
func TestJWKSSkipsOct(t *testing.T) {
	dir := t.TempDir()
	secret := "0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(dir+"/s", []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/p.json", []byte(`{"sub":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	signed := runCLI(t, "", false, nil, "sign", "--secret-file", dir+"/s", "--alg", "HS256", dir+"/p.json")
	if signed.code != ExitOK {
		t.Fatalf("sign: %d\n%s", signed.code, signed.stderr)
	}
	set := `{"keys":[{"kty":"oct","k":"` + b64.EncodeURL([]byte(secret)) + `"}]}`
	if err := os.WriteFile(dir+"/set.json", []byte(set), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runCLI(t, "", false, nil, "verify", "-q", "--jwks", dir+"/set.json", strings.TrimSpace(signed.stdout))
	if r.code != ExitKey || !strings.Contains(r.stderr, "skipped an HMAC (oct) key") || strings.Contains(r.stdout+r.stderr, secret) {
		t.Errorf("got %d\n%s", r.code, r.stderr)
	}
}
