package cli

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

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
	var out, errb bytes.Buffer
	e := &Env{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb,
		Getenv:     func(string) string { return "" },
		Now:        func() time.Time { return fixedNow },
		ReadFile:   os.ReadFile,
		WriteFile:  func(string, []byte) error { return errors.New("no writes") },
		HTTPClient: p.srv.Client(),
		CacheDir:   func() (string, error) { return cache, nil },
	}
	return result{Main(args, e), out.String(), errb.String()}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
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
	t.Run("issuer mismatch with token iss", func(t *testing.T) {
		r := runRemote(t, p, t.TempDir(), "verify", "-q", "--issuer", p.srv.URL, otherIss)
		if r.code != ExitClaims || !strings.Contains(r.stderr, "ISS MISMATCH") {
			t.Fatalf("got %d\n%s", r.code, r.stderr)
		}
	})
	t.Run("issuer from token", func(t *testing.T) {
		r := runRemote(t, p, t.TempDir(), "verify", "--issuer-from-token", tok)
		if r.code != ExitUntrusted || !strings.Contains(r.stderr, "WARNING: KEYS CHOSEN BY THE TOKEN") {
			t.Fatalf("got %d\n%s", r.code, r.stderr)
		}
		if r := runRemote(t, p, t.TempDir(), "verify", "-q", "--issuer-from-token", "--iss", p.srv.URL, tok); r.code != ExitOK {
			t.Fatalf("pinned with --iss: got %d\n%s", r.code, r.stderr)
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
		var out, errb bytes.Buffer
		code := Main([]string{"decode", "--json", "-u", s.URL + "/token"}, &Env{
			Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb,
			Getenv: func(string) string { return "" }, Now: func() time.Time { return fixedNow },
			ReadFile: os.ReadFile, HTTPClient: s.Client(),
		})
		if code != ExitOK || !strings.Contains(out.String(), `"sub": "s"`) {
			t.Fatalf("got %d %s %s", code, out.String(), errb.String())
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
