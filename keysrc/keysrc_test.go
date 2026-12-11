package keysrc

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFreshness(t *testing.T) {
	cases := []struct {
		h        map[string]string
		fresh    time.Duration
		storable bool
	}{
		{nil, 0, true},
		{map[string]string{"Cache-Control": "public, max-age=300"}, 300 * time.Second, true},
		{map[string]string{"Cache-Control": "max-age=300", "Age": "100"}, 200 * time.Second, true},
		{map[string]string{"Cache-Control": "max-age=300", "Age": "1000"}, 0, true},
		{map[string]string{"Cache-Control": "no-store, max-age=300"}, 0, false},
		{map[string]string{"Cache-Control": "no-cache"}, 0, true},
		{map[string]string{"Date": "Mon, 07 Dec 2026 10:00:00 GMT", "Expires": "Mon, 07 Dec 2026 11:00:00 GMT"}, time.Hour, true},
		{map[string]string{"Expires": "0"}, 0, true},
	}
	for _, c := range cases {
		h := http.Header{}
		for k, v := range c.h {
			h.Set(k, v)
		}
		fresh, storable := freshness(h)
		if fresh != c.fresh || storable != c.storable {
			t.Errorf("%v: got %v %v, want %v %v", c.h, fresh, storable, c.fresh, c.storable)
		}
	}
}

func TestMetadataURLs(t *testing.T) {
	cases := map[string][]string{
		"https://idp.example":  {"https://idp.example/.well-known/openid-configuration", "https://idp.example/.well-known/oauth-authorization-server"},
		"https://idp.example/": {"https://idp.example/.well-known/openid-configuration", "https://idp.example/.well-known/oauth-authorization-server"},
		"https://idp.example/tenant/v2": {
			"https://idp.example/tenant/v2/.well-known/openid-configuration",
			"https://idp.example/.well-known/oauth-authorization-server/tenant/v2",
		},
	}
	for in, want := range cases {
		got, err := metadataURLs(in)
		if err != nil || strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%s: got %v %v, want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"https://idp.example/?x=1", "https://idp.example/?", "https://idp.example#", "https://idp.example/#x"} {
		if _, err := metadataURLs(bad); err == nil {
			t.Errorf("%s: query or fragment accepted", bad)
		}
	}
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func TestGetCache(t *testing.T) {
	var hits, conditional atomic.Int32
	body := `{"keys":[]}`
	cc := "max-age=60"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("User-Agent") != UserAgent {
			t.Errorf("User-Agent %q", r.Header.Get("User-Agent"))
		}
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Cache-Control", cc)
		if r.Header.Get("If-None-Match") == `"v1"` {
			conditional.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	clk := &clock{time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)}
	f := &Fetcher{Client: srv.Client(), CacheDir: filepath.Join(t.TempDir(), "cache"), Now: clk.now}
	ctx := context.Background()
	u := srv.URL + "/jwks"

	d, err := f.Get(ctx, u, false)
	if err != nil || d.Cached || string(d.Body) != body || hits.Load() != 1 {
		t.Fatalf("first: %+v %v hits=%d", d, err, hits.Load())
	}
	d, err = f.Get(ctx, u, false)
	if err != nil || !d.Cached || hits.Load() != 1 {
		t.Fatalf("fresh: %+v %v hits=%d", d, err, hits.Load())
	}
	clk.t = clk.t.Add(2 * time.Minute)
	d, err = f.Get(ctx, u, false)
	if err != nil || !d.Cached || string(d.Body) != body || hits.Load() != 2 || conditional.Load() != 1 {
		t.Fatalf("revalidate: %+v %v hits=%d cond=%d", d, err, hits.Load(), conditional.Load())
	}
	// Fresh again after the 304.
	if _, err := f.Get(ctx, u, false); err != nil || hits.Load() != 2 {
		t.Fatalf("after 304: hits=%d", hits.Load())
	}
	// refresh forces a (conditional) request.
	if _, err := f.Get(ctx, u, true); err != nil || hits.Load() != 3 {
		t.Fatalf("refresh: hits=%d", hits.Load())
	}

	// no-store: never cached.
	cc = "no-store"
	f2 := &Fetcher{Client: srv.Client(), CacheDir: filepath.Join(t.TempDir(), "cache"), Now: clk.now}
	for range 2 {
		if d, err := f2.Get(ctx, u+"?x", false); err != nil || d.Cached {
			t.Fatalf("no-store: %+v %v", d, err)
		}
	}
}

func TestGetRefusals(t *testing.T) {
	big := strings.Repeat("x", MaxBody+1)
	mux := http.NewServeMux()
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(big)) })
	mux.HandleFunc("/404", http.NotFound)
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("{}")) }))
	defer plain.Close()
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/x", http.StatusFound)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	f := &Fetcher{Client: srv.Client()}
	ctx := context.Background()
	for path, want := range map[string]string{
		"/big":      "larger than",
		"/404":      "404",
		"/redirect": "refusing non-https",
	} {
		if _, err := f.Get(ctx, srv.URL+path, false); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", path, err, want)
		}
	}
	if _, err := f.Get(ctx, plain.URL, false); err == nil || !strings.Contains(err.Error(), "refusing non-https") {
		t.Errorf("http: %v", err)
	}
	if _, err := (&Fetcher{AllowHTTP: true}).Get(ctx, plain.URL, false); err != nil {
		t.Errorf("http allowed: %v", err)
	}
	if _, err := f.Get(ctx, "file:///etc/passwd", false); err == nil {
		t.Error("file URL accepted")
	}
}

func TestDiscover(t *testing.T) {
	var base string
	mux := http.NewServeMux()
	// OIDC at the root issuer.
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"issuer":"` + base + `","jwks_uri":"` + base + `/jwks"}`))
	})
	// RFC 8414 only, for a path issuer.
	mux.HandleFunc("/.well-known/oauth-authorization-server/tenant", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"issuer":"` + base + `/tenant","jwks_uri":"` + base + `/tenant/jwks"}`))
	})
	// A lying issuer.
	mux.HandleFunc("/liar/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"issuer":"https://victim.example","jwks_uri":"` + base + `/jwks"}`))
	})
	mux.HandleFunc("/httpjwks/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"issuer":"` + base + `/httpjwks","jwks_uri":"http://insecure.example/jwks"}`))
	})
	mux.HandleFunc("/nojwks/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"issuer":"` + base + `/nojwks"}`))
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	base = srv.URL
	f := &Fetcher{Client: srv.Client()}
	ctx := context.Background()

	m, err := f.Discover(ctx, base, false)
	if err != nil || m.JWKSURI != base+"/jwks" || !strings.HasSuffix(m.URL, "/openid-configuration") {
		t.Fatalf("oidc: %+v %v", m, err)
	}
	m, err = f.Discover(ctx, base+"/tenant", false)
	if err != nil || m.JWKSURI != base+"/tenant/jwks" || !strings.Contains(m.URL, "oauth-authorization-server") {
		t.Fatalf("rfc8414: %+v %v", m, err)
	}
	// One trailing slash: refused by Discover (for a token's iss), adopted
	// with the metadata's spelling by DiscoverGiven (for a typed issuer).
	if _, err := f.Discover(ctx, base+"/", false); err == nil || !strings.Contains(err.Error(), "spelled differently") {
		t.Errorf("Discover with trailing slash: %v", err)
	}
	m, err = f.DiscoverGiven(ctx, base+"/", false)
	if err != nil || m.Issuer != base || m.Given != base+"/" || m.JWKSURI != base+"/jwks" {
		t.Errorf("DiscoverGiven with trailing slash: %+v %v", m, err)
	}
	m, err = f.DiscoverGiven(ctx, base, false)
	if err != nil || m.Given != "" {
		t.Errorf("DiscoverGiven exact: %+v %v", m, err)
	}
	if _, err := f.DiscoverGiven(ctx, base+"/liar", false); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("DiscoverGiven liar: %v", err)
	}
	for issuer, want := range map[string]string{
		base + "/liar":     "does not match",
		base + "/httpjwks": "refusing non-https",
		base + "/nojwks":   "no jwks_uri",
		base + "/missing":  "404",
	} {
		if _, err := f.Discover(ctx, issuer, false); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", issuer, err, want)
		}
	}
}

func TestSameIssuer(t *testing.T) {
	same := [][2]string{
		{"https://idp.example", "https://idp.example/"},
		{"https://idp.example/tenant", "https://idp.example/tenant/"},
		{"https://idp.example", "HTTPS://IDP.Example"},
		{"https://idp.example", "https://idp.example:443/"},
		{"https://idp.example", "https://idp.example:/"},
		{"http://idp.example", "http://idp.example:80"},
		{"https://[::1]", "https://[::1]:443/"},
	}
	differ := [][2]string{
		{"https://idp.example", "http://idp.example"},
		{"https://idp.example", "https://idp.example:8443"},
		{"http://idp.example", "http://idp.example:443"},
		{"https://idp.example", "https://idp.example//"},
		{"https://idp.example/tenant", "https://idp.example/Tenant"},
		{"https://idp.example/a", "https://idp.example/a/../a"},
		{"https://idp.example/a b", "https://idp.example/a%20b/x"},
		{"https://idp.example/~a", "https://idp.example/%7Ea"},
		{"https://idp.example", "https://idp.example/?"},
		{"https://idp.example", "https://idp.example#"},
		{"https://idp.example", "https://u@idp.example"},
		{"https://bücher.example", "https://BÜCHER.example"},
		{"https://idp.example", "idp.example"},
		{"ftp://idp.example", "ftp://idp.example/"},
	}
	for _, c := range same {
		if !SameIssuer(c[0], c[1]) || !SameIssuer(c[1], c[0]) {
			t.Errorf("%q and %q: want same", c[0], c[1])
		}
	}
	for _, c := range differ {
		if SameIssuer(c[0], c[1]) || SameIssuer(c[1], c[0]) {
			t.Errorf("%q and %q: want different", c[0], c[1])
		}
	}
}

func TestPublicAddr(t *testing.T) {
	for _, a := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"} {
		if err := PublicAddr(netip.MustParseAddr(a)); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
	for _, a := range []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1",
		"0.0.0.0", "0.1.2.3", "224.0.0.1", "255.255.255.255", "198.18.0.1", "192.0.2.1",
		"::1", "::", "fd00::1", "fe80::1", "fec0::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
		"64:ff9b::a00:1", "2002:a00:1::", "2001:db8::1",
	} {
		if err := PublicAddr(netip.MustParseAddr(a)); err == nil {
			t.Errorf("%s: accepted", a)
		}
	}
}

// TestAddrFilter checks that URL hosts are vetted as written, and that a
// name is vetted again once resolved.
func TestAddrFilter(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	defer srv.Close()
	ctx := context.Background()
	f := &Fetcher{Client: srv.Client(), AddrFilter: PublicAddr}
	for _, u := range []string{srv.URL + "/jwks", "https://localhost/jwks", "https://a.localhost./jwks", "https://[::1]/jwks", "https://169.254.169.254/"} {
		if _, err := f.Get(ctx, u, true); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("%s: %v", u, err)
		}
	}
	// A name that resolves to loopback is refused at dial time.
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	f.resolveForTest = func(string) string { return "127.0.0.1:" + port }
	if _, err := f.Get(ctx, "https://public.example:"+port+"/jwks", true); err == nil || !strings.Contains(err.Error(), "refusing non-public") {
		t.Errorf("resolved to loopback: %v", err)
	}
	f.AddrFilter = nil
	if _, err := f.Get(ctx, srv.URL+"/jwks", true); err != nil {
		t.Errorf("unfiltered: %v", err)
	}
}

// TestCacheHTTPSOnly checks that a body that crossed plain http (here, an
// https URL redirecting to http under AllowHTTP) is never cached, so a
// later https-only lookup cannot be served it.
func TestCacheHTTPSOnly(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=3600")
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	defer plain.Close()
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/jwks", http.StatusFound)
	}))
	defer tls.Close()
	dir := filepath.Join(t.TempDir(), "cache")
	clk := &clock{time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)}
	u := tls.URL + "/jwks"

	insecure := &Fetcher{Client: tls.Client(), CacheDir: dir, Now: clk.now, AllowHTTP: true}
	if _, err := insecure.Get(context.Background(), u, false); err != nil {
		t.Fatal(err)
	}
	strict := &Fetcher{Client: tls.Client(), CacheDir: dir, Now: clk.now}
	if d, err := strict.Get(context.Background(), u, false); err == nil || (d != nil && d.Cached) {
		t.Errorf("https-only fetch was served an http-sourced body: %+v %v", d, err)
	}
}

func TestCachePolicy(t *testing.T) {
	if d, ok := freshness(http.Header{"Cache-Control": {"max-age=31536000"}}); !ok || d != MaxFresh {
		t.Errorf("max-age not capped: %v", d)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := checkPrivateDir(dir); err == nil && modeChecked {
		t.Error("a 0755 cache directory was accepted")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkPrivateDir(dir); err != nil {
		t.Error(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err == nil {
		if err := checkPrivateDir(link); err == nil {
			t.Error("a symlinked cache directory was accepted")
		}
	}
}

func TestCheckURLCredentials(t *testing.T) {
	f := &Fetcher{}
	err := f.checkURL("https://alice:hunter2@example.com/jwks")
	if err == nil || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "alice") {
		t.Errorf("got %v", err)
	}
}
