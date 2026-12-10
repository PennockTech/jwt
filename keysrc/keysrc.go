// Package keysrc fetches verification keys: JWK Sets by URL and OAuth/OIDC
// issuer metadata (OpenID Connect Discovery 1.0, RFC 8414), with an HTTP
// cache that honours Cache-Control and revalidates with ETag and
// Last-Modified.
//
// Nothing here follows URLs chosen by a token (jku, x5u); callers pass only
// URLs the user gave, or the issuer metadata's jwks_uri.
package keysrc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.pennock.tech/jwt/jose/jwk"
)

// MaxBody is the largest response accepted.
const MaxBody = 1 << 20

// UserAgent identifies this tool; it carries no user information.
const UserAgent = "jwt-cli (go.pennock.tech/jwt)"

// Fetcher retrieves documents over HTTPS with an optional on-disk cache.
type Fetcher struct {
	Client *http.Client
	// CacheDir, if set, holds cached responses.  Created 0700 if missing.
	CacheDir string
	// AllowHTTP permits http:// URLs (and redirects to them).
	AllowHTTP bool
	Now       func() time.Time
	// Log, if set, receives progress messages (for -v).
	Log func(format string, args ...any)
}

func (f *Fetcher) logf(format string, args ...any) {
	if f.Log != nil {
		f.Log(format, args...)
	}
}

func (f *Fetcher) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

// checkURL refuses anything but https (and http when allowed), and any URL
// with a user name or password: those would be echoed in messages and
// stored in the cache.
func (f *Fetcher) checkURL(u string) error {
	p, err := url.Parse(u)
	if err != nil {
		return errors.New("not a valid URL")
	}
	if p.User != nil {
		return errors.New("refusing a URL with a user name or password (not shown)")
	}
	// Without a scheme, "user:pass@host" parses as scheme "user", so a URL
	// with an @ in it is not shown in these messages.
	shown := fmt.Sprintf("%q", u)
	if strings.Contains(u, "@") {
		shown = "(not shown: it has an @ in it)"
	}
	switch {
	case p.Scheme == "https":
	case p.Scheme == "http" && f.AllowHTTP:
	default:
		return fmt.Errorf("refusing non-https URL %s (use --insecure-http to allow http)", shown)
	}
	if p.Host == "" {
		return fmt.Errorf("URL %s has no host", shown)
	}
	return nil
}

func (f *Fetcher) client() *http.Client {
	c := http.Client{Timeout: 30 * time.Second}
	if f.Client != nil {
		c = *f.Client
	}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return f.checkURL(req.URL.String())
	}
	return &c
}

// Doc is a fetched document.
type Doc struct {
	URL  string
	Body []byte
	// Cached: served from the cache, either fresh or after a 304.
	Cached bool
	// Fetched is when the body was last retrieved from the origin.
	Fetched time.Time
}

type cacheMeta struct {
	URL          string    `json:"url"`
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	Fetched      time.Time `json:"fetched"`
	Expires      time.Time `json:"expires"`
	// HTTPS is true when every hop to the stored body was https.  Entries
	// without it are never used: a body fetched under AllowHTTP must not
	// satisfy a later https-only lookup.
	HTTPS bool `json:"https"`
}

// MaxFresh caps how long a cached response is used without revalidation,
// whatever the server's Cache-Control says.
const MaxFresh = 24 * time.Hour

// cachePath names the single file holding one entry: a line of JSON
// metadata, then the body.
func (f *Fetcher) cachePath(u string) string {
	h := sha256.Sum256([]byte(u))
	return filepath.Join(f.CacheDir, hex.EncodeToString(h[:16])+".cache")
}

// cacheDirOK creates the cache directory if needed and checks that it is a
// real directory that only this user can write (see checkPrivateDir).
func (f *Fetcher) cacheDirOK() bool {
	if f.CacheDir == "" {
		return false
	}
	if err := os.MkdirAll(f.CacheDir, 0o700); err != nil {
		f.logf("cache: %v", err)
		return false
	}
	if err := checkPrivateDir(f.CacheDir); err != nil {
		f.logf("cache not used: %v", err)
		return false
	}
	return true
}

func (f *Fetcher) readCache(u string) (*cacheMeta, []byte) {
	if !f.cacheDirOK() {
		return nil, nil
	}
	data, err := os.ReadFile(f.cachePath(u))
	if err != nil {
		return nil, nil
	}
	head, body, ok := bytes.Cut(data, []byte("\n"))
	var m cacheMeta
	if !ok || json.Unmarshal(head, &m) != nil || m.URL != u || !m.HTTPS {
		return nil, nil
	}
	return &m, body
}

func (f *Fetcher) writeCache(m *cacheMeta, body []byte) {
	if !m.HTTPS || !f.cacheDirOK() {
		return
	}
	mb, err := json.Marshal(m)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(f.CacheDir, ".tmp-*")
	if err != nil {
		f.logf("cache: %v", err)
		return
	}
	_, werr := tmp.Write(append(append(mb, '\n'), body...))
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmp.Name())
		f.logf("cache: writing %s failed", tmp.Name())
		return
	}
	if err := os.Rename(tmp.Name(), f.cachePath(m.URL)); err != nil {
		_ = os.Remove(tmp.Name())
		f.logf("cache: %v", err)
	}
}

// freshness returns how long a response may be used without revalidation,
// and whether it may be stored at all.
func freshness(h http.Header) (time.Duration, bool) {
	cc := strings.ToLower(h.Get("Cache-Control"))
	var maxAge time.Duration
	haveMaxAge := false
	for d := range strings.SplitSeq(cc, ",") {
		d = strings.TrimSpace(d)
		switch {
		case d == "no-store":
			return 0, false
		case d == "no-cache":
			return 0, true
		case strings.HasPrefix(d, "max-age="):
			if n, err := strconv.Atoi(strings.TrimPrefix(d, "max-age=")); err == nil && n >= 0 {
				maxAge, haveMaxAge = time.Duration(n)*time.Second, true
			}
		}
	}
	if haveMaxAge {
		if age, err := strconv.Atoi(h.Get("Age")); err == nil && age > 0 {
			maxAge -= time.Duration(age) * time.Second
		}
		return min(max(maxAge, 0), MaxFresh), true
	}
	if exp := h.Get("Expires"); exp != "" {
		if t, err := http.ParseTime(exp); err == nil {
			if d, err := http.ParseTime(h.Get("Date")); err == nil {
				return min(max(t.Sub(d), 0), MaxFresh), true
			}
		}
		return 0, true
	}
	// No explicit freshness: store, but revalidate every time.
	return 0, true
}

// Get fetches u, using the cache when it is fresh.  refresh forces a
// request to the origin (conditional, when the cache has validators).
func (f *Fetcher) Get(ctx context.Context, u string, refresh bool) (*Doc, error) {
	if err := f.checkURL(u); err != nil {
		return nil, err
	}
	m, cached := f.readCache(u)
	now := f.now()
	if m != nil && !refresh && now.Before(m.Expires) {
		f.logf("using cached <%s> (fetched %s, fresh until %s)", u, m.Fetched.Format(time.RFC3339), m.Expires.Format(time.RFC3339))
		return &Doc{URL: u, Body: cached, Cached: true, Fetched: m.Fetched}, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "application/json, application/jwk-set+json;q=0.9, */*;q=0.1")
	if m != nil {
		if m.ETag != "" {
			req.Header.Set("If-None-Match", m.ETag)
		}
		if m.LastModified != "" {
			req.Header.Set("If-Modified-Since", m.LastModified)
		}
	}
	f.logf("fetching <%s>", u)
	resp, err := f.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	fresh, storable := freshness(resp.Header)
	// The body is cacheable only if it never crossed plain http.
	allHTTPS := resp.Request != nil
	for r := resp.Request; r != nil; {
		if r.URL.Scheme != "https" {
			allHTTPS = false
		}
		if r.Response == nil {
			break
		}
		r = r.Response.Request
	}

	if resp.StatusCode == http.StatusNotModified && m != nil {
		f.logf("<%s> not modified", u)
		m.Expires = now.Add(fresh)
		m.HTTPS = m.HTTPS && allHTTPS
		if storable {
			f.writeCache(m, cached)
		}
		return &Doc{URL: u, Body: cached, Cached: true, Fetched: m.Fetched}, nil
	}
	if resp.StatusCode != http.StatusOK {
		// Not resp.Status: its reason phrase is the server's own text.
		return nil, fmt.Errorf("GET %s: HTTP %d %s", u, resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", u, err)
	}
	if len(body) > MaxBody {
		return nil, fmt.Errorf("GET %s: response larger than %d bytes", u, MaxBody)
	}
	if storable {
		f.writeCache(&cacheMeta{
			URL: u, ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified"),
			Fetched: now, Expires: now.Add(fresh), HTTPS: allHTTPS,
		}, body)
	}
	return &Doc{URL: u, Body: body, Fetched: now}, nil
}

// JWKS fetches and parses a JWK Set.  Each key's Source names the URL.
func (f *Fetcher) JWKS(ctx context.Context, u string, refresh bool) (*jwk.Set, *Doc, error) {
	d, err := f.Get(ctx, u, refresh)
	if err != nil {
		return nil, nil, err
	}
	set, err := jwk.ParseSet(d.Body)
	if err != nil {
		return nil, d, fmt.Errorf("JWK Set from %s: %w", u, err)
	}
	for _, k := range set.Keys {
		k.Source = "JWKS <" + u + ">"
	}
	return set, d, nil
}

// Metadata is the subset of issuer metadata used here.
type Metadata struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
	// SigningAlgs is OIDC's id_token_signing_alg_values_supported, shown
	// for information only.
	SigningAlgs []string `json:"id_token_signing_alg_values_supported,omitempty"`

	// URL is where the metadata was found.
	URL string `json:"-"`
}

// metadataURLs returns the discovery URLs for an issuer, in the order to
// try: OpenID Connect Discovery §4, then RFC 8414 §3.1 (which inserts the
// well-known segment between host and path).
func metadataURLs(issuer string) ([]string, error) {
	p, err := url.Parse(issuer)
	if err != nil {
		return nil, err
	}
	if p.RawQuery != "" || p.Fragment != "" {
		return nil, fmt.Errorf("issuer %q must not have a query or fragment", issuer)
	}
	oidc := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
	path := strings.TrimSuffix(p.EscapedPath(), "/")
	oauth := p.Scheme + "://" + p.Host + "/.well-known/oauth-authorization-server" + path
	if oauth == oidc {
		return []string{oidc}, nil
	}
	return []string{oidc, oauth}, nil
}

// Discover fetches issuer metadata.  The metadata's issuer must equal the
// requested issuer exactly (OIDC Discovery §4.3, RFC 8414 §3.3), or an
// attacker controlling one could vouch for another.
func (f *Fetcher) Discover(ctx context.Context, issuer string, refresh bool) (*Metadata, error) {
	if err := f.checkURL(issuer); err != nil {
		return nil, fmt.Errorf("issuer: %w", err)
	}
	urls, err := metadataURLs(issuer)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, u := range urls {
		d, err := f.Get(ctx, u, refresh)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var m Metadata
		if err := json.Unmarshal(d.Body, &m); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", u, err))
			continue
		}
		m.URL = u
		if m.Issuer != issuer {
			return nil, fmt.Errorf("%s: metadata issuer %q does not match %q", u, m.Issuer, issuer)
		}
		if m.JWKSURI == "" {
			return nil, fmt.Errorf("%s: metadata has no jwks_uri", u)
		}
		if err := f.checkURL(m.JWKSURI); err != nil {
			return nil, fmt.Errorf("%s: jwks_uri: %w", u, err)
		}
		return &m, nil
	}
	return nil, fmt.Errorf("issuer metadata for %s: %w", issuer, errors.Join(errs...))
}
