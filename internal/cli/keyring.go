package cli

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"go.pennock.tech/jwt/jose/jwk"
	"go.pennock.tech/jwt/jose/jws"
	"go.pennock.tech/jwt/keysrc"
)

// remoteOpts are the network key sources.
type remoteOpts struct {
	jwks            stringList
	issuer          string
	issuerFromToken bool
	allowPrivate    bool
	noCache         bool
}

func (r *remoteOpts) register(fs *optSet) {
	fs.Var(&r.jwks, "jwks", "JWK Set from `URL` (https) or file (repeatable)")
	fs.complete("jwks", "jwks-sources")
	fs.StringVar(&r.issuer, "issuer", "", "OIDC/OAuth issuer `URL`: discover its jwks_uri; the token's iss must match (unless --iss)")
	fs.complete("issuer", "issuer-urls")
	fs.BoolVar(&r.issuerFromToken, "issuer-from-token", false, "discover keys from the token's own iss (shows only that the named issuer signed it)")
	fs.BoolVar(&r.allowPrivate, "allow-private-hosts", false, "let --issuer-from-token fetch from loopback, private and link-local hosts")
	fs.BoolVar(&r.noCache, "no-cache", false, "do not read or write the HTTP cache")
}

func (r *remoteOpts) any() bool {
	return len(r.jwks) > 0 || r.issuer != "" || r.issuerFromToken
}

// isURL reports whether an argument names a URL rather than a file.  The
// scheme is case-insensitive (RFC 3986 §3.1), as it is to the fetcher.
func isURL(s string) bool {
	return hasPrefixFold(s, "https://") || hasPrefixFold(s, "http://")
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// respelled says that --issuer was given in another spelling than its
// metadata's, and which one tokens must carry.
func respelled(m *keysrc.Metadata) string {
	return fmt.Sprintf("--issuer %q: its metadata spells it %q; using that, so a token's iss must match it exactly", m.Given, m.Issuer)
}

// remoteSet is one JWK Set URL and what it last yielded.
type remoteSet struct {
	f         *keysrc.Fetcher
	url       string
	keys      []*jwk.Key
	cached    bool
	refreshed bool
}

// keyring holds the keys for a verify run: static keys from files and
// secrets, plus JWK Sets fetched by URL.
type keyring struct {
	f *keysrc.Fetcher
	// tf fetches for --issuer-from-token when --iss does not pin the
	// issuer: the token chose the host, so unless --allow-private-hosts,
	// it may not be the local machine or network.
	tf      *keysrc.Fetcher
	static  []*jwk.Key
	remotes []*remoteSet
	// byIssuer caches --issuer-from-token lookups.
	byIssuer map[string][]*remoteSet
	notes    []string
	env      *Env
}

func newFetcher(env *Env, insecureHTTP, verbose, noCache bool) *keysrc.Fetcher {
	f := &keysrc.Fetcher{Client: env.HTTPClient, AllowHTTP: insecureHTTP, Now: env.Now}
	if verbose {
		f.Log = func(format string, args ...any) { warnf(env, format, args...) }
	}
	if !noCache && env.CacheDir != nil {
		if d, err := env.CacheDir(); err == nil && d != "" {
			f.CacheDir = filepath.Join(d, "jwt")
		}
	}
	return f
}

// loadRemote fetches a JWK Set, recording it in the ring.
func (k *keyring) loadRemote(f *keysrc.Fetcher, u string, refresh bool) (*remoteSet, error) {
	set, doc, err := f.JWKS(context.Background(), u, refresh)
	if err != nil {
		return nil, err
	}
	for _, s := range set.Skipped {
		k.notes = append(k.notes, "JWKS <"+u+">: skipped "+s)
	}
	rs := &remoteSet{f: f, url: u, cached: doc.Cached, refreshed: refresh}
	rs.keys = k.setKeys("JWKS <"+u+">", set.Keys)
	return rs, nil
}

// setKeys keeps the public halves of a JWK Set's keys.  HMAC (oct) keys are
// skipped with a note: a key set is published, so a secret in one is no
// secret, and accepting it would let anyone who reads the set forge
// tokens.  HMAC keys come only from --key, --secret-file or --secret-env.
func (k *keyring) setKeys(src string, keys []*jwk.Key) []*jwk.Key {
	var out []*jwk.Key
	for _, key := range keys {
		if key.KTY == "oct" {
			k.notes = append(k.notes, fmt.Sprintf("%s: skipped an HMAC (oct) key: a key set is public, so it cannot hold a secret; give HMAC keys with --key, --secret-file or --secret-env", src))
			continue
		}
		out = append(out, key.Public())
	}
	return out
}

// setup loads every source that does not depend on the token.  It returns
// the expected issuer from --issuer, if any.
func (k *keyring) setup(ko *keyOpts, ro *remoteOpts) (issuer string, status []string, err error) {
	if ko.any() {
		keys, notes, err := ko.load(k.env, true)
		k.notes = append(k.notes, notes...)
		if err != nil {
			return "", nil, err
		}
		k.static = keys
	}
	for _, j := range ro.jwks {
		if !isURL(j) {
			data, err := readNamed(k.env, j)
			if err != nil {
				return "", nil, fmt.Errorf("--jwks %w", err)
			}
			set, err := jwk.ParseSet(data)
			if err != nil {
				return "", nil, fmt.Errorf("%s: %w", j, err)
			}
			for _, s := range set.Skipped {
				k.notes = append(k.notes, j+": skipped "+s)
			}
			for _, key := range set.Keys {
				key.Source = j
				k.notes = append(k.notes, keyNotes(k.env, key)...)
			}
			k.static = append(k.static, k.setKeys(j, set.Keys)...)
			continue
		}
		rs, err := k.loadRemote(k.f, j, false)
		if err != nil {
			return "", nil, err
		}
		k.remotes = append(k.remotes, rs)
		status = append(status, describeRemote(rs))
	}
	if ro.issuer != "" {
		m, err := k.f.DiscoverGiven(context.Background(), ro.issuer, false)
		if err != nil {
			return "", nil, err
		}
		if m.Given != "" {
			warnf(k.env, "%s", respelled(m))
		}
		status = append(status, fmt.Sprintf("issuer %s: metadata from %s", m.Issuer, m.URL))
		rs, err := k.loadRemote(k.f, m.JWKSURI, false)
		if err != nil {
			return "", nil, err
		}
		k.remotes = append(k.remotes, rs)
		status = append(status, describeRemote(rs))
		issuer = m.Issuer
	}
	return issuer, status, nil
}

func describeRemote(rs *remoteSet) string {
	how := "fetched"
	if rs.cached {
		how = "cached"
	}
	return fmt.Sprintf("keys: %d from JWKS <%s> (%s)", len(rs.keys), rs.url, how)
}

// keys returns the candidate keys for t.  With --issuer-from-token it
// discovers the token's issuer first, unless wantIss (from --iss) rules
// that issuer out: a token must not send us to a server of its choosing
// only to be refused.
func (k *keyring) keys(t *jws.Token, fromToken bool, wantIss string) ([]*jwk.Key, []*remoteSet, []string, error) {
	out := append([]*jwk.Key(nil), k.static...)
	sets := append([]*remoteSet(nil), k.remotes...)
	var status []string
	if fromToken {
		iss, err := tokenIssuer(t)
		if err != nil {
			return nil, nil, nil, &jws.Error{Kind: jws.KindKey, Err: fmt.Errorf("--issuer-from-token: %w", err)}
		}
		if wantIss != "" && iss != wantIss {
			return nil, nil, nil, &jws.Error{Kind: jws.KindKey, Err: fmt.Errorf("--issuer-from-token: the token's iss %q is not the expected %q, so its keys were not fetched", iss, wantIss)}
		}
		status = append(status, fmt.Sprintf("WARNING: KEYS CHOSEN BY THE TOKEN: discovered from its own iss %q (--issuer-from-token); this shows only that that issuer signed it", iss))
		rss, ok := k.byIssuer[iss]
		if !ok {
			f := k.f
			if wantIss == "" && k.tf != nil {
				f = k.tf
			}
			m, err := f.Discover(context.Background(), iss, false)
			if err != nil {
				return nil, nil, status, &jws.Error{Kind: jws.KindKey, Err: err}
			}
			rs, err := k.loadRemote(f, m.JWKSURI, false)
			if err != nil {
				return nil, nil, status, &jws.Error{Kind: jws.KindKey, Err: err}
			}
			rss = []*remoteSet{rs}
			k.byIssuer[iss] = rss
		}
		sets = append(sets, rss...)
		for _, rs := range rss {
			status = append(status, describeRemote(rs))
		}
	}
	for _, rs := range sets {
		out = append(out, rs.keys...)
	}
	return out, sets, status, nil
}

// refresh refetches cached sets once, for key rotation.  It reports
// whether anything was refetched.
func (k *keyring) refresh(sets []*remoteSet) (bool, error) {
	did := false
	for _, rs := range sets {
		if !rs.cached || rs.refreshed {
			continue
		}
		n, err := k.loadRemote(rs.f, rs.url, true)
		if err != nil {
			return did, err
		}
		*rs = *n
		did = true
	}
	return did, nil
}

func tokenIssuer(t *jws.Token) (string, error) {
	var c struct {
		Iss *string `json:"iss"`
	}
	if err := json.Unmarshal(t.PayloadBytes, &c); err != nil {
		return "", fmt.Errorf("payload is not a claims set: %w", err)
	}
	if c.Iss == nil || *c.Iss == "" {
		return "", errors.New("token has no iss")
	}
	return *c.Iss, nil
}
