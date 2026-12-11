// Package extract finds JWTs (compact JWS and JWE) in free text: HTTP
// headers as curl -v or a browser's "Copy as cURL" gives them, cookies
// (reassembling chunked ones), URLs, form bodies and JSON.  Each token
// comes with a label saying where it was found.  Values that are not
// tokens are never returned: cookies and headers hold other secrets.
package extract

import (
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Item is one token found, or (with no Token) a cookie with notes.
type Item struct {
	Label string
	Token string
	// Notes are observations about where the token was found, eg a
	// cookie's attributes; those that are problems start "WARNING:".
	Notes []string
	// Also lists the other places the same token was found.
	Also []string
}

// Options adjust a scan.
type Options struct {
	// Now is the time cookie lifetimes are judged against.
	Now time.Time
}

// candidate matches a run of three or five base64url segments.  A JWS may
// have an empty payload (detached content), a JWE an empty encrypted key.
var candidate = regexp.MustCompile(`[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+)?`)

// header matches an HTTP header line.
var header = regexp.MustCompile(`^([A-Za-z0-9!#$%&'*+.^_|~-]+):\s*(.*?)\s*$`)

// curlArg matches a curl option that carries a header or cookies.
var curlArg = regexp.MustCompile(`(?:^|\s)(-H|--header|-b|--cookie)\s+(?:'([^']*)'|"((?:[^"\\]|\\.)*)"|\$'((?:[^'\\]|\\.)*)')`)

// context matches what commonly precedes a token: a JSON member name or a
// name= (query, form, cookie, config).
var context = regexp.MustCompile(`(?:"([A-Za-z0-9_.:-]{1,64})"\s*:\s*"|([A-Za-z0-9_.:-]{1,64})=)$`)

// chunk matches a chunked cookie's name: Auth.js and Supabase split a large
// value across name.0, name.1, ...
var chunk = regexp.MustCompile(`^(.+)\.([0-9]{1,3})$`)

type scanner struct {
	opt   Options
	items []*Item
	seen  map[string]*Item
}

// Scan finds the tokens in text.
func Scan(text string, opt Options) []Item {
	s := &scanner{opt: opt, seen: map[string]*Item{}}
	type hdr struct {
		name, value string
		line        int
	}
	var headers []hdr
	var plain []struct {
		text string
		line int
	}
	for i, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		n := i + 1
		if m := curlArg.FindAllStringSubmatch(line, -1); m != nil {
			for _, a := range m {
				v := a[2] + a[3] + a[4]
				if a[1] == "-b" || a[1] == "--cookie" {
					headers = append(headers, hdr{"Cookie", v, n})
				} else if h := header.FindStringSubmatch(v); h != nil {
					headers = append(headers, hdr{h[1], h[2], n})
				}
			}
			// The rest of the command (its URL, a --data body).
			plain = append(plain, struct {
				text string
				line int
			}{curlArg.ReplaceAllString(line, " "), n})
			continue
		}
		// curl -v marks request lines "> ", response lines "< ".
		l := strings.TrimLeft(line, " \t")
		if len(l) > 1 && (l[0] == '>' || l[0] == '<') && l[1] == ' ' {
			l = l[2:]
		}
		if h := header.FindStringSubmatch(l); h != nil && !strings.HasPrefix(h[2], "//") {
			headers = append(headers, hdr{h[1], h[2], n})
			continue
		}
		plain = append(plain, struct {
			text string
			line int
		}{line, n})
	}

	var cookies []cookie
	for _, h := range headers {
		switch strings.ToLower(h.name) {
		case "cookie":
			for _, c := range parseCookieHeader(h.value) {
				c.where = fmt.Sprintf("Cookie header, line %d", h.line)
				cookies = append(cookies, c)
			}
		case "set-cookie":
			if c, ok := parseSetCookie(h.value); ok {
				c.where = fmt.Sprintf("Set-Cookie, line %d", h.line)
				cookies = append(cookies, c)
			}
		case "authorization", "proxy-authorization":
			scheme, cred, _ := strings.Cut(h.value, " ")
			s.text(strings.TrimSpace(cred), fmt.Sprintf("%s header (%s), line %d", h.name, scheme, h.line), nil)
		default:
			s.text(h.value, fmt.Sprintf("header %q, line %d", h.name, h.line), nil)
		}
	}
	for _, c := range reassemble(cookies) {
		s.cookie(c)
	}
	for _, p := range plain {
		s.text(p.text, fmt.Sprintf("line %d", p.line), nil)
	}
	out := make([]Item, len(s.items))
	for i, it := range s.items {
		out[i] = *it
	}
	return out
}

// text finds the tokens in t, labelled by where, with the name before each
// (a JSON member, a query or form parameter) when there is one.
func (s *scanner) text(t, where string, notes func(tok string) []string) int {
	found := 0
	for _, loc := range candidate.FindAllStringIndex(t, -1) {
		tok, ok := validate(t[loc[0]:loc[1]])
		if !ok {
			continue
		}
		label := where
		if m := context.FindStringSubmatch(t[:loc[0]]); m != nil {
			label = fmt.Sprintf("%q in %s", m[1]+m[2], where)
		}
		var n []string
		if notes != nil {
			n = notes(tok)
		}
		s.add(label, tok, n)
		found++
	}
	// Tokens inside a URL may be percent-encoded (rarely: base64url needs
	// no escaping), and a fragment is a query string too.
	for _, u := range urlRE.FindAllString(t, -1) {
		if !strings.Contains(u, "%") {
			continue
		}
		if dec, err := url.QueryUnescape(u); err == nil && dec != u {
			for _, loc := range candidate.FindAllStringIndex(dec, -1) {
				if tok, ok := validate(dec[loc[0]:loc[1]]); ok {
					label := where + " (URL-decoded)"
					if m := context.FindStringSubmatch(dec[:loc[0]]); m != nil {
						label = fmt.Sprintf("%q in %s (URL-decoded)", m[1]+m[2], where)
					}
					s.add(label, tok, nil)
					found++
				}
			}
		}
	}
	return found
}

var urlRE = regexp.MustCompile(`https?://\S+|[?#][^\s"']+`)

func (s *scanner) add(label, tok string, notes []string) {
	if it, ok := s.seen[tok]; ok {
		it.Also = append(it.Also, label)
		for _, n := range notes {
			it.Notes = append(it.Notes, n+" ("+label+")")
		}
		return
	}
	it := &Item{Label: label, Token: tok, Notes: notes}
	s.seen[tok] = it
	s.items = append(s.items, it)
}

// validate checks that c starts with a JOSE header and returns the token:
// three segments for a JWS, five for a JWE (whose header has "enc").
func validate(c string) (string, bool) {
	seg := strings.Split(c, ".")
	b, err := base64.RawURLEncoding.DecodeString(seg[0])
	if err != nil {
		return "", false
	}
	var h map[string]any
	if json.Unmarshal(b, &h) != nil {
		return "", false
	}
	if _, ok := h["alg"].(string); !ok {
		return "", false
	}
	_, jwe := h["enc"].(string)
	switch {
	case jwe && len(seg) == 5:
		return c, true
	case !jwe:
		return strings.Join(seg[:3], "."), true
	}
	return "", false
}

// cookie is one cookie from a Cookie or Set-Cookie header.
type cookie struct {
	name, value string
	where       string
	set         bool // from Set-Cookie: attrs apply
	attrs       map[string]string
	chunks      int // >0: reassembled from this many chunks
	missing     []int
}

func parseCookieHeader(v string) []cookie {
	var out []cookie
	for p := range strings.SplitSeq(v, ";") {
		name, val, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok || name == "" {
			continue
		}
		out = append(out, cookie{name: name, value: strings.Trim(val, `"`)})
	}
	return out
}

func parseSetCookie(v string) (cookie, bool) {
	parts := strings.Split(v, ";")
	name, val, ok := strings.Cut(strings.TrimSpace(parts[0]), "=")
	if !ok || name == "" {
		return cookie{}, false
	}
	c := cookie{name: name, value: strings.Trim(val, `"`), set: true, attrs: map[string]string{}}
	for _, p := range parts[1:] {
		k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
		if k != "" {
			c.attrs[strings.ToLower(k)] = v
		}
	}
	return c, true
}

// reassemble joins chunked cookies (name.0, name.1, ...) from the same
// header kind into one, in order, noting any missing chunk.
func reassemble(cs []cookie) []cookie {
	type key struct {
		base string
		set  bool
	}
	groups := map[key][]cookie{}
	var order []key
	var out []cookie
	for _, c := range cs {
		m := chunk.FindStringSubmatch(c.name)
		if m == nil {
			out = append(out, c)
			continue
		}
		k := key{m[1], c.set}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], c)
	}
	for _, k := range order {
		g := groups[k]
		idx := func(c cookie) int { n, _ := strconv.Atoi(chunk.FindStringSubmatch(c.name)[2]); return n }
		slices.SortStableFunc(g, func(a, b cookie) int { return idx(a) - idx(b) })
		if idx(g[0]) != 0 {
			// Not a chunk series (no .0): keep each cookie as it is.
			out = append(out, g...)
			continue
		}
		joined := g[0]
		joined.name = k.base
		var b strings.Builder
		next := 0
		for _, c := range g {
			for ; next < idx(c); next++ {
				joined.missing = append(joined.missing, next)
			}
			if idx(c) == next {
				b.WriteString(c.value)
				next++
			}
		}
		joined.value = b.String()
		joined.chunks = len(g)
		out = append(out, joined)
	}
	return out
}

// cookie scans one cookie's value, unwrapping the encodings that session
// libraries use, and checks its attributes.
func (s *scanner) cookie(c cookie) {
	where := fmt.Sprintf("cookie %q (%s)", c.name, c.where)
	if c.chunks > 0 {
		where = fmt.Sprintf("cookie %q (%s; reassembled from %d chunks)", c.name, c.where, c.chunks)
	}
	var notes []string
	for _, m := range c.missing {
		notes = append(notes, fmt.Sprintf("WARNING: chunk %s.%d is missing, so the value is incomplete", c.name, m))
	}
	attrNotes := func(tok string) []string { return append(slices.Clone(notes), s.setCookieNotes(c, tok)...) }
	value := c.value
	if strings.Contains(value, "%") {
		if dec, err := url.QueryUnescape(value); err == nil {
			value = dec
		}
	}
	if rest, ok := strings.CutPrefix(value, "base64-"); ok {
		// @supabase/ssr: "base64-" and the base64url of a JSON session.
		if dec, err := decodeAnyBase64(rest); err == nil {
			value = string(dec)
			where += ", base64- prefix decoded"
		}
	}
	if s.text(value, where, attrNotes) == 0 {
		// Not a token: say nothing of the value, but report the cookie's
		// problems.
		if n := attrNotes(""); hasWarning(n) {
			s.items = append(s.items, &Item{Label: where + " (not a JWT; value not shown)", Notes: n})
		}
	}
}

func hasWarning(notes []string) bool {
	return slices.ContainsFunc(notes, func(n string) bool { return strings.HasPrefix(n, "WARNING:") })
}

func decodeAnyBase64(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// maxCookie is the most a browser keeps of a cookie's name and value
// (RFC 6265bis §5.6).
const maxCookie = 4096

// setCookieNotes checks a cookie: its size, and for a Set-Cookie its
// attributes and its lifetime against the token's exp (tok may be "").
func (s *scanner) setCookieNotes(c cookie, tok string) []string {
	var n []string
	if size := len(c.name) + len(c.value); size > maxCookie && c.chunks == 0 {
		n = append(n, fmt.Sprintf("WARNING: the cookie's name and value are %d bytes; browsers drop a cookie over %d bytes without telling the server", size, maxCookie))
	}
	if !c.set {
		return n
	}
	_, secure := c.attrs["secure"]
	_, httpOnly := c.attrs["httponly"]
	path, hasPath := c.attrs["path"]
	_, hasDomain := c.attrs["domain"]
	switch {
	case strings.HasPrefix(c.name, "__Host-"):
		if !secure || hasDomain || !hasPath || path != "/" {
			n = append(n, "WARNING: a __Host- cookie needs Secure, Path=/ and no Domain, or browsers reject it")
		}
	case strings.HasPrefix(c.name, "__Secure-"):
		if !secure {
			n = append(n, "WARNING: a __Secure- cookie needs Secure, or browsers reject it")
		}
	}
	if strings.EqualFold(c.attrs["samesite"], "none") && !secure {
		n = append(n, "WARNING: SameSite=None needs Secure, or browsers reject the cookie")
	}
	if tok != "" && !secure {
		n = append(n, "WARNING: not Secure: the token can be sent over plain http")
	}
	if tok != "" && !httpOnly {
		n = append(n, "not HttpOnly: page scripts can read the token")
	}
	if tok == "" {
		return n
	}
	exp, ok := tokenExp(tok)
	if !ok {
		return n
	}
	var ends time.Time
	switch {
	case c.attrs["max-age"] != "":
		if secs, err := strconv.ParseInt(c.attrs["max-age"], 10, 64); err == nil {
			ends = s.opt.Now.Add(time.Duration(secs) * time.Second)
		}
	case c.attrs["expires"] != "":
		if t, err := http.ParseTime(c.attrs["expires"]); err == nil {
			ends = t
		}
	}
	switch {
	case exp.Before(s.opt.Now):
		n = append(n, "WARNING: the token expired at "+exp.UTC().Format(time.RFC3339)+", so the browser keeps sending an expired token")
	case ends.IsZero():
		n = append(n, "a session cookie: the browser keeps sending it until it closes, after the token expires at "+exp.UTC().Format(time.RFC3339))
	case ends.After(exp.Add(time.Minute)):
		n = append(n, fmt.Sprintf("the cookie outlives the token by %s: after %s the browser sends an expired token", human(ends.Sub(exp)), exp.UTC().Format(time.RFC3339)))
	case ends.Before(exp.Add(-time.Minute)):
		n = append(n, fmt.Sprintf("the cookie expires %s before the token does, so the session ends at %s, not at the token's exp", human(exp.Sub(ends)), ends.UTC().Format(time.RFC3339)))
	}
	return n
}

// tokenExp returns a JWS's exp claim.
func tokenExp(tok string) (time.Time, bool) {
	seg := strings.Split(tok, ".")
	if len(seg) != 3 {
		return time.Time{}, false
	}
	b, err := base64.RawURLEncoding.DecodeString(seg[1])
	if err != nil {
		return time.Time{}, false
	}
	var c struct {
		Exp *float64 `json:"exp"`
	}
	if json.Unmarshal(b, &c, json.RejectUnknownMembers(false)) != nil || c.Exp == nil {
		return time.Time{}, false
	}
	return time.Unix(int64(*c.Exp), 0), true
}

// human renders a positive duration briefly: "3d", "5h", "12m".
func human(d time.Duration) string {
	switch {
	case d >= 72*time.Hour:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	case d >= 3*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	case d >= time.Minute:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	return d.Round(time.Second).String()
}
