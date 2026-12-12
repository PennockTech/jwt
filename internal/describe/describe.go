// Package describe produces the human-oriented comments attached to JOSE
// headers and JWT claims: readable times for NumericDate fields, and
// ALL-CAPS-prefixed warnings for anything risky or malformed.
package describe

import (
	"crypto/x509"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"math"
	"math/big"
	"strings"
	"time"

	"go.pennock.tech/jwt/internal/jsonc"
	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/jose/jwk"
	"go.pennock.tech/jwt/jose/x5c"
)

// Patterns is a set of JSON Pointer patterns; a "*" segment matches any
// single member name or array index.  A bare name "x" means "/x".
type Patterns []string

// DefaultPayloadTimes are the claims treated as NumericDate by default:
// RFC 7519 iat/exp/nbf, plus OIDC auth_time and updated_at.
var DefaultPayloadTimes = Patterns{"/iat", "/exp", "/nbf", "/auth_time", "/updated_at"}

// DefaultHeaderTimes covers header copies of time claims (RFC 7519 §5.3).
var DefaultHeaderTimes = Patterns{"/iat", "/exp", "/nbf"}

// NATSTimes are the NATS JWT fields holding Unix times.
var NATSTimes = Patterns{"/nats/revocations/*", "/nats/exports/*/revocations/*"}

// Match reports whether path matches any pattern.
func (ps Patterns) Match(path jsonc.Path) bool {
	for _, pat := range ps {
		if !strings.HasPrefix(pat, "/") {
			pat = "/" + pat
		}
		segs := strings.Split(pat[1:], "/")
		if len(segs) != len(path) {
			continue
		}
		ok := true
		for i, s := range segs {
			s = strings.NewReplacer("~1", "/", "~0", "~").Replace(s)
			if s != "*" && s != path[i] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// Clock settings for time comments.
type Clock struct {
	Now    time.Time
	Loc    *time.Location // nil means UTC
	Leeway time.Duration
}

// maxPlausible is 9999-12-31T23:59:59Z.
const maxPlausible = 253402300799

// TimeComment describes a NumericDate value.  field is the member name, used
// to decide validity wording for exp and nbf.
func TimeComment(raw jsontext.Value, field string, c Clock) []string {
	if raw == nil {
		return []string{"WARNING: expected a NumericDate, found an object or array"}
	}
	if raw.Kind() != '0' {
		return []string{fmt.Sprintf("WARNING: expected a NumericDate (number), found %s", kindName(raw.Kind()))}
	}
	f, _, err := big.ParseFloat(string(raw), 10, 64, big.ToNearestEven)
	if err != nil {
		return []string{"WARNING: unparseable number"}
	}
	secs, _ := f.Float64()
	if !math.IsInf(secs, 0) && secs > maxPlausible && secs/1000 <= maxPlausible && secs >= 1e11 {
		ms := time.UnixMilli(int64(secs)).UTC().Format(time.RFC3339)
		return []string{"WARNING: not a plausible time; as milliseconds it would be " + ms + ", but a NumericDate is in seconds (RFC 7519)"}
	}
	if math.IsInf(secs, 0) || secs < 0 || secs > maxPlausible {
		return []string{"WARNING: not a plausible time"}
	}
	whole, frac := math.Modf(secs)
	t := time.Unix(int64(whole), int64(frac*1e9))
	loc := c.Loc
	if loc == nil {
		loc = time.UTC
	}
	layout := time.RFC3339
	if frac != 0 {
		layout = time.RFC3339Nano
	}
	out := t.In(loc).Format(layout)
	if !c.Now.IsZero() {
		out += " (" + Relative(t, c.Now) + ")"
		switch field {
		case "exp":
			if !c.Now.Before(t.Add(c.Leeway)) {
				out += " EXPIRED"
			}
		case "nbf":
			if c.Now.Add(c.Leeway).Before(t) {
				out += " NOT YET VALID"
			}
		case "iat":
			if c.Now.Add(c.Leeway).Before(t) {
				out += " ISSUED IN THE FUTURE"
			}
		}
	}
	return []string{out}
}

func kindName(k jsontext.Kind) string {
	switch k {
	case '"':
		return "a string"
	case 't', 'f':
		return "a boolean"
	case 'n':
		return "null"
	case '{':
		return "an object"
	case '[':
		return "an array"
	}
	return "something else"
}

// Relative renders t relative to now, eg "3h ago", "in 2d".
func Relative(t, now time.Time) string {
	d := t.Sub(now)
	future := d > 0
	if d < 0 {
		d = -d
	}
	var s string
	switch {
	case d < time.Second:
		return "now"
	case d < time.Minute:
		s = fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		s = fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		s = fmt.Sprintf("%dh", int(d.Hours()))
	case d < 2*365*24*time.Hour:
		s = fmt.Sprintf("%dd", int(d.Hours()/24))
	default:
		s = fmt.Sprintf("%dy", int(d.Hours()/24/365.2425))
	}
	if future {
		return "in " + s
	}
	return s + " ago"
}

// Claims returns an annotator for a JWT claims set.
func Claims(times Patterns, c Clock) jsonc.Annotator {
	return func(path jsonc.Path, raw jsontext.Value) []string {
		if times.Match(path) {
			return TimeComment(raw, path[len(path)-1], c)
		}
		return nil
	}
}

// HeaderContext carries facts about the token that header comments use.
type HeaderContext struct {
	// UnknownCrit lists crit names we do not implement.
	UnknownCrit []string
	// Verifying is set by verify, with IgnoreUnknownCrit if it was asked
	// to accept unknown crit names.
	Verifying, IgnoreUnknownCrit bool
	// MatchedKey describes the verifying key, when verification succeeded.
	MatchedKey string
	// EmbeddedJWK and X5C are the header's "jwk" and "x5c" values, if any.
	EmbeddedJWK jsontext.Value
	X5C         []string
	// X5T and X5TS256 are the header's certificate thumbprints, if any.
	X5T, X5TS256 string
	// X5CVerified describes the verified chain, when verify --ca
	// verified the token's x5c.
	X5CVerified string
	// JWE: the header belongs to an encrypted token, so "alg" names a key
	// management algorithm rather than a signature algorithm.
	JWE bool
}

// knownTyps explains typ values (RFC 8725 §3.11 explicit typing).
var knownTyps = map[string]string{
	"at+jwt":                    "an OAuth access token (RFC 9068)",
	"logout+jwt":                "an OpenID Connect Back-Channel Logout token",
	"secevent+jwt":              "a Security Event Token (RFC 8417)",
	"oauth-authz-req+jwt":       "an OAuth authorization request object (RFC 9101)",
	"dpop+jwt":                  "a DPoP proof (RFC 9449): binds a request to a key, not a bearer token",
	"token-introspection+jwt":   "a JWT token introspection response (RFC 9701)",
	"client-authentication+jwt": "an OAuth client authentication assertion",
	"vc+sd-jwt":                 "an SD-JWT verifiable credential (older typ; now dc+sd-jwt); disclosures are not decoded",
	"dc+sd-jwt":                 "an SD-JWT verifiable credential; disclosures are not decoded",
	"kb+jwt":                    "an SD-JWT key binding JWT",
	"sd+jwt":                    "an SD-JWT; disclosures are not decoded",
	"entity-statement+jwt":      "an OpenID Federation entity statement",
}

// jweAlgs are the JWE key management algorithms (RFC 7518 §4, RFC 8037 §3.2).
var jweAlgs = map[string]string{
	"RSA1_5":             "RSAES-PKCS1-v1_5; RFC 8725 §3.2 advises against it",
	"RSA-OAEP":           "RSAES-OAEP with SHA-1",
	"RSA-OAEP-256":       "RSAES-OAEP with SHA-256",
	"RSA-OAEP-384":       "RSAES-OAEP with SHA-384",
	"RSA-OAEP-512":       "RSAES-OAEP with SHA-512",
	"A128KW":             "AES-128 key wrap",
	"A192KW":             "AES-192 key wrap",
	"A256KW":             "AES-256 key wrap",
	"dir":                "direct use of a shared symmetric key",
	"ECDH-ES":            "ECDH-ES direct key agreement",
	"ECDH-ES+A128KW":     "ECDH-ES with AES-128 key wrap",
	"ECDH-ES+A192KW":     "ECDH-ES with AES-192 key wrap",
	"ECDH-ES+A256KW":     "ECDH-ES with AES-256 key wrap",
	"A128GCMKW":          "AES-128-GCM key wrap",
	"A192GCMKW":          "AES-192-GCM key wrap",
	"A256GCMKW":          "AES-256-GCM key wrap",
	"PBES2-HS256+A128KW": "password-based, PBES2 with AES-128 key wrap",
	"PBES2-HS384+A192KW": "password-based, PBES2 with AES-192 key wrap",
	"PBES2-HS512+A256KW": "password-based, PBES2 with AES-256 key wrap",
}

func jweAlgComment(raw jsontext.Value) []string {
	var name string
	if raw == nil || json.Unmarshal(raw, &name) != nil {
		return []string{"WARNING: alg must be a string"}
	}
	if d, ok := jweAlgs[name]; ok {
		return []string{"JWE key management: " + d}
	}
	return []string{"JWE key management algorithm (not recognised)"}
}

// Header returns an annotator for a JOSE header.
func Header(times Patterns, c Clock, hc HeaderContext) jsonc.Annotator {
	return func(path jsonc.Path, raw jsontext.Value) []string {
		if times.Match(path) {
			return TimeComment(raw, path[len(path)-1], c)
		}
		if len(path) == 2 && path[0] == "crit" && raw != nil && raw.Kind() == '"' {
			var name string
			_ = json.Unmarshal(raw, &name)
			for _, u := range hc.UnknownCrit {
				if u == name {
					switch {
					case hc.IgnoreUnknownCrit:
						return []string{fmt.Sprintf("WARNING: UNKNOWN CRIT %q IGNORED (--ignore-unknown-crit)", name)}
					case hc.Verifying:
						return []string{fmt.Sprintf("WARNING: UNKNOWN CRIT %q: not implemented by this tool, so the token is refused", name)}
					}
					return []string{fmt.Sprintf("WARNING: UNKNOWN CRIT %q: not implemented by this tool; verify refuses the token without --ignore-unknown-crit", name)}
				}
			}
			return nil
		}
		if len(path) != 1 {
			return nil
		}
		switch path[0] {
		case "alg":
			if hc.JWE {
				return jweAlgComment(raw)
			}
			return algComment(raw)
		case "kid":
			if hc.MatchedKey != "" {
				return []string{"verified with " + hc.MatchedKey}
			}
		case "typ":
			var typ string
			if json.Unmarshal(raw, &typ) == nil {
				if n, ok := knownTyps[strings.ToLower(strings.TrimPrefix(strings.ToLower(typ), "application/"))]; ok {
					return []string{n}
				}
			}
		case "b64":
			if string(raw) == "false" {
				return []string{"WARNING: UNENCODED PAYLOAD (RFC 7797); not supported for verification"}
			}
		case "jku", "x5u":
			return []string{"WARNING: REMOTE KEY URL chosen by the token's author; never fetched automatically"}
		case "jwk":
			notes := []string{"WARNING: EMBEDDED KEY chosen by the token's author; verify uses it only when given no key, and then exits 8 (untrusted)"}
			if len(hc.EmbeddedJWK) > 0 {
				notes = append(notes, EmbeddedJWKNotes(hc.EmbeddedJWK)...)
			}
			return notes
		case "x5c":
			if hc.X5CVerified != "" {
				return append([]string{hc.X5CVerified}, x5cNotes(hc.X5C, c)...)
			}
			return append([]string{"WARNING: EMBEDDED CERTIFICATE CHAIN chosen by the token's author; trusted only by verify --ca"}, x5cNotes(hc.X5C, c)...)
		case "x5t":
			return thumbNote("SHA-1", hc.X5T, hc.X5C, x5c.X5T)
		case "x5t#S256":
			return thumbNote("SHA-256", hc.X5TS256, hc.X5C, x5c.X5TS256)
		case "enc":
			return []string{"JWE content encryption; this tool does not decrypt"}
		}
		return nil
	}
}

func algComment(raw jsontext.Value) []string {
	var name string
	if raw == nil || json.Unmarshal(raw, &name) != nil {
		return []string{"WARNING: alg must be a string"}
	}
	a, ok := alg.Lookup(name)
	if !ok {
		return []string{"WARNING: UNKNOWN ALG; cannot be verified by this tool"}
	}
	if as, ok := alg.AssessAlg(a); ok && as.Weak {
		return []string{"WEAK: " + as.Reason}
	}
	desc := a.Family.String()
	if a.Spec != "" {
		desc += ", " + a.Spec
	}
	switch a.Status {
	case alg.Deprecated:
		return []string{desc, "DEPRECATED: " + a.Note}
	case alg.Draft:
		return []string{a.Family.String(), a.Note}
	case alg.Private:
		return []string{desc + ": " + a.Note}
	}
	return []string{desc}
}

func x5cNotes(chain []string, c Clock) []string {
	if len(chain) == 0 {
		return nil
	}
	certs, err := x5c.Parse(chain)
	if err != nil {
		return []string{"WARNING: " + err.Error()}
	}
	var notes []string
	for i, cert := range certs {
		what := "leaf"
		if i > 0 {
			what = fmt.Sprintf("[%d]", i)
		}
		n := fmt.Sprintf("%s: %s; %s; valid %s to %s", what, cert.Subject, alg.Describe(cert.PublicKey),
			cert.NotBefore.UTC().Format(time.RFC3339), cert.NotAfter.UTC().Format(time.RFC3339))
		if i == 0 {
			n += "; for " + strings.Join(x5c.Names(cert), ", ")
		}
		notes = append(notes, n)
		if !c.Now.IsZero() {
			switch {
			case c.Now.After(cert.NotAfter):
				notes = append(notes, fmt.Sprintf("WARNING: %s EXPIRED %s", what, Relative(cert.NotAfter, c.Now)))
			case c.Now.Before(cert.NotBefore):
				notes = append(notes, fmt.Sprintf("WARNING: %s NOT YET VALID", what))
			}
		}
		if as := alg.Assess(nil, cert.PublicKey); as.Weak {
			notes = append(notes, "WEAK: "+what+": "+as.Reason)
		}
		if i+1 < len(certs) && cert.CheckSignatureFrom(certs[i+1]) != nil {
			notes = append(notes, fmt.Sprintf("WARNING: %s is not signed by the next certificate: RFC 7515 §4.1.6 wants each certified by the next", what))
		}
	}
	return notes
}

// thumbNote describes an x5t or x5t#S256 header against x5c[0].
func thumbNote(hash, value string, chain []string, f func(*x509.Certificate) string) []string {
	if len(chain) == 0 {
		return []string{hash + " thumbprint of the signing certificate ('jwt cert show' prints a certificate's)"}
	}
	certs, err := x5c.Parse(chain[:1])
	if err != nil {
		return nil
	}
	if want := f(certs[0]); value != want {
		return []string{"WARNING: NOT THE THUMBPRINT OF x5c[0], which is " + want}
	}
	return []string{hash + " thumbprint of x5c[0]: it matches"}
}

// EmbeddedJWKNotes assesses a header "jwk" object; used after the container
// closes (Header annotator sees raw == nil for objects).
func EmbeddedJWKNotes(raw []byte) []string {
	k, err := jwk.Parse(raw)
	if err != nil {
		return []string{"WARNING: embedded jwk unusable: " + err.Error()}
	}
	as := alg.Assess(nil, k.Key)
	notes := []string{"embedded " + alg.Describe(k.Key)}
	if k.Thumbprint != "" {
		notes[0] += ", thumbprint " + k.Thumbprint
	}
	if as.Weak {
		notes = append(notes, "WEAK: "+as.Reason)
	}
	if alg.IsPrivate(k.Key) {
		notes = append(notes, "WARNING: EMBEDDED KEY INCLUDES PRIVATE MATERIAL")
	}
	return notes
}
