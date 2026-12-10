// Package profile recognizes the kinds of JWT that ecosystems define on
// top of RFC 7519 (Kubernetes service account tokens, GitHub Actions OIDC
// tokens, SPIFFE JWT-SVIDs, OpenID logout tokens, Security Event Tokens,
// OAuth request objects and authorization responses) and explains their
// claims, with warnings where a token breaks its profile's rules.
//
// Recognition is by content and is only a hint: a token naming itself a
// Kubernetes token says nothing about who signed it.
package profile

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"go.pennock.tech/jwt/internal/describe"
	"go.pennock.tech/jwt/internal/jsonc"
)

// Profile is what is known about a token of one kind.
type Profile struct {
	Name  string
	Notes []string
	// Times are payload members holding NumericDates.
	Times describe.Patterns
	// Claims annotates payload members; paths are payload-relative.
	Claims jsonc.Annotator
}

// claims is a payload's top-level members.
type claims map[string]jsontext.Value

func (c claims) str(name string) (string, bool) {
	var s string
	if v, ok := c[name]; ok && json.Unmarshal(v, &s) == nil {
		return s, true
	}
	return "", false
}

func (c claims) has(name string) bool { _, ok := c[name]; return ok }

func (c claims) obj(name string) claims {
	var m claims
	if v, ok := c[name]; ok && json.Unmarshal(v, &m, jsontext.AllowDuplicateNames(true)) == nil {
		return m
	}
	return nil
}

// strs reads a string or an array of strings (as aud is).
func (c claims) strs(name string) []string {
	if s, ok := c.str(name); ok {
		return []string{s}
	}
	var ss []string
	if v, ok := c[name]; ok && json.Unmarshal(v, &ss) == nil {
		return ss
	}
	return nil
}

// Detect returns the profiles that payload (with header typ and alg)
// matches; usually none or one.
func Detect(typ, alg string, payload []byte) []*Profile {
	var c claims
	if json.Unmarshal(payload, &c, jsontext.AllowDuplicateNames(true)) != nil {
		return nil
	}
	var out []*Profile
	for _, f := range []func(string, string, claims) *Profile{kubernetes, githubActions, spiffe, logout, set, jar, jarm} {
		if p := f(typ, alg, c); p != nil {
			out = append(out, p)
		}
	}
	return out
}

// at returns an annotator that answers for exact payload-relative paths.
func at(m map[string][]string, fns ...func(jsonc.Path, jsontext.Value) []string) jsonc.Annotator {
	return func(path jsonc.Path, raw jsontext.Value) []string {
		out := slices.Clone(m[path.Pointer()])
		for _, f := range fns {
			out = append(out, f(path, raw)...)
		}
		return out
	}
}

// --- Kubernetes ---------------------------------------------------------

const k8sLegacyIss = "kubernetes/serviceaccount"

func kubernetes(_, _ string, c claims) *Profile {
	if iss, _ := c.str("iss"); iss == k8sLegacyIss {
		p := &Profile{
			Name: "Kubernetes service account token, legacy (from a Secret)",
			Notes: []string{"WARNING: LEGACY SERVICE ACCOUNT TOKEN: it never expires and is not bound to a pod; " +
				"it lasts until its Secret is deleted.  Kubernetes now issues projected tokens (TokenRequest) instead"},
		}
		p.Claims = at(map[string][]string{
			"/iss": {"the issuer of legacy Secret-based tokens"},
			"/kubernetes.io~1serviceaccount~1secret.name": {"the Secret holding this token: delete it to revoke the token"},
		})
		return p
	}
	k := c.obj("kubernetes.io")
	if k == nil {
		return nil
	}
	ns, _ := k.str("namespace")
	sa, _ := k.obj("serviceaccount").str("name")
	p := &Profile{
		Name:  "Kubernetes service account token, projected",
		Times: describe.Patterns{"/kubernetes.io/warnafter"},
	}
	notes := map[string][]string{
		"/kubernetes.io/warnafter": {"an extended-lifetime token: the API server logs a warning when it is used after this"},
		"/kubernetes.io/pod":       {"bound to this pod: invalid once the pod is deleted"},
		"/kubernetes.io/secret":    {"bound to this Secret: invalid once it is deleted"},
		"/kubernetes.io/node":      {"bound to this node"},
	}
	if sub, ok := c.str("sub"); ok && ns != "" && sa != "" {
		want := "system:serviceaccount:" + ns + ":" + sa
		if sub == want {
			notes["/sub"] = []string{"service account " + sa + " in namespace " + ns}
		} else {
			notes["/sub"] = []string{fmt.Sprintf("WARNING: NOT THE SERVICE ACCOUNT in kubernetes.io (%s)", want)}
		}
	}
	if !c.has("exp") {
		p.Notes = append(p.Notes, "WARNING: NO EXPIRY: projected tokens always carry exp")
	}
	p.Claims = at(notes, func(path jsonc.Path, raw jsontext.Value) []string {
		isAud := path.Pointer() == "/aud" || len(path) == 2 && path[0] == "aud"
		if !isAud {
			return nil
		}
		var s string
		if json.Unmarshal(raw, &s) == nil && strings.HasPrefix(s, "https://kubernetes.default.svc") {
			return []string{"the API server's own audience: the token is for the cluster, not for another service"}
		}
		return nil
	})
	return p
}

// --- GitHub Actions -----------------------------------------------------

const ghIssuer = "https://token.actions.githubusercontent.com"

func githubActions(_, _ string, c claims) *Profile {
	iss, _ := c.str("iss")
	shape := c.has("job_workflow_ref") && c.has("runner_environment") && c.has("repository")
	if iss != ghIssuer && !strings.HasPrefix(iss, ghIssuer+"/") && !shape {
		return nil
	}
	p := &Profile{Name: "GitHub Actions OIDC token"}
	if iss != ghIssuer {
		p.Notes = append(p.Notes, "issuer "+iss+": GitHub Enterprise, or a customized issuer")
	}
	notes := map[string][]string{
		"/repository_id":       {"numeric: trust policies should match IDs, which are never reused, rather than names, which can be"},
		"/repository_owner_id": {"numeric: trust policies should match IDs, which are never reused, rather than names, which can be"},
		"/job_workflow_ref":    {"the workflow file that ran, at a ref: match it to require a particular (reusable) workflow"},
		"/ref_protected":       {"whether the ref has branch or tag protection"},
	}
	if sub, ok := c.str("sub"); ok {
		notes["/sub"] = []string{ghSubject(sub)}
	}
	if ev, _ := c.str("event_name"); ev == "pull_request_target" || ev == "workflow_run" {
		notes["/event_name"] = []string{"WARNING: " + strings.ToUpper(ev) + " runs with the base repository's access, " +
			"but may be triggered by changes from a fork: a trust policy should not grant it what a push to a protected branch gets"}
	}
	if re, _ := c.str("runner_environment"); re == "self-hosted" {
		notes["/runner_environment"] = []string{"a runner the repository owner manages, not one GitHub hosts"}
	}
	if owner, ok := c.str("repository_owner"); ok {
		if aud := c.strs("aud"); len(aud) == 1 && aud[0] == "https://github.com/"+owner {
			notes["/aud"] = []string{"GitHub's default audience; a cloud provider usually asks for its own (sts.amazonaws.com, say)"}
		}
	}
	p.Claims = at(notes)
	return p
}

// ghSubject explains a GitHub Actions sub claim.
func ghSubject(sub string) string {
	parts := strings.Split(sub, ":")
	if len(parts) < 3 || parts[0] != "repo" {
		return "a customized subject: the repository or organization chose its claims"
	}
	rest := strings.Join(parts[2:], ":")
	switch parts[2] {
	case "environment":
		return "repository " + parts[1] + ", deployment environment " + strings.Join(parts[3:], ":") + ": environments can require reviewers"
	case "ref":
		return "repository " + parts[1] + ", " + strings.Join(parts[3:], ":") + ", with no environment"
	case "pull_request":
		return "repository " + parts[1] + ", a pull_request run: a trust policy matching this subject admits any pull request's workflow"
	}
	return "repository " + parts[1] + ", " + rest
}

// --- SPIFFE -------------------------------------------------------------

// spiffeAlgs are the algorithms a JWT-SVID may use (the JWT-SVID specification).
var spiffeAlgs = []string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"}

func spiffe(typ, alg string, c claims) *Profile {
	sub, _ := c.str("sub")
	if !strings.HasPrefix(sub, "spiffe://") {
		return nil
	}
	p := &Profile{Name: "SPIFFE JWT-SVID"}
	if err := checkSPIFFEID(sub); err != nil {
		p.Notes = append(p.Notes, "WARNING: INVALID SPIFFE ID in sub: "+err.Error())
	}
	if !c.has("aud") {
		p.Notes = append(p.Notes, "WARNING: NO aud: a JWT-SVID must have an audience (the JWT-SVID specification)")
	}
	if !c.has("exp") {
		p.Notes = append(p.Notes, "WARNING: NO exp: a JWT-SVID must expire (the JWT-SVID specification)")
	}
	if !slices.Contains(spiffeAlgs, alg) {
		p.Notes = append(p.Notes, fmt.Sprintf("WARNING: alg %q is not one a JWT-SVID may use (the JWT-SVID specification allows RS*, ES* and PS*)", alg))
	}
	if typ != "" && typ != "JWT" && typ != "JOSE" {
		p.Notes = append(p.Notes, fmt.Sprintf("WARNING: typ %q: a JWT-SVID's typ, if any, is JWT or JOSE", typ))
	}
	u, _ := url.Parse(sub)
	td := ""
	if u != nil {
		td = u.Host
	}
	p.Claims = at(map[string][]string{"/sub": {"SPIFFE ID in trust domain " + td + ": verify with that trust domain's bundle"}})
	return p
}

// checkSPIFFEID applies the SPIFFE ID syntax rules.
func checkSPIFFEID(id string) error {
	rest := strings.TrimPrefix(id, "spiffe://")
	td, path, _ := strings.Cut(rest, "/")
	switch {
	case td == "":
		return fmt.Errorf("no trust domain")
	case strings.ContainsAny(id, "?#"):
		return fmt.Errorf("a query or fragment")
	case strings.Trim(td, "abcdefghijklmnopqrstuvwxyz0123456789.-_") != "":
		return fmt.Errorf("the trust domain may hold only lower-case letters, digits, '.', '-' and '_'")
	case strings.HasSuffix(id, "/"):
		return fmt.Errorf("a trailing '/'")
	}
	if path == "" {
		return nil
	}
	for _, seg := range strings.Split(path, "/") {
		switch {
		case seg == "":
			return fmt.Errorf("an empty path segment")
		case seg == "." || seg == "..":
			return fmt.Errorf("a %q path segment", seg)
		case strings.Trim(seg, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_") != "":
			return fmt.Errorf("a path segment may hold only letters, digits, '.', '-' and '_'")
		}
	}
	return nil
}

// --- OpenID Connect Back-Channel Logout ---------------------------------

const logoutEvent = "http://schemas.openid.net/event/backchannel-logout"

func logout(typ, _ string, c claims) *Profile {
	ev := c.obj("events")
	if ev == nil || !ev.has(logoutEvent) {
		return nil
	}
	p := &Profile{Name: "OpenID Connect Back-Channel Logout token"}
	if c.has("nonce") {
		p.Notes = append(p.Notes, "WARNING: nonce is FORBIDDEN in a logout token, so that it cannot pass as an ID token")
	}
	if !c.has("sub") && !c.has("sid") {
		p.Notes = append(p.Notes, "WARNING: neither sub nor sid: a logout token must say whose session ends")
	}
	for _, m := range []string{"iss", "aud", "iat", "jti"} {
		if !c.has(m) {
			p.Notes = append(p.Notes, "WARNING: NO "+m+": a logout token requires it")
		}
	}
	if !c.has("exp") {
		p.Notes = append(p.Notes, "no exp: a logout token should be short-lived")
	}
	if string(ev[logoutEvent]) != "{}" {
		p.Notes = append(p.Notes, "WARNING: the logout event's value should be an empty object {}")
	}
	if typ != "logout+jwt" {
		p.Notes = append(p.Notes, "typ is not logout+jwt, which explicit typing (RFC 8725 §3.11) recommends")
	}
	p.Claims = at(map[string][]string{
		"/sid": {"the session ID to end at the relying party"},
		"/events/" + strings.ReplaceAll(logoutEvent, "/", "~1"): {"back-channel logout event"},
	})
	return p
}

// --- Security Event Tokens (RFC 8417) -----------------------------------

func set(typ, _ string, c claims) *Profile {
	ev := c.obj("events")
	if ev == nil || ev.has(logoutEvent) {
		return nil
	}
	p := &Profile{Name: "Security Event Token (RFC 8417)", Times: describe.Patterns{"/toe"}}
	if typ != "secevent+jwt" {
		p.Notes = append(p.Notes, "typ is not secevent+jwt, which RFC 8417 §2.3 recommends so that a SET cannot pass as another kind of token")
	}
	notes := map[string][]string{"/toe": {"time of the event"}, "/txn": {"transaction ID, to correlate related events"}}
	for name := range ev {
		notes["/events/"+strings.NewReplacer("~", "~0", "/", "~1").Replace(name)] = []string{eventFamily(name)}
	}
	p.Claims = at(notes)
	return p
}

func eventFamily(uri string) string {
	switch {
	case strings.HasPrefix(uri, "https://schemas.openid.net/secevent/risc/event-type/"):
		return "RISC event: " + uri[strings.LastIndexByte(uri, '/')+1:]
	case strings.HasPrefix(uri, "https://schemas.openid.net/secevent/caep/event-type/"):
		return "CAEP event: " + uri[strings.LastIndexByte(uri, '/')+1:]
	case strings.HasPrefix(uri, "https://schemas.openid.net/secevent/ssf/event-type/"):
		return "Shared Signals Framework event: " + uri[strings.LastIndexByte(uri, '/')+1:]
	case strings.HasPrefix(uri, "urn:ietf:params:scim:event:"):
		return "SCIM event: " + strings.TrimPrefix(uri, "urn:ietf:params:scim:event:")
	}
	return "event type"
}

// --- OAuth: JAR (RFC 9101) and JARM -------------------------------------

func jar(typ, _ string, c claims) *Profile {
	shape := c.has("response_type") && c.has("client_id")
	if typ != "oauth-authz-req+jwt" && !shape {
		return nil
	}
	p := &Profile{Name: "OAuth authorization request object (JAR, RFC 9101)"}
	for _, m := range []string{"request", "request_uri"} {
		if c.has(m) {
			p.Notes = append(p.Notes, "WARNING: "+m+" must not be inside a request object (RFC 9101 §4)")
		}
	}
	client, _ := c.str("client_id")
	notes := map[string][]string{
		"/aud":          {"should be the authorization server's issuer identifier (RFC 9101 §4)"},
		"/redirect_uri": {"must exactly match one registered for the client"},
	}
	if iss, ok := c.str("iss"); ok {
		if iss == client {
			notes["/iss"] = []string{"the client_id, as RFC 9101 §4 asks"}
		} else {
			notes["/iss"] = []string{"WARNING: NOT THE client_id: RFC 9101 §4 asks for iss to be the client_id"}
		}
	}
	if typ != "oauth-authz-req+jwt" {
		p.Notes = append(p.Notes, "typ is not oauth-authz-req+jwt, which RFC 9101 §10.8 recommends")
	}
	p.Claims = at(notes)
	return p
}

func jarm(_, _ string, c claims) *Profile {
	// A response carries a code, a token or an error, and the client's
	// state (an error may lack it); an ID token has a sub.
	response := c.has("code") || c.has("error") || c.has("access_token")
	stated := c.has("state") || c.has("error")
	if !c.has("iss") || !c.has("aud") || c.has("sub") || c.has("client_id") || !response || !stated {
		return nil
	}
	p := &Profile{Name: "OAuth authorization response (JARM)"}
	if !c.has("exp") {
		p.Notes = append(p.Notes, "WARNING: NO exp: a JARM response must expire, and soon (JARM §2.1)")
	}
	p.Claims = at(map[string][]string{
		"/aud":          {"should be the client_id"},
		"/code":         {"authorization code: single-use, short-lived, and a credential until redeemed"},
		"/access_token": {"an access token: a credential; 'jwt decode' it separately if it is a JWT"},
		"/state":        {"must match the state the client sent"},
	})
	return p
}
