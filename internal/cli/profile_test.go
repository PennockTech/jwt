package cli

import (
	"strings"
	"testing"
)

func TestProfiles(t *testing.T) {
	cases := []struct {
		name, header, payload string
		want, not             []string
	}{
		{"kubernetes legacy", `{"alg":"RS256"}`,
			`{"iss":"kubernetes/serviceaccount","kubernetes.io/serviceaccount/namespace":"default","kubernetes.io/serviceaccount/secret.name":"build-token-x7","sub":"system:serviceaccount:default:build"}`,
			[]string{"looks like: Kubernetes service account token, legacy", "LEGACY SERVICE ACCOUNT TOKEN", `"build-token-x7",  // the Secret holding this token`}, nil},
		{"kubernetes projected", `{"alg":"RS256","kid":"k"}`,
			`{"aud":["https://kubernetes.default.svc.cluster.local"],"exp":1796950800,"iat":1796947200,"iss":"https://kubernetes.default.svc.cluster.local","kubernetes.io":{"namespace":"prod","pod":{"name":"api-1","uid":"u1"},"serviceaccount":{"name":"api","uid":"u2"},"warnafter":1796947800},"nbf":1796947200,"sub":"system:serviceaccount:prod:api"}`,
			[]string{"projected", "bound to this pod", `"warnafter": 1796947800  // 2026-12-11T00:10:00Z (in 10m)`, "an extended-lifetime token",
				"service account api in namespace prod", "the API server's own audience"}, []string{"NO EXPIRY"}},
		{"kubernetes sub mismatch", `{"alg":"RS256"}`,
			`{"exp":1796950800,"kubernetes.io":{"namespace":"prod","serviceaccount":{"name":"api"}},"sub":"system:serviceaccount:prod:admin"}`,
			[]string{"NOT THE SERVICE ACCOUNT in kubernetes.io (system:serviceaccount:prod:api)"}, nil},
		{"github actions", `{"alg":"RS256"}`,
			`{"iss":"https://token.actions.githubusercontent.com","aud":"https://github.com/octo","sub":"repo:octo/app:environment:prod","repository":"octo/app","repository_id":"42","repository_owner":"octo","repository_owner_id":"7","job_workflow_ref":"octo/app/.github/workflows/deploy.yml@refs/heads/main","runner_environment":"github-hosted","event_name":"pull_request_target"}`,
			[]string{"GitHub Actions OIDC token", "deployment environment prod", "match IDs", "PULL_REQUEST_TARGET", "GitHub's default audience"}, nil},
		{"spiffe", `{"alg":"ES256","typ":"JWT"}`,
			`{"sub":"spiffe://example.org/ns/prod/sa/api","aud":["x"],"exp":1796950800}`,
			[]string{"SPIFFE JWT-SVID", "trust domain example.org"}, []string{"WARNING"}},
		{"spiffe bad", `{"alg":"HS256"}`,
			`{"sub":"spiffe://Example.org/a/../b"}`,
			[]string{"INVALID SPIFFE ID", "NO aud", "NO exp", `alg "HS256" is not one a JWT-SVID may use`}, nil},
		{"logout", `{"alg":"RS256","typ":"logout+jwt"}`,
			`{"iss":"https://op","aud":"rp","iat":1796947200,"jti":"j","sid":"s1","events":{"http://schemas.openid.net/event/backchannel-logout":{}}}`,
			[]string{"Back-Channel Logout token", "an OpenID Connect Back-Channel Logout token", "the session ID to end"}, []string{"WARNING", "Security Event Token"}},
		{"logout with nonce", `{"alg":"RS256"}`,
			`{"iss":"https://op","aud":"rp","iat":1796947200,"jti":"j","nonce":"n","events":{"http://schemas.openid.net/event/backchannel-logout":{}}}`,
			[]string{"nonce is FORBIDDEN", "neither sub nor sid", "typ is not logout+jwt"}, nil},
		{"set", `{"alg":"ES256","typ":"secevent+jwt"}`,
			`{"iss":"https://tx","iat":1796947200,"jti":"j","toe":1796940000,"events":{"https://schemas.openid.net/secevent/caep/event-type/session-revoked":{}}}`,
			[]string{"Security Event Token (RFC 8417)", "CAEP event: session-revoked", "time of the event", "a Security Event Token (RFC 8417)"}, []string{"typ is not"}},
		{"jar", `{"alg":"ES256","typ":"oauth-authz-req+jwt"}`,
			`{"iss":"c1","aud":"https://as","client_id":"c1","response_type":"code","redirect_uri":"https://rp/cb","request_uri":"x"}`,
			[]string{"request object (JAR, RFC 9101)", "the client_id, as RFC 9101", "request_uri must not be inside"}, nil},
		{"jarm", `{"alg":"ES256"}`,
			`{"iss":"https://as","aud":"c1","exp":1796947260,"code":"abc","state":"s"}`,
			[]string{"authorization response (JARM)", "single-use"}, []string{"NO exp"}},
		{"plain", `{"alg":"ES256"}`, `{"iss":"https://as","sub":"u","aud":"c1","exp":1796947260}`, nil, []string{"looks like"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := runCLI(t, "", false, nil, "decode", "--jsonc", mkTok(c.header, c.payload, "s"))
			for _, w := range c.want {
				if !strings.Contains(r.stdout, w) {
					t.Errorf("missing %q in:\n%s", w, r.stdout)
				}
			}
			for _, w := range c.not {
				if strings.Contains(r.stdout, w) {
					t.Errorf("unexpected %q in:\n%s", w, r.stdout)
				}
			}
		})
	}
}
