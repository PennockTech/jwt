package claims

import (
	"strings"
	"testing"
	"time"
)

var now = time.Unix(1_800_000_000, 0)

func TestValidate(t *testing.T) {
	cases := []struct {
		name    string
		typ     string
		payload string
		e       Expect
		want    []string // substrings, one per expected failure, in order
	}{
		{"empty ok", "", `{}`, Expect{}, nil},
		{"not json, nothing expected", "", `hello`, Expect{}, nil},
		{"not json, iss expected", "", `hello`, Expect{Issuer: "x"}, []string{"/payload: payload is not a JSON object"}},
		{"array payload", "", `[1]`, Expect{Subject: "x"}, []string{"not a JSON object"}},
		{"duplicate", "", `{"exp":1,"exp":2000000000}`, Expect{}, []string{"/payload: claims set is not acceptable"}},
		{"exp ok", "", `{"exp":1800000001}`, Expect{}, nil},
		{"exp now is expired", "", `{"exp":1800000000}`, Expect{}, []string{"/payload/exp: EXPIRED"}},
		{"exp leeway", "", `{"exp":1799999990}`, Expect{Leeway: 11 * time.Second}, nil},
		{"exp ignored", "", `{"exp":1}`, Expect{IgnoreExp: true}, nil},
		{"exp string", "", `{"exp":"1800000001"}`, Expect{}, []string{"/payload/exp: not a NumericDate"}},
		{"exp fractional", "", `{"exp":1800000000.5}`, Expect{}, nil},
		{"exp negative", "", `{"exp":-5}`, Expect{}, []string{"not a plausible"}},
		{"exp huge", "", `{"exp":1e300}`, Expect{}, []string{"not a plausible"}},
		{"nbf future", "", `{"nbf":1800000010}`, Expect{}, []string{"/payload/nbf: NOT YET VALID"}},
		{"nbf leeway", "", `{"nbf":1800000010}`, Expect{Leeway: 10 * time.Second}, nil},
		{"iat bad", "", `{"iat":true}`, Expect{}, []string{"/payload/iat"}},
		{"iat now", "", `{"iat":1800000000}`, Expect{}, nil},
		{"iat future", "", `{"iat":1800000001}`, Expect{}, []string{"/payload/iat: ISSUED IN THE FUTURE"}},
		{"iat future fraction", "", `{"iat":1800000000.25}`, Expect{}, []string{"/payload/iat: ISSUED IN THE FUTURE"}},
		{"iat within leeway", "", `{"iat":1800000010}`, Expect{Leeway: 10 * time.Second}, nil},
		{"iat future, exp ignored", "", `{"iat":1800000100,"exp":1}`, Expect{IgnoreExp: true}, []string{"/payload/iat: ISSUED IN THE FUTURE"}},
		{"jti ok", "", `{"jti":"x1"}`, Expect{JTI: "x1"}, nil},
		{"jti mismatch", "", `{"jti":"X1"}`, Expect{JTI: "x1"}, []string{"/payload/jti: JTI MISMATCH"}},
		{"jti absent", "", `{}`, Expect{JTI: "x1"}, []string{"/payload: jti is absent"}},
		{"jti number", "", `{"jti":1}`, Expect{JTI: "1"}, []string{"/payload/jti: jti is not a string"}},
		{"jti on non-object", "", `"x1"`, Expect{JTI: "x1"}, []string{"/payload: payload is not a JSON object"}},
		{"aud string", "", `{"aud":"a"}`, Expect{Audience: []string{"a"}}, nil},
		{"aud array", "", `{"aud":["b","a"]}`, Expect{Audience: []string{"a"}}, nil},
		{"aud any of", "", `{"aud":"b"}`, Expect{Audience: []string{"a", "b"}}, nil},
		{"aud mismatch", "", `{"aud":["b"]}`, Expect{Audience: []string{"a"}}, []string{"/payload/aud: AUDIENCE MISMATCH"}},
		{"aud empty array", "", `{"aud":[]}`, Expect{Audience: []string{"a"}}, []string{"AUDIENCE MISMATCH"}},
		{"aud absent", "", `{}`, Expect{Audience: []string{"a"}}, []string{"/payload: aud is absent"}},
		{"aud wrong type", "", `{"aud":5}`, Expect{Audience: []string{"a"}}, []string{"/payload/aud: aud must be"}},
		{"iss ok", "", `{"iss":"me"}`, Expect{Issuer: "me"}, nil},
		{"iss mismatch", "", `{"iss":"you"}`, Expect{Issuer: "me"}, []string{"/payload/iss: ISS MISMATCH"}},
		{"iss not string", "", `{"iss":1}`, Expect{Issuer: "me"}, []string{"/payload/iss: iss is not a string"}},
		{"sub absent", "", `{}`, Expect{Subject: "me"}, []string{"/payload: sub is absent"}},
		{"require", "", `{"iat":1}`, Expect{Require: []string{"exp", "iat"}}, []string{`required claim "exp"`}},
		{"typ ok", "at+jwt", `{}`, Expect{Type: "application/AT+JWT"}, nil},
		{"typ mismatch", "JWT", `{}`, Expect{Type: "at+jwt"}, []string{"/header/typ: typ is \"JWT\""}},
		{"typ absent", "", `{}`, Expect{Type: "at+jwt"}, []string{"/header: typ is absent"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.e.Now = now
			got := Validate(c.typ, []byte(c.payload), c.e)
			if len(got) != len(c.want) {
				t.Fatalf("got %d failures %v, want %d %v", len(got), got, len(c.want), c.want)
			}
			for i, w := range c.want {
				if !strings.Contains(got[i].String(), w) {
					t.Errorf("failure %d = %q, want it to contain %q", i, got[i], w)
				}
			}
		})
	}
}
