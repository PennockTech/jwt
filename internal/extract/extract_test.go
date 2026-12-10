package extract

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)

// tok makes a JWS-shaped token (the signature is not real: Scan does not
// verify) with the given claims.
func tok(claims string) string {
	e := base64.RawURLEncoding.EncodeToString
	return e([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + e([]byte(claims)) + "." + e([]byte("signature"))
}

func find(items []Item, token string) *Item {
	for i := range items {
		if items[i].Token == token {
			return &items[i]
		}
	}
	return nil
}

func TestScan(t *testing.T) {
	access := tok(`{"sub":"alice","exp":1796950800}`) // now + 1h
	id := tok(`{"sub":"alice","aud":"app"}`)
	session := tok(`{"sid":"s1","exp":1796950800}`)
	big := tok(`{"sub":"bob","pad":"` + strings.Repeat("x", 6000) + `"}`)
	supa := "base64-" + base64.RawURLEncoding.EncodeToString([]byte(`{"access_token":"`+access+`","refresh_token":"r3fr35h"}`))
	jwe := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"dir","enc":"A256GCM"}`)) + "..aXY.Y2lwaGVy.dGFn"

	input := strings.Join([]string{
		"* Connected to api.example (192.0.2.1) port 443",
		"> GET /me HTTP/2",
		"> Host: api.example",
		"> Authorization: Bearer " + access,
		"> Cookie: theme=dark; sid=SECRETNOTAJWT; big.0=" + big[:3000] + "; big.1=" + big[3000:] + "; sb-abc-auth-token=" + supa,
		">",
		"< HTTP/2 200",
		"< set-cookie: __Host-session=" + session + "; Path=/app; Max-Age=86400; SameSite=None",
		"< set-cookie: auth.session-token=" + jwe + "; Secure; HttpOnly; Path=/",
		"< location: https://app.example/cb#id_token=" + id + "&state=xyz",
		`{"access_token": "` + access + `", "token_type": "Bearer"}`,
		"grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + id,
		"see https://www.example.com/a.b.c for details",
	}, "\n")
	items := Scan(input, Options{Now: now})
	for _, it := range items {
		if strings.Contains(it.Label, "SECRETNOTAJWT") || strings.Contains(strings.Join(it.Notes, " "), "SECRETNOTAJWT") {
			t.Errorf("a cookie value that is not a token leaked: %+v", it)
		}
		if strings.Contains(it.Token, "r3fr35h") || strings.Contains(it.Label, "r3fr35h") {
			t.Errorf("refresh token leaked: %+v", it)
		}
	}

	if it := find(items, access); it == nil || !strings.Contains(it.Label, "Authorization header (Bearer), line 4") || len(it.Also) != 2 {
		t.Errorf("access token: %+v", it)
	}
	if it := find(items, big); it == nil || !strings.Contains(it.Label, `cookie "big"`) || !strings.Contains(it.Label, "reassembled from 2 chunks") {
		t.Errorf("chunked cookie: %+v", it)
	}
	it := find(items, session)
	if it == nil || !strings.Contains(it.Label, `cookie "__Host-session" (Set-Cookie, line 8)`) {
		t.Fatalf("set-cookie: %+v", it)
	}
	notes := strings.Join(it.Notes, "\n")
	for _, want := range []string{
		"WARNING: a __Host- cookie needs Secure, Path=/ and no Domain",
		"WARNING: SameSite=None needs Secure",
		"WARNING: not Secure",
		"not HttpOnly",
		"the cookie outlives the token by 23h",
	} {
		if !strings.Contains(notes, want) {
			t.Errorf("set-cookie notes lack %q:\n%s", want, notes)
		}
	}
	if it := find(items, jwe); it == nil || !strings.Contains(it.Label, `cookie "auth.session-token"`) {
		t.Errorf("JWE cookie: %+v", it)
	}
	if it := find(items, id); it == nil || !strings.Contains(it.Label, `"id_token" in header "location", line 10`) || len(it.Also) != 1 || !strings.Contains(it.Also[0], `"assertion" in line 12`) {
		t.Errorf("fragment id_token: %+v", it)
	}
	if len(items) != 5 {
		for _, it := range items {
			t.Logf("%s", it.Label)
		}
		t.Errorf("got %d items, want 5", len(items))
	}
}

func TestScanSupabase(t *testing.T) {
	access := tok(`{"sub":"alice","exp":1796950800}`)
	supa := "base64-" + base64.RawURLEncoding.EncodeToString([]byte(`{"access_token":"`+access+`","refresh_token":"r3fr35h"}`))
	items := Scan("Cookie: sb-abc-auth-token.0="+supa[:20]+"; sb-abc-auth-token.1="+supa[20:], Options{Now: now})
	if len(items) != 1 || items[0].Token != access ||
		items[0].Label != `"access_token" in cookie "sb-abc-auth-token" (Cookie header, line 1; reassembled from 2 chunks), base64- prefix decoded` {
		t.Errorf("got %+v", items)
	}
}

func TestScanMissingChunk(t *testing.T) {
	big := tok(`{"sub":"x"}`)
	items := Scan(fmt.Sprintf("Cookie: s.0=%s; s.2=zzz", big), Options{Now: now})
	if len(items) != 1 || !strings.Contains(strings.Join(items[0].Notes, ""), "chunk s.1 is missing") {
		t.Errorf("got %+v", items)
	}
}

func TestScanCurlCommand(t *testing.T) {
	access := tok(`{"sub":"alice"}`)
	items := Scan(`curl 'https://api.example/me' -H 'accept: */*' -H 'authorization: Bearer `+access+`' -b 'a=1; jwt=`+access+`'`, Options{Now: now})
	if len(items) != 1 || !strings.Contains(items[0].Label, "authorization header (Bearer), line 1") || len(items[0].Also) != 1 {
		t.Errorf("got %+v", items)
	}
}

func TestScanSetCookieNotAJWT(t *testing.T) {
	items := Scan("Set-Cookie: __Secure-sid=opaque123; Path=/", Options{Now: now})
	if len(items) != 1 || items[0].Token != "" || strings.Contains(items[0].Label+strings.Join(items[0].Notes, ""), "opaque123") ||
		!strings.Contains(items[0].Notes[0], "__Secure- cookie needs Secure") {
		t.Errorf("got %+v", items)
	}
}

func TestScanNothing(t *testing.T) {
	if items := Scan("www.example.com and a.b.c and eyJub3QiOiJqb3NlIn0.e30.c2ln", Options{Now: now}); len(items) != 0 {
		t.Errorf("got %+v", items)
	}
}
