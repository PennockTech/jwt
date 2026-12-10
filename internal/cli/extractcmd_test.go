package cli

import (
	"strings"
	"testing"
)

func TestExtract(t *testing.T) {
	tok := strings.TrimSpace(string(readFile(t, corpus+"rfc7519/s3.1-hs256.jwt")))
	input := "> GET /me HTTP/1.1\n> Cookie: theme=dark; sid=opaque-session-id; session=" + tok + "\n" +
		"< Set-Cookie: session=" + tok + "; Path=/; Max-Age=60\n" +
		`{"id_token": "` + tok + `"}` + "\n"
	files := map[string][]byte{"curl.txt": []byte(input), "none.txt": []byte("nothing here\n")}

	r := runMem(t, files, "", "extract", "curl.txt")
	if r.code != ExitOK || r.stdout != tok+"\n" {
		t.Fatalf("extract: got %d %q\n%s", r.code, r.stdout, r.stderr)
	}
	for _, want := range []string{
		`token 1: curl.txt: cookie "session" (Cookie header, line 2)`,
		"WARNING: the token expired at 2011-03-22T18:43:00Z",
		`also found: cookie "session" (Set-Cookie, line 3)`,
		`also found: "id_token" in line 4`,
	} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, r.stderr)
		}
	}
	if strings.Contains(r.stdout+r.stderr, "opaque-session-id") {
		t.Error("a cookie value that is not a token was printed")
	}
	if r := runMem(t, files, "", "extract", "--json", "curl.txt"); r.code != ExitOK || !strings.HasPrefix(r.stdout, `[{"source":"curl.txt","label":"cookie \"session\"`) {
		t.Errorf("--json: got %d %q", r.code, r.stdout)
	}
	if r := runMem(t, files, "", "extract", "none.txt"); r.code != ExitParse || !strings.Contains(r.stderr, "no token found") {
		t.Errorf("none: got %d %q", r.code, r.stderr)
	}
	if r := runMem(t, files, input, "extract"); r.stdout != tok+"\n" {
		t.Errorf("stdin: got %q", r.stdout)
	}

	// show --extract labels the token, and carries the notes as comments.
	r = runMem(t, files, "", "show", "--extract", "-c", "@curl.txt")
	if r.code != ExitOK || !strings.HasPrefix(r.stdout, `// curl.txt: cookie "session" (Cookie header, line 2): signature NOT verified`) ||
		!strings.Contains(r.stdout, "// WARNING: the token expired") {
		t.Errorf("show --extract: got %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	r = runMem(t, files, "", "verify", "-x", "-q", "-k", corpus+"rfc7515/a1-hs256.priv.jwk", "--at", "2011-03-22T18:00:00Z", "@curl.txt")
	if r.code != ExitOK {
		t.Errorf("verify --extract: got %d\n%s", r.code, r.stderr)
	}
	if r := runMem(t, files, "", "show", "-x", "@none.txt"); r.code != ExitParse || !strings.Contains(r.stderr, "no token found") {
		t.Errorf("show -x none: got %d %q", r.code, r.stderr)
	}
}
