package cli

import (
	"strings"
	"testing"
)

// The GitHub and Slack vectors are from their documentation.
const (
	ghSecret  = "It's a Secret to Everybody"
	ghBody    = "Hello, World!"
	ghSig     = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
	slSecret  = "8f742231b10e8888abcd99yyyzzz85a5"
	slTS      = "1531420618"
	slBody    = "token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c"
	slSig     = "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503"
	ghHexOnly = "757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
)

func TestHMAC(t *testing.T) {
	files := map[string][]byte{
		"gh": []byte(ghSecret), "gh-nl": []byte(ghSecret + "\n"), "sl": []byte(slSecret),
		"stripe": []byte("whsec_test"), "body": []byte(ghBody), "body-nl": []byte(ghBody + "\n"),
		"slbody": []byte(slBody), "json": []byte(`{"a": 1}`),
	}
	cases := []struct {
		name   string
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{"github", []string{"--github", "--secret-file", "gh", "body"}, ExitOK, ghSig + "\n", ""},
		{"plain hex", []string{"--secret-file", "gh", "body"}, ExitOK, ghHexOnly + "\n", ""},
		{"plain base64url", []string{"--secret-file", "gh", "--format", "base64url", "body"}, ExitOK, "dXEH6g6yUJ_CESIczphLijdXC211hsIsRvQ3nIsEPhc\n", ""},
		{"github expect", []string{"--github", "--secret-file", "gh", "--expect", ghSig, "body"}, ExitOK, "MATCH\n", ""},
		{"plain expect prefixed", []string{"--secret-file", "gh", "--expect", ghSig, "body"}, ExitOK, "MATCH\n", ""},
		{"expect base64", []string{"--secret-file", "gh", "--expect", "dXEH6g6yUJ/CESIczphLijdXC211hsIsRvQ3nIsEPhc=", "body"}, ExitOK, "MATCH\n", ""},
		{"github mismatch", []string{"--github", "--secret-file", "gh", "--expect", ghSig, "body-nl"}, ExitSignature, "MISMATCH\n", ""},
		{"diagnose body newline", []string{"--github", "--secret-file", "gh", "--expect", ghSig, "--diagnose", "body-nl"}, ExitSignature, "MISMATCH\n",
			"DIAGNOSIS: would match if the message had no trailing newline"},
		{"diagnose both newlines", []string{"--github", "--secret-file", "gh-nl", "--expect", ghSig, "--diagnose", "body-nl"}, ExitSignature, "MISMATCH\n",
			"would match if the trailing newline were removed from the secret, and the message had no trailing newline"},
		{"diagnose nothing", []string{"--github", "--secret-file", "sl", "--expect", ghSig, "--diagnose", "body"}, ExitSignature, "MISMATCH\n",
			"no common mistake explains it"},
		{"secret newline note", []string{"--secret-file", "gh-nl", "body"}, ExitOK, "", "the secret ends with a newline"},
		{"slack", []string{"--slack", "--secret-file", "sl", "--timestamp", slTS, "slbody"}, ExitOK, slSig + "\n", ""},
		{"slack stale", []string{"--slack", "--secret-file", "sl", "--timestamp", slTS, "--expect", slSig, "slbody"}, ExitClaims, "MATCH, but the timestamp is 8y ago", ""},
		{"slack no tolerance", []string{"--slack", "--secret-file", "sl", "--timestamp", slTS, "--tolerance", "0", "--expect", slSig, "slbody"}, ExitOK, "MATCH\n", ""},
		{"stripe", []string{"--stripe", "--secret-file", "stripe", "--timestamp", "1796947200", "json"}, ExitOK, "t=1796947200,v1=", ""},
		{"sha1 weak", []string{"--hash", "sha1", "--secret-file", "gh", "body"}, ExitOK, "", "WEAK: HMAC-SHA1"},
		{"wrong hash prefix", []string{"--secret-file", "gh", "--expect", "sha1=" + ghHexOnly[:40], "body"}, ExitUsage, "", "the signature says sha1, but --hash is sha256"},
		{"short signature", []string{"--secret-file", "gh", "--expect", ghHexOnly[:40], "body"}, ExitUsage, "", "the signature is 20 bytes; HMAC-SHA256 gives 32"},
		{"no secret", []string{"body"}, ExitUsage, "", "give one of --secret-file and --secret-env"},
		{"two presets", []string{"--github", "--slack", "--secret-file", "gh", "body"}, ExitUsage, "", "give one of"},
		{"preset fixes hash", []string{"--github", "--hash", "sha512", "--secret-file", "gh", "body"}, ExitUsage, "", "fixed by --github"},
		{"slack needs timestamp", []string{"--slack", "--secret-file", "sl", "slbody"}, ExitUsage, "", "give --timestamp"},
		{"diagnose needs expect", []string{"--diagnose", "--secret-file", "gh", "body"}, ExitUsage, "", "--diagnose needs --expect"},
		{"timestamp only for presets", []string{"--timestamp", "1", "--secret-file", "gh", "body"}, ExitUsage, "", "--timestamp is for"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := runMem(t, files, "", append([]string{"hmac"}, c.args...)...)
			if r.code != c.code || !strings.HasPrefix(r.stdout, c.stdout) || !strings.Contains(r.stderr, c.stderr) {
				t.Errorf("exit %d (want %d)\nstdout %q (want prefix %q)\nstderr %q (want %q)", r.code, c.code, r.stdout, c.stdout, r.stderr, c.stderr)
			}
			if strings.Contains(r.stdout+r.stderr, ghSecret) || strings.Contains(r.stdout+r.stderr, slSecret) {
				t.Errorf("secret shown")
			}
		})
	}

	// A Stripe signature checks from its own header, with the timestamp
	// it carries.
	r := runMem(t, files, "", "hmac", "--stripe", "--secret-file", "stripe", "--timestamp", "now", "json")
	hdr := strings.TrimSpace(r.stdout)
	if r = runMem(t, files, "", "hmac", "--stripe", "--secret-file", "stripe", "--expect", hdr+",v0=ignored", "json"); r.code != ExitOK {
		t.Errorf("stripe round trip: exit %d %s %s", r.code, r.stdout, r.stderr)
	}
	if r = runMem(t, files, "", "hmac", "--stripe", "--secret-file", "stripe", "--expect", hdr, "--diagnose", "body"); r.code != ExitSignature {
		t.Errorf("stripe wrong body: exit %d", r.code)
	}
	if r = runMem(t, files, "", "hmac", "--secret-env", "WEBHOOK", "body"); r.code != ExitKey && r.code != ExitUsage {
		t.Errorf("unset env: exit %d %s", r.code, r.stderr)
	}
}
