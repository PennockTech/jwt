package cli

import (
	"bytes"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"regexp"

	"go.pennock.tech/jwt/internal/jsonc"
	"go.pennock.tech/jwt/jose/acme"
)

const acmeUsage = `Usage: jwt acme keyauth --token TOKEN [FILE|-]

ACME (RFC 8555) helpers, for debugging: jwt is not an ACME client.  To
check ACME requests, use 'jwt verify --profile=acme'.

keyauth prints the key authorization of a challenge token for each
account key in FILE (JWK, JWK Set, PEM or DER; default stdin), and the
values the challenges derive from it: the http-01 response body, the
dns-01 TXT record, and the tls-alpn-01 acmeIdentifier extension, which
'jwt cert show' prints as base64url, the same as the TXT record.
`

func runACME(env *Env, args []string) int {
	return runSubcommand(env, "acme", args, acmeUsage, map[string]func(*Env, []string) int{
		"keyauth": runACMEKeyAuth,
	})
}

// acmeToken is what RFC 8555 §8.3 allows in a challenge token.
var acmeToken = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

type keyAuthView struct {
	Token            string `json:"token"`
	Thumbprint       string `json:"thumbprint"`
	KID              string `json:"kid,omitempty"`
	KeyAuthorization string `json:"keyAuthorization"`
	DNS01            string `json:"dns01"`
	TLSALPN01        string `json:"tlsAlpn01"`
}

func runACMEKeyAuth(env *Env, args []string) int {
	fs := newFlags(env, "acme keyauth", "--token TOKEN [options] [FILE|-]")
	var (
		d     displayOpts
		token string
	)
	d.registerFormat(fs)
	fs.StringVar(&token, "token", "", "the challenge `TOKEN` from the CA (base64url)")
	fs.operands(operandSpec{kind: "key-files", max: 1, stdin: true})
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	if err := d.resolve(env); err != nil {
		return fs.failf(ExitUsage, "%v", err)
	}
	switch {
	case token == "":
		return fs.failf(ExitUsage, "--token is required: the challenge's token from the CA")
	case !acmeToken.MatchString(token):
		return fs.failf(ExitUsage, "--token %s is not base64url (RFC 8555 §8.3): check for quotes or a trailing character", shown(token))
	case len(token) < 22:
		fs.warnf("WARNING: --token has %d characters: RFC 8555 §8.3 asks for at least 128 bits of entropy (22 base64url characters)", len(token))
	}
	keys, _, err := readKeyInput(fs, env, pos)
	if err != nil {
		return fs.failf(exitCode(err, ExitKey), "%v", err)
	}
	ann := func(path jsonc.Path, _ jsontext.Value) []string {
		switch path.Pointer() {
		case "/thumbprint":
			return []string{"RFC 7638 SHA-256 thumbprint of the account key"}
		case "/keyAuthorization":
			return []string{"http-01: the body served at /.well-known/acme-challenge/TOKEN"}
		case "/dns01":
			return []string{"dns-01: the TXT record at _acme-challenge.NAME (SHA-256, base64url)"}
		case "/tlsAlpn01":
			return []string{"tls-alpn-01: the acmeIdentifier extension value (DER, hex), critical (RFC 8737)"}
		}
		return nil
	}
	shownKeys := 0
	for _, k := range keys {
		ka, err := acme.KeyAuthorization(token, k)
		if err != nil {
			fs.warnf("skipping %v: an account key is never an HMAC secret", err)
			continue
		}
		b, err := json.Marshal(keyAuthView{
			Token: token, Thumbprint: k.Thumbprint, KID: k.KID, KeyAuthorization: ka,
			DNS01: acme.DNS01(ka), TLSALPN01: hex.EncodeToString(acme.TLSALPN01(ka)),
		})
		if err != nil {
			return fs.failf(ExitIOErr, "%v", err)
		}
		var out bytes.Buffer
		if err := (&jsonc.Printer{Comments: d.comments, Annotate: ann}).Print(&out, b); err != nil {
			return fs.failf(ExitIOErr, "%v", err)
		}
		if _, err := env.Stdout.Write(out.Bytes()); err != nil {
			return fs.failf(ExitIOErr, "%v", err)
		}
		shownKeys++
	}
	if shownKeys == 0 {
		return fs.failf(ExitKey, "no account keys")
	}
	return ExitOK
}
