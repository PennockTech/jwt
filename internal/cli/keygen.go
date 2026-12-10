package cli

import (
	"crypto/rand"
	"fmt"
	"strings"

	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/jose/jwk"
)

// formatKey renders key as a JWK or PEM, private or public.
func formatKey(key any, format, kid, algName string, private bool) ([]byte, error) {
	switch format {
	case "jwk":
		b, err := jwk.Marshal(key, kid, algName, "", private)
		if err != nil {
			return nil, err
		}
		return append(b, '\n'), nil
	case "pem":
		return jwk.MarshalPEM(key, private)
	}
	return nil, fmt.Errorf("unknown format %q (want jwk or pem)", format)
}

func runKeygen(env *Env, args []string) int {
	fs := newFlags(env, "keygen", "--alg ALG [options]\n\nWrites a new private key to --out (or stdout), and its public key to --public-out.")
	var (
		algName, format, out, pubOut, kid string
		bits                              int
		allowWeak                         bool
	)
	fs.StringVar(&algName, "alg", "", "algorithm the key is for, eg ML-DSA-65, Ed25519, ES256, RS256, HS256 (required)")
	fs.StringVar(&format, "format", "jwk", "output format: jwk or pem")
	fs.StringVar(&out, "out", "", "write the private key to `FILE` (created 0600; never overwritten)")
	fs.StringVar(&pubOut, "public-out", "", "write the public key to `FILE`")
	fs.StringVar(&kid, "kid", "", "kid for JWK output (default: RFC 7638 thumbprint; none for HMAC)")
	fs.IntVar(&bits, "bits", alg.DefaultRSABits, "RSA modulus size")
	fs.BoolVar(&allowWeak, "allow-weak-crypto", false, "allow sizes below the minimum strength")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return usageExit(err)
	}
	if len(pos) > 0 || algName == "" {
		warnf(env, "keygen: --alg is required (one of: %s)", strings.Join(signingAlgNames(), " "))
		return ExitUsage
	}
	a, ok := alg.Lookup(algName)
	if !ok || a.NoSign || a.Family == alg.FamNone {
		warnf(env, "keygen: cannot make keys for %q (one of: %s)", algName, strings.Join(signingAlgNames(), " "))
		return ExitUsage
	}
	if format != "jwk" && format != "pem" {
		warnf(env, "keygen: --format must be jwk or pem")
		return ExitUsage
	}
	if a.Family == alg.FamHMAC && (format == "pem" || pubOut != "") {
		warnf(env, "keygen: an HMAC secret has no PEM or public form")
		return ExitUsage
	}
	if (a.Family == alg.FamRSAPKCS1 || a.Family == alg.FamRSAPSS) && bits < alg.MinRSABits && !allowWeak {
		warnf(env, "keygen: WEAK: RSA-%d is below the minimum of %d bits (use --allow-weak-crypto to override)", bits, alg.MinRSABits)
		return ExitPolicy
	}
	switch a.Status {
	case alg.Deprecated:
		warnf(env, "keygen: DEPRECATED: %s", a.Note)
	case alg.Draft:
		warnf(env, "keygen: %s", a.Note)
	}

	key, err := alg.Generate(a, rand.Reader, bits)
	if err != nil {
		warnf(env, "keygen: %v", err)
		return ExitUnsupported
	}
	if kid == "" && a.Family != alg.FamHMAC {
		kid, _ = jwk.ThumbprintOf(key)
	}
	priv, err := formatKey(key, format, kid, a.Name, true)
	if err != nil {
		warnf(env, "keygen: %v", err)
		return ExitUnsupported
	}
	var pub []byte
	if pubOut != "" {
		if pub, err = formatKey(key, format, kid, a.Name, false); err != nil {
			warnf(env, "keygen: %v", err)
			return ExitUnsupported
		}
	}
	if out == "" {
		_, _ = env.Stdout.Write(priv)
	} else if err := env.WriteFile(out, priv); err != nil {
		warnf(env, "keygen: %v", err)
		return ExitKey
	}
	if pubOut != "" {
		if err := env.WriteFile(pubOut, pub); err != nil {
			warnf(env, "keygen: %v", err)
			return ExitKey
		}
	}
	if out != "" {
		warnf(env, "keygen: wrote a new %s for %s to %s", alg.Describe(key), a.Name, out)
	}
	return ExitOK
}

func signingAlgNames() []string {
	var out []string
	for _, a := range alg.All() {
		if !a.NoSign && a.Family != alg.FamNone && (a.Status == alg.Standard || a.Status == alg.Draft) {
			out = append(out, a.Name)
		}
	}
	return out
}
