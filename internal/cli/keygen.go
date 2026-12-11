package cli

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"

	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/jose/jwk"
)

// formatFlag is a --format value: jwk or pem.
type formatFlag string

func (f *formatFlag) String() string { return string(*f) }

func (f *formatFlag) Set(s string) error {
	if s != "jwk" && s != "pem" {
		return errors.New("want jwk or pem")
	}
	*f = formatFlag(s)
	return nil
}

func (f *formatFlag) register(fs *optSet) {
	*f = "jwk"
	fs.Var(f, "format", "output `FORMAT`: jwk or pem")
	fs.choices("format", "", []choice{{"jwk", "JSON Web Key"}, {"pem", "PEM: PKCS #8 or SPKI"}})
}

// outKey is a key to write, with the JWK members to give it and a label
// for errors.
type outKey struct {
	key           any
	kid, alg, use string
	label         string
}

// Format shows only o's label: o holds a private key.
func (o outKey) Format(f fmt.State, _ rune) { fmt.Fprintf(f, "outKey{%s}", o.label) }

// encodeKeys writes keys in format, private or public: PEM blocks one
// after another, one JWK, or a JWK Set of several.  The caller clears the
// result.
func encodeKeys(keys []outKey, format formatFlag, private bool) ([]byte, error) {
	var out []byte
	var jwks [][]byte
	defer func() {
		for _, b := range jwks {
			clear(b)
		}
	}()
	for _, k := range keys {
		var b []byte
		var err error
		if format == "pem" {
			b, err = jwk.MarshalPEM(k.key, private)
		} else {
			b, err = jwk.Marshal(k.key, k.kid, k.alg, k.use, private)
		}
		if err != nil {
			clear(out)
			return nil, fmt.Errorf("%s: %w", k.label, err)
		}
		if format == "pem" {
			out = append(out, b...)
			clear(b)
			continue
		}
		jwks = append(jwks, b)
	}
	switch {
	case len(jwks) == 1:
		out = append(append(out, jwks[0]...), '\n')
	case len(jwks) > 1:
		out = append(out, `{"keys":[`...)
		for i, b := range jwks {
			if i > 0 {
				out = append(out, ',')
			}
			out = append(out, b...)
		}
		out = append(out, "]}\n"...)
	}
	return out, nil
}

func runKeygen(env *Env, args []string) int {
	fs := newFlags(env, "keygen", "--alg ALG [options]\n\nWrites a new private key to --out (or stdout), and its public key to --public-out.")
	var (
		algName, out, pubOut, kid string
		format                    formatFlag
		bits                      int
		allowWeak                 bool
	)
	fs.StringVar(&algName, "alg", "", "the algorithm (`ALG`) the key is for, eg ML-DSA-65, Ed25519, ES256, RS256, HS256 (required; jwt help algorithms lists them)")
	format.register(fs)
	fs.StringVar(&out, "out", "", "write the private key to `FILE` (created 0600; never overwritten)")
	fs.StringVar(&pubOut, "public-out", "", "write the public key to `FILE`")
	fs.StringVar(&kid, "kid", "", "the `KID` for JWK output (default: RFC 7638 thumbprint; none for HMAC)")
	fs.IntVar(&bits, "bits", alg.DefaultRSABits, "RSA modulus size in `BITS`")
	fs.BoolVar(&allowWeak, "allow-weak-crypto", false, "allow sizes below the minimum strength")
	fs.choices("alg", "", algChoices(canKeygen))
	fs.choices("bits", "", plainChoices("2048", "3072", "4096"))
	fs.complete("out", "output-files")
	fs.complete("public-out", "output-files")
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	if len(pos) > 0 {
		return fs.failf(ExitUsage, "no operands expected (use --out FILE to write the key to a file)")
	}
	if algName == "" {
		return fs.failf(ExitUsage, "--alg is required (one of: %s)", strings.Join(signingAlgNames(), " "))
	}
	a, ok := alg.Lookup(algName)
	if !ok || !canKeygen(a) {
		return fs.failf(ExitUsage, "cannot make keys for %s (one of: %s)", shown(algName), strings.Join(signingAlgNames(), " "))
	}
	isRSA := a.Family == alg.FamRSAPKCS1 || a.Family == alg.FamRSAPSS
	if err := firstErr(
		noEffect(fs, "kid", format == "pem", "PEM has no kid; it is for --format jwk"),
		noEffect(fs, "bits", !isRSA, "it is the size of an RSA key; "+a.Name+" keys have a fixed size"),
	); err != nil {
		return fs.failf(ExitUsage, "%v", err)
	}
	if a.Family == alg.FamHMAC && (format == "pem" || pubOut != "") {
		return fs.failf(ExitUsage, "an HMAC secret has no PEM or public form")
	}
	if (a.Family == alg.FamRSAPKCS1 || a.Family == alg.FamRSAPSS) && bits < alg.MinRSABits && !allowWeak {
		return fs.failf(ExitPolicy, "WEAK: RSA-%d is below the minimum of %d bits (use --allow-weak-crypto to override)", bits, alg.MinRSABits)
	}
	if n := a.StatusNote(); n != "" {
		fs.warnf("%s", n)
	}

	key, err := alg.Generate(a, rand.Reader, bits)
	if err != nil {
		return fs.failf(ExitUnsupported, "%v", err)
	}
	if kid == "" && a.Family != alg.FamHMAC {
		kid, _ = jwk.ThumbprintOf(key)
	}
	k := []outKey{{key: key, kid: kid, alg: a.Name, label: a.Name}}
	priv, err := encodeKeys(k, format, true)
	if err != nil {
		return fs.failf(ExitUnsupported, "%v", err)
	}
	defer clear(priv)
	if err := writeOut(env, out, priv); err != nil {
		return fs.failf(ExitIOErr, "%v", err)
	}
	if pubOut != "" {
		pub, err := encodeKeys(k, format, false)
		if err != nil {
			return fs.failf(ExitUnsupported, "%v", err)
		}
		if err := writeOut(env, pubOut, pub); err != nil {
			return fs.failf(ExitIOErr, "%v", err)
		}
	}
	if out != "" {
		fs.warnf("wrote a new %s for %s to %s", alg.Describe(key), a.Name, out)
	}
	return ExitOK
}

// canKeygen reports whether keygen makes keys for a: a signing algorithm,
// not deprecated (EdDSA does not say which curve) or private.
func canKeygen(a *alg.Algorithm) bool {
	return a.CanSign() && (a.Status == alg.Standard || a.Status == alg.Draft)
}

func signingAlgNames() []string {
	var out []string
	for _, a := range alg.All() {
		if canKeygen(a) {
			out = append(out, a.Name)
		}
	}
	return out
}
