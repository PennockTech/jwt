package cli

import (
	"bytes"
	"crypto/x509"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"strconv"
	"strings"
	"time"

	"go.pennock.tech/jwt/internal/b64"
	"go.pennock.tech/jwt/internal/describe"
	"go.pennock.tech/jwt/internal/jsonc"
	"go.pennock.tech/jwt/jose/acme"
	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/jose/jwk"
	"go.pennock.tech/jwt/jose/jws"
	"go.pennock.tech/jwt/jose/x5c"
)

const certUsage = `Usage: jwt cert show [--pem] [--json|--jsonc] [--tz ZONE] [FILE|- ...]

show describes certificates with the fingerprints JOSE and pinning use;
see 'jwt help cert show'.
`

func runCert(env *Env, args []string) int {
	return runSubcommand(env, "cert", args, certUsage, map[string]func(*Env, []string) int{
		"show": runCertShow,
	})
}

func runCertShow(env *Env, args []string) int {
	fs := newFlags(env, "cert show", "[options] [FILE|- ...]\n\n"+
		"Shows X.509 certificates with the fingerprints JOSE and pinning use:\n"+
		"x5t#S256 and x5t (the header thumbprints), pin-sha256 (the SPKI hash, as\n"+
		"for HPKP and curl --pinnedpubkey), the RFC 7638 JWK thumbprint of the\n"+
		"key (often its kid), and the SHA-256 that openssl prints.\n\n"+
		"Input (default stdin) is PEM (a bundle; blocks that are not certificates\n"+
		"are skipped, and never shown), DER, a JWK or JWK Set with x5c members, or\n"+
		"a token with an x5c header.  A chain is checked: each certificate should\n"+
		"be signed by the next.\n\n"+
		"--pem writes the certificates as PEM, to take a chain out of a token or\n"+
		"JWK Set for other tools.  With --jsonc too, each certificate's annotated\n"+
		"description comes before its PEM block: still a PEM bundle, since PEM\n"+
		"readers skip text outside the armour.  With --json too, each JSON object\n"+
		"gains a \"pem\" member.\n\n"+
		"Nothing here is verified against trust anchors: for that, 'jwt verify --ca'.")
	var (
		d     displayOpts
		tz    string
		asPEM bool
	)
	d.registerFormat(fs)
	fs.StringVar(&tz, "tz", "UTC", "time `ZONE` for times: UTC, local, or an IANA zone name such as Europe/Berlin")
	fs.BoolVar(&asPEM, "pem", false, "write the certificates as PEM: alone, or with the --jsonc or --json description")
	fs.operands(operandSpec{kind: "cert-files", max: -1, stdin: true})
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	d.tz = tz
	// --pem alone is PEM alone; with --json or --jsonc, both.
	pemOnly := asPEM && !fs.given("json") && !fs.given("jsonc")
	err = firstErr(
		noEffect(fs, "tz", pemOnly, "it is the zone of the times in the description, which --pem alone leaves out (add --jsonc or --json)"),
		d.resolve(env),
	)
	if err != nil {
		return fs.failf(ExitUsage, "%v", err)
	}
	if len(pos) == 0 {
		pos = []string{"-"}
	}
	rc, shown := ExitOK, 0
	for _, name := range pos {
		data, src, err := readInput(env, name)
		if err != nil {
			fs.warnf("%v", err)
			rc = firstFailure(rc, exitCode(err, ExitParse))
			continue
		}
		groups, notes, err := findCerts(data)
		for _, n := range notes {
			fs.warnf("%s: %s", src, n)
		}
		if err != nil {
			fs.warnf("%s: %v", src, err)
			rc = firstFailure(rc, ExitParse)
			continue
		}
		for _, g := range groups {
			for i, c := range g.certs {
				if pemOnly {
					_ = pem.Encode(env.Stdout, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
					continue
				}
				label := src
				if g.label != "" {
					label += " " + g.label
				}
				if len(g.certs) > 1 {
					label += fmt.Sprintf(" [%d]", i)
				}
				var next *x509.Certificate
				if g.chain && i+1 < len(g.certs) {
					next = g.certs[i+1]
				}
				if shown > 0 && d.comments {
					fmt.Fprintln(env.Stdout)
				}
				if err := showCert(env, fs, &d, c, next, label, asPEM); err != nil {
					return fs.failf(ExitParse, "%v", err)
				}
				shown++
			}
		}
	}
	return rc
}

// certGroup is a set of certificates from one place; chain is set when
// they are meant to be a chain, leaf first (x5c).
type certGroup struct {
	label string
	certs []*x509.Certificate
	chain bool
}

// findCerts reads certificates from PEM, DER, a JWK or JWK Set, or a
// token's x5c header.
func findCerts(data []byte) ([]certGroup, []string, error) {
	text := bytes.TrimSpace(data)
	switch {
	case bytes.Contains(text, []byte("-----BEGIN ")):
		var g certGroup
		var notes []string
		rest := text
		for {
			var b *pem.Block
			b, rest = pem.Decode(rest)
			if b == nil {
				break
			}
			if b.Type != "CERTIFICATE" {
				notes = append(notes, fmt.Sprintf("skipped a %q PEM block", b.Type))
				continue
			}
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, notes, fmt.Errorf("certificate %d: %w", len(g.certs)+1, err)
			}
			g.certs = append(g.certs, c)
		}
		if len(g.certs) == 0 {
			return nil, notes, fmt.Errorf("no PEM certificates")
		}
		g.chain = true
		return []certGroup{g}, notes, nil
	case len(text) > 0 && text[0] == '{':
		return jwkCerts(text)
	case len(text) > 0 && text[0] != 0x30 && bytes.Count(text, []byte(".")) >= 2:
		t, err := jws.Parse(string(text))
		if err != nil {
			return nil, nil, err
		}
		if len(t.Header.X5C) == 0 {
			return nil, nil, fmt.Errorf("the token has no x5c header")
		}
		certs, err := x5c.Parse(t.Header.X5C)
		if err != nil {
			return nil, nil, err
		}
		return []certGroup{{label: "x5c", certs: certs, chain: true}}, nil, nil
	}
	// DER is binary: the last byte of its signature can be any value,
	// including one TrimSpace would strip, so parse the bytes as read.
	c, err := x509.ParseCertificate(data)
	if err != nil {
		return nil, nil, fmt.Errorf("not PEM, a DER certificate, a JWK, a JWK Set or a token")
	}
	return []certGroup{{certs: []*x509.Certificate{c}}}, nil, nil
}

func jwkCerts(text []byte) ([]certGroup, []string, error) {
	type key struct {
		KID string   `json:"kid"`
		X5C []string `json:"x5c"`
	}
	var doc struct {
		key
		Keys []key `json:"keys"`
	}
	if err := json.Unmarshal(text, &doc, json.RejectUnknownMembers(false)); err != nil {
		return nil, nil, fmt.Errorf("not a JWK or JWK Set: %w", err)
	}
	keys := doc.Keys
	if keys == nil {
		keys = []key{doc.key}
	}
	var out []certGroup
	for i, k := range keys {
		if len(k.X5C) == 0 {
			continue
		}
		label := "x5c"
		if doc.Keys != nil {
			label = fmt.Sprintf("keys[%d].x5c", i)
		}
		if k.KID != "" {
			label += fmt.Sprintf(" (kid %q)", k.KID)
		}
		certs, err := x5c.Parse(k.X5C)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", label, err)
		}
		out = append(out, certGroup{label: label, certs: certs, chain: true})
	}
	if out == nil {
		return nil, nil, fmt.Errorf("no x5c certificates in the JWK or JWK Set")
	}
	return out, nil, nil
}

type certFingerprints struct {
	X5TS256 string `json:"x5t#S256"`
	X5T     string `json:"x5t"`
	Pin     string `json:"pin-sha256"`
	JWK     string `json:"jwkThumbprint,omitempty"`
	SHA256  string `json:"sha256"`
}

type certView struct {
	Subject      string           `json:"subject"`
	Issuer       string           `json:"issuer"`
	Serial       string           `json:"serial"`
	NotBefore    string           `json:"notBefore"`
	NotAfter     string           `json:"notAfter"`
	Names        []string         `json:"names,omitempty"`
	CA           bool             `json:"ca"`
	Key          string           `json:"key"`
	SigAlg       string           `json:"signatureAlgorithm"`
	KeyUsage     []string         `json:"keyUsage,omitempty"`
	ExtKeyUsage  []string         `json:"extKeyUsage,omitempty"`
	Fingerprints certFingerprints `json:"fingerprints"`
	// ACMEIdentifier is the tls-alpn-01 acmeIdentifier extension's
	// digest, base64url as a dns-01 TXT record would show it.
	ACMEIdentifier string `json:"acmeIdentifier,omitempty"`
	PEM            string `json:"pem,omitempty"`
}

func showCert(env *Env, fs *optSet, d *displayOpts, c, next *x509.Certificate, label string, withPEM bool) error {
	v := certView{
		Subject:     c.Subject.String(),
		Issuer:      c.Issuer.String(),
		Serial:      strings.ToUpper(c.SerialNumber.Text(16)),
		NotBefore:   c.NotBefore.In(d.loc).Format(time.RFC3339),
		NotAfter:    c.NotAfter.In(d.loc).Format(time.RFC3339),
		CA:          c.IsCA,
		Key:         alg.Describe(c.PublicKey),
		SigAlg:      c.SignatureAlgorithm.String(),
		KeyUsage:    keyUsages(c.KeyUsage),
		ExtKeyUsage: extKeyUsages(c),
		Fingerprints: certFingerprints{
			X5TS256: x5c.X5TS256(c),
			X5T:     x5c.X5T(c),
			Pin:     x5c.PinSHA256(c),
			SHA256:  x5c.SHA256Hex(c),
		},
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	if withPEM && !d.comments {
		v.PEM = certPEM
	}
	if names := x5c.Names(c); names[0] != "no names" {
		v.Names = names
	}
	if c.PublicKey != nil {
		if tp, err := jwk.ThumbprintOf(c.PublicKey); err == nil {
			v.Fingerprints.JWK = tp
		}
	}
	acmeID, acmeErr := acme.FindIdentifier(c)
	switch {
	case acmeID != nil && acmeID.Digest != nil:
		v.ACMEIdentifier = b64.EncodeURL(acmeID.Digest)
	case acmeID != nil:
		v.ACMEIdentifier = "(malformed)"
	}
	now := env.Now()
	ann := func(path jsonc.Path, raw jsontext.Value) []string {
		switch path.Pointer() {
		case "/acmeIdentifier":
			out := []string{"ACME tls-alpn-01 (RFC 8737): SHA-256 of the key authorization, base64url, as its dns-01 TXT record would be"}
			if acmeErr != nil {
				out = append(out, "WARNING: "+acmeErr.Error())
			}
			if !acmeID.Critical {
				out = append(out, "WARNING: NOT CRITICAL: RFC 8737 §3 requires the acmeIdentifier extension to be critical")
			}
			return out
		case "/subject":
			if c.Subject.String() == c.Issuer.String() {
				return []string{"self-issued"}
			}
		case "/issuer":
			if next != nil {
				if err := c.CheckSignatureFrom(next); err != nil {
					return []string{"WARNING: NOT SIGNED BY THE NEXT CERTIFICATE in the chain: " + err.Error()}
				}
				return []string{"signed by the next certificate"}
			}
		case "/notBefore":
			if now.Before(c.NotBefore) {
				return []string{describe.Relative(c.NotBefore, now) + " NOT YET VALID"}
			}
			return []string{describe.Relative(c.NotBefore, now)}
		case "/notAfter":
			if now.After(c.NotAfter) {
				return []string{describe.Relative(c.NotAfter, now) + " EXPIRED"}
			}
			return []string{describe.Relative(c.NotAfter, now)}
		case "/ca":
			if c.IsCA && c.MaxPathLen >= 0 && (c.MaxPathLen > 0 || c.MaxPathLenZero) {
				return []string{"path length limit " + strconv.Itoa(c.MaxPathLen)}
			}
		case "/key":
			if as := alg.Assess(nil, c.PublicKey); as.Weak {
				return []string{"WEAK: " + as.Reason}
			}
		case "/fingerprints/x5t#S256":
			return []string{"base64url SHA-256 of the certificate: the x5t#S256 header"}
		case "/fingerprints/x5t":
			return []string{"base64url SHA-1 of the certificate: the x5t header"}
		case "/fingerprints/pin-sha256":
			return []string{"base64 SHA-256 of the public key (SPKI): kept across reissue; curl --pinnedpubkey sha256//…"}
		case "/fingerprints/jwkThumbprint":
			return []string{"RFC 7638 thumbprint of the key, often its kid"}
		case "/fingerprints/sha256":
			return []string{"as openssl x509 -fingerprint -sha256 prints it"}
		}
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	p := &jsonc.Printer{Comments: d.comments, Annotate: ann}
	var out bytes.Buffer
	if err := p.Print(&out, b, label); err != nil {
		return err
	}
	if withPEM && d.comments {
		out.WriteString(certPEM)
	}
	_, _ = env.Stdout.Write(out.Bytes())
	if !d.comments {
		for _, n := range p.Notes {
			if isWarning(n.Text) {
				fs.warnf("%s: %s: %s", label, n.Path.Pointer(), n.Text)
			}
		}
	}
	return nil
}

func keyUsages(ku x509.KeyUsage) []string {
	names := []string{"digitalSignature", "contentCommitment", "keyEncipherment", "dataEncipherment",
		"keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"}
	var out []string
	for i, n := range names {
		if ku&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return out
}

func extKeyUsages(c *x509.Certificate) []string {
	names := map[x509.ExtKeyUsage]string{
		x509.ExtKeyUsageAny:             "any",
		x509.ExtKeyUsageServerAuth:      "serverAuth",
		x509.ExtKeyUsageClientAuth:      "clientAuth",
		x509.ExtKeyUsageCodeSigning:     "codeSigning",
		x509.ExtKeyUsageEmailProtection: "emailProtection",
		x509.ExtKeyUsageTimeStamping:    "timeStamping",
		x509.ExtKeyUsageOCSPSigning:     "OCSPSigning",
	}
	var out []string
	for _, u := range c.ExtKeyUsage {
		if n, ok := names[u]; ok {
			out = append(out, n)
		} else {
			out = append(out, fmt.Sprintf("ExtKeyUsage(%d)", u))
		}
	}
	for _, oid := range c.UnknownExtKeyUsage {
		out = append(out, oid.String())
	}
	return out
}
