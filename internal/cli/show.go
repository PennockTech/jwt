package cli

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.pennock.tech/jwt/internal/describe"
	"go.pennock.tech/jwt/internal/jsonc"
	"go.pennock.tech/jwt/internal/profile"
	"go.pennock.tech/jwt/internal/safetext"
	"go.pennock.tech/jwt/jose/jws"
	"go.pennock.tech/jwt/nats"
)

// displayOpts are the output options shared by decode and verify.
type displayOpts struct {
	forceJSONC, forceJSON bool
	noHeader              bool
	envelope              bool
	raw                   bool
	tz                    string
	timeFields            stringList
	natsTimes             bool
	at                    whenFlag

	comments bool
	loc      *time.Location
	atTime   time.Time // the --at time, if given
}

// registerFormat registers only the choice of JSONC or JSON, for commands
// that show JSON other than a token.
func (d *displayOpts) registerFormat(fs *optSet) {
	fs.BoolVar(&d.forceJSONC, "jsonc", false, "JSONC output with // comments (default when stdout is a terminal)")
	fs.BoolVar(&d.forceJSON, "json", false, "plain JSON output; warnings go to stderr (default when stdout is not a terminal)")
	fs.alias('c', "jsonc")
}

func (d *displayOpts) register(fs *optSet) {
	d.registerFormat(fs)
	fs.BoolVar(&d.noHeader, "no-header", false, "do not show the JOSE header")
	fs.BoolVar(&d.noHeader, "payload-only", false, "show only the payload (same as --no-header)")
	fs.alias('H', "no-header")
	fs.BoolVar(&d.envelope, "envelope", false, `one JSON object {"header":…,"payload":…} instead of two documents (with -H, only "payload")`)
	fs.BoolVar(&d.raw, "raw", false, "print the decoded header and payload bytes exactly, unformatted (on a terminal, control characters are escaped)")
	fs.StringVar(&d.tz, "tz", "UTC", "time `ZONE` for time comments: UTC, local, or an IANA zone name such as Europe/Berlin")
	fs.Var(&d.timeFields, "time-field", "additional NumericDate field, as a JSON `POINTER`; '*' matches any member (repeatable)")
	fs.Var(&d.at, "at", "judge times as at `TIME` (RFC 3339, epoch seconds, or a duration from now such as -2h), not now: was the token valid then?")
	fs.BoolVar(&d.natsTimes, "nats", false, "NATS JWT: annotate NATS time fields and nkeys (automatic when the payload has a \"nats\" object)")
}

// check refuses display options that would have no effect: --raw prints
// bytes, never JSON or comments, and verify -q prints no token.  In decode
// --at only changes time comments; in verify it also changes the verdict.
func (d *displayOpts) check(fs *optSet, verifying, quiet bool) error {
	err := fs.noneWith("raw", "it prints the decoded bytes exactly, with no JSON formatting or comments",
		"json", "jsonc", "envelope", "tz", "time-field", "nats")
	if err == nil && !verifying {
		err = fs.noneWith("raw", "in decode, --at only changes the time comments, which --raw leaves out", "at")
	}
	if err == nil && quiet {
		err = fs.noneWith("quiet", "it shows no token, only errors and the exit status",
			"json", "jsonc", "envelope", "no-header", "payload-only", "raw", "time-field", "nats")
	}
	return err
}

func (d *displayOpts) resolve(env *Env) error {
	if d.forceJSON && d.forceJSONC {
		return fmt.Errorf("--json and --jsonc are mutually exclusive")
	}
	d.comments = env.StdoutIsTTY
	if d.forceJSONC {
		d.comments = true
	}
	if d.forceJSON {
		d.comments = false
	}
	switch strings.ToLower(d.tz) {
	case "utc", "":
		d.loc = time.UTC
	case "local":
		d.loc = time.Local
	default:
		loc, err := time.LoadLocation(d.tz)
		if err != nil {
			return fmt.Errorf("--tz: %w", err)
		}
		d.loc = loc
	}
	if d.at.set {
		secs, err := d.at.resolve(env.Now())
		if err != nil {
			return fmt.Errorf("--at: %w", err)
		}
		d.atTime = time.Unix(secs, 0)
	}
	return nil
}

// now is the time that token times are judged against: --at, or now.
// Only token times: fetches and caching always use the real clock.
func (d *displayOpts) now(env *Env) time.Time {
	if d.at.set {
		return d.atTime
	}
	return env.Now()
}

// atNote is the status line that says times were judged at --at, if given.
func (d *displayOpts) atNote() []string {
	if !d.at.set {
		return nil
	}
	return []string{"times judged as at " + d.atTime.In(d.loc).Format(time.RFC3339) + " (--at), not now"}
}

// view is everything shown for one token.
type view struct {
	label   string
	leading []string // summary comments (JSONC) / stderr lines (plain)
	header  describe.HeaderContext
	clock   describe.Clock
	// status lines (eg the verification result) are leading comments in
	// JSONC and always go to stderr in plain-JSON mode.
	status []string
	// headerStatus are status lines about header members, shown only when
	// the header (whose comments carry them) is not.
	headerStatus []string
	// extra comments for members, keyed by JSON Pointer from the envelope
	// root ("/header/typ", "/payload/aud").
	extra map[string][]string
}

// warn writes lines to stderr, each prefixed with the token's label, if
// it has one.
func (v *view) warn(env *Env, lines []string) {
	for _, l := range lines {
		if v.label != "" {
			l = v.label + ": " + l
		}
		warnf(env, "%s", l)
	}
}

// showOne shows t, after a blank line if sep, for a token whose exit code
// so far is rc.  It returns the exit code and whether t was shown.
func (d *displayOpts) showOne(env *Env, t *jws.Token, v *view, sep bool, rc int) (int, bool) {
	if sep {
		fmt.Fprintln(env.Stdout)
	}
	if err := d.show(env, t, v); err != nil {
		v.warn(env, []string{err.Error()})
		return firstFailure(rc, ExitParse), false
	}
	return rc, true
}

// withExtra adds v.extra's comments for the document under prefix.
func (v *view) withExtra(a jsonc.Annotator, prefix string) jsonc.Annotator {
	if len(v.extra) == 0 {
		return a
	}
	return func(path jsonc.Path, raw jsontext.Value) []string {
		out := a(path, raw)
		if len(path) > 0 {
			out = append(out, v.extra[prefix+path.Pointer()]...)
		}
		return out
	}
}

var warningRE = regexp.MustCompile(`\b(WARNING|WEAK|DUPLICATE|DEPRECATED|DRAFT|INVALID|DIAGNOSIS):|\b(EXPIRED|NOT YET VALID)\b`)

// isWarning reports whether a comment is a warning (vs information).
func isWarning(s string) bool { return warningRE.MatchString(s) }

func validJSON(b []byte) bool {
	return jsontext.Value(b).IsValid(jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
}

// payloadDoc returns the payload as a JSON document: itself if it is JSON,
// else a JSON string of its bytes, plus a comment saying so.
func payloadDoc(b []byte) ([]byte, string) {
	if validJSON(b) {
		v := jsontext.Value(b)
		if v.Kind() != '{' {
			return b, "WARNING: payload is JSON but not an object, so it is not a JWT claims set"
		}
		return b, ""
	}
	s, _ := json.Marshal(string(bytes.ToValidUTF8(b, []byte("�"))))
	return s, fmt.Sprintf("payload is not JSON (%d bytes); shown as a JSON string", len(b))
}

// show renders one parsed token.
func (d *displayOpts) show(env *Env, t *jws.Token, v *view) error {
	w := env.Stdout
	noPayload := t.PayloadAbsent && !t.Detached
	// The header's warnings are comments in it; with no header shown,
	// they go with the status lines.
	if d.noHeader || d.raw {
		v.status = append(v.status, v.headerStatus...)
	}
	if d.raw || !d.comments {
		v.warn(env, v.status)
	}
	if d.raw {
		// Exact bytes, except that a terminal is not sent control
		// characters from the token.
		raw := func(b []byte) []byte {
			if env.StdoutIsTTY {
				return []byte(safetext.Text(string(b)) + "\n")
			}
			return append(append([]byte(nil), b...), '\n')
		}
		if !d.noHeader {
			w.Write(raw(t.HeaderBytes))
			if t.Unprotected != nil {
				w.Write(raw(t.Unprotected))
			}
		}
		if !t.JWE && !noPayload {
			w.Write(raw(t.PayloadBytes))
		}
		return nil
	}
	leading := append([]string(nil), v.leading...)
	if d.comments {
		leading = append(leading, v.status...)
	}
	for _, p := range t.Problems {
		leading = append(leading, "WARNING: "+p.String())
	}
	leading = append(leading, formNotes(t)...)
	leading = append(leading, sizeNotes(t)...)
	payloadTimes := append(describe.Patterns{}, describe.DefaultPayloadTimes...)
	payloadTimes = append(payloadTimes, d.timeFields...)
	isNATS := d.natsTimes || (!t.JWE && nats.Detect(t.PayloadBytes))
	if isNATS {
		payloadTimes = append(payloadTimes, describe.NATSTimes...)
	}
	var profiles []*profile.Profile
	if !t.JWE {
		profiles = profile.Detect(t.Header.Typ, t.Header.Alg, t.PayloadBytes)
	}
	for _, pr := range profiles {
		leading = append(leading, "looks like: "+pr.Name+" (by its contents; says nothing about who signed it)")
		leading = append(leading, pr.Notes...)
		payloadTimes = append(payloadTimes, pr.Times...)
	}
	v.header.UnknownCrit = jws.UnknownCrit(&t.Header)
	v.header.EmbeddedJWK = t.Header.JWK
	v.header.X5C = t.Header.X5C
	v.header.X5T, v.header.X5TS256 = t.Header.X5T, t.Header.X5TS256
	v.header.JWE = t.JWE
	headerAnn := v.withExtra(withSecretWarning(describe.Header(describe.DefaultHeaderTimes, v.clock, v.header)), "/header")
	baseClaims := describe.Claims(payloadTimes, v.clock)
	if isNATS {
		times := baseClaims
		baseClaims = func(path jsonc.Path, raw jsontext.Value) []string {
			return append(times(path, raw), nats.Annotate(path, raw)...)
		}
	}
	for _, pr := range profiles {
		if pr.Claims == nil {
			continue
		}
		prev, ann := baseClaims, pr.Claims
		baseClaims = func(path jsonc.Path, raw jsontext.Value) []string {
			return append(prev(path, raw), ann(path, raw)...)
		}
	}
	baseClaims = withSecretWarning(baseClaims)
	claimsAnn := v.withExtra(baseClaims, "/payload")

	headerDoc, headerNote := t.HeaderBytes, ""
	if t.IsJSON() && len(t.HeaderBytes) == 0 {
		headerDoc = []byte("{}") // no "protected" member
	} else if !validJSON(headerDoc) {
		headerDoc, _ = json.Marshal(string(bytes.ToValidUTF8(t.HeaderBytes, []byte("�"))))
		headerNote = "WARNING: header is not valid JSON; shown as a JSON string"
	}
	// A JSON serialization's unprotected header, which is not signed.
	unprotDoc, unprotNote := []byte(t.Unprotected), ""
	if t.Unprotected != nil && !validJSON(unprotDoc) {
		unprotDoc, _ = json.Marshal(string(bytes.ToValidUTF8(t.Unprotected, []byte("�"))))
		unprotNote = "WARNING: unprotected header is not valid JSON; shown as a JSON string"
	}
	const unprotLabel = "unprotected header: NOT SIGNED, so anyone could have changed it"
	var pdoc []byte
	var pnote string
	if !t.JWE && !noPayload {
		pdoc, pnote = payloadDoc(t.PayloadBytes)
	}

	var notes []jsonc.Note
	var out bytes.Buffer
	if d.envelope {
		var members []string
		if !d.noHeader {
			members = append(members, `"header":`+string(headerDoc))
			if t.Unprotected != nil {
				members = append(members, `"unprotected":`+string(unprotDoc))
				leading = append(leading, `"unprotected" is the `+unprotLabel)
				if unprotNote != "" {
					leading = append(leading, unprotNote)
				}
			}
		}
		if !t.JWE && !noPayload {
			members = append(members, `"payload":`+string(pdoc))
		}
		doc := []byte("{" + strings.Join(members, ",") + "}")
		if headerNote != "" && !d.noHeader {
			leading = append(leading, headerNote)
		}
		if pnote != "" {
			leading = append(leading, pnote)
		}
		if t.JWE {
			leading = append(leading, "encrypted (JWE); payload not shown")
		}
		p := &jsonc.Printer{Comments: d.comments, Annotate: func(path jsonc.Path, raw jsontext.Value) []string {
			if len(path) == 0 {
				return nil
			}
			switch path[0] {
			case "header", "unprotected":
				return headerAnn(path[1:], raw)
			case "payload":
				return claimsAnn(path[1:], raw)
			}
			return nil
		}}
		if err := p.Print(&out, doc, leading...); err != nil {
			return err
		}
		notes = p.Notes
	} else {
		// docLeading goes before the first document only; leading itself
		// is kept for the stderr routing below.
		docLeading := slices.Clip(leading)
		if !d.noHeader {
			hl := append(docLeading, "JOSE header")
			if t.IsJSON() {
				hl[len(hl)-1] = "JOSE protected header"
			}
			if headerNote != "" {
				hl = append(hl, headerNote)
			}
			p := &jsonc.Printer{Comments: d.comments, Annotate: headerAnn}
			if err := p.Print(&out, headerDoc, hl...); err != nil {
				return err
			}
			notes = append(notes, prefixNotes(p.Notes, "header")...)
			docLeading = nil
			if t.Unprotected != nil {
				ul := []string{unprotLabel}
				if unprotNote != "" {
					ul = append(ul, unprotNote)
				}
				p := &jsonc.Printer{Comments: d.comments, Annotate: headerAnn}
				if err := p.Print(&out, unprotDoc, ul...); err != nil {
					return err
				}
				notes = append(notes, prefixNotes(p.Notes, "unprotected")...)
			}
		}
		if t.JWE {
			if d.comments {
				out.WriteString("// encrypted (JWE); payload not shown\n")
			}
		} else if noPayload {
			if d.comments {
				out.WriteString("// payload detached and not given\n")
			}
		} else {
			pl := append(docLeading, "payload")
			if t.PayloadIsJSONObject() {
				pl[len(pl)-1] = "JWT claims"
			}
			if pnote != "" {
				pl = append(pl, pnote)
			}
			p := &jsonc.Printer{Comments: d.comments, Annotate: claimsAnn}
			if err := p.Print(&out, pdoc, pl...); err != nil {
				return err
			}
			notes = append(notes, prefixNotes(p.Notes, "payload")...)
		}
	}
	if _, err := w.Write(out.Bytes()); err != nil {
		return err
	}
	if !d.comments {
		// Plain JSON: route the warnings (not the informational comments) to stderr.
		var lines []string
		for _, l := range leading {
			if isWarning(l) {
				lines = append(lines, l)
			}
		}
		if headerNote != "" {
			lines = append(lines, headerNote)
		}
		if unprotNote != "" {
			lines = append(lines, unprotNote)
		}
		if strings.HasPrefix(pnote, "WARNING") {
			lines = append(lines, pnote)
		}
		for _, n := range notes {
			if isWarning(n.Text) {
				lines = append(lines, n.Path.Pointer()+": "+n.Text)
			}
		}
		v.warn(env, lines)
	}
	return nil
}

// formNotes describe a JSON serialization.
func formNotes(t *jws.Token) []string {
	if !t.IsJSON() {
		return nil
	}
	what := "JWS"
	if t.JWE {
		what = "JWE"
	}
	n := what + " " + t.Form + " serialization"
	if t.SigCount > 1 {
		n += fmt.Sprintf(": signature %d of %d, each shown and verified on its own", t.SigIndex, t.SigCount)
	}
	out := []string{n}
	if t.PayloadAbsent && !t.JWE {
		if t.Detached {
			out = append(out, "detached payload: given with --payload")
		} else {
			out = append(out, `no "payload" member: the payload is detached (RFC 7515 Appendix F)`)
		}
	}
	for _, m := range t.Ignored {
		out = append(out, fmt.Sprintf("member %q ignored: not part of a JWS (RFC 7515 §7.2.1)", m))
	}
	return out
}

// withSecretWarning adds a warning to any string that looks like private
// key material, unless a has already warned about the value.
func withSecretWarning(a jsonc.Annotator) jsonc.Annotator {
	return func(path jsonc.Path, raw jsontext.Value) []string {
		out := a(path, raw)
		if slices.ContainsFunc(out, isWarning) || raw == nil || raw.Kind() != '"' {
			return out
		}
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return out
		}
		switch {
		case nats.LooksLikeSeed(s):
			out = append(out, "WARNING: this looks like an nkey seed or private key: private key material in a token")
		case strings.Contains(s, "PRIVATE KEY-----"):
			out = append(out, "WARNING: PEM PRIVATE KEY in a token")
		}
		return out
	}
}

func prefixNotes(ns []jsonc.Note, seg string) []jsonc.Note {
	out := make([]jsonc.Note, len(ns))
	for i, n := range ns {
		out[i] = jsonc.Note{Path: append(jsonc.Path{seg}, n.Path...), Text: n.Text}
	}
	return out
}
