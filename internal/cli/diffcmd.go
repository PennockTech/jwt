package cli

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strings"
	"time"

	"go.pennock.tech/jwt/internal/describe"
	"go.pennock.tech/jwt/internal/jsonc"
	"go.pennock.tech/jwt/internal/jsondiff"
	"go.pennock.tech/jwt/internal/safetext"
	"go.pennock.tech/jwt/jose/jws"
	"go.pennock.tech/jwt/nats"
)

// maxDiffValue is how much of a value the text output shows.
const maxDiffValue = 120

func runDiff(env *Env, args []string) int {
	fs := newFlags(env, "diff", "[options] TOKEN1 TOKEN2\n\n"+
		"Compares two tokens' headers and payloads member by member, and prints\n"+
		"each difference with the path to it, as a JSON Pointer (RFC 6901):\n\n"+
		"  /payload/aud/1  added  \"api\"\n"+
		"  /payload/nats/pub/allow/2  moved to /payload/nats/pub/deny/0  \"foo.>\"\n"+
		"  /payload/exp  changed  1765340227 → 1765343827  // +1h: ...\n\n"+
		"Arrays of strings and numbers (audiences, scopes, allow lists) are\n"+
		"compared as sets: a new member is one change, and a change of order\n"+
		"alone is reported as \"reordered\".  Other arrays are compared index by\n"+
		"index.  A value removed in one place and added in another is a move.\n"+
		"Time fields show the change in time.\n\n"+
		"It never verifies either token.  Exit status: 0 the same, 9 they differ,\n"+
		"or another failure code (jwt help exit-codes).  Two\n"+
		"tokens whose header and payload are the same but whose signatures differ\n"+
		"are the same, with a note.\n\n"+
		"The tokens come from arguments (\"-\" is stdin, which may hold both), files\n"+
		"(--files) or URLs (--urls), or --extract, as for 'jwt show'.")
	var (
		in              inputOpts
		jqPaths, asJSON bool
		quiet           bool
		tz              string
		natsTimes       bool
		timeFields      stringList
	)
	in.register(fs)
	fs.BoolVar(&jqPaths, "jq-paths", false, `write paths as jq expressions (.payload.aud[1]) instead of JSON Pointers`)
	fs.BoolVar(&asJSON, "json", false, `print a JSON array of {"op", "path", "to", "old", "new", "note"}`)
	fs.BoolVar(&quiet, "quiet", false, "print nothing; only set the exit status")
	fs.StringVar(&tz, "tz", "UTC", "time `ZONE` for times: UTC, local, or an IANA zone name such as Europe/Berlin")
	fs.BoolVar(&natsTimes, "nats", false, "NATS JWT: treat NATS time fields as times (automatic when a payload has a \"nats\" object)")
	fs.Var(&timeFields, "time-field", "additional NumericDate field, as a JSON `POINTER`; '*' matches any member (repeatable)")
	fs.alias('j', "json")
	fs.alias('q', "quiet")
	fs.operands(operandSpec{kind: "tokens", max: 2, stdin: true})
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	d := displayOpts{tz: tz}
	err = firstErr(
		in.check(fs, false, false),
		fs.noneWith("quiet", "it prints nothing, only the exit status", "json", "jq-paths", "tz", "time-field", "nats"),
		d.resolve(env),
	)
	if err != nil {
		return fs.failf(ExitUsage, "%v", err)
	}
	if len(pos) == 0 && in.envVar == "" {
		return fs.failf(ExitUsage, "two tokens are needed")
	}

	sources := in.gather(env, pos)
	var toks []*jws.Token
	var labels []string
	rc := ExitOK
	for _, src := range sources {
		if src.err != nil {
			fs.warnf("%s: %v", src.label, src.err)
			rc = firstFailure(rc, ExitParse)
			continue
		}
		t, err := jws.Parse(src.token)
		if err != nil {
			fs.warnf("%s: %v", src.label, err)
			rc = firstFailure(rc, ExitParse)
			continue
		}
		toks = append(toks, t)
		labels = append(labels, src.label)
	}
	if rc != ExitOK {
		return rc
	}
	if len(toks) != 2 {
		return fs.failf(ExitUsage, "two tokens are needed; found %d", len(toks))
	}
	a, b := toks[0], toks[1]
	if !quiet {
		for i, t := range toks {
			for _, p := range t.Problems {
				fs.warnf("token %d (%s): WARNING: %s", i+1, labels[i], p)
			}
		}
	}

	changes, err := jsondiff.Diff(jsondiff.Path{{Name: "header"}}, a.HeaderBytes, b.HeaderBytes)
	if err != nil {
		return fs.failf(ExitParse, "header: %v", err)
	}
	var notes []string
	switch {
	case a.JWE || b.JWE:
		notes = append(notes, "a token is encrypted (JWE): only the protected headers are compared")
	default:
		pc, err := jsondiff.Diff(jsondiff.Path{{Name: "payload"}}, a.PayloadBytes, b.PayloadBytes)
		if err != nil {
			return fs.failf(ExitParse, "payload: %v", err)
		}
		changes = append(changes, pc...)
		if len(changes) == 0 && !bytes.Equal(a.Signature, b.Signature) {
			notes = append(notes, "header and payload are the same; only the signatures differ (signed again, or by a randomized algorithm)")
		}
	}
	if !hasPrefix(changes, "header") && !bytes.Equal(a.HeaderBytes, b.HeaderBytes) {
		notes = append(notes, "the headers hold the same members, written differently (spacing, order or escapes)")
	}
	if !a.JWE && !b.JWE && !hasPrefix(changes, "payload") && !bytes.Equal(a.PayloadBytes, b.PayloadBytes) {
		notes = append(notes, "the payloads hold the same members, written differently (spacing, order or escapes)")
	}

	times := diffTimes{
		header:  describe.DefaultHeaderTimes,
		payload: append(append(describe.Patterns{}, describe.DefaultPayloadTimes...), timeFields...),
		loc:     d.loc,
	}
	if natsTimes || !a.JWE && nats.Detect(a.PayloadBytes) || !b.JWE && nats.Detect(b.PayloadBytes) {
		times.payload = append(times.payload, describe.NATSTimes...)
	}
	for i := range changes {
		n := times.note(changes[i])
		if n == "" {
			n = claimNote(changes[i])
		}
		if n != "" {
			if changes[i].Note != "" {
				n = changes[i].Note + "; " + n
			}
			changes[i].Note = n
		}
	}

	if quiet {
		return diffExit(changes)
	}
	path := func(p jsondiff.Path) string {
		if jqPaths {
			return p.JQ()
		}
		return p.Pointer()
	}
	if asJSON {
		type entry struct {
			Op   string         `json:"op"`
			Path string         `json:"path"`
			To   string         `json:"to,omitempty"`
			Old  jsontext.Value `json:"old,omitempty"`
			New  jsontext.Value `json:"new,omitempty"`
			Note string         `json:"note,omitempty"`
		}
		out := []entry{}
		for _, c := range changes {
			e := entry{Op: string(c.Op), Path: path(c.Path), Old: c.Old, New: c.New, Note: c.Note}
			if c.Op == jsondiff.Moved {
				e.To = path(c.To)
			}
			out = append(out, e)
		}
		j, err := json.Marshal(out)
		if err != nil {
			return fs.failf(ExitParse, "%v", err)
		}
		fmt.Fprintln(env.Stdout, string(j))
	} else {
		for _, c := range changes {
			fmt.Fprintln(env.Stdout, safetext.Line(diffLine(c, path)))
		}
	}
	for _, n := range notes {
		fs.warnf("%s", n)
	}
	return diffExit(changes)
}

func hasPrefix(changes []jsondiff.Change, top string) bool {
	for _, c := range changes {
		if c.Path[0].Name == top {
			return true
		}
	}
	return false
}

func diffExit(changes []jsondiff.Change) int {
	if len(changes) > 0 {
		return ExitDiffer
	}
	return ExitOK
}

// diffLine renders one change for people.
func diffLine(c jsondiff.Change, path func(jsondiff.Path) string) string {
	var sb strings.Builder
	sb.WriteString(path(c.Path))
	switch c.Op {
	case jsondiff.Added:
		sb.WriteString("  added  " + clip(c.New))
	case jsondiff.Removed:
		sb.WriteString("  removed  " + clip(c.Old))
	case jsondiff.Moved:
		sb.WriteString("  moved to " + path(c.To) + "  " + clip(c.Old))
	default:
		sb.WriteString("  " + string(c.Op) + "  " + clip(c.Old) + " → " + clip(c.New))
	}
	if c.Note != "" {
		sb.WriteString("  // " + c.Note)
	}
	return sb.String()
}

// clip shortens a long value for the text output.
func clip(v jsontext.Value) string {
	s := string(v)
	if r := []rune(s); len(r) > maxDiffValue {
		return string(r[:maxDiffValue]) + fmt.Sprintf("… (%d bytes)", len(s))
	}
	return s
}

// claimNote explains changes whose meaning the JSON alone hides: an
// audience that is the same as a string and as an array, and scopes,
// which are one space-separated string (RFC 8693 §4.2, RFC 9068 §2.2.3).
func claimNote(c jsondiff.Change) string {
	if c.Op != jsondiff.Changed || len(c.Path) != 2 || c.Path[0].Name != "payload" {
		return ""
	}
	switch c.Path[1].Name {
	case "aud":
		if audSet(c.Old) != nil && slices.Equal(audSet(c.Old), audSet(c.New)) {
			return "the same audience: RFC 7519 §4.1.3 allows a string or an array"
		}
	case "scope", "scp":
		var a, b string
		if json.Unmarshal(c.Old, &a) != nil || json.Unmarshal(c.New, &b) != nil {
			return ""
		}
		removed, added := setDiff(strings.Fields(a), strings.Fields(b)), setDiff(strings.Fields(b), strings.Fields(a))
		var parts []string
		if len(removed) > 0 {
			parts = append(parts, "scopes removed: "+strings.Join(removed, " "))
		}
		if len(added) > 0 {
			parts = append(parts, "scopes added: "+strings.Join(added, " "))
		}
		if len(parts) == 0 {
			return "the same scopes, in another order"
		}
		return strings.Join(parts, "; ")
	}
	return ""
}

// audSet reads an aud claim as a sorted set, or nil.
func audSet(v jsontext.Value) []string {
	var one string
	var many []string
	switch {
	case json.Unmarshal(v, &one) == nil:
		many = []string{one}
	case json.Unmarshal(v, &many) == nil:
	default:
		return nil
	}
	slices.Sort(many)
	return slices.Compact(many)
}

// setDiff returns the members of a not in b, in a's order.
func setDiff(a, b []string) []string {
	var out []string
	for _, s := range a {
		if !slices.Contains(b, s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// diffTimes finds the time fields in a diff and describes their changes.
type diffTimes struct {
	header, payload describe.Patterns
	loc             *time.Location
}

func (dt diffTimes) match(p jsondiff.Path) bool {
	if len(p) < 2 {
		return false
	}
	var jp jsonc.Path
	for _, s := range p[1:] {
		jp = append(jp, s.Name)
	}
	switch p[0].Name {
	case "header":
		return dt.header.Match(jp)
	case "payload":
		return dt.payload.Match(jp)
	}
	return false
}

func (dt diffTimes) note(c jsondiff.Change) string {
	switch c.Op {
	case jsondiff.Changed:
		if !dt.match(c.Path) {
			return ""
		}
		ta, oka := numericDate(c.Old)
		tb, okb := numericDate(c.New)
		if !oka || !okb {
			return ""
		}
		return signedDuration(tb.Sub(ta)) + ": " + dt.format(ta) + " → " + dt.format(tb)
	case jsondiff.Added:
		if t, ok := numericDate(c.New); ok && dt.match(c.Path) {
			return dt.format(t)
		}
	case jsondiff.Removed, jsondiff.Moved:
		if t, ok := numericDate(c.Old); ok && (dt.match(c.Path) || c.Op == jsondiff.Moved && dt.match(c.To)) {
			return dt.format(t)
		}
	}
	return ""
}

func (dt diffTimes) format(t time.Time) string {
	layout := time.RFC3339
	if t.Nanosecond() != 0 {
		layout = time.RFC3339Nano
	}
	return t.In(dt.loc).Format(layout)
}

// numericDate reads a plausible NumericDate.
func numericDate(v jsontext.Value) (time.Time, bool) {
	if v.Kind() != '0' {
		return time.Time{}, false
	}
	f, _, err := big.ParseFloat(string(v), 10, 64, big.ToNearestEven)
	if err != nil {
		return time.Time{}, false
	}
	secs, _ := f.Float64()
	if math.IsInf(secs, 0) || secs < 0 || secs > maxPlausible {
		return time.Time{}, false
	}
	whole, frac := math.Modf(secs)
	return time.Unix(int64(whole), int64(frac*1e9)), true
}

// signedDuration renders d briefly with its sign: "+1h", "-2d3h", "+90s".
func signedDuration(d time.Duration) string {
	sign := "+"
	if d < 0 {
		sign, d = "-", -d
	}
	var parts []string
	for _, u := range []struct {
		d time.Duration
		s string
	}{{24 * time.Hour, "d"}, {time.Hour, "h"}, {time.Minute, "m"}, {time.Second, "s"}} {
		if d >= u.d {
			parts = append(parts, fmt.Sprintf("%d%s", d/u.d, u.s))
			d %= u.d
		}
	}
	if d > 0 || len(parts) == 0 {
		parts = append(parts, d.String())
	}
	return sign + strings.Join(parts, "")
}
