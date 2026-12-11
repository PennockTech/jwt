package cli

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.pennock.tech/jwt/internal/describe"
)

// maxPlausible is 9999-12-31T23:59:59Z, the latest time "jwt time" shows.
const maxPlausible = 253402300799

func runTime(env *Env, args []string) int {
	fs := newFlags(env, "time", "[options] [TIME ...]\n\n"+
		"Converts times between seconds since the epoch (a JWT NumericDate) and\n"+
		"RFC 3339, with the time relative to now.  A TIME is epoch seconds (a\n"+
		"fraction is allowed), an RFC 3339 time, a duration from now (1h, -30m,\n"+
		"2w), or \"now\" (the default).  Each line is EPOCH RFC3339 (RELATIVE).")
	var (
		tz             string
		epoch, rfc3339 bool
		milliseconds   bool
		d              displayOpts
	)
	fs.StringVar(&tz, "tz", "UTC", "time `ZONE` for RFC 3339 output: UTC, local, or an IANA zone name such as Europe/Berlin")
	fs.BoolVar(&epoch, "epoch", false, "print only epoch seconds")
	fs.BoolVar(&rfc3339, "rfc3339", false, "print only the RFC 3339 time")
	fs.BoolVar(&milliseconds, "ms", false, "read numbers as milliseconds since the epoch (JavaScript's Date.now())")
	fs.alias('e', "epoch")
	fs.alias('r', "rfc3339")
	fs.operands(operandSpec{kind: "times", max: -1})
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	if epoch && rfc3339 {
		return fs.failf(ExitUsage, "--epoch and --rfc3339 are mutually exclusive")
	}
	if err := fs.noneWith("tz", "it is the zone of the RFC 3339 time, which --epoch leaves out", "epoch"); err != nil {
		return fs.failf(ExitUsage, "%v", err)
	}
	d.tz = tz
	if err := d.resolve(env); err != nil {
		return fs.failf(ExitUsage, "%v", err)
	}
	if len(pos) == 0 {
		pos = []string{"now"}
	}
	now := env.Now().Truncate(time.Second)
	rc := ExitOK
	for _, s := range pos {
		t, note, err := parseTimeArg(strings.TrimSpace(s), now, milliseconds)
		if err != nil {
			warnf(env, "%s: %v", shown(s), err)
			rc = firstFailure(rc, ExitUsage)
			continue
		}
		secs := strconv.FormatInt(t.Unix(), 10)
		if ns := t.Nanosecond(); ns != 0 {
			secs += strings.TrimRight(fmt.Sprintf(".%09d", ns), "0")
		}
		layout := time.RFC3339
		if t.Nanosecond() != 0 {
			layout = time.RFC3339Nano
		}
		iso := t.In(d.loc).Format(layout)
		switch {
		case epoch:
			fmt.Fprintln(env.Stdout, secs)
		case rfc3339:
			fmt.Fprintln(env.Stdout, iso)
		default:
			line := fmt.Sprintf("%s  %s  (%s)", secs, iso, describe.Relative(t, now))
			if note != "" {
				line += "  // " + note
			}
			fmt.Fprintln(env.Stdout, line)
		}
	}
	return rc
}

// epochRE matches epoch seconds (or milliseconds), with an optional
// decimal fraction.
var epochRE = regexp.MustCompile(`^([0-9]+)(?:\.([0-9]{1,9}))?$`)

// parseEpoch reads s as epoch seconds (milliseconds with ms), exactly:
// with no float rounding.  ok is false when s is not a number at all.
func parseEpoch(s string, ms bool) (t time.Time, ok bool, err error) {
	m := epochRE.FindStringSubmatch(s)
	if m == nil {
		return time.Time{}, false, nil
	}
	whole, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return time.Time{}, true, fmt.Errorf("not a plausible time")
	}
	frac := m[2] + strings.Repeat("0", 9-len(m[2]))
	nanos, _ := strconv.ParseInt(frac, 10, 64)
	if ms {
		// whole milliseconds, plus a fraction of one
		nanos = whole%1000*1e6 + nanos/1000
		whole /= 1000
	}
	if whole > maxPlausible {
		if !ms && whole/1000 <= maxPlausible && whole >= 1e11 {
			return time.Time{}, true, fmt.Errorf("not a plausible time in seconds; if it is milliseconds, use --ms")
		}
		return time.Time{}, true, fmt.Errorf("not a plausible time")
	}
	return time.Unix(whole, nanos), true, nil
}

// parseTimeArg reads one "jwt time" operand.
func parseTimeArg(s string, now time.Time, ms bool) (time.Time, string, error) {
	if s == "now" || s == "" {
		return now, "", nil
	}
	if t, ok, err := parseEpoch(s, ms); ok {
		return t, "", err
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, "", nil
	}
	if d, err := parseDuration(s); err == nil {
		return now.Add(d), "now " + s, nil
	}
	return time.Time{}, "", fmt.Errorf("not epoch seconds, an RFC 3339 time, a duration (eg 1h, -30m, 2w) or \"now\"")
}
