package cli

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

type optFixture struct {
	s       *optSet
	stdout  *bytes.Buffer
	stderr  *bytes.Buffer
	quiet   bool
	verbose bool
	keys    stringList
	alg     string
	leeway  time.Duration
	files   bool
}

func newOptFixture() *optFixture {
	f := &optFixture{stdout: new(bytes.Buffer), stderr: new(bytes.Buffer)}
	f.s = newFlags(&Env{Stdout: f.stdout, Stderr: f.stderr}, "test", "[options] ARGS")
	f.s.BoolVar(&f.quiet, "quiet", false, "be quiet")
	f.s.alias('q', "quiet")
	f.s.BoolVar(&f.verbose, "verbose", false, "be loud")
	f.s.alias('v', "verbose")
	f.s.Var(&f.keys, "key", "key `FILE` (repeatable)")
	f.s.alias('k', "key")
	f.s.StringVar(&f.alg, "alg", "ES256", "algorithm")
	f.s.DurationVar(&f.leeway, "leeway", 0, "leeway")
	f.s.BoolVar(&f.files, "f", false, "short-only option")
	return f
}

func TestOptParse(t *testing.T) {
	cases := []struct {
		args     []string
		operands []string
		check    func(*optFixture) bool
	}{
		{[]string{"-qv", "a"}, []string{"a"}, func(f *optFixture) bool { return f.quiet && f.verbose }},
		{[]string{"-qk", "K1", "a"}, []string{"a"}, func(f *optFixture) bool { return f.quiet && slices.Equal(f.keys, stringList{"K1"}) }},
		{[]string{"-qkK1", "-k", "K2"}, nil, func(f *optFixture) bool { return f.quiet && slices.Equal(f.keys, stringList{"K1", "K2"}) }},
		// A long name with one dash is short options: -key is -k ey.
		{[]string{"-key", "K"}, []string{"K"}, func(f *optFixture) bool { return slices.Equal(f.keys, stringList{"ey"}) }},
		{[]string{"--key=K1", "--key", "K2"}, nil, func(f *optFixture) bool { return slices.Equal(f.keys, stringList{"K1", "K2"}) }},
		{[]string{"--alg", "-x"}, nil, func(f *optFixture) bool { return f.alg == "-x" }},
		{[]string{"--leeway", "-5m"}, nil, func(f *optFixture) bool { return f.leeway == -5*time.Minute }},
		{[]string{"-k", "-"}, nil, func(f *optFixture) bool { return slices.Equal(f.keys, stringList{"-"}) }},
		{[]string{"--quiet", "--quiet=false"}, nil, func(f *optFixture) bool { return !f.quiet }},
		{[]string{"-f", "a"}, []string{"a"}, func(f *optFixture) bool { return f.files }},
		{[]string{"a", "-q", "b", "--alg", "X", "c"}, []string{"a", "b", "c"}, func(f *optFixture) bool { return f.quiet && f.alg == "X" }},
		{[]string{"-", "-q"}, []string{"-"}, func(f *optFixture) bool { return f.quiet }},
		{[]string{"-q", "--", "-v", "--alg", "a"}, []string{"-v", "--alg", "a"}, func(f *optFixture) bool { return f.quiet && !f.verbose && f.alg == "ES256" }},
		{[]string{"--alg", "--", "a"}, []string{"a"}, func(f *optFixture) bool { return f.alg == "--" }},
		{nil, nil, func(f *optFixture) bool { return !f.quiet && f.alg == "ES256" }},
	}
	for _, c := range cases {
		f := newOptFixture()
		got, err := f.s.parse(c.args)
		if err != nil {
			t.Errorf("%q: %v", c.args, err)
			continue
		}
		if !slices.Equal(got, c.operands) || !c.check(f) {
			t.Errorf("%q: operands %q, fixture %+v", c.args, got, *f)
		}
	}
}

func TestOptParseErrors(t *testing.T) {
	cases := []struct {
		args []string
		msg  string
	}{
		{[]string{"-quiet"}, "unknown option -u"},
		{[]string{"-x"}, "unknown option -x"},
		{[]string{"--q"}, "unknown option --q"},
		{[]string{"--f"}, "unknown option --f"},
		{[]string{"--nope"}, "unknown option --nope"},
		{[]string{"--key"}, "option --key needs a value"},
		{[]string{"-qk"}, "option -k needs a value"},
		{[]string{"--quiet=maybe"}, "option --quiet:"},
		{[]string{"--leeway", "soon"}, "option --leeway:"},
		{[]string{"-\xff"}, `unknown option -"\xff"`},
		{[]string{"--\x1b[2J"}, `unknown option --"\x1b[2J"`},
	}
	for _, c := range cases {
		f := newOptFixture()
		_, err := f.s.parse(c.args)
		if err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%q: got %v, want %q", c.args, err, c.msg)
			continue
		}
		if usageExit(err) != ExitUsage || !strings.Contains(f.stderr.String(), "jwt test: "+err.Error()) || !strings.Contains(f.stderr.String(), "jwt test --help") {
			t.Errorf("%q: stderr %q", c.args, f.stderr)
		}
	}
}

func TestOptHelp(t *testing.T) {
	for _, args := range [][]string{{"-h"}, {"--help"}, {"-qh"}, {"a", "--help"}} {
		f := newOptFixture()
		_, err := f.s.parse(args)
		if !errors.Is(err, errHelp) || usageExit(err) != ExitOK || f.stderr.Len() != 0 {
			t.Errorf("%q: %v, stderr %q", args, err, f.stderr)
		}
		if args[0] != "-h" {
			continue
		}
		want := `Usage: jwt test [options] ARGS

Options:
      --alg STRING
        algorithm (default "ES256")
  -f
        short-only option
  -k, --key FILE
        key FILE (repeatable)
      --leeway DURATION
        leeway
  -q, --quiet
        be quiet
  -v, --verbose
        be loud

  -h, --help
        show this help
`
		if got := f.stdout.String(); got != want {
			t.Errorf("usage:\n%s\nwant:\n%s", got, want)
		}
	}
}

func TestOptAliasPanics(t *testing.T) {
	for _, c := range []struct {
		short rune
		long  string
	}{{'x', "nope"}, {'f', "alg"}, {'q', "alg"}, {'h', "alg"}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("alias(%q, %q) did not panic", c.short, c.long)
				}
			}()
			newOptFixture().s.alias(c.short, c.long)
		}()
	}
}

func TestSingleValueOptions(t *testing.T) {
	for _, c := range []struct {
		args []string
		msg  string
	}{
		{[]string{"verify", "--iss", "a", "--iss", "b", "x.y.z"}, "option --iss given more than once"},
		{[]string{"verify", "--iss=", "x.y.z"}, "option --iss needs a non-empty value"},
		{[]string{"verify", "--aud=", "x.y.z"}, "option --aud needs a non-empty value"},
		{[]string{"verify", "--alg", "", "x.y.z"}, "option --alg needs a non-empty value"},
		{[]string{"verify", "-k", "", "x.y.z"}, "option -k needs a non-empty value"},
	} {
		r := runCLI(t, "", false, nil, c.args...)
		if r.code != ExitUsage || !strings.Contains(r.stderr, c.msg) {
			t.Errorf("%q: got %d %s", c.args, r.code, r.stderr)
		}
	}
	// Repeatable options may repeat.
	if r := runCLI(t, "", false, nil, "verify", "--aud", "a", "--aud", "b", "x.y.z"); strings.Contains(r.stderr, "more than once") {
		t.Errorf("repeatable: %s", r.stderr)
	}
}
