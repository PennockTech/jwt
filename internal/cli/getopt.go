package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"go.pennock.tech/jwt/internal/safetext"
)

// optSet parses command lines with getopt(3)-style syntax over flags defined
// with the standard flag package:
//
//   - a flag with a one-character name is a short option, -x;
//   - any longer name is a long option, and only --name reaches it;
//   - short options stack: -qk FILE is -q -k FILE, and -kFILE is -k FILE;
//   - a long option takes its value as --name=VALUE or --name VALUE; a boolean
//     long option takes a value only as --name=true or --name=false;
//   - "-" is an operand, and "--" ends the options;
//   - -h and --help print the usage and stop.
//
// Options may follow operands, as with GNU getopt_long: jwt verify TOKEN -q
// works.  Use "--" before an operand that starts with "-".
type optSet struct {
	*flag.FlagSet
	cmd, synopsis string
	stdout        io.Writer
	stderr        io.Writer
	shortFor      map[string]rune // long name -> its short alias
	longFor       map[rune]string // short alias -> long name

	// For completion: see complete.go.
	kinds     map[string]string   // option -> kind tag, where finer than its placeholder
	choiceFor map[string][]choice // option -> the values it accepts
	sepFor    map[string]string   // option -> separator of a list of values
	operand   operandSpec
	spec      *cmdSpec // in describe mode, where parse records the options
}

// errHelp is returned by parse after -h or --help printed the usage.
var errHelp = errors.New("help requested")

// newFlags creates the option set for one sub-command.
func newFlags(env *Env, cmd, synopsis string) *optSet {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return &optSet{
		FlagSet:   fs,
		cmd:       cmd,
		synopsis:  synopsis,
		stdout:    env.Stdout,
		stderr:    env.Stderr,
		shortFor:  map[string]rune{},
		longFor:   map[rune]string{},
		kinds:     map[string]string{},
		choiceFor: map[string][]choice{},
		sepFor:    map[string]string{},
		spec:      env.describe,
	}
}

// alias makes -c a short option for the already defined long option --long.
func (s *optSet) alias(c rune, long string) {
	if s.Lookup(long) == nil || s.Lookup(string(c)) != nil || s.longFor[c] != "" || c == 'h' {
		panic(fmt.Sprintf("optSet.alias(%q, %q): bad alias", c, long))
	}
	s.shortFor[long] = c
	s.longFor[c] = long
}

func isBoolFlag(f *flag.Flag) bool {
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

// parse sets the options in args and returns the operands.  Errors are
// reported on stderr already; the caller only needs usageExit.
func (s *optSet) parse(args []string) ([]string, error) {
	if s.spec != nil {
		s.describeOpts()
		return nil, errDescribe
	}
	var operands []string
	seen := map[string]bool{}
	// set sets an option given as shown (--name or -c).  An option that
	// is not repeatable may be given once, and not empty: a second value
	// or an empty one would quietly drop a restriction such as --iss.
	set := func(f *flag.Flag, shown, val string) error {
		_, repeatable := f.Value.(*stringList)
		if !isBoolFlag(f) {
			if seen[f.Name] && !repeatable {
				return s.fail("option %s given more than once", shown)
			}
			if val == "" {
				return s.fail("option %s needs a non-empty value", shown)
			}
		}
		if keyLike(val) {
			return s.fail("option %s (value not shown): %w", shown, errKeyLikeArg)
		}
		seen[f.Name] = true
		if err := s.Set(f.Name, val); err != nil {
			return s.fail("option %s: %v", shown, err)
		}
		return nil
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return append(operands, args[i+1:]...), nil

		case keyLike(a):
			// PEM armour starts with dashes, but is no option: leave it
			// to the command, which refuses it without echoing it.
			operands = append(operands, a)

		case len(a) > 1 && a[0] == '-' && a[1] >= '0' && a[1] <= '9':
			// A negative number or duration ("-2h", "-5"): no option is a
			// digit, so this is an operand.
			operands = append(operands, a)

		case strings.HasPrefix(a, "--"):
			name, val, hasVal := strings.Cut(a[2:], "=")
			if name == "help" && !hasVal {
				return nil, s.help()
			}
			var f *flag.Flag
			if utf8.RuneCountInString(name) > 1 {
				f = s.Lookup(name)
			}
			if f == nil {
				if keyLike(name) {
					return nil, s.fail("unknown option (name not shown): %w", errKeyLikeArg)
				}
				return nil, s.fail("unknown option --%s", printable(name))
			}
			if !hasVal {
				if isBoolFlag(f) {
					val = "true"
				} else if i+1 < len(args) {
					i++
					val = args[i]
				} else {
					return nil, s.fail("option --%s needs a value", name)
				}
			}
			if err := set(f, "--"+name, val); err != nil {
				return nil, err
			}

		case len(a) > 1 && a[0] == '-':
			for rest := a[1:]; rest != ""; {
				c, size := utf8.DecodeRuneInString(rest)
				opt := rest[:size]
				rest = rest[size:]
				if c == 'h' {
					return nil, s.help()
				}
				name := string(c)
				if long := s.longFor[c]; long != "" {
					name = long
				}
				f := s.Lookup(name)
				if f == nil {
					return nil, s.fail("unknown option -%s", printable(opt))
				}
				if isBoolFlag(f) {
					if err := set(f, "-"+opt, "true"); err != nil {
						return nil, err
					}
					continue
				}
				val := rest
				if val == "" {
					if i+1 >= len(args) {
						return nil, s.fail("option -%c needs a value", c)
					}
					i++
					val = args[i]
				}
				if err := set(f, "-"+opt, val); err != nil {
					return nil, err
				}
				break
			}

		default:
			operands = append(operands, a)
		}
	}
	return operands, nil
}

// fail reports an option error, which parse returns.
func (s *optSet) fail(format string, args ...any) error {
	err := fmt.Errorf(format, args...)
	fmt.Fprintf(s.stderr, "jwt: %s: %s\nRun 'jwt help %s' for usage.\n", s.cmd, safetext.Line(err.Error()), s.cmd)
	return err
}

// failf reports an error from the command on stderr, prefixed with
// "jwt: COMMAND: ", and returns code, so that a command can
// "return fs.failf(ExitKey, ...)".  Messages carry text from tokens,
// files and servers, so control characters are escaped.  A usage error
// ends as option errors do, with where to find the usage.
func (s *optSet) failf(code int, format string, args ...any) int {
	s.warnf(format, args...)
	if code == ExitUsage {
		fmt.Fprintf(s.stderr, "Run 'jwt help %s' for usage.\n", s.cmd)
	}
	return code
}

// warnf reports a non-fatal problem as failf does.
func (s *optSet) warnf(format string, args ...any) {
	fmt.Fprintln(s.stderr, safetext.Text("jwt: "+s.cmd+": "+fmt.Sprintf(format, args...)))
}

func (s *optSet) help() error {
	s.usage(s.stdout)
	return errHelp
}

// usage writes the synopsis and the options, one per entry, with any short
// alias beside its long name.
func (s *optSet) usage(w io.Writer) {
	fmt.Fprintf(w, "Usage: jwt %s %s\n\nOptions:\n", s.cmd, s.synopsis)
	s.VisitAll(func(f *flag.Flag) {
		var line string
		switch c := s.shortFor[f.Name]; {
		case c != 0:
			line = fmt.Sprintf("  -%c, --%s", c, f.Name)
		case utf8.RuneCountInString(f.Name) == 1:
			line = "  -" + f.Name
		default:
			line = "      --" + f.Name
		}
		arg, text := flag.UnquoteUsage(f)
		if arg != "" {
			line += " " + strings.ToUpper(arg)
		}
		switch f.DefValue {
		case "", "false", "0", "0s":
		default:
			text += fmt.Sprintf(" (default %q)", f.DefValue)
		}
		fmt.Fprintf(w, "%s\n        %s\n", line, text)
	})
	fmt.Fprintln(w, "\n  -h, --help\n        show this help")
}

// printable quotes an option name only when it needs it.
func printable(s string) string {
	q := fmt.Sprintf("%q", s)
	if q[1:len(q)-1] == s {
		return s
	}
	return q
}

// usageExit maps an option parsing error to an exit code.
func usageExit(err error) int {
	if errors.Is(err, errHelp) {
		return ExitOK
	}
	return ExitUsage
}

// given reports whether the option name was on the command line, by its
// long name or its short alias.
func (s *optSet) given(name string) bool {
	found := false
	s.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

// optName renders an option as it is written: --name, or -c for a
// one-character name.
func optName(name string) string {
	if utf8.RuneCountInString(name) == 1 {
		return "-" + name
	}
	return "--" + name
}

// noneWith reports a usage error if option a was given with any of
// others, which it makes meaningless; why says what a does.  An option
// that would silently lose its effect is an error, so that nobody
// believes it applied.
func (s *optSet) noneWith(a, why string, others ...string) error {
	if !s.given(a) {
		return nil
	}
	for _, o := range others {
		if s.given(o) {
			return fmt.Errorf("%s cannot be combined with %s: %s", optName(a), optName(o), why)
		}
	}
	return nil
}

// needs reports a usage error if option a was given without any of
// others, without which it has no effect.
func (s *optSet) needs(a, why string, others ...string) error {
	if !s.given(a) {
		return nil
	}
	for _, o := range others {
		if s.given(o) {
			return nil
		}
	}
	var names []string
	for _, o := range others {
		names = append(names, optName(o))
	}
	return fmt.Errorf("%s needs %s: %s", optName(a), strings.Join(names, " or "), why)
}

// noEffect reports a usage error if option a was given when useless is
// true; why says what a would have done.
func noEffect(s *optSet, a string, useless bool, why string) error {
	if useless && s.given(a) {
		return fmt.Errorf("%s has no effect here: %s", optName(a), why)
	}
	return nil
}

// firstErr returns the first non-nil error.
func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}
