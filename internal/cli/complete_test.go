package cli

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.pennock.tech/jwt/internal/safetext"
	"go.pennock.tech/jwt/jose/alg"
)

// walkSpecs calls f for every command and sub-command.
func walkSpecs(specs []*cmdSpec, f func(*cmdSpec)) {
	for _, s := range specs {
		f(s)
		walkSpecs(s.subs, f)
	}
}

// TestCompletionModel checks that every command describes itself, and
// that every value option and operand has a kind that completion knows.
func TestCompletionModel(t *testing.T) {
	specs := describeAll()
	var names []string
	for _, s := range specs {
		names = append(names, s.name)
	}
	for _, c := range commands() {
		if !slices.Contains(names, c.name) {
			t.Errorf("command %s not described", c.name)
		}
	}
	subs := map[string]bool{}
	walkSpecs(specs, func(s *cmdSpec) {
		if len(s.subs) > 0 {
			return
		}
		if strings.Contains(s.path, " ") {
			subs[s.path] = true
			if subSummaries[s.path] == "" {
				t.Errorf("%s: no entry in subSummaries", s.path)
			}
		}
		if s.synopsis == "" {
			t.Errorf("%s: not described (does it call newFlags and parse?)", s.path)
		}
		for _, o := range s.opts {
			if !validName(o.long) {
				t.Errorf("%s --%s: option name unsafe in a script", s.path, o.long)
			}
			if o.desc == "" || o.desc != safetext.Line(o.desc) {
				t.Errorf("%s --%s: bad description %q", s.path, o.long, o.desc)
			}
			if !o.value {
				continue
			}
			k, ok := kinds[o.kind]
			if !ok {
				t.Errorf("%s --%s: no kind: give its usage a placeholder from placeholderKinds, such as `FILE`", s.path, o.long)
				continue
			}
			if (k.act == actChoices) != (len(o.choices) > 0) {
				t.Errorf("%s --%s: kind %s, %d choices", s.path, o.long, o.kind, len(o.choices))
			}
		}
		op := s.operand
		if op.kind != "" && kinds[op.kind].act == actChoices && len(op.choices) == 0 {
			t.Errorf("%s: operands of kind %s need choices", s.path, op.kind)
		}
		// The synopsis shows the operands the declaration describes.
		first, _, _ := strings.Cut(s.synopsis, "\n")
		want := map[string]string{
			"tokens": "TOKEN", "files": "FILE", "key-files": "FILE", "cert-files": "FILE",
			"json-files": "FILE", "nkey-files": "FILE", "nkeys": "NKEY|FILE", "jwks-sources": "URL|FILE",
			"roles": "ROLE", "times": "TIME", "shells": "SHELL", "help-topics": "TOPIC",
		}[op.kind]
		switch {
		case op.kind == "" && op.max != 0:
			t.Errorf("%s: operands with no kind", s.path)
		case op.kind != "" && want == "":
			t.Errorf("%s: test knows no synopsis for operand kind %s", s.path, op.kind)
		case want != "" && !strings.Contains(first, want):
			t.Errorf("%s: synopsis %q does not show %s operands", s.path, first, want)
		case op.stdin && op.kind != "tokens" && !strings.Contains(first, "|-"):
			t.Errorf("%s: synopsis %q does not show that - is stdin", s.path, first)
		}
	})
	for p := range subSummaries {
		if !subs[p] {
			t.Errorf("subSummaries has %q, which is no sub-command", p)
		}
	}
}

// TestCompletionChoices feeds every value that completion offers back to
// what checks it, so the lists cannot offer what the command refuses.
func TestCompletionChoices(t *testing.T) {
	var ff formatFlag
	checks := map[string]func(string) error{
		"verify --alg": func(v string) error { return lookupErr(alg.Lookup(v)) },
		"sign --alg":   func(v string) error { return lookupErr(alg.Lookup(v)) },
		"keygen --alg": func(v string) error {
			a, ok := alg.Lookup(v)
			if !ok || !canKeygen(a) {
				return errors.New("keygen refuses it")
			}
			return nil
		},
		"keygen --bits": func(v string) error {
			n, err := strconv.Atoi(v)
			if err == nil && n < alg.MinRSABits {
				err = errors.New("weak")
			}
			return err
		},
		"keygen --format":      ff.Set,
		"jwk convert --format": ff.Set,
		"jwk public --format":  ff.Set,
		"nkey export --format": ff.Set,
		"nkey gen --alg":       func(v string) error { _, err := nkeyAlg(v); return err },
		"nkey gen ROLE":        func(v string) error { _, err := nkeyRole(v); return err },
		"nkey import --role":   func(v string) error { _, err := nkeyRole(v); return err },
		"verify --secret-encoding": func(v string) error {
			_, err := decodeSecret([]byte("AAAA"), v)
			return err
		},
		"sign --secret-encoding": func(v string) error {
			_, err := decodeSecret([]byte("AAAA"), v)
			return err
		},
		"hmac --secret-encoding": func(v string) error {
			_, err := decodeSecret([]byte("AAAA"), v)
			return err
		},
		"verify --profile": checkProfile,
		"hmac --hash": func(v string) error {
			if hmacHashes[v] == nil {
				return errors.New("no such hash")
			}
			return nil
		},
		"hmac --format": func(v string) error {
			r := runCLI(t, "x", false, map[string]string{"S": "secret-secret-secret-secret-secret"}, "hmac", "--secret-env", "S", "--format", v)
			if r.code != ExitOK {
				return errors.New(r.stderr)
			}
			return nil
		},
		"version --sbom": func(v string) error {
			if r := runCLI(t, "", false, nil, "version", "--sbom", v); r.code != ExitOK || r.stdout == "" {
				return errors.New(r.stderr)
			}
			return nil
		},
		"completion SHELL": func(v string) error {
			if r := runCLI(t, "", false, nil, "completion", v); r.code != ExitOK || r.stdout == "" {
				return errors.New(r.stderr)
			}
			return nil
		},
	}
	used := map[string]bool{}
	check := func(key string, cs []choice) {
		f := checks[key]
		if f == nil {
			t.Errorf("%s offers choices; add a check to TestCompletionChoices", key)
			return
		}
		used[key] = true
		for _, c := range cs {
			if !validName(c.value) {
				t.Errorf("%s: value %q unsafe in a script", key, c.value)
			}
			if err := f(c.value); err != nil {
				t.Errorf("%s offers %q, which is refused: %v", key, c.value, err)
			}
		}
	}
	walkSpecs(describeAll(), func(s *cmdSpec) {
		for _, o := range s.opts {
			if len(o.choices) > 0 {
				check(s.path+" --"+o.long, o.choices)
			}
		}
		if len(s.operand.choices) > 0 {
			check(s.path+" "+strings.Fields(s.synopsis)[0], s.operand.choices)
		}
	})
	for k := range checks {
		if !used[k] {
			t.Errorf("check %q matches no option", k)
		}
	}
}

func lookupErr(_ *alg.Algorithm, ok bool) error {
	if !ok {
		return errors.New("unknown algorithm")
	}
	return nil
}

func TestCompletionCommand(t *testing.T) {
	for _, c := range []struct {
		args []string
		code int
		out  string
	}{
		{[]string{"completion"}, ExitUsage, ""},
		{[]string{"completion", "tcsh"}, ExitUsage, ""},
		{[]string{"completion", "zsh", "bash"}, ExitUsage, ""},
		{[]string{"completion", "zsh"}, ExitOK, "#compdef jwt"},
		{[]string{"completion", "bash"}, ExitOK, "complete -F _jwt jwt"},
		{[]string{"completion", "fish"}, ExitOK, "complete -c jwt -f -a '(__jwt_complete)'"},
	} {
		r := runCLI(t, "", false, nil, c.args...)
		if r.code != c.code || !strings.Contains(r.stdout, c.out) {
			t.Errorf("%v: exit %d, stdout %.60q, stderr %s", c.args, r.code, r.stdout, r.stderr)
		}
	}
	golden(t, "completion.zsh", runCLI(t, "", false, nil, "completion", "zsh").stdout)
	golden(t, "completion.bash", runCLI(t, "", false, nil, "completion", "bash").stdout)
	golden(t, "completion.fish", runCLI(t, "", false, nil, "completion", "fish").stdout)
}

func TestShortDesc(t *testing.T) {
	for in, want := range map[string]string{
		"write to FILE (created 0600; never overwritten) instead of stdout":                        "write to FILE instead of stdout",
		"signing ALG (default: the key's JWK alg, else the natural choice for the key type)":       "signing ALG",
		"key FILE: JWK, JWK Set, PEM (public key, private key or certificate) or DER (repeatable)": "key FILE: JWK, JWK Set, PEM or DER",
		"HMAC secret from FILE (exact bytes; see --secret-encoding)":                               "HMAC secret from FILE",
		"accept only this ALG (repeatable or comma-separated); never widens what the key allows":   "accept only this ALG",
		"unbalanced (paren": "unbalanced (paren",
	} {
		if got := shortDesc(in); got != want {
			t.Errorf("shortDesc(%q) = %q, want %q", in, got, want)
		}
	}
}

// completionCase is a command line, with the cursor at its end, and what
// completion should and should not offer there.
type completionCase struct {
	line    string
	want    []string // each must be offered (as a line of the capture)
	notWant []string // none of these may be
}

// shellCases hold for both shells; the capture scripts print matches the
// same way.
var shellCases = []completionCase{
	{"jwt dec", []string{"decode"}, []string{"verify"}},
	{"jwt sh", []string{"show"}, nil},
	{"jwt nkey ", []string{"gen", "public", "inspect", "export", "import"}, nil},
	{"jwt nkey gen ", []string{"operator", "curve"}, nil},
	{"jwt nkey import --role ", []string{"operator"}, []string{"curve"}},
	{"jwt decode @", []string{"@alpha.jwk", "@tokens.txt"}, nil},
	{"jwt decode @tok", []string{"@tokens.txt"}, []string{"@alpha.jwk"}},
	{"jwt decode ", []string{"-", "@"}, []string{"alpha.jwk", "@alpha.jwk"}},
	{"jwt decode -f ", []string{"alpha.jwk", "tokens.txt"}, []string{"@alpha.jwk"}},
	{"jwt decode --files tok", []string{"tokens.txt"}, nil},
	{"jwt verify -qf al", []string{"alpha.jwk"}, nil},
	{"jwt decode -u ", nil, []string{"alpha.jwk", "@"}},
	{"jwt cert show ", []string{"-", "alpha.jwk"}, []string{"@"}},
	{"jwt cert show @", nil, []string{"@alpha.jwk"}},
	{"jwt extract al", []string{"alpha.jwk"}, nil},
	{"jwt verify --key al", []string{"alpha.jwk"}, nil},
	{"jwt verify -qk al", []string{"alpha.jwk"}, nil},
	{"jwt verify -qkal", []string{"-qkalpha.jwk"}, nil},
	{"jwt verify --key=al", []string{"--key=alpha.jwk"}, nil},
	{"jwt verify --alg=ES256,PS", []string{"--alg=ES256,PS256"}, nil},
	{"jwt verify --kid x --ki", nil, []string{"--kid"}},
	{"jwt verify --key a --ke", []string{"--key"}, nil},
	{"jwt verify --alg ES", []string{"ES256", "ES256K"}, []string{"RS256"}},
	{"jwt verify --alg ES256,PS", []string{"ES256,PS256"}, nil},
	{"jwt keygen --alg ED", nil, []string{"EdDSA"}},
	{"jwt keygen --alg Ed", []string{"Ed25519"}, []string{"EdDSA"}},
	{"jwt hmac --hash sha", []string{"sha1", "sha256"}, nil},
	{"jwt decode --tz U", []string{"UTC"}, nil},
	{"jwt decode --j", []string{"--json", "--jsonc"}, []string{"--key"}},
	{"jwt b64u --w", []string{"--wrap"}, nil},
	{"jwt completion ", []string{"zsh", "bash", "fish"}, nil},
	{"jwt help ", []string{"decode", "exit-codes"}, nil},
	{"jwt help nkey ", []string{"gen"}, nil},
	{"jwt diff a b -", nil, []string{"@"}},
	{"jwt decode -- -", []string{"-"}, []string{"--json"}},
	{"jwt verify --issuer ", []string{"https:"}, []string{"http:", "alpha.jwk"}},
	{"jwt verify --insecure-http --issuer ", []string{"https:", "http:"}, nil},
	{"jwt jwks show ", []string{"-", "alpha.jwk", "https:"}, nil},
	{"jwt decode -u ", []string{"https:"}, nil},
	{"jwt version --sbom ", []string{"cyclonedx", "spdx"}, nil},
	{"jwt help al", []string{"algorithms"}, nil},
}

// completionDir makes the files the cases complete.
func completionDir(t *testing.T) string {
	dir := t.TempDir()
	for _, f := range []string{"alpha.jwk", "tokens.txt"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// captureLines runs a capture script and returns its lines, without
// descriptions or trailing slashes (so https:// reads as https:).
func captureLines(t *testing.T, dir string, cmd ...string) []string {
	t.Helper()
	// The capture scripts give up after 30 seconds themselves; this is
	// for a shell that hangs before they can.
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	c := exec.CommandContext(ctx, cmd[0], cmd[1:]...)
	c.WaitDelay = 5 * time.Second
	c.Dir = dir
	c.Env = append(os.Environ(), "HOME="+dir, "ZDOTDIR="+dir, "HOMEVAR=1")
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %v\n%s", cmd, err, out)
	}
	var lines []string
	for l := range strings.Lines(string(out)) {
		l = strings.TrimRight(l, "\n")
		if d, _, ok := strings.Cut(l, " -- "); ok {
			l = d
		}
		lines = append(lines, strings.TrimRight(l, " /"))
	}
	return lines
}

func checkCase(t *testing.T, c completionCase, lines []string) {
	t.Helper()
	for _, w := range c.want {
		if !slices.Contains(lines, w) {
			t.Errorf("%q: %q not offered; got %q", c.line, w, lines)
		}
	}
	for _, w := range c.notWant {
		if slices.Contains(lines, w) {
			t.Errorf("%q: %q offered; got %q", c.line, w, lines)
		}
	}
}

func shellOrSkip(t *testing.T, name string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("no shell completion tests on Windows")
	}
	p, err := exec.LookPath(name)
	if err != nil {
		if os.Getenv("JWT_REQUIRE_SHELLS") != "" {
			t.Fatalf("no %s, and JWT_REQUIRE_SHELLS is set", name)
		}
		t.Skipf("no %s", name)
	}
	return p
}

func writeScript(t *testing.T, dir, name, shell string) string {
	t.Helper()
	r := runCLI(t, "", false, nil, "completion", shell)
	if r.code != ExitOK {
		t.Fatalf("completion %s: %s", shell, r.stderr)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(r.stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCompletionZsh(t *testing.T) {
	zsh := shellOrSkip(t, "zsh")
	dir := completionDir(t)
	scripts := t.TempDir()
	script := writeScript(t, scripts, "_jwt", "zsh")
	if out, err := exec.Command(zsh, "-n", script).CombinedOutput(); err != nil {
		t.Fatalf("zsh -n: %v\n%s", err, out)
	}
	capture, _ := filepath.Abs("testdata/completion/capture.zsh")
	cases := append(slices.Clone(shellCases),
		// zsh adds descriptions, messages and tags.
		completionCase{"jwt decode ", []string{"#x TOKEN (a token on the command line is visible to ps: prefer - or @FILE)"}, nil},
		completionCase{"jwt verify --kid ", []string{"#x key ID (kid)"}, nil},
		completionCase{"jwt verify --key ", []string{"#X key file (JWK, JWK Set, PEM or DER)"}, nil},
		completionCase{"jwt verify --jwks ", []string{"#X JWK Set file", "#X URL prefix", "https:"}, nil},
		completionCase{"jwt verify --env HOMEV", []string{"HOMEVAR"}, nil},
	)
	for _, c := range cases {
		t.Run(c.line, func(t *testing.T) {
			t.Parallel()
			checkCase(t, c, captureLines(t, dir, zsh, "-f", capture, script, c.line))
		})
	}
	t.Run("fpath", func(t *testing.T) {
		t.Parallel()
		// Installed as _jwt on $fpath, compinit autoloads it.
		checkCase(t, completionCase{"jwt nkey gen ", []string{"operator"}, nil},
			captureLines(t, dir, zsh, "-f", capture, scripts, "jwt nkey gen "))
	})
	t.Run("zstyle", func(t *testing.T) {
		t.Parallel()
		// The README's example: file-patterns for one kind of file only.
		styled := filepath.Join(scripts, "styled")
		body, _ := os.ReadFile(script)
		style := "zstyle ':completion:*:*:jwt*:key-files:*' file-patterns '*.(pem|jwk|json|der|key)(-.):key-files:key\\ file *(-/):directories'\n"
		if err := os.WriteFile(styled, append([]byte(style), body...), 0o600); err != nil {
			t.Fatal(err)
		}
		checkCase(t, completionCase{"jwt verify --key ", []string{"alpha.jwk", "sub"}, []string{"tokens.txt"}},
			captureLines(t, dir, zsh, "-f", capture, styled, "jwt verify --key "))
		checkCase(t, completionCase{"jwt decode @", []string{"@alpha.jwk", "@tokens.txt"}, nil},
			captureLines(t, dir, zsh, "-f", capture, styled, "jwt decode @"))
	})
	t.Run("urls", func(t *testing.T) {
		t.Parallel()
		// zsh's urls style: a directory laid out as scheme/host/path, with
		// bookmarks; set for one kind of URL only.
		db := t.TempDir()
		for _, p := range []string{"https/issuer.example.com/realms/main", "https/keys.example.net/.well-known/jwks.json"} {
			if err := os.MkdirAll(filepath.Join(db, filepath.Dir(p)), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(db, p), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Mkdir(filepath.Join(db, "bookmark"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(db, "bookmark", "login"), []byte("https://login.example.org/\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		styled := filepath.Join(scripts, "urls")
		body, _ := os.ReadFile(script)
		style := "zstyle ':completion:*:*:jwt*:issuer-urls:*' urls " + db + "\n"
		if err := os.WriteFile(styled, append([]byte(style), body...), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, c := range []completionCase{
			{"jwt verify --issuer ", []string{"https:", "bookmark:"}, nil},
			{"jwt verify --issuer https://", []string{"https://issuer.example.com", "https://keys.example.net"}, nil},
			{"jwt verify --issuer https://issuer.example.com/", []string{"https://issuer.example.com/realms"}, nil},
			{"jwt verify --issuer bookmark:", []string{"bookmark:login"}, nil},
			{"jwt verify --insecure-http --issuer ", []string{"http:", "bookmark:"}, nil},
			// Other kinds of URL do not use the issuer database.
			{"jwt verify --jwks ", []string{"https:"}, []string{"bookmark:"}},
		} {
			checkCase(t, c, captureLines(t, dir, zsh, "-f", capture, styled, c.line))
		}
	})
	t.Run("hook", func(t *testing.T) {
		t.Parallel()
		// A _jwt_type_ function defined before the script replaces its own.
		hooked := filepath.Join(scripts, "hooked")
		body, _ := os.ReadFile(script)
		hook := "_jwt_type_kids() { compadd -- my-kid }\n"
		if err := os.WriteFile(hooked, append([]byte(hook), body...), 0o600); err != nil {
			t.Fatal(err)
		}
		checkCase(t, completionCase{"jwt verify --kid ", []string{"my-kid"}, nil},
			captureLines(t, dir, zsh, "-f", capture, hooked, "jwt verify --kid "))
	})
}

func TestCompletionBash(t *testing.T) {
	bash := shellOrSkip(t, "bash")
	if out, err := exec.Command(bash, "-c", "(( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 2) ))").CombinedOutput(); err != nil {
		t.Skipf("bash older than 4.2: %s", out)
	}
	dir := completionDir(t)
	script := writeScript(t, t.TempDir(), "jwt.bash", "bash")
	if out, err := exec.Command(bash, "-n", script).CombinedOutput(); err != nil {
		t.Fatalf("bash -n: %v\n%s", err, out)
	}
	capture, _ := filepath.Abs("testdata/completion/capture.bash")
	cases := append(slices.Clone(shellCases),
		completionCase{"jwt verify --env HOMEV", []string{"HOMEVAR"}, nil},
		completionCase{"jwt decode @s", []string{"@sub", "#opt nospace"}, nil},
	)
	for _, c := range cases {
		t.Run(c.line, func(t *testing.T) {
			t.Parallel()
			checkCase(t, c, captureLines(t, dir, bash, "--norc", capture, script, c.line))
		})
	}
}

// TestAtFileHint: a command that takes a plain file name, given @FILE as
// a token command takes, says so.
func TestAtFileHint(t *testing.T) {
	files := map[string][]byte{"x.pem": []byte("not a certificate")}
	r := runMem(t, files, "", "cert", "show", "@x.pem")
	if r.code == ExitOK || !strings.Contains(r.stderr, "this takes a plain file name, x.pem: @FILE is only for token arguments") {
		t.Errorf("exit %d: %s", r.code, r.stderr)
	}
	r = runMem(t, files, "", "cert", "show", "@nothing.pem")
	if strings.Contains(r.stderr, "plain file name") {
		t.Errorf("hint without the plain file: %s", r.stderr)
	}
}

func TestCompletionFish(t *testing.T) {
	fish := shellOrSkip(t, "fish")
	dir := completionDir(t)
	scripts := t.TempDir()
	script := writeScript(t, scripts, "jwt.fish", "fish")
	if out, err := exec.Command(fish, "--no-execute", script).CombinedOutput(); err != nil {
		t.Fatalf("fish --no-execute: %v\n%s", err, out)
	}
	capture, _ := filepath.Abs("testdata/completion/capture.fish")
	run := func(script, line string) []string {
		return captureLines(t, dir, fish, "--no-config", capture, script, line)
	}
	cases := append(slices.Clone(shellCases),
		// fish shows a description beside each match.
		completionCase{"jwt dec", []string{"#d show a token's header and claims (never verifies)"}, nil},
		completionCase{"jwt verify --key ", []string{"#d key file (JWK, JWK Set, PEM or DER)"}, nil},
		completionCase{"jwt verify -", []string{"-k", "--key", "#d key FILE: JWK, JWK Set, PEM or DER"}, nil},
		completionCase{"jwt verify -q -", []string{"--alg", "-k"}, []string{"-q", "--quiet"}},
		completionCase{"jwt verify --quiet -", []string{"--alg"}, []string{"-q", "--quiet"}},
		completionCase{"jwt verify --alg ES", []string{"#d ECDSA P-256"}, nil},
		completionCase{"jwt decode ", []string{"#d standard input", "#d @FILE, a file of tokens"}, nil},
		completionCase{"jwt verify --env HOMEV", []string{"HOMEVAR"}, nil},
		completionCase{"jwt decode @s", []string{"@sub"}, nil},
	)
	for _, c := range cases {
		t.Run(c.line, func(t *testing.T) {
			t.Parallel()
			checkCase(t, c, run(script, c.line))
		})
	}
	t.Run("autoload", func(t *testing.T) {
		t.Parallel()
		// Installed as jwt.fish on $fish_complete_path, fish loads it.
		checkCase(t, completionCase{"jwt nkey gen ", []string{"operator"}, nil}, run(scripts, "jwt nkey gen "))
	})
	t.Run("hook", func(t *testing.T) {
		t.Parallel()
		// A __jwt_type_ function defined before the script replaces its own.
		hooked := filepath.Join(scripts, "hooked.fish")
		body, _ := os.ReadFile(script)
		// The README's example.
		hook := "function __jwt_type_kids\n    for kid in signing-2026 signing-2025\n        printf '%s%s\\t%s\\n' $argv[2] $kid 'key ID'\n    end\nend\n"
		if err := os.WriteFile(hooked, append([]byte(hook), body...), 0o600); err != nil {
			t.Fatal(err)
		}
		checkCase(t, completionCase{"jwt verify --kid ", []string{"signing-2026", "signing-2025", "#d key ID"}, nil}, run(hooked, "jwt verify --kid "))
		checkCase(t, completionCase{"jwt verify --kid=", []string{"--kid=signing-2026"}, nil}, run(hooked, "jwt verify --kid="))
	})
}
