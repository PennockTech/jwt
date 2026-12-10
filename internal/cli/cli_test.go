package cli

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"flag"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite golden files in testdata/golden")

const corpus = "../../testdata/corpus/"

// fixedNow is the clock for golden output, so relative times are stable.
var fixedNow = time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)

type result struct {
	code           int
	stdout, stderr string
}

// testEnv is the environment commands run in under test: in-memory
// stdin, stdout and stderr, a fixed clock, an empty environment, real
// files to read and no writes.  Tests change what they need.
type testEnv struct {
	Env
	out, err bytes.Buffer
}

func newTestEnv(stdin string) *testEnv {
	te := &testEnv{}
	te.Env = Env{
		Stdin:     strings.NewReader(stdin),
		Stdout:    &te.out,
		Stderr:    &te.err,
		Getenv:    func(string) string { return "" },
		Now:       func() time.Time { return fixedNow },
		ReadFile:  os.ReadFile,
		WriteFile: func(string, []byte) error { return errors.New("no writes in tests") },
	}
	return te
}

func (te *testEnv) run(args ...string) result {
	return result{Main(args, &te.Env), te.out.String(), te.err.String()}
}

// runMem runs a command with files, an in-memory file system over the
// real one, which WriteFile adds to but never overwrites.
func runMem(t *testing.T, files map[string][]byte, stdin string, args ...string) result {
	t.Helper()
	te := newTestEnv(stdin)
	te.ReadFile = func(p string) ([]byte, error) {
		if b, ok := files[p]; ok {
			return append([]byte(nil), b...), nil // a fresh copy, as os.ReadFile gives
		}
		return os.ReadFile(p)
	}
	te.WriteFile = func(p string, b []byte) error {
		if _, ok := files[p]; ok {
			return &fs.PathError{Op: "open", Path: p, Err: fs.ErrExist}
		}
		files[p] = append([]byte(nil), b...) // as a file would: callers may wipe b
		return nil
	}
	return te.run(args...)
}

// readFile reads a test file, trimmed.
func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func runCLI(t *testing.T, stdin string, tty bool, env map[string]string, args ...string) result {
	t.Helper()
	te := newTestEnv(stdin)
	te.Getenv = func(k string) string { return env[k] }
	te.StdoutIsTTY, te.StdinIsTTY = tty, stdin == "" && tty
	return te.run(args...)
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test -update to create)", err)
	}
	if got != string(want) {
		t.Errorf("%s mismatch (go test -update to accept)\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

func TestDecodeGolden(t *testing.T) {
	cases := []struct {
		name string
		args []string
		tty  bool
		code int
	}{
		{"rfc7519-hs256.jsonc", []string{"@" + corpus + "rfc7519/s3.1-hs256.jwt"}, true, ExitOK},
		{"rfc7519-hs256.json", []string{"@" + corpus + "rfc7519/s3.1-hs256.jwt"}, false, ExitOK},
		{"rfc7519-hs256-tz.jsonc", []string{"--tz", "America/New_York", "-c", "@" + corpus + "rfc7519/s3.1-hs256.jwt"}, false, ExitOK},
		{"rfc7519-payload-only.jsonc", []string{"decode", "-H", "-c", "@" + corpus + "rfc7519/s3.1-hs256.jwt"}, false, ExitOK},
		{"rfc7519-jwe.jsonc", []string{"show", "-c", "@" + corpus + "rfc7519/a1-jwe.jwt"}, false, ExitOK},
		{"rfc7515-none.jsonc", []string{"-c", "@" + corpus + "rfc7515/a5-none.jws"}, false, ExitOK},
		{"rfc8037-envelope.jsonc", []string{"-c", "--envelope", "@" + corpus + "rfc8037/a4-eddsa.jws"}, false, ExitOK},
		{"rfc8037-envelope.json", []string{"--envelope", "@" + corpus + "rfc8037/a4-eddsa.jws"}, false, ExitOK},
		{"rfc9964-mldsa44.jsonc", []string{"-c", "@" + corpus + "rfc9964/ML-DSA-44.jws"}, false, ExitOK},
		{"rfc7515-raw.txt", []string{"--raw", "@" + corpus + "rfc7515/a1-hs256.jws"}, false, ExitOK},
		{"multi.jsonc", []string{"-c", "@" + corpus + "rfc7515/a3-es256.jws", "@" + corpus + "rfc9964/ML-DSA-87.jws"}, false, ExitOK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			args := c.args
			if _, ok := findCommand(args[0]); !ok {
				args = append([]string{"decode"}, args...)
			}
			r := runCLI(t, "", c.tty, nil, args...)
			if r.code != c.code {
				t.Fatalf("exit %d, want %d; stderr: %s", r.code, c.code, r.stderr)
			}
			got := r.stdout
			if r.stderr != "" {
				got += "\n==== stderr ====\n" + r.stderr
			}
			golden(t, c.name, got)
		})
	}
}

// stripComments removes // comments (outside strings) from JSONC.
func stripComments(s string) string {
	var b strings.Builder
	inStr, esc := false, false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case inStr:
			b.WriteByte(ch)
			if esc {
				esc = false
			} else if ch == '\\' {
				esc = true
			} else if ch == '"' {
				inStr = false
			}
		case ch == '"':
			inStr = true
			b.WriteByte(ch)
		case ch == '/' && i+1 < len(s) && s[i+1] == '/':
			for i < len(s) && s[i] != '\n' {
				i++
			}
			if i < len(s) {
				b.WriteByte('\n')
			}
		default:
			b.WriteByte(ch)
		}
	}
	return b.String()
}

// compactDocs parses a stream of JSON documents and returns them compacted.
func compactDocs(t *testing.T, s string) []string {
	t.Helper()
	dec := jsontext.NewDecoder(strings.NewReader(s))
	var out []string
	for {
		v, err := dec.ReadValue()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatalf("not a JSON stream: %v\n%s", err, s)
		}
		v = v.Clone()
		if err := v.Compact(); err != nil {
			t.Fatal(err)
		}
		out = append(out, string(v))
	}
}

// TestJSONCStripsToJSON: removing the comments from JSONC output must give
// exactly the documents that --json prints.
func TestJSONCStripsToJSON(t *testing.T) {
	files := []string{
		"rfc7519/s3.1-hs256.jwt", "rfc7519/a1-jwe.jwt", "rfc7515/a1-hs256.jws",
		"rfc7515/a2-rs256.jws", "rfc7515/a5-none.jws", "rfc8037/a4-eddsa.jws",
		"rfc9964/ML-DSA-65.jws",
	}
	for _, f := range files {
		for _, extra := range [][]string{nil, {"--envelope"}, {"-H"}} {
			args := append(append([]string{}, extra...), "@"+corpus+f)
			jc := runCLI(t, "", false, nil, append([]string{"decode", "--jsonc"}, args...)...)
			js := runCLI(t, "", false, nil, append([]string{"decode", "--json"}, args...)...)
			if jc.code != js.code {
				t.Errorf("%s %v: exit codes differ: %d vs %d", f, extra, jc.code, js.code)
			}
			a, b := compactDocs(t, stripComments(jc.stdout)), compactDocs(t, js.stdout)
			if strings.Join(a, "\n") != strings.Join(b, "\n") {
				t.Errorf("%s %v: stripped JSONC != JSON\n%q\n%q", f, extra, a, b)
			}
			if stripComments(js.stdout) != js.stdout {
				t.Errorf("%s %v: --json output contains a comment", f, extra)
			}
		}
	}
}

func TestDecodeInputs(t *testing.T) {
	tok, err := os.ReadFile(corpus + "rfc7519/s3.1-hs256.jwt")
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(string(tok))
	want := runCLI(t, "", false, nil, "decode", "--json", token).stdout
	if !strings.Contains(want, `"exp":1300819380`) && !strings.Contains(want, `"exp": 1300819380`) {
		t.Fatalf("unexpected output: %s", want)
	}

	t.Run("stdin dash", func(t *testing.T) {
		if r := runCLI(t, token+"\n", false, nil, "decode", "--json", "-"); r.stdout != want || r.code != 0 {
			t.Errorf("got %d %q", r.code, r.stdout)
		}
	})
	t.Run("bare jwt is usage, even with piped stdin", func(t *testing.T) {
		for _, tty := range []bool{false, true} {
			if r := runCLI(t, token+"\n", tty, nil); r.code != ExitUsage || r.stdout != "" || !strings.Contains(r.stderr, "Usage:") {
				t.Errorf("tty %v: got %d %q %q", tty, r.code, r.stdout, r.stderr)
			}
		}
	})
	t.Run("a command is required", func(t *testing.T) {
		for _, args := range [][]string{{token}, {"@token.jwt"}, {"--json", token}, {"-"}} {
			r := runCLI(t, "", false, nil, args...)
			if r.code != ExitUsage || !strings.Contains(r.stderr, "jwt decode") || strings.Contains(r.stderr, token) {
				t.Errorf("%.8s: got %d %q", args[0], r.code, r.stderr)
			}
		}
		if r := runCLI(t, "", false, nil, "frobnicate"); r.code != ExitUsage || !strings.Contains(r.stderr, `unknown command "frobnicate"`) {
			t.Errorf("unknown command: got %d %q", r.code, r.stderr)
		}
	})
	t.Run("bearer prefix", func(t *testing.T) {
		if r := runCLI(t, "Authorization: Bearer "+token+"\n", false, nil, "decode", "--json"); r.stdout != want {
			t.Errorf("got %d %q %s", r.code, r.stdout, r.stderr)
		}
	})
	t.Run("env", func(t *testing.T) {
		if r := runCLI(t, "", false, map[string]string{"TOK": token}, "decode", "--json", "--env", "TOK"); r.stdout != want {
			t.Errorf("got %d %q %s", r.code, r.stdout, r.stderr)
		}
		r := runCLI(t, "", false, nil, "decode", "--json", "--env", "TOK")
		if r.code != ExitParse || !strings.Contains(r.stderr, "TOK is empty or unset") {
			t.Errorf("unset env: got %d %q", r.code, r.stderr)
		}
	})
	t.Run("creds file", func(t *testing.T) {
		dir := t.TempDir()
		creds := "-----BEGIN NATS USER JWT-----\n" + token + "\n------END NATS USER JWT------\n\n" +
			"************************* IMPORTANT *************************\n" +
			"-----BEGIN USER NKEY SEED-----\nSUAEXAMPLENOTAREALSEED\n------END USER NKEY SEED------\n"
		p := filepath.Join(dir, "x.creds")
		if err := os.WriteFile(p, []byte(creds), 0o600); err != nil {
			t.Fatal(err)
		}
		if r := runCLI(t, "", false, nil, "decode", "--json", "--creds", p); r.stdout != want {
			t.Errorf("got %d %q %s", r.code, r.stdout, r.stderr)
		}
		// A creds file given with @ is detected too.
		if r := runCLI(t, "", false, nil, "decode", "--json", "@"+p); r.stdout != want {
			t.Errorf("@creds: got %d %q %s", r.code, r.stdout, r.stderr)
		}
		if strings.Contains(runCLI(t, "", false, nil, "decode", "--json", "@"+p).stderr, "SUAE") {
			t.Error("seed leaked to stderr")
		}
	})
	t.Run("several lines", func(t *testing.T) {
		r := runCLI(t, token+"\n\n"+token+"\n", false, nil, "decode", "--json", "-")
		if r.code != 0 || r.stdout != want+"\n"+want {
			t.Errorf("got %d %q", r.code, r.stdout)
		}
	})
	t.Run("one bad token among good", func(t *testing.T) {
		r := runCLI(t, token+"\nnot-a-token\n", false, nil, "decode", "--json", "-")
		if r.code != ExitParse || !strings.HasPrefix(r.stdout, want) || !strings.Contains(r.stderr, "of 2 tokens, 1 failed") {
			t.Errorf("got %d %q %q", r.code, r.stdout, r.stderr)
		}
	})
	t.Run("missing file", func(t *testing.T) {
		if r := runCLI(t, "", false, nil, "decode", "@/nonexistent/x"); r.code != ExitParse {
			t.Errorf("got %d %q", r.code, r.stderr)
		}
	})
	t.Run("http refused", func(t *testing.T) {
		r := runCLI(t, "", false, nil, "decode", "-u", "http://example.invalid/token")
		if r.code != ExitParse || !strings.Contains(r.stderr, "refusing non-https") {
			t.Errorf("got %d %q", r.code, r.stderr)
		}
	})
	t.Run("usage errors", func(t *testing.T) {
		for _, args := range [][]string{
			{"--no-such-flag", token},
			{"--json", "--jsonc", token},
			{"--tz", "Not/AZone", token},
			{"-json", token},
			{"--c", token},
		} {
			if r := runCLI(t, "", false, nil, append([]string{"decode"}, args...)...); r.code != ExitUsage {
				t.Errorf("%v: got %d, want %d", args, r.code, ExitUsage)
			}
		}
		if r := runCLI(t, "", false, nil, "decode", "-h"); r.code != ExitOK || !strings.Contains(r.stdout, "Usage: jwt decode") {
			t.Errorf("-h: got %d %q", r.code, r.stdout)
		}
	})
}

func TestBase64(t *testing.T) {
	cases := []struct {
		stdin string
		args  []string
		out   string
		code  int
	}{
		{"hello?>", []string{"b64u"}, "aGVsbG8_Pg\n", 0},
		{"hello?>", []string{"base64url", "--pad"}, "aGVsbG8_Pg==\n", 0},
		{"hello?>", []string{"b64u", "--std"}, "aGVsbG8/Pg\n", 0},
		{"hello?>", []string{"b64u", "--std", "--pad"}, "aGVsbG8/Pg==\n", 0},
		{"hello?>", []string{"b64u", "--wrap", "4"}, "aGVs\nbG8_\nPg\n", 0},
		{"aGVsbG8_Pg", []string{"b64u", "-d"}, "hello?>", 0},
		{"aGVsbG8_Pg\n", []string{"b64u", "-d", "--strict"}, "hello?>", 0},
		{" aGVs\nbG8/Pg==\n", []string{"b64u", "-d"}, "hello?>", 0},
		{"aGVsbG8/Pg==", []string{"b64u", "-d", "--strict"}, "", ExitParse},
		{"aGVsbG8/Pg==", []string{"b64u", "-d", "--strict", "--std", "--pad"}, "hello?>", 0},
		{"a", []string{"b64u", "-d"}, "", ExitParse},
		{"\x00\x01", []string{"b64u", "--pem", "TEST"}, "-----BEGIN TEST-----\nAAE=\n-----END TEST-----\n", 0},
		{"-----BEGIN TEST-----\nAAE=\n-----END TEST-----\n", []string{"b64u", "-d"}, "\x00\x01", 0},
	}
	for _, c := range cases {
		r := runCLI(t, c.stdin, false, nil, c.args...)
		if r.code != c.code || (c.code == 0 && r.stdout != c.out) {
			t.Errorf("%q | jwt %v: got %d %q (stderr %q), want %d %q", c.stdin, c.args, r.code, r.stdout, r.stderr, c.code, c.out)
		}
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestOutputErrorIsIOErr(t *testing.T) {
	te := newTestEnv("")
	te.Stdout = failWriter{}
	r := te.run("version")
	if r.code != ExitIOErr || !strings.Contains(r.stderr, "broken pipe") {
		t.Errorf("got %d %q", r.code, r.stderr)
	}
}
