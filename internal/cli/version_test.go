package cli

import (
	"encoding/json/v2"
	"regexp"
	"runtime/debug"
	"strings"
	"testing"

	"go.pennock.tech/jwt/internal/secretmem"
)

// TestVersionJSON holds "jwt version --json" to its documented members:
// tools that manage installs depend on them.
func TestVersionJSON(t *testing.T) {
	for _, flag := range []string{"--json", "-j"} {
		r := newTestEnv("").run("version", flag)
		if r.code != ExitOK || r.stderr != "" {
			t.Fatalf("%s: %d %q", flag, r.code, r.stderr)
		}
		var v struct {
			Schema       int               `json:"schema"`
			Name         string            `json:"name"`
			Module       string            `json:"module"`
			Version      string            `json:"version"`
			Go           string            `json:"go"`
			OS           string            `json:"os"`
			Arch         string            `json:"arch"`
			Features     map[string]bool   `json:"features"`
			Build        map[string]string `json:"build"`
			Dependencies []struct {
				Path    string `json:"path"`
				Version string `json:"version"`
				Sum     string `json:"sum"`
			} `json:"dependencies"`
		}
		// Unknown members are allowed: new ones may be added without a
		// schema change.
		if err := json.Unmarshal([]byte(r.stdout), &v, json.RejectUnknownMembers(false)); err != nil {
			t.Fatalf("%s: %v\n%s", flag, err, r.stdout)
		}
		if v.Schema != 2 || v.Name != "jwt" || v.Module != "go.pennock.tech/jwt" || v.Version == "" || v.Go == "" || v.OS == "" || v.Arch == "" {
			t.Errorf("%s: identity: %+v", flag, v)
		}
		if on, ok := v.Features["memory_erasure"]; !ok || on != secretmem.Enabled {
			t.Errorf("features.memory_erasure: %v %v, want %v", on, ok, secretmem.Enabled)
		}
		// What a version supports is in jwt help, not here.
		for _, gone := range []string{`"commands"`, `"help_topics"`, `"algorithms"`, `"nkey_algorithms"`, `"exit_codes"`} {
			if strings.Contains(r.stdout, gone) {
				t.Errorf("%s: has %s", flag, gone)
			}
		}
		bi, ok := debug.ReadBuildInfo()
		if !ok {
			continue
		}
		if len(v.Dependencies) != len(bi.Deps) {
			t.Errorf("dependencies: %d, build info has %d", len(v.Dependencies), len(bi.Deps))
		}
		for i, d := range v.Dependencies {
			if i < len(bi.Deps) && (d.Path != bi.Deps[i].Path || d.Version != bi.Deps[i].Version || d.Sum != bi.Deps[i].Sum) {
				t.Errorf("dependency %d: %+v, build info has %+v", i, d, *bi.Deps[i])
			}
		}
		for _, s := range bi.Settings {
			if got, ok := v.Build[s.Key]; strings.HasPrefix(s.Key, "vcs") == ok || ok && got != s.Value {
				t.Errorf("build[%q] = %q, %v; build info has %q", s.Key, got, ok, s.Value)
			}
		}
	}
	if r := newTestEnv("").run("version", "extra"); r.code != ExitUsage {
		t.Errorf("version extra: %d", r.code)
	}
}

// TestVersionSBOM: "jwt version --sbom" writes either format, and needs
// one named.
func TestVersionSBOM(t *testing.T) {
	for format, want := range map[string]string{"cyclonedx": `"bomFormat": "CycloneDX"`, "spdx": `"spdxVersion": "SPDX-2.3"`} {
		r := newTestEnv("").run("version", "--sbom", format)
		if r.code != ExitOK || r.stderr != "" || !strings.Contains(r.stdout, want) {
			t.Errorf("--sbom %s: %d %q\n%s", format, r.code, r.stderr, r.stdout)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil {
			t.Errorf("--sbom %s: %v", format, err)
		}
		// The same binary, the same document.
		if again := newTestEnv("").run("version", "--sbom", format); again.stdout != r.stdout {
			t.Errorf("--sbom %s: differs when run again", format)
		}
	}
	for _, args := range [][]string{{"--sbom"}, {"--sbom", "swid"}, {"--sbom", "spdx", "--json"}} {
		if r := newTestEnv("").run(append([]string{"version"}, args...)...); r.code != ExitUsage {
			t.Errorf("version %q: %d %q", args, r.code, r.stderr)
		}
	}
}

// TestHelpAlgorithms: the algorithms topic lists every algorithm with its
// status, and the skill points there.
func TestHelpAlgorithms(t *testing.T) {
	r := newTestEnv("").run("help", "algorithms")
	if r.code != ExitOK {
		t.Fatalf("%d %q", r.code, r.stderr)
	}
	for _, re := range []string{`(?m)^  ES256 +ECDSA P-256 +standard +sign, verify$`, `(?m)^  EdDSA +EdDSA +deprecated `,
		`(?m)^  SLH-DSA-SHA2-128s +SLH-DSA +draft `, `(?m)^  ed25519 +EdDSA Ed25519 +private +verify$`,
		`(?m)^  ML-DSA-65 +signing$`, `(?m)^  X25519 +curve \(encryption\)$`} {
		if !regexp.MustCompile(re).MatchString(r.stdout) {
			t.Errorf("no %s in\n%s", re, r.stdout)
		}
	}
	skill := newTestEnv("").run("help", "skill")
	if !strings.Contains(skill.stdout, "jwt help algorithms") {
		t.Error("the skill does not point to jwt help algorithms")
	}
}

// TestVersionFlag: a bare "jwt --version" is "jwt version"; anything with
// it is a usage error, so that no option is silently dropped.
func TestVersionFlag(t *testing.T) {
	want := newTestEnv("").run("version")
	if want.code != ExitOK || want.stdout == "" {
		t.Fatalf("version: %d %q", want.code, want.stderr)
	}
	if r := newTestEnv("").run("--version"); r != want {
		t.Errorf("--version: %d %q %q, want %q", r.code, r.stdout, r.stderr, want.stdout)
	}
	for _, args := range [][]string{{"--json"}, {"-j"}, {"--sbom", "spdx"}, {"version"}, {"decode"}, {"--"}, {""}, {"--version"}} {
		r := newTestEnv("").run(append([]string{"--version"}, args...)...)
		if r.code != ExitUsage || r.stdout != "" || !strings.Contains(r.stderr, "jwt version") {
			t.Errorf("--version %q: %d %q %q", args, r.code, r.stdout, r.stderr)
		}
	}
}
