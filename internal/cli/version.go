package cli

import (
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"strings"

	"go.pennock.tech/jwt/internal/sbom"
	"go.pennock.tech/jwt/internal/secretmem"
)

// versionSchema is the version of the "jwt version --json" format.  Adding
// members does not change it; removing or changing the meaning of one does.
// Version 2 dropped the lists that a version implies (commands, help
// topics, algorithms, exit codes: see jwt help), and added the build
// settings and dependencies.
const versionSchema = 2

// versionInfo is what "jwt version --json" prints: what this binary is
// and how it was built.  Tools that manage installs read it, so its
// members are a stable interface: see versionSchema.
type versionInfo struct {
	Schema  int      `json:"schema"`
	Name    string   `json:"name"`
	Module  string   `json:"module"`
	Version string   `json:"version"` // a module version, or "(devel)"
	VCS     *vcsInfo `json:"vcs,omitempty"`
	Go      string   `json:"go"`
	OS      string   `json:"os"`
	Arch    string   `json:"arch"`
	// Features are optional capabilities of this build.  A feature that
	// a version does not list is absent.
	Features map[string]bool `json:"features"`
	// Build is the build settings the Go toolchain recorded, as
	// "go version -m" shows them, except the vcs ones (see VCS).
	Build map[string]string `json:"build"`
	// Dependencies are the modules linked into this binary.
	Dependencies []moduleInfo `json:"dependencies"`
}

type vcsInfo struct {
	Revision string `json:"revision,omitempty"`
	Time     string `json:"time,omitempty"`
	Modified bool   `json:"modified"`
}

type moduleInfo struct {
	Path    string      `json:"path"`
	Version string      `json:"version,omitempty"`
	Sum     string      `json:"sum,omitempty"` // the go.sum hash
	Replace *moduleInfo `json:"replace,omitempty"`
}

// version is the module version this binary was built from.
func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "(devel)"
}

func buildVersionInfo() versionInfo {
	v := versionInfo{
		Schema:       versionSchema,
		Name:         "jwt",
		Module:       "go.pennock.tech/jwt",
		Version:      version(),
		Go:           runtime.Version(),
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		Features:     map[string]bool{"memory_erasure": secretmem.Enabled},
		Build:        map[string]string{},
		Dependencies: []moduleInfo{},
	}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return v
	}
	var vcs vcsInfo
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			vcs.Revision = s.Value
		case "vcs.time":
			vcs.Time = s.Value
		case "vcs.modified":
			vcs.Modified = s.Value == "true"
		default:
			if !strings.HasPrefix(s.Key, "vcs") {
				v.Build[s.Key] = s.Value
			}
		}
	}
	if vcs.Revision != "" {
		v.VCS = &vcs
	}
	for _, d := range bi.Deps {
		m := moduleInfo{Path: d.Path, Version: d.Version, Sum: d.Sum}
		if r := d.Replace; r != nil {
			m.Replace = &moduleInfo{Path: r.Path, Version: r.Version, Sum: r.Sum}
		}
		v.Dependencies = append(v.Dependencies, m)
	}
	return v
}

func runVersion(env *Env, args []string) int {
	fs := newFlags(env, "version", "[--json | --sbom FORMAT]\n\n"+
		"Shows the version, and whether this build erases secrets from memory.\n"+
		"--json describes the build for tools that manage installs: its version,\n"+
		"platform, build settings, features and dependencies.  --sbom writes a\n"+
		"software bill of materials for this binary, from what the Go toolchain\n"+
		"recorded in it; the same binary always gives the same document.\n"+
		"What a version supports: jwt help algorithms, jwt help exit-codes.")
	var asJSON bool
	var sbomFormat string
	fs.BoolVar(&asJSON, "json", false, fmt.Sprintf("JSON for tools (format version %d; new members may be added)", versionSchema))
	fs.alias('j', "json")
	fs.StringVar(&sbomFormat, "sbom", "", "write an SBOM in `FORMAT`: cyclonedx (CycloneDX 1.6 JSON) or spdx (SPDX 2.3 JSON)")
	var formats []choice
	for _, f := range sbom.Formats {
		formats = append(formats, choice{f.Name, f.Desc})
	}
	fs.choices("sbom", "", formats)
	fs.operands(operandSpec{})
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	if len(pos) > 0 {
		return fs.failf(ExitUsage, "no arguments expected")
	}
	if err := fs.noneWith("sbom", "it writes an SBOM instead", "json"); err != nil {
		return fs.failf(ExitUsage, "%v", err)
	}
	switch {
	case fs.given("sbom"):
		if !sbom.Known(sbomFormat) {
			return fs.failf(ExitUsage, "unknown --sbom %s (want cyclonedx or spdx)", shown(sbomFormat))
		}
		bi, ok := debug.ReadBuildInfo()
		if !ok {
			return fs.failf(ExitUnsupported, "this binary has no build information")
		}
		b := sbom.Binary{Info: bi, Now: env.Now()}
		if sum, err := executableSHA256(); err != nil {
			warnf(env, "version: the SBOM has no SHA-256 of this binary: %v", err)
		} else {
			b.SHA256 = sum
		}
		if err := sbom.Write(env.Stdout, b, sbomFormat); err != nil {
			return fs.failf(ExitIOErr, "%v", err)
		}
		return ExitOK
	case asJSON:
		b, err := json.Marshal(buildVersionInfo(), jsontext.WithIndent("  "), json.Deterministic(true))
		if err != nil {
			return fs.failf(ExitIOErr, "%v", err)
		}
		fmt.Fprintf(env.Stdout, "%s\n", b)
		return ExitOK
	}
	erase := "off (build with GOEXPERIMENT=runtimesecret on linux/amd64 or arm64)"
	if secretmem.Enabled {
		erase = "on (runtime/secret)"
	}
	fmt.Fprintf(env.Stdout, "jwt %s\nmemory erasure: %s\n", version(), erase)
	return ExitOK
}

// executableSHA256 is the SHA-256 of this program's file.
func executableSHA256() ([]byte, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	f, err := os.Open(exe)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read only
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}
