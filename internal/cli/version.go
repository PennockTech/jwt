package cli

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"runtime"
	"runtime/debug"

	"go.pennock.tech/jwt/internal/secretmem"
	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/nats"
)

// versionSchema is the version of the "jwt version --json" format.  Adding
// members does not change it; removing or changing the meaning of one does.
const versionSchema = 1

// versionInfo is what "jwt version --json" prints.  Tools that manage
// installs read it, so its members are a stable interface: see
// versionSchema.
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
	Features       map[string]bool `json:"features"`
	Commands       []string        `json:"commands"`
	HelpTopics     []string        `json:"help_topics"`
	Algorithms     []algInfo       `json:"algorithms"`
	NKeyAlgorithms []string        `json:"nkey_algorithms"`
	ExitCodes      []exitCodeInfo  `json:"exit_codes"`
}

type vcsInfo struct {
	Revision string `json:"revision,omitempty"`
	Time     string `json:"time,omitempty"`
	Modified bool   `json:"modified"`
}

// algInfo is one JWS alg name this build verifies.
type algInfo struct {
	Name   string `json:"name"`
	Family string `json:"family"`
	Status string `json:"status"` // standard, deprecated, draft or private
	Sign   bool   `json:"sign"`   // sign accepts it
}

type exitCodeInfo struct {
	Code    int    `json:"code"`
	Meaning string `json:"meaning"`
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
		Schema:   versionSchema,
		Name:     "jwt",
		Module:   "go.pennock.tech/jwt",
		Version:  version(),
		Go:       runtime.Version(),
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		Features: map[string]bool{"memory_erasure": secretmem.Enabled},
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		var vcs vcsInfo
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				vcs.Revision = s.Value
			case "vcs.time":
				vcs.Time = s.Value
			case "vcs.modified":
				vcs.Modified = s.Value == "true"
			}
		}
		if vcs.Revision != "" {
			v.VCS = &vcs
		}
	}
	for _, c := range commands() {
		v.Commands = append(v.Commands, c.name)
	}
	for _, t := range helpTopics() {
		v.HelpTopics = append(v.HelpTopics, t.name)
	}
	for _, a := range alg.All() {
		v.Algorithms = append(v.Algorithms, algInfo{Name: a.Name, Family: a.Family.String(), Status: a.Status.String(), Sign: a.CanSign()})
	}
	for _, a := range nkeyAlgs {
		v.NKeyAlgorithms = append(v.NKeyAlgorithms, nats.AlgName(a))
	}
	for _, e := range exitCodes {
		v.ExitCodes = append(v.ExitCodes, exitCodeInfo{e.code, e.meaning})
	}
	return v
}

func runVersion(env *Env, args []string) int {
	fs := newFlags(env, "version", "[--json]\n\nShows the version, and whether this build erases secrets from memory.\n"+
		"--json adds the build's platform, commands, algorithms and exit codes,\n"+
		"for tools that manage installs.")
	var asJSON bool
	fs.BoolVar(&asJSON, "json", false, fmt.Sprintf("JSON for tools (format version %d; new members may be added)", versionSchema))
	fs.alias('j', "json")
	fs.operands(operandSpec{})
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	if len(pos) > 0 {
		return fs.failf(ExitUsage, "no arguments expected")
	}
	if asJSON {
		b, err := json.Marshal(buildVersionInfo(), jsontext.WithIndent("  "))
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
