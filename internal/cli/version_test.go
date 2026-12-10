package cli

import (
	"encoding/json/v2"
	"slices"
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
			Schema     int             `json:"schema"`
			Name       string          `json:"name"`
			Module     string          `json:"module"`
			Version    string          `json:"version"`
			Go         string          `json:"go"`
			OS         string          `json:"os"`
			Arch       string          `json:"arch"`
			Features   map[string]bool `json:"features"`
			Commands   []string        `json:"commands"`
			HelpTopics []string        `json:"help_topics"`
			Algorithms []struct {
				Name   string `json:"name"`
				Family string `json:"family"`
				Status string `json:"status"`
				Sign   bool   `json:"sign"`
			} `json:"algorithms"`
			NKeyAlgorithms []string `json:"nkey_algorithms"`
			ExitCodes      []struct {
				Code    int    `json:"code"`
				Meaning string `json:"meaning"`
			} `json:"exit_codes"`
		}
		// Unknown members are allowed: new ones may be added without a
		// schema change.
		if err := json.Unmarshal([]byte(r.stdout), &v, json.RejectUnknownMembers(false)); err != nil {
			t.Fatalf("%s: %v\n%s", flag, err, r.stdout)
		}
		if v.Schema != 1 || v.Name != "jwt" || v.Module != "go.pennock.tech/jwt" || v.Version == "" || v.Go == "" || v.OS == "" || v.Arch == "" {
			t.Errorf("%s: identity: %+v", flag, v)
		}
		if on, ok := v.Features["memory_erasure"]; !ok || on != secretmem.Enabled {
			t.Errorf("features.memory_erasure: %v %v, want %v", on, ok, secretmem.Enabled)
		}
		if !slices.Contains(v.Commands, "verify") || !slices.Contains(v.HelpTopics, "exit-codes") || !slices.Contains(v.NKeyAlgorithms, "ML-DSA-65") {
			t.Errorf("lists: %v %v %v", v.Commands, v.HelpTopics, v.NKeyAlgorithms)
		}
		want := map[string]string{"ES256": "standard", "EdDSA": "deprecated", "SLH-DSA-SHA2-128s": "draft", "ed25519": "private"}
		for _, a := range v.Algorithms {
			if s, ok := want[a.Name]; ok {
				if a.Status != s || a.Sign != (a.Name != "ed25519") {
					t.Errorf("algorithm %+v", a)
				}
				delete(want, a.Name)
			}
		}
		if len(want) > 0 {
			t.Errorf("algorithms missing: %v", want)
		}
		if len(v.ExitCodes) != len(exitCodes) || v.ExitCodes[0].Code != ExitOK || v.ExitCodes[len(v.ExitCodes)-1].Code != ExitIOErr {
			t.Errorf("exit codes: %+v", v.ExitCodes)
		}
	}
	if r := newTestEnv("").run("version", "extra"); r.code != ExitUsage {
		t.Errorf("version extra: %d", r.code)
	}
}
