package sbom

import (
	"bufio"
	"bytes"
	"encoding/json/v2"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite golden files in testdata")

// info is a build as the Go toolchain records it, with each case the
// formats must handle: a replaced module, a local replacement, upper case
// and +incompatible in module paths and versions, an experiment.
func info() *debug.BuildInfo {
	return &debug.BuildInfo{
		GoVersion: "go1.27.5-X:runtimesecret",
		Path:      "go.pennock.tech/jwt/cmd/jwt",
		Main:      debug.Module{Path: "go.pennock.tech/jwt", Version: "v0.3.0"},
		Deps: []*debug.Module{
			{Path: "github.com/BurntSushi/toml", Version: "v1.0.0+incompatible", Sum: "h1:AAAA="},
			{Path: "github.com/cloudflare/circl", Version: "v1.6.5", Sum: "h1:O64F26HEqNhznd/hrC5KZXVKYuKM2rx4deZDTc4ihQA="},
			{Path: "github.com/nats-io/nkeys", Version: "v0.5.1", Sum: "h1:old=",
				Replace: &debug.Module{Path: "github.com/example/nkeys", Version: "v0.5.2", Sum: "h1:new="}},
			{Path: "golang.org/x/sys", Version: "v0.47.0", Replace: &debug.Module{Path: "../sys"}},
		},
		Settings: []debug.BuildSetting{
			{Key: "-tags", Value: "netgo,osusergo"},
			{Key: "-trimpath", Value: "true"},
			{Key: "CGO_ENABLED", Value: "0"},
			{Key: "GOARCH", Value: "amd64"},
			{Key: "GOEXPERIMENT", Value: "runtimesecret"},
			{Key: "GOOS", Value: "linux"},
			{Key: "vcs", Value: "git"},
			{Key: "vcs.revision", Value: "11c6ad994cdc5918cf26f037325b4cd2955031c2"},
			{Key: "vcs.time", Value: "2026-12-11T15:09:15Z"},
			{Key: "vcs.modified", Value: "false"},
		},
	}
}

var digest = bytes.Repeat([]byte{0xab}, 32)

func write(t *testing.T, b Binary, format string) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := Write(&buf, b, format); err != nil {
		t.Fatalf("%s: %v", format, err)
	}
	return buf.Bytes()
}

func TestGolden(t *testing.T) {
	for _, f := range Formats {
		t.Run(f.Name, func(t *testing.T) {
			got := write(t, Binary{Info: info(), SHA256: digest, Now: time.Unix(1, 0)}, f.Name)
			path := filepath.Join("testdata", f.Name+".json")
			if *update {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("differs from %s (go test -run TestGolden ./internal/sbom -update):\n%s", path, got)
			}
		})
	}
}

// TestDeterministic: a binary has one SBOM, whenever it is written, and
// any change to the build changes the document's identifier.
func TestDeterministic(t *testing.T) {
	ids := map[string]string{
		CycloneDX: `"serialNumber": "urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"`,
		SPDX:      `"documentNamespace": "https://go.pennock.tech/jwt/spdx/jwt-v0.3.0-[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"`,
	}
	for _, f := range Formats {
		a := write(t, Binary{Info: info(), SHA256: digest, Now: time.Now()}, f.Name)
		b := write(t, Binary{Info: info(), SHA256: digest, Now: time.Now().Add(time.Hour)}, f.Name)
		if !bytes.Equal(a, b) {
			t.Errorf("%s: two writes differ", f.Name)
		}
		id := regexp.MustCompile(ids[f.Name])
		if !id.Match(a) {
			t.Errorf("%s: no identifier matching %s", f.Name, id)
		}
		other := info()
		for i, s := range other.Settings {
			if s.Key == "CGO_ENABLED" {
				other.Settings[i].Value = "1"
			}
		}
		c := write(t, Binary{Info: other, SHA256: digest}, f.Name)
		if id.Find(a) == nil || bytes.Equal(id.Find(a), id.Find(c)) {
			t.Errorf("%s: a different build has the same identifier", f.Name)
		}
	}
}

// TestNoVCS: a build with no VCS details (go install of a module version)
// has no commit time: CycloneDX leaves the timestamp out, and SPDX, which
// needs one, uses the time given.
func TestNoVCS(t *testing.T) {
	bi := info()
	bi.Settings = bi.Settings[:5]
	bi.Main.Version = "(devel)"
	now := time.Date(2026, 12, 25, 1, 2, 3, 0, time.UTC)
	cdx := write(t, Binary{Info: bi, Now: now}, CycloneDX)
	if bytes.Contains(cdx, []byte(`"timestamp"`)) || bytes.Contains(cdx, []byte(`"hashes"`)) {
		t.Errorf("cyclonedx: timestamp or hash without them:\n%s", cdx)
	}
	if !bytes.Contains(cdx, []byte(`"purl": "pkg:golang/go.pennock.tech/jwt"`)) {
		t.Errorf("cyclonedx: devel main module:\n%s", cdx)
	}
	spdx := write(t, Binary{Info: bi, Now: now}, SPDX)
	for _, want := range []string{`"created": "2026-12-25T01:02:03Z"`, `"name": "jwt",`, `"Tool: jwt"`} {
		if !bytes.Contains(spdx, []byte(want)) {
			t.Errorf("spdx: no %s:\n%s", want, spdx)
		}
	}
}

// TestCycloneDXProperties: only names the CycloneDX property taxonomy
// registers, and the build settings that have one.
func TestCycloneDXProperties(t *testing.T) {
	var bom cdxBOM
	if err := json.Unmarshal(write(t, Binary{Info: info()}, CycloneDX), &bom); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range bom.Metadata.Component.Properties {
		got = append(got, p.Name+"="+p.Value)
	}
	want := []string{
		"cdx:gomod:binary:name=jwt",
		"cdx:gomod:build:env:CGO_ENABLED=0",
		"cdx:gomod:build:env:GOARCH=amd64",
		"cdx:gomod:build:env:GOOS=linux",
		"cdx:gomod:build:env:GOVERSION=go1.27.5-X:runtimesecret",
		"cdx:gomod:build:tag=netgo",
		"cdx:gomod:build:tag=osusergo",
	}
	if !slices.Equal(got, want) {
		t.Errorf("properties:\n got %q\nwant %q", got, want)
	}
	for _, c := range bom.Components {
		if len(c.Properties) > 0 {
			t.Errorf("%s: properties %v", c.Name, c.Properties)
		}
	}
}

func TestErrors(t *testing.T) {
	if err := Write(&bytes.Buffer{}, Binary{Info: info()}, "swid"); err == nil {
		t.Error("unknown format accepted")
	}
	if err := Write(&bytes.Buffer{}, Binary{}, CycloneDX); err == nil {
		t.Error("no build information accepted")
	}
}

// TestThisBinary: the test binary's own build information gives
// documents that parse, with every module it links.
func TestThisBinary(t *testing.T) {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		t.Skip("no build information")
	}
	for _, f := range Formats {
		var doc map[string]any
		if err := json.Unmarshal(write(t, Binary{Info: bi, Now: time.Now()}, f.Name), &doc); err != nil {
			t.Errorf("%s: %v", f.Name, err)
		}
	}
}

func TestPURL(t *testing.T) {
	for _, c := range []struct{ path, version, want string }{
		{"github.com/BurntSushi/toml", "v1.0.0+incompatible", "pkg:golang/github.com/BurntSushi/toml@v1.0.0%2Bincompatible"},
		{"stdlib", "1.27.5", "pkg:golang/stdlib@1.27.5"},
		{"example.com/a b", "", "pkg:golang/example.com/a%20b"},
	} {
		if got := purl(c.path, c.version); got != c.want {
			t.Errorf("purl(%q, %q) = %q, want %q", c.path, c.version, got, c.want)
		}
	}
	if got := proxyURL(module{path: "github.com/BurntSushi/toml", version: "v1.0.0+incompatible"}); got != "https://proxy.golang.org/github.com/!burnt!sushi/toml/@v/v1.0.0+incompatible.zip" {
		t.Errorf("proxyURL: %s", got)
	}
	for in, want := range map[string]string{"go1.27.5": "go1.27.5", "go1.27.5-X:a,b": "go1.27.5", "go1.28 X:a": "go1.28"} {
		if m := stdlib(in); m.version != want || m.purl != "pkg:golang/stdlib@"+want[2:] {
			t.Errorf("stdlib(%q) = %+v", in, m)
		}
	}
	if m := stdlib("devel go1.28-abcdef"); m.purl != "" || m.cpe != "" {
		t.Errorf("stdlib of a development toolchain: %+v", m)
	}
}

// TestLicenses: every module go.mod requires has a license in the table,
// the table has nothing else, and each license file says what the table
// does.
func TestLicenses(t *testing.T) {
	required := goModRequires(t)
	for p := range required {
		if licenses[p] == "" {
			t.Errorf("go.mod requires %s, which has no license in licenses.go: check its license and add it", p)
		}
	}
	for p := range licenses {
		if _, ok := required[p]; !ok && p != "stdlib" && p != "go.pennock.tech/jwt" {
			t.Errorf("licenses.go has %s, which go.mod does not require", p)
		}
	}

	markers := map[string][]string{
		"Apache-2.0":   {"Apache License", "Version 2.0, January 2004"},
		"BSD-3-Clause": {"Redistribution and use in source and binary forms", "Neither the name of"},
		"ISC":          {"ISC License", "Permission to use, copy, modify, and distribute this software for any"},
	}
	goEnv := func(name string) string {
		out, err := exec.Command("go", "env", name).Output()
		if err != nil {
			t.Skipf("go env %s: %v", name, err)
		}
		return strings.TrimSpace(string(out))
	}
	files := map[string]string{
		"go.pennock.tech/jwt": filepath.Join("..", "..", "LICENSE"),
		"stdlib":              filepath.Join(goEnv("GOROOT"), "LICENSE"),
	}
	cache := goEnv("GOMODCACHE")
	for p, v := range required {
		files[p] = filepath.Join(cache, p+"@"+v, "LICENSE") // no upper case in these paths
	}
	for p, file := range files {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Logf("%s: %v (not checked)", p, err)
			continue
		}
		ms, ok := markers[licenses[p]]
		if !ok {
			t.Errorf("%s: no markers for %s", p, licenses[p])
		}
		for _, m := range ms {
			if !bytes.Contains(text, []byte(m)) {
				t.Errorf("%s: %s does not read as %s: no %q", p, file, licenses[p], m)
			}
		}
	}
}

// goModRequires is the module paths and versions go.mod requires.
func goModRequires(t *testing.T) map[string]string {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }() // read only
	req := map[string]string{}
	block := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "//")
		fields := strings.Fields(line)
		switch {
		case slices.Equal(fields, []string{"require", "("}):
			block = true
		case block && slices.Equal(fields, []string{")"}):
			block = false
		case block && len(fields) == 2:
			req[fields[0]] = fields[1]
		case len(fields) == 3 && fields[0] == "require":
			req[fields[1]] = fields[2]
		}
	}
	if err := sc.Err(); err != nil || len(req) == 0 {
		t.Fatalf("go.mod: %v, %d requirements", err, len(req))
	}
	return req
}
