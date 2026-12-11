// Package sbom writes a software bill of materials for a Go binary, from
// the build information the Go toolchain records in every binary: the
// modules linked into it, the toolchain, and the build settings.  The
// same binary always gives the same document, so the SBOM published with
// a release can be checked against what the binary itself prints.
//
// The formats are CycloneDX 1.6 JSON and SPDX 2.3 JSON: the versions that
// tools which read SBOMs accept most widely.  Neither needs anything newer.
package sbom

import (
	"crypto/sha1" //nolint:gosec // UUID version 5 is defined with SHA-1; it is a name, not a security boundary
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"path"
	"runtime/debug"
	"slices"
	"strings"
	"time"
	"unicode"
)

// The formats, as "jwt version --sbom" names them.
const (
	CycloneDX = "cyclonedx"
	SPDX      = "spdx"
)

// Format is a format Write takes, and what it is.
type Format struct{ Name, Desc string }

// Formats are the formats Write takes.
var Formats = []Format{
	{CycloneDX, "CycloneDX 1.6 JSON"},
	{SPDX, "SPDX 2.3 JSON"},
}

// Known reports whether Write takes the format named.
func Known(name string) bool {
	return slices.ContainsFunc(Formats, func(f Format) bool { return f.Name == name })
}

// Binary is what an SBOM describes.
type Binary struct {
	Info *debug.BuildInfo
	// SHA256 is the digest of the binary's file, or nil if unknown.
	SHA256 []byte
	// Now is the time to give as the SPDX document's creation time when
	// the build records no commit time.  With a commit time, the
	// documents use that, so that they depend only on the binary.
	Now time.Time
}

// Write writes the SBOM of b in the format named.
func Write(w io.Writer, b Binary, format string) error {
	if b.Info == nil {
		return fmt.Errorf("no build information")
	}
	m := newModel(b)
	var doc []byte
	var err error
	switch format {
	case CycloneDX:
		doc, err = m.cycloneDX()
	case SPDX:
		doc, err = m.spdx()
	default:
		return fmt.Errorf("unknown SBOM format %q", format)
	}
	if err != nil {
		return err
	}
	_, err = w.Write(append(doc, '\n'))
	return err
}

// module is one module linked into the binary, or the standard library.
type module struct {
	path    string // module path, or "stdlib"
	version string // module version, "go1.27.5" for stdlib, or "" if unknown
	sum     string // go.sum hash ("h1:..."), if recorded
	license string // SPDX license identifier, or "" if unknown
	purl    string
	cpe     string
	replace string // the module path@version this one replaces, if any
}

// model is what both formats say.
type model struct {
	name      string // the program's name: the last element of its package path
	pkg       string // the main package's import path
	main      module
	toolchain string // the go version recorded, with any experiments
	deps      []module
	settings  []debug.BuildSetting
	sha256    string // hex, or ""
	time      string // commit time, RFC 3339 UTC, or ""
	now       time.Time
}

func newModel(b Binary) *model {
	bi := b.Info
	m := &model{
		name:      path.Base(bi.Path),
		pkg:       bi.Path,
		toolchain: bi.GoVersion,
		settings:  bi.Settings,
		now:       b.Now,
	}
	if b.SHA256 != nil {
		m.sha256 = hex.EncodeToString(b.SHA256)
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.time" {
			if t, err := time.Parse(time.RFC3339Nano, s.Value); err == nil {
				m.time = t.UTC().Format(time.RFC3339)
			}
		}
	}
	m.main = newModule(bi.Main.Path, bi.Main.Version, bi.Main.Sum)
	if m.main.version == "(devel)" {
		m.main.version = ""
		m.main.purl = purl(m.main.path, "")
	}
	for _, d := range bi.Deps {
		mod := newModule(d.Path, d.Version, d.Sum)
		if r := d.Replace; r != nil {
			mod = newModule(r.Path, r.Version, r.Sum)
			mod.replace = d.Path + "@" + d.Version
			if r.Version == "" {
				mod.purl = "" // a local directory: no package to name
			}
		}
		m.deps = append(m.deps, mod)
	}
	m.deps = append(m.deps, stdlib(bi.GoVersion))
	return m
}

func newModule(p, v, sum string) module {
	return module{path: p, version: v, sum: sum, license: licenses[p], purl: purl(p, v)}
}

// stdlib is the standard library of the toolchain recorded as
// "go1.27.5", "go1.27.5-X:experiment" or "go1.27.5 X:experiment".
func stdlib(toolchain string) module {
	v, _, _ := strings.Cut(toolchain, " ")
	v, _, _ = strings.Cut(v, "-X:")
	mod := module{path: "stdlib", version: v, license: licenses["stdlib"]}
	if n, ok := strings.CutPrefix(v, "go"); ok && n != "" && unicode.IsDigit(rune(n[0])) {
		// As the tools that make SBOMs of Go binaries name it, so that
		// the scanners which read them match Go's own advisories.
		mod.purl = purl("stdlib", n)
		mod.cpe = "cpe:2.3:a:golang:go:" + n + ":*:*:*:*:*:*:*"
	}
	return mod
}

// purl is the package URL of a Go module: pkg:golang/PATH@VERSION, each
// path element and the version percent-encoded.
func purl(modPath, version string) string {
	if modPath == "" {
		return ""
	}
	elems := strings.Split(modPath, "/")
	for i, e := range elems {
		elems[i] = purlEscape(e)
	}
	p := "pkg:golang/" + strings.Join(elems, "/")
	if version != "" {
		p += "@" + purlEscape(version)
	}
	return p
}

func purlEscape(s string) string {
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if c < 0x80 && (unicode.IsLetter(rune(c)) || unicode.IsDigit(rune(c)) || strings.IndexByte(".-_~", c) >= 0) {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// proxyURL is where the Go module proxy serves a module's zip file, or ""
// for a module with no version.
func proxyURL(mod module) string {
	if mod.version == "" || mod.path == "stdlib" {
		return ""
	}
	p, err1 := escapeCase(mod.path)
	v, err2 := escapeCase(mod.version)
	if err1 != nil || err2 != nil {
		return ""
	}
	return "https://proxy.golang.org/" + p + "/@v/" + url.PathEscape(v) + ".zip"
}

// escapeCase is the module proxy's encoding of upper case: "!" and the
// letter in lower case.
func escapeCase(s string) (string, error) {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '!':
			return "", fmt.Errorf("%q: '!' in a module path", s)
		case unicode.IsUpper(r):
			b.WriteByte('!')
			b.WriteRune(unicode.ToLower(r))
		default:
			b.WriteRune(r)
		}
	}
	return b.String(), nil
}

// uuid5 is the UUID, version 5 (RFC 9562), of name in the URL namespace.
func uuid5(name []byte) string {
	ns := [16]byte{0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8}
	h := sha1.New() //nolint:gosec // see the import
	h.Write(ns[:])
	h.Write(name)
	u := h.Sum(nil)[:16]
	u[6] = u[6]&0x0f | 0x50
	u[8] = u[8]&0x3f | 0x80
	x := hex.EncodeToString(u)
	return x[:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:]
}
