package sbom

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"strings"
)

// CycloneDX 1.6: https://cyclonedx.org/docs/1.6/json/
type cdxBOM struct {
	Schema       string          `json:"$schema"`
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber,omitzero"`
	Version      int             `json:"version"`
	Metadata     cdxMetadata     `json:"metadata"`
	Components   []cdxComponent  `json:"components"`
	Dependencies []cdxDependency `json:"dependencies"`
}

type cdxMetadata struct {
	Timestamp string       `json:"timestamp,omitzero"`
	Component cdxComponent `json:"component"`
}

type cdxComponent struct {
	Type       string        `json:"type"`
	BOMRef     string        `json:"bom-ref"`
	Name       string        `json:"name"`
	Version    string        `json:"version,omitzero"`
	Hashes     []cdxHash     `json:"hashes,omitzero"`
	Licenses   []cdxLicense  `json:"licenses,omitzero"`
	CPE        string        `json:"cpe,omitzero"`
	PURL       string        `json:"purl,omitzero"`
	Properties []cdxProperty `json:"properties,omitzero"`
}

type cdxHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type cdxLicense struct {
	License struct {
		ID string `json:"id"`
	} `json:"license"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitzero"`
}

func cdxLicenses(id string) []cdxLicense {
	if id == "" {
		return nil
	}
	var l cdxLicense
	l.License.ID = id
	return []cdxLicense{l}
}

// ref is a component's bom-ref: its package URL, or its path.
func ref(mod module) string {
	if mod.purl != "" {
		return mod.purl
	}
	return "golang-module:" + mod.path
}

func (m *model) cycloneDX() ([]byte, error) {
	main := cdxComponent{
		Type:     "application",
		BOMRef:   ref(m.main),
		Name:     m.name,
		Version:  m.main.version,
		Licenses: cdxLicenses(m.main.license),
		PURL:     m.main.purl,
	}
	if m.main.path == "" {
		main.BOMRef = "golang-package:" + m.pkg
	}
	if m.sha256 != "" {
		main.Hashes = []cdxHash{{"SHA-256", m.sha256}}
	}
	main.Properties = gomodProperties(m)
	bom := cdxBOM{
		Schema:      "http://cyclonedx.org/schema/bom-1.6.schema.json",
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
		Metadata:    cdxMetadata{Timestamp: m.time, Component: main},
		Components:  []cdxComponent{},
	}
	top := cdxDependency{Ref: main.BOMRef}
	for _, d := range m.deps {
		c := cdxComponent{
			Type:     "library",
			BOMRef:   ref(d),
			Name:     d.path,
			Version:  d.version,
			Licenses: cdxLicenses(d.license),
			CPE:      d.cpe,
			PURL:     d.purl,
		}
		bom.Components = append(bom.Components, c)
		top.DependsOn = append(top.DependsOn, c.BOMRef)
	}
	bom.Dependencies = []cdxDependency{top}
	return withID(&bom, func(id string) { bom.SerialNumber = "urn:uuid:" + id })
}

// gomodProperties are the properties of the program that the CycloneDX
// property taxonomy registers for Go (cdx:gomod), from its build
// settings.  The other settings have no registered names, so they are
// left out; the SPDX document has them all.
func gomodProperties(m *model) []cdxProperty {
	ps := []cdxProperty{{"cdx:gomod:binary:name", m.name}}
	var tags []cdxProperty
	for _, s := range m.settings {
		switch s.Key {
		case "CGO_ENABLED", "GOARCH", "GOOS":
			ps = append(ps, cdxProperty{"cdx:gomod:build:env:" + s.Key, s.Value})
		case "-tags":
			for t := range strings.SplitSeq(s.Value, ",") {
				if t != "" {
					tags = append(tags, cdxProperty{"cdx:gomod:build:tag", t})
				}
			}
		}
	}
	ps = append(ps, cdxProperty{"cdx:gomod:build:env:GOVERSION", m.toolchain})
	return append(ps, tags...)
}

// withID marshals v once without its identifier, sets the identifier to
// the UUID of that, and marshals it again: the identifier depends only on
// the document.
func withID(v any, set func(id string)) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	set(uuid5(b))
	return json.Marshal(v, jsontext.WithIndent("  "))
}
