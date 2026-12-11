package sbom

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// SPDX 2.3: https://spdx.github.io/spdx-spec/v2.3/
type spdxDocument struct {
	SPDXVersion       string        `json:"spdxVersion"`
	DataLicense       string        `json:"dataLicense"`
	SPDXID            string        `json:"SPDXID"`
	Name              string        `json:"name"`
	DocumentNamespace string        `json:"documentNamespace"`
	CreationInfo      spdxCreation  `json:"creationInfo"`
	Packages          []spdxPackage `json:"packages"`
	Relationships     []spdxRel     `json:"relationships"`
}

type spdxCreation struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

type spdxPackage struct {
	SPDXID                string         `json:"SPDXID"`
	Name                  string         `json:"name"`
	VersionInfo           string         `json:"versionInfo,omitzero"`
	DownloadLocation      string         `json:"downloadLocation"`
	FilesAnalyzed         bool           `json:"filesAnalyzed"`
	Checksums             []spdxChecksum `json:"checksums,omitzero"`
	LicenseConcluded      string         `json:"licenseConcluded"`
	LicenseDeclared       string         `json:"licenseDeclared"`
	CopyrightText         string         `json:"copyrightText"`
	Comment               string         `json:"comment,omitzero"`
	ExternalRefs          []spdxRef      `json:"externalRefs,omitzero"`
	PrimaryPackagePurpose string         `json:"primaryPackagePurpose"`
}

type spdxChecksum struct {
	Algorithm     string `json:"algorithm"`
	ChecksumValue string `json:"checksumValue"`
}

type spdxRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

type spdxRel struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelationshipType   string `json:"relationshipType"`
	RelatedSPDXElement string `json:"relatedSpdxElement"`
}

const noAssertion = "NOASSERTION"

var notIDChars = regexp.MustCompile(`[^A-Za-z0-9.-]+`)

func (m *model) spdx() ([]byte, error) {
	ids := map[string]bool{}
	id := func(name string) string {
		base := "SPDXRef-Package-" + strings.Trim(notIDChars.ReplaceAllString(name, "-"), "-")
		s := base
		for n := 2; ids[s]; n++ {
			s = base + "-" + strconv.Itoa(n)
		}
		ids[s] = true
		return s
	}
	pkg := func(mod module, name, purpose string) spdxPackage {
		p := spdxPackage{
			SPDXID:                id(name),
			Name:                  name,
			VersionInfo:           mod.version,
			DownloadLocation:      or(proxyURL(mod), noAssertion),
			LicenseConcluded:      noAssertion,
			LicenseDeclared:       or(mod.license, noAssertion),
			CopyrightText:         noAssertion,
			PrimaryPackagePurpose: purpose,
		}
		if mod.purl != "" {
			p.ExternalRefs = append(p.ExternalRefs, spdxRef{"PACKAGE-MANAGER", "purl", mod.purl})
		}
		if mod.cpe != "" {
			p.ExternalRefs = append(p.ExternalRefs, spdxRef{"SECURITY", "cpe23Type", mod.cpe})
		}
		return p
	}

	main := pkg(m.main, m.name, "APPLICATION")
	if m.sha256 != "" {
		main.Checksums = []spdxChecksum{{"SHA256", m.sha256}}
	}
	var c strings.Builder
	c.WriteString("Go package " + m.pkg + ", built by " + m.toolchain)
	if m.main.path != "" {
		c.WriteString(" from module " + m.main.path)
	}
	c.WriteString(". Build settings:")
	for _, s := range m.settings {
		c.WriteString(" " + s.Key + "=" + s.Value)
	}
	main.Comment = c.String()

	created := m.time
	if created == "" {
		now := m.now
		if now.IsZero() {
			now = time.Now()
		}
		created = now.UTC().Format(time.RFC3339)
	}
	name := m.name
	if m.main.version != "" {
		name += "-" + m.main.version
	}
	doc := spdxDocument{
		SPDXVersion:  "SPDX-2.3",
		DataLicense:  "CC0-1.0",
		SPDXID:       "SPDXRef-DOCUMENT",
		Name:         name,
		CreationInfo: spdxCreation{Created: created, Creators: []string{"Tool: " + name}},
		Packages:     []spdxPackage{main},
		Relationships: []spdxRel{
			{"SPDXRef-DOCUMENT", "DESCRIBES", main.SPDXID},
		},
	}
	for _, d := range m.deps {
		p := pkg(d, d.path, "LIBRARY")
		var notes []string
		if d.replace != "" {
			notes = append(notes, "Replaces "+d.replace+".")
		}
		if d.sum != "" {
			// Not a checksum of a file, so not in checksums.
			notes = append(notes, "Module hash (go.sum): "+d.sum) // no full stop after base64
		}
		p.Comment = strings.Join(notes, " ")
		doc.Packages = append(doc.Packages, p)
		doc.Relationships = append(doc.Relationships, spdxRel{main.SPDXID, "DEPENDS_ON", p.SPDXID})
	}
	// The namespace is a URI unique to this document: under the module's
	// own path, whose owner controls it, when there is one.
	base := "https://spdx.org/spdxdocs/"
	if m.main.path != "" {
		base = "https://" + m.main.path + "/spdx/"
	}
	return withID(&doc, func(id string) { doc.DocumentNamespace = base + name + "-" + id })
}

func or(s, otherwise string) string {
	if s == "" {
		return otherwise
	}
	return s
}
