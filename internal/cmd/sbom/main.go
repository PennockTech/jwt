// Command sbom writes the software bill of materials of a Go binary, the
// same document "jwt version --sbom FORMAT" writes for itself.  The
// release workflow uses it for the binaries it cannot run: the macOS and
// Windows ones.
//
//	go run ./internal/cmd/sbom FORMAT BINARY > BINARY.FORMAT.json
package main

import (
	"crypto/sha256"
	"debug/buildinfo"
	"fmt"
	"os"
	"time"

	"go.pennock.tech/jwt/internal/sbom"
)

func main() {
	if len(os.Args) != 3 || !sbom.Known(os.Args[1]) {
		fmt.Fprintln(os.Stderr, "usage: sbom cyclonedx|spdx BINARY")
		os.Exit(64)
	}
	if err := run(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintf(os.Stderr, "sbom: %v\n", err)
		os.Exit(74)
	}
}

func run(format, file string) error {
	bin, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	bi, err := buildinfo.ReadFile(file)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(bin)
	return sbom.Write(os.Stdout, sbom.Binary{Info: bi, SHA256: sum[:], Now: time.Now()}, format)
}
