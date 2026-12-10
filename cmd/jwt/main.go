// Command jwt decodes, verifies and signs JSON Web Tokens.
package main

import (
	"net/http"
	"os"
	"time"
	_ "time/tzdata" // --tz works where the OS has no zoneinfo (Windows)

	"go.pennock.tech/jwt/internal/cli"
)

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func main() {
	os.Exit(cli.Main(os.Args[1:], &cli.Env{
		Stdin:       os.Stdin,
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
		Getenv:      os.Getenv,
		Now:         time.Now,
		StdoutIsTTY: isTTY(os.Stdout),
		StdinIsTTY:  isTTY(os.Stdin),
		HTTPClient:  &http.Client{Timeout: 30 * time.Second},
		ReadFile:    os.ReadFile,
		CacheDir:    os.UserCacheDir,
		WriteFile:   func(p string, b []byte) error { return os.WriteFile(p, b, 0o600) },
	}))
}
