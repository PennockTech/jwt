// Command jwt decodes, verifies and signs JSON Web Tokens.
package main

import (
	"io"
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
		ReadFile:    readCapped,
		CacheDir:    os.UserCacheDir,
		WriteFile:   writeNew,
	}))
}

// writeNew creates a file 0600, refusing to replace an existing one: keygen
// must never clobber a key.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		// A partial key file is useless, and would block a retry.
		_ = os.Remove(path)
	}
	return err
}

// readCapped reads a file of at most cli.MaxInput bytes, so that a name
// such as /dev/zero cannot exhaust memory.
func readCapped(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, cli.MaxInput+1))
	if err != nil {
		return nil, err
	}
	if len(b) > cli.MaxInput {
		clear(b)
		return nil, &os.PathError{Op: "read", Path: path, Err: cli.ErrTooLarge}
	}
	return b, nil
}
