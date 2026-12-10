//go:build !unix

package keysrc

import (
	"fmt"
	"os"
)

// checkPrivateDir accepts dir if it is a directory and not a symlink; on
// this platform the user's cache directory is assumed private.
func checkPrivateDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return nil
}
