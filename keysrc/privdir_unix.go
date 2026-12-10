//go:build unix

package keysrc

import (
	"fmt"
	"os"
	"syscall"
)

// checkPrivateDir accepts dir only if it is a directory (not a symlink),
// owned by this user, and not writable or readable by group or others:
// a shared cache directory would let another user plant keys.
func checkPrivateDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s has mode %04o; it must be 0700", dir, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s is owned by uid %d, not %d", dir, st.Uid, os.Getuid())
	}
	return nil
}
