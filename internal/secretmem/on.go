//go:build goexperiment.runtimesecret

package secretmem

import (
	"runtime"
	"runtime/secret"
)

// Enabled reports whether this build erases memory: built with the
// experiment, on a platform where runtime/secret erases.
const Enabled = (runtime.GOOS == "linux") && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")

// Do calls f, then erases the registers and stack f used; heap memory f
// allocated is erased once unreachable and swept.  Results must leave f
// through memory allocated before the call, or they are erased too.
func Do(f func()) { secret.Do(f) }

// Flush runs a garbage collection, so that heap memory left by Do and no
// longer reachable is erased now, not at some later collection or never.
func Flush() {
	if Enabled {
		runtime.GC()
	}
}
