//go:build !goexperiment.runtimesecret

package secretmem

// Enabled reports whether this build erases memory.  This build lacks
// GOEXPERIMENT=runtimesecret, so it does not.
const Enabled = false

// Do calls f.  Building with GOEXPERIMENT=runtimesecret makes it erase the
// memory f used.
func Do(f func()) { f() }

// Flush does nothing in this build.
func Flush() {}
