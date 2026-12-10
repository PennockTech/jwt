//go:build unix

package keysrc

// modeChecked: on Unix, checkPrivateDir refuses a directory that others
// can read or write.
const modeChecked = true
