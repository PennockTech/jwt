//go:build !unix

package keysrc

// modeChecked: elsewhere, permission bits do not say who can read a
// directory, so checkPrivateDir does not look at them.
const modeChecked = false
