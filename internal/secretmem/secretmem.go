// Package secretmem erases the memory that handling secrets leaves behind,
// where the Go runtime can: it wraps runtime/secret, which exists only
// when the program is built with GOEXPERIMENT=runtimesecret, and erases
// only on linux/amd64 and linux/arm64.  Elsewhere Do just calls f.
//
// Clearing buffers by hand cannot reach the copies that string
// conversions, decoders and libraries make; runtime/secret can.  It erases
// the registers and stack that f used when f returns, and the heap memory
// f allocated once that memory is unreachable and the garbage collector
// has swept it.  Flush forces that collection.
//
// This is best-effort hygiene: it shortens how long secrets stay in
// memory (and so in swap or a core dump), and does not replace keeping
// them out of output.
package secretmem
