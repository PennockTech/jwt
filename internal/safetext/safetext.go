// Package safetext makes text from tokens, files and servers safe to show
// on a terminal: control characters (C0, DEL, C1), line and paragraph
// separators, and bidirectional formatting characters are shown as
// escapes, so they can neither drive the terminal nor disguise the text
// around them.
package safetext

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Unsafe reports whether r must not reach a terminal as itself.
func Unsafe(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f:
		return true
	case r == 0x061c, r == 0x200e, r == 0x200f, r >= 0x202a && r <= 0x202e,
		r >= 0x2066 && r <= 0x2069, r == 0x2028, r == 0x2029:
		return true
	}
	return false
}

func escape(b *strings.Builder, r rune) {
	if r < 0x80 {
		fmt.Fprintf(b, `\x%02x`, r)
		return
	}
	fmt.Fprintf(b, `\u%04x`, r)
}

// Line returns s with every unsafe character, newlines included, escaped,
// and invalid UTF-8 shown as \x escapes.
func Line(s string) string { return clean(s, false) }

// Text is Line but keeps newlines and tabs, for multi-line messages.
func Text(s string) string { return clean(s, true) }

func clean(s string, multiline bool) string {
	keep := func(r rune) bool { return multiline && (r == '\n' || r == '\t') }
	ok := true
	for i, r := range s {
		if (Unsafe(r) && !keep(r)) || (r == utf8.RuneError && !validAt(s, i)) {
			ok = false
			break
		}
	}
	if ok {
		return s
	}
	var b strings.Builder
	for i, r := range s {
		switch {
		case r == utf8.RuneError && !validAt(s, i):
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case keep(r):
			b.WriteRune(r)
		case Unsafe(r):
			escape(&b, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// validAt reports whether the RuneError at s[i] is a real U+FFFD.
func validAt(s string, i int) bool {
	_, size := utf8.DecodeRuneInString(s[i:])
	return size == 3
}

// JSONString re-escapes the unsafe characters in a quoted JSON string as
// \uXXXX escapes.  The JSON value is unchanged; only its spelling is.  A
// JSON string cannot hold C0 controls unescaped, but it can hold C1
// controls and bidirectional formatting characters.
func JSONString(quoted []byte) []byte {
	need := false
	for _, r := range string(quoted) {
		if r >= 0x80 && Unsafe(r) {
			need = true
			break
		}
	}
	if !need {
		return quoted
	}
	out := make([]byte, 0, len(quoted)+16)
	for _, r := range string(quoted) {
		if r >= 0x80 && Unsafe(r) {
			out = fmt.Appendf(out, `\u%04x`, r)
			continue
		}
		out = utf8.AppendRune(out, r)
	}
	return out
}
