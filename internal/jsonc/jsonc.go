// Package jsonc pretty-prints JSON, optionally decorating values with //
// comments (JSONC).
//
// The printer streams tokens with encoding/json/jsontext, so member order and
// the exact source text of every number and string are preserved: a NumericDate
// stays a number, with the human-readable time in a comment after it.
// Comments are only ever line comments placed after a value and its comma,
// and never contain line breaks, so the output is valid JSONC / JWCC / JSON5.
// With comments disabled the output is plain JSON.
package jsonc

import (
	"bytes"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.pennock.tech/jwt/internal/safetext"
)

// Path identifies a value: the sequence of object member names and array
// indexes (as decimal strings) leading to it.  The root is the empty path.
type Path []string

// Pointer renders p as an RFC 6901 JSON Pointer.
func (p Path) Pointer() string {
	var sb strings.Builder
	for _, s := range p {
		sb.WriteByte('/')
		sb.WriteString(strings.NewReplacer("~", "~0", "/", "~1").Replace(s))
	}
	return sb.String()
}

// Annotator returns comments for the value at path, whose raw JSON text is
// raw.  For objects and arrays raw is nil and the annotator is consulted
// after the container is closed.
type Annotator func(path Path, raw jsontext.Value) []string

// Note is a comment the printer produced, with where it applies.
type Note struct {
	Path Path
	Text string
}

// Printer formats JSON documents.
type Printer struct {
	Indent   string // per level; default two spaces
	Comments bool   // emit comments (JSONC); false gives plain JSON
	Annotate Annotator
	// Replace, if set, may substitute a scalar value before it is printed
	// (to redact it, say).  It returns raw to keep the value.
	Replace func(path Path, raw jsontext.Value) jsontext.Value
	// Notes accumulates every comment generated, whether or not it was
	// printed, so callers can route warnings elsewhere in plain-JSON mode.
	Notes []Note
}

type frame struct {
	isObj      bool
	expectName bool
	count      int
	names      map[string]int // member name -> index of first occurrence
	nextKey    string
	dup        []string // duplicate-name note for the member being read
}

// Print formats one JSON document from doc to w.  leading comments are
// emitted before the document (only in comment mode).
func (p *Printer) Print(w io.Writer, doc []byte, leading ...string) error {
	var buf bytes.Buffer
	if err := p.print(&buf, doc, leading); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

func (p *Printer) indent() string {
	if p.Indent == "" {
		return "  "
	}
	return p.Indent
}

func (p *Printer) note(path Path, text string) {
	p.Notes = append(p.Notes, Note{Path: append(Path(nil), path...), Text: text})
}

func (p *Printer) print(out *bytes.Buffer, doc []byte, leading []string) error {
	if p.Comments {
		for _, c := range leading {
			out.WriteString("// " + clean(c) + "\n")
		}
	}
	dec := jsontext.NewDecoder(bytes.NewReader(doc),
		jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	var stack []*frame
	var path Path
	var pending []string // comments for the value just written; the comma decision is still to come
	lvl := func() string { return strings.Repeat(p.indent(), len(stack)) }
	top := func() *frame {
		if len(stack) == 0 {
			return nil
		}
		return stack[len(stack)-1]
	}
	flush := func(comma bool) {
		if comma {
			out.WriteByte(',')
		}
		p.writeComments(out, pending, lvl())
		out.WriteByte('\n')
		pending = nil
	}
	// beginValue writes the separator, indentation and member name.
	beginValue := func() {
		f := top()
		if f == nil {
			return
		}
		if f.count > 0 {
			flush(true)
		} else {
			out.WriteByte('\n')
		}
		out.WriteString(lvl())
		if f.isObj {
			k, _ := jsontext.AppendQuote(nil, f.nextKey)
			out.Write(safetext.JSONString(k))
			out.WriteString(": ")
		} else {
			path = append(path, strconv.Itoa(f.count))
		}
	}
	// endValue records comments for the completed value and pops its path.
	endValue := func(raw jsontext.Value) {
		f := top()
		var cs []string
		if f != nil {
			cs, f.dup = f.dup, nil
		}
		if p.Annotate != nil {
			for _, c := range p.Annotate(append(Path(nil), path...), raw) {
				cs = append(cs, c)
				p.note(path, c)
			}
		}
		pending = append(pending, cs...)
		if f != nil {
			f.count++
			f.expectName = f.isObj
			path = path[:len(path)-1]
		}
	}

	for {
		kind := dec.PeekKind()
		if kind == 0 {
			if _, err := dec.ReadToken(); err == io.EOF {
				break
			} else if err != nil {
				return err
			}
			return fmt.Errorf("jsonc: unexpected end of input")
		}
		if f := top(); f != nil && f.isObj && f.expectName && kind != '}' {
			tok, err := dec.ReadToken()
			if err != nil {
				return err
			}
			name := tok.String()
			f.nextKey, f.expectName = name, false
			path = append(path, name)
			if first, seen := f.names[name]; seen {
				f.dup = []string{fmt.Sprintf("DUPLICATE: member %q repeats member #%d of this object; parsers disagree on which value wins", name, first+1)}
				p.note(path, f.dup[0])
			} else {
				f.names[name] = f.count
			}
			continue
		}
		switch kind {
		case '{', '[':
			beginValue()
			if _, err := dec.ReadToken(); err != nil {
				return err
			}
			out.WriteByte(byte(kind))
			stack = append(stack, &frame{isObj: kind == '{', expectName: kind == '{', names: map[string]int{}})
		case '}', ']':
			if _, err := dec.ReadToken(); err != nil {
				return err
			}
			closed := top()
			stack = stack[:len(stack)-1]
			if closed.count > 0 {
				flush(false)
				out.WriteString(lvl())
			}
			out.WriteByte(byte(kind))
			endValue(nil)
		default:
			beginValue()
			raw, err := dec.ReadValue()
			if err != nil {
				return err
			}
			if p.Replace != nil {
				raw = p.Replace(append(Path(nil), path...), raw)
				kind = raw.Kind()
			}
			if kind == '"' && !utf8.Valid(raw) {
				raw = jsontext.Value(bytes.ToValidUTF8(raw, []byte("\uFFFD")))
				msg := "WARNING: INVALID UTF-8 in string; shown with U+FFFD replacements"
				pending = append(pending, msg)
				p.note(path, msg)
			}
			if kind == '"' {
				out.Write(safetext.JSONString(raw))
			} else {
				out.Write(raw)
			}
			endValue(raw)
		}
	}
	p.writeComments(out, pending, "")
	out.WriteByte('\n')
	return nil
}

func (p *Printer) writeComments(out *bytes.Buffer, cs []string, indent string) {
	if !p.Comments || len(cs) == 0 {
		return
	}
	out.WriteString("  // " + clean(cs[0]))
	for _, c := range cs[1:] {
		out.WriteString("\n" + indent + p.indent() + "// " + clean(c))
	}
}

// clean makes s safe inside a line comment: control characters, which
// include the line terminators that would end the comment early, are
// shown as escapes.
func clean(s string) string {
	return safetext.Line(strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		return r
	}, s))
}
