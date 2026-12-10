// Package jsondiff compares two JSON documents structurally and reports
// each difference at its path, rather than as a text diff of formatted
// output, which hides where a change is.  Arrays of scalars (allow lists,
// audiences, scopes) are compared as multisets, so that one insertion is
// one change and a change of order alone is reported as such; a value
// that left one place and appeared in another is reported as a move.
package jsondiff

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

// Seg is one step of a path: an object member name, or an array index.
type Seg struct {
	Name  string
	Index bool
}

// Path identifies a value within a document.
type Path []Seg

// Pointer renders p as an RFC 6901 JSON Pointer.
func (p Path) Pointer() string {
	var sb strings.Builder
	esc := strings.NewReplacer("~", "~0", "/", "~1")
	for _, s := range p {
		sb.WriteByte('/')
		sb.WriteString(esc.Replace(s.Name))
	}
	return sb.String()
}

// identRE matches a member name that jq accepts after a bare dot.
var identRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// JQ renders p as a jq path expression: .a.b[0]["odd name"].
func (p Path) JQ() string {
	var sb strings.Builder
	for _, s := range p {
		switch {
		case s.Index:
			sb.WriteString("[" + s.Name + "]")
		case identRE.MatchString(s.Name):
			sb.WriteString("." + s.Name)
		default:
			q, _ := json.Marshal(s.Name)
			sb.WriteString("[" + string(q) + "]")
		}
	}
	if sb.Len() == 0 {
		return "."
	}
	return sb.String()
}

// Op is the kind of a change.
type Op string

const (
	Added     Op = "added"
	Removed   Op = "removed"
	Changed   Op = "changed"
	Moved     Op = "moved"     // Path is where it was, To where it is
	Reordered Op = "reordered" // an array of scalars with the same members in another order
)

// Change is one difference.  Old and New are compact JSON.
type Change struct {
	Op   Op
	Path Path
	To   Path // for Moved
	Old  jsontext.Value
	New  jsontext.Value
	Note string
}

// node is a parsed JSON value that keeps object member order and the
// exact text of scalars.
type node struct {
	kind  jsontext.Kind
	raw   jsontext.Value // compact
	names []string
	vals  []*node
	elems []*node
}

func parse(v jsontext.Value) (*node, error) {
	v = v.Clone()
	if err := v.Compact(); err != nil {
		return nil, err
	}
	n := &node{kind: v.Kind(), raw: v}
	switch n.kind {
	case '{', '[':
		dec := jsontext.NewDecoder(bytes.NewReader(v), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
		if _, err := dec.ReadToken(); err != nil {
			return nil, err
		}
		for dec.PeekKind() != '}' && dec.PeekKind() != ']' {
			var name string
			if n.kind == '{' {
				tok, err := dec.ReadToken()
				if err != nil {
					return nil, err
				}
				name = tok.String()
			}
			raw, err := dec.ReadValue()
			if err != nil {
				return nil, err
			}
			child, err := parse(raw)
			if err != nil {
				return nil, err
			}
			if n.kind == '[' {
				n.elems = append(n.elems, child)
				continue
			}
			// A duplicate name: the last value wins, as in most parsers.
			if i := indexOf(n.names, name); i >= 0 {
				n.vals[i] = child
				continue
			}
			n.names = append(n.names, name)
			n.vals = append(n.vals, child)
		}
	}
	return n, nil
}

func indexOf(names []string, name string) int {
	for i, n := range names {
		if n == name {
			return i
		}
	}
	return -1
}

func (n *node) scalar() bool { return n.kind != '{' && n.kind != '[' }

// key is a canonical form for comparing values: strings by their decoded
// value, numbers by value, compound values by their compact text.
func (n *node) key() string {
	switch n.kind {
	case '"':
		var s string
		if json.Unmarshal(n.raw, &s) == nil {
			return "s" + s
		}
	case '0':
		if f, _, err := big.ParseFloat(string(n.raw), 10, 256, big.ToNearestEven); err == nil {
			return "n" + f.Text('g', 80)
		}
	}
	return "r" + string(n.raw)
}

// Diff returns the differences from a to b, under prefix.
func Diff(prefix Path, a, b jsontext.Value) ([]Change, error) {
	na, err := parse(a)
	if err != nil {
		return nil, fmt.Errorf("first: %w", err)
	}
	nb, err := parse(b)
	if err != nil {
		return nil, fmt.Errorf("second: %w", err)
	}
	var out []Change
	diff(append(Path(nil), prefix...), na, nb, &out)
	return pairMoves(out), nil
}

func child(p Path, s string) Path {
	return append(append(Path(nil), p...), Seg{Name: s})
}

func elem(p Path, i int) Path {
	return append(append(Path(nil), p...), Seg{Name: strconv.Itoa(i), Index: true})
}

func diff(p Path, a, b *node, out *[]Change) {
	switch {
	case a.kind != b.kind:
		*out = append(*out, Change{Op: Changed, Path: p, Old: a.raw, New: b.raw, Note: "type changed: " + kindName(a.kind) + " → " + kindName(b.kind)})
	case a.kind == '{':
		for i, name := range a.names {
			if j := indexOf(b.names, name); j >= 0 {
				diff(child(p, name), a.vals[i], b.vals[j], out)
			} else {
				*out = append(*out, Change{Op: Removed, Path: child(p, name), Old: a.vals[i].raw})
			}
		}
		for j, name := range b.names {
			if indexOf(a.names, name) < 0 {
				*out = append(*out, Change{Op: Added, Path: child(p, name), New: b.vals[j].raw})
			}
		}
	case a.kind == '[':
		if allScalar(a.elems) && allScalar(b.elems) {
			diffSet(p, a, b, out)
			return
		}
		for i := range max(len(a.elems), len(b.elems)) {
			cp := elem(p, i)
			switch {
			case i >= len(a.elems):
				*out = append(*out, Change{Op: Added, Path: cp, New: b.elems[i].raw})
			case i >= len(b.elems):
				*out = append(*out, Change{Op: Removed, Path: cp, Old: a.elems[i].raw})
			default:
				diff(cp, a.elems[i], b.elems[i], out)
			}
		}
	case a.key() != b.key():
		*out = append(*out, Change{Op: Changed, Path: p, Old: a.raw, New: b.raw})
	case !bytes.Equal(a.raw, b.raw):
		*out = append(*out, Change{Op: Changed, Path: p, Old: a.raw, New: b.raw, Note: "same value, written differently"})
	}
}

func allScalar(ns []*node) bool {
	for _, n := range ns {
		if !n.scalar() {
			return false
		}
	}
	return true
}

// diffSet compares arrays of scalars as multisets.
func diffSet(p Path, a, b *node, out *[]Change) {
	count := map[string]int{}
	for _, e := range b.elems {
		count[e.key()]++
	}
	var removed []int
	for i, e := range a.elems {
		if count[e.key()] > 0 {
			count[e.key()]--
		} else {
			removed = append(removed, i)
		}
	}
	count = map[string]int{}
	for _, e := range a.elems {
		count[e.key()]++
	}
	var added []int
	for j, e := range b.elems {
		if count[e.key()] > 0 {
			count[e.key()]--
		} else {
			added = append(added, j)
		}
	}
	for _, i := range removed {
		*out = append(*out, Change{Op: Removed, Path: elem(p, i), Old: a.elems[i].raw})
	}
	for _, j := range added {
		*out = append(*out, Change{Op: Added, Path: elem(p, j), New: b.elems[j].raw})
	}
	if len(removed) == 0 && len(added) == 0 {
		for i := range a.elems {
			if a.elems[i].key() != b.elems[i].key() {
				*out = append(*out, Change{Op: Reordered, Path: p, Old: a.raw, New: b.raw})
				return
			}
		}
	}
}

// pairMoves turns a removal and an addition of the same value into one
// move: a subject moved from an allow list to a deny list, say.
func pairMoves(cs []Change) []Change {
	used := make([]bool, len(cs))
	var out []Change
	for i, c := range cs {
		if used[i] {
			continue
		}
		if c.Op == Removed {
			k := canon(c.Old)
			for j := range cs {
				if !used[j] && j != i && cs[j].Op == Added && canon(cs[j].New) == k && distinctive(c, cs[j]) {
					used[j] = true
					c = Change{Op: Moved, Path: c.Path, To: cs[j].Path, Old: c.Old}
					break
				}
			}
		}
		used[i] = true
		out = append(out, c)
	}
	return out
}

// distinctive reports whether a removal and an addition of the same value
// are evidence of a move.  A string, or a non-empty object or array, is;
// true, null, a number or an empty value turns up in many places, so it
// counts only under the same member name ("exp" moved into "nats", say),
// or between arrays of scalars (an allow list to a deny list).
func distinctive(r, a Change) bool {
	switch r.Old.Kind() {
	case '"':
		return len(r.Old) > 2
	case '{', '[':
		if len(r.Old) > 2 {
			return true
		}
	}
	rl, al := r.Path[len(r.Path)-1], a.Path[len(a.Path)-1]
	return rl.Index && al.Index || !rl.Index && rl.Name == al.Name
}

func canon(v jsontext.Value) string {
	n, err := parse(v)
	if err != nil {
		return string(v)
	}
	return n.key()
}

func kindName(k jsontext.Kind) string {
	switch k {
	case '"':
		return "string"
	case '0':
		return "number"
	case 't', 'f':
		return "boolean"
	case 'n':
		return "null"
	case '{':
		return "object"
	case '[':
		return "array"
	}
	return "unknown"
}
