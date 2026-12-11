package jsondiff

import (
	"strings"
	"testing"
)

func TestDiff(t *testing.T) {
	cases := []struct {
		name, a, b string
		want       []string
	}{
		{"reordered", `{"s":["a","b"]}`, `{"s":["b","a"]}`, []string{`reordered /s`}},
		{"multiset", `{"s":["a","a"]}`, `{"s":["a"]}`, []string{`removed /s/1`}},
		{"type", `{"x":1}`, `{"x":"1"}`, []string{`changed /x type changed: number → string`}},
		{"rename", `{"old":{"k":1}}`, `{"new":{"k":1}}`, []string{`moved /old /new`}},
		{"trivial is no move", `{"a":true}`, `{"b":true}`, []string{`removed /a`, `added /b`}},
		{"objects by index", `{"l":[{"k":1},{"k":2}]}`, `{"l":[{"k":1},{"k":3}]}`, []string{`changed /l/1/k`}},
		{"escaped name", `{"a/b":1}`, `{"a/b":2}`, []string{`changed /a~1b`}},
		{"string escapes", `{"s":"\u0041"}`, `{"s":"A"}`, []string{`changed /s same value, written differently`}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cs, err := Diff(nil, []byte(c.a), []byte(c.b))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, ch := range cs {
				s := string(ch.Op) + " " + ch.Path.Pointer()
				if ch.Op == Moved {
					s += " " + ch.To.Pointer()
				}
				if ch.Note != "" {
					s += " " + ch.Note
				}
				got = append(got, s)
			}
			if strings.Join(got, "\n") != strings.Join(c.want, "\n") {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
	if got := (Path{{Name: "payload"}, {Name: "x.y"}, {Name: "0", Index: true}, {Name: "_ok"}}).JQ(); got != `.payload["x.y"][0]._ok` {
		t.Errorf("JQ: %s", got)
	}
}
