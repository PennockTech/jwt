package jsonc

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func render(t *testing.T, p *Printer, doc string, leading ...string) string {
	t.Helper()
	var b bytes.Buffer
	if err := p.Print(&b, []byte(doc), leading...); err != nil {
		t.Fatalf("Print(%q): %v", doc, err)
	}
	return b.String()
}

func timeAnnotator(path Path, raw jsontext.Value) []string {
	if len(path) == 1 && (path[0] == "exp" || path[0] == "iat") && raw != nil {
		return []string{"time " + string(raw)}
	}
	if path.Pointer() == "/a/1" {
		return []string{"second element", "with a\nnewline */ injected"}
	}
	return nil
}

func TestFormatting(t *testing.T) {
	doc := "{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}"
	p := &Printer{Comments: true, Annotate: timeAnnotator}
	got := render(t, p, doc, "leading note")
	want := `// leading note
{
  "iss": "joe",
  "exp": 1300819380,  // time 1300819380
  "http://example.com/is_root": true
}
`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestNestedAndEmpty(t *testing.T) {
	doc := `{"a":[1,{"x":null},[]],"b":{},"iat":12345678901234567890123,"s":"é\n"}`
	p := &Printer{Comments: true, Annotate: timeAnnotator}
	got := render(t, p, doc)
	want := `{
  "a": [
    1,
    {
      "x": null
    },  // second element
      // with a newline */ injected
    []
  ],
  "b": {},
  "iat": 12345678901234567890123,  // time 12345678901234567890123
  "s": "é\n"
}
`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

var lineComment = regexp.MustCompile(`(?m)\s*//[^\n]*$`)

func TestCommentsStripToPlainJSON(t *testing.T) {
	docs := []string{
		`{"a":[1,{"x":null},[]],"b":{},"exp":1,"iat":2}`,
		`[1,2,[3,[4]]]`,
		`"just a string"`,
		`{"exp":1}`,
	}
	for _, doc := range docs {
		withComments := render(t, &Printer{Comments: true, Annotate: timeAnnotator}, doc)
		plain := render(t, &Printer{Annotate: timeAnnotator}, doc)
		// Comment text cannot contain "//" from data here, so a regexp strip is safe.
		stripped := lineComment.ReplaceAllString(withComments, "")
		if strings.TrimSpace(stripped) != strings.TrimSpace(plain) {
			t.Errorf("doc %s: stripped JSONC\n%s\ndiffers from plain\n%s", doc, stripped, plain)
		}
		var a, b any
		if err := json.Unmarshal([]byte(plain), &a); err != nil {
			t.Fatalf("plain output is not JSON: %v\n%s", err, plain)
		}
		_ = json.Unmarshal([]byte(doc), &b)
		ja, _ := json.Marshal(a, json.Deterministic(true))
		jb, _ := json.Marshal(b, json.Deterministic(true))
		if !bytes.Equal(ja, jb) {
			t.Errorf("plain output changed the value: %s vs %s", ja, jb)
		}
	}
}

func TestDuplicatesAndBadUTF8(t *testing.T) {
	doc := "{\"exp\":1,\"exp\":2,\"s\":\"\xff\"}"
	p := &Printer{Comments: true}
	got := render(t, p, doc)
	if !strings.Contains(got, `"exp": 2,  // DUPLICATE: member "exp" repeats member #1`) {
		t.Errorf("duplicate not flagged:\n%s", got)
	}
	if !strings.Contains(got, "\"s\": \"�\"  // WARNING: INVALID UTF-8") {
		t.Errorf("invalid UTF-8 not flagged:\n%s", got)
	}
	if len(p.Notes) != 2 || p.Notes[0].Path.Pointer() != "/exp" || p.Notes[1].Path.Pointer() != "/s" {
		t.Errorf("notes = %+v", p.Notes)
	}
}

func TestPointer(t *testing.T) {
	if got := (Path{"a/b", "c~d", "0"}).Pointer(); got != "/a~1b/c~0d/0" {
		t.Errorf("Pointer = %q", got)
	}
}

func TestUnsafeCharacters(t *testing.T) {
	// C1 CSI, RLO and an ESC (escaped by JSON already) in a name and value.
	doc := []byte("{\"a\u202eb\": \"x\u009b31m\\u001b\", \"n\": 1}")
	var out bytes.Buffer
	p := &Printer{Comments: true, Annotate: func(path Path, _ jsontext.Value) []string {
		if len(path) == 1 && path[0] == "n" {
			return []string{"esc \x1b[2J and   sep"}
		}
		return nil
	}}
	if err := p.Print(&out, doc); err != nil {
		t.Fatal(err)
	}
	want := "{\n  \"a\\u202eb\": \"x\\u009b31m\\u001b\",\n  \"n\": 1  // esc \\x1b[2J and \\u2028 sep\n}\n"
	if out.String() != want {
		t.Errorf("got %q\nwant %q", out.String(), want)
	}
	var a, b any
	if err := json.Unmarshal(doc, &a); err != nil {
		t.Fatal(err)
	}
	p.Comments = false
	out.Reset()
	if err := p.Print(&out, doc); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out.Bytes(), &b); err != nil || !reflect.DeepEqual(a, b) {
		t.Errorf("value changed: %v vs %v (%v)", a, b, err)
	}
}
