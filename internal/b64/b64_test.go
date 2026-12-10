package b64

import (
	"errors"
	"testing"
)

func TestDecodeStrictRejects(t *testing.T) {
	for _, in := range []string{"QQ==", "Q Q", "+w", "QR"} { // padding, space, std alphabet, trailing bits
		if _, err := DecodeStrict(in); err == nil {
			t.Errorf("DecodeStrict(%q) accepted", in)
		}
	}
	if b, err := DecodeStrict("QQ"); err != nil || string(b) != "A" {
		t.Errorf("DecodeStrict(QQ) = %q, %v", b, err)
	}
}

func TestDecodeLenient(t *testing.T) {
	cases := []struct {
		in   string
		want string
		errs []error
	}{
		{"QQ", "A", nil},
		{"QQ==", "A", []error{ErrPadding}},
		{"Q\r\nQ", "A", []error{ErrWhitespace}},
		{"-_8", "\xfb\xff", nil},
		{"+/8", "\xfb\xff", []error{ErrStdAlphabet}},
		{"QR", "A", []error{ErrTrailingBits}},
	}
	for _, c := range cases {
		got, probs, err := DecodeLenient(c.in)
		if err != nil || string(got) != c.want {
			t.Errorf("DecodeLenient(%q) = %q, %v; want %q", c.in, got, err, c.want)
			continue
		}
		if len(probs) != len(c.errs) {
			t.Errorf("DecodeLenient(%q) problems = %v; want %v", c.in, probs, c.errs)
			continue
		}
		for i := range probs {
			if !errors.Is(probs[i], c.errs[i]) {
				t.Errorf("DecodeLenient(%q) problem %d = %v; want %v", c.in, i, probs[i], c.errs[i])
			}
		}
	}
}
