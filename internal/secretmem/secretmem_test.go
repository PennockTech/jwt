package secretmem

import "testing"

func TestDo(t *testing.T) {
	var out []byte
	got := make([]byte, 3)
	Do(func() {
		s := []byte("secret")
		copy(got, s)
		out = got
	})
	Flush()
	if string(out) != "sec" {
		t.Errorf("result lost: %q", out)
	}
	defer func() {
		if r := recover(); r != "boom" {
			t.Errorf("panic not passed on: %v", r)
		}
	}()
	Do(func() { panic("boom") })
}
