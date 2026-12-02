package db

import "testing"

func TestStringArrayScan(t *testing.T) {
	var a stringArray
	if err := a.Scan(nil); err != nil || a != nil {
		t.Fatalf("nil source: %v %v", a, err)
	}
	for in, want := range map[string][]string{
		"{}":                     {},
		"{idor}":                 {"idor"},
		"{idor,ssrf}":            {"idor", "ssrf"},
		`{"weird,class","q\"t"}`: {"weird,class", `q"t`},
	} {
		var b stringArray
		if err := b.Scan(in); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if len(b) != len(want) {
			t.Fatalf("%s: got %v want %v", in, b, want)
		}
		for i := range want {
			if b[i] != want[i] {
				t.Fatalf("%s: got %v want %v", in, b, want)
			}
		}
	}
	var c stringArray
	if err := c.Scan("not-an-array"); err == nil {
		t.Fatal("malformed literal must error")
	}
}
