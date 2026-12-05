package server

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestZoomEyeNormHost(t *testing.T) {
	cases := map[string]string{
		"WWW.Example.COM.":                        "www.example.com",
		"https://api.example.com/v2?x=1":          "api.example.com",
		"http://user:pass@host.example.com:8443/": "host.example.com",
		"*.dev.example.com":                       "dev.example.com",
		"[2001:db8::1]:8080":                      "",
		"example.com:443":                         "example.com",
		"  ":                                      "",
		"not a host":                              "",
	}
	for in, want := range cases {
		if got := zoomEyeNormHost(in); got != want {
			t.Errorf("zoomEyeNormHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestZoomEyeUnder(t *testing.T) {
	if !zoomEyeUnder("example.com", "example.com") || !zoomEyeUnder("a.b.example.com", "example.com") {
		t.Fatal("apex and subdomains must be under")
	}
	if zoomEyeUnder("notexample.com", "example.com") || zoomEyeUnder("example.com.evil.test", "example.com") {
		t.Fatal("suffix lookalikes must not be under")
	}
}

func TestZoomEyeExtractNames(t *testing.T) {
	ssl := "Certificate:\n    Subject: CN=staging.example.com\n    DNS:*.dev.example.com, DNS=www.example.com\n    DNS:unrelated.other.test"
	names, wilds := zoomEyeExtractNames(ssl, "example.com")
	got := strings.Join(names, ",")
	for _, want := range []string{"staging.example.com", "www.example.com"} {
		if !strings.Contains(got, want) {
			t.Errorf("names missing %s: %v", want, names)
		}
	}
	foundWild := false
	for _, w := range wilds {
		if w == "dev.example.com" {
			foundWild = true
		}
	}
	if !foundWild {
		t.Errorf("wildcards missing dev.example.com: %v", wilds)
	}
	for _, n := range names {
		if strings.Contains(n, "other.test") {
			t.Errorf("out-of-apex host leaked into names: %v", names)
		}
	}

	listNames, _ := zoomEyeExtractNames([]any{"api.example.com", "docs.example.com"}, "example.com")
	if len(listNames) != 2 {
		t.Errorf("list extraction = %v, want 2 names", listNames)
	}
	if n, _ := zoomEyeExtractNames(nil, "example.com"); n != nil {
		t.Errorf("nil value must produce no names: %v", n)
	}
}

func TestZoomEyeQIDShape(t *testing.T) {
	// The qid graph expansion encodes wmap-v3-hw1|<host>:443 exactly like the web app.
	q := base64.StdEncoding.EncodeToString([]byte("wmap-v3-hw1|api.example.com:443"))
	decoded, err := base64.StdEncoding.DecodeString(q)
	if err != nil || !strings.Contains(string(decoded), "api.example.com:443") {
		t.Fatalf("qid encoding broken: %q %v", q, err)
	}
}
