package main

import (
	"encoding/base64"
	"net/http"
	"testing"
	"time"
)

func TestParseUpstreams(t *testing.T) {
	ups, err := parseUpstreams("http://a:1, socks5://user:pw@b:2")
	if err != nil || len(ups) != 2 {
		t.Fatalf("ups=%v err=%v", len(ups), err)
	}
	if _, err := parseUpstreams("ftp://x:1"); err == nil {
		t.Fatal("unsupported scheme accepted")
	}
	if _, err := parseUpstreams(" "); err == nil {
		t.Fatal("empty pool accepted")
	}
}

func TestPickRotatesAndSticks(t *testing.T) {
	ups, _ := parseUpstreams("http://a:1,http://b:2,http://c:3")
	g := &gateway{upstreams: ups}
	seen := map[string]bool{}
	for i := 0; i < 6; i++ {
		seen[g.pick("").raw] = true
	}
	if len(seen) != 3 {
		t.Fatalf("round-robin did not reach every upstream: %v", seen)
	}
	first := g.pick("session-1").raw
	for i := 0; i < 5; i++ {
		if got := g.pick("session-1").raw; got != first {
			t.Fatalf("sticky key moved from %s to %s", first, got)
		}
	}
}

func TestPickSkipsCooldown(t *testing.T) {
	ups, _ := parseUpstreams("http://a:1,http://b:2")
	g := &gateway{upstreams: ups, cooldown: 60 * time.Second}
	ups[0].failed()
	for i := 0; i < 5; i++ {
		if got := g.pick(""); got != ups[1] {
			t.Fatalf("picked cooling upstream: %s", got.raw)
		}
	}
}

func TestStickyKeyParsing(t *testing.T) {
	r, _ := http.NewRequest("GET", "http://example.com", nil)
	if got := stickyKey(r); got != "" {
		t.Fatalf("empty auth gave %q", got)
	}
	r.Header.Set("Proxy-Authorization", basicAuth("sticky-acme", "x"))
	if got := stickyKey(r); got != "acme" {
		t.Fatalf("sticky key = %q", got)
	}
	r.Header.Set("Proxy-Authorization", basicAuth("plain", "x"))
	if got := stickyKey(r); got != "" {
		t.Fatalf("plain user should not stick: %q", got)
	}
}

func TestTargetAddr(t *testing.T) {
	if got := targetAddr("example.com", "80"); got != "example.com:80" {
		t.Fatalf("got %s", got)
	}
	if got := targetAddr("example.com:8080", "80"); got != "example.com:8080" {
		t.Fatalf("got %s", got)
	}
}

func basicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func TestBlockedStatusClassifiesWAFAndGeoBlocks(t *testing.T) {
	for _, code := range []int{403, 429, 451, 503} {
		if !blockedStatus(code) {
			t.Fatalf("status %d must cool the upstream down", code)
		}
	}
	for _, code := range []int{200, 204, 301, 404, 500} {
		if blockedStatus(code) {
			t.Fatalf("status %d must not be treated as a block", code)
		}
	}
}
