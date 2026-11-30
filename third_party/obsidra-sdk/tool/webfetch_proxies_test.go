package tool

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// TestWebFetchRotatesProxies: with a pool installed, successive fetches go
// through different egress points instead of pinning one address.
func TestWebFetchRotatesProxies(t *testing.T) {
	var first, second atomic.Int32
	proxy := func(count *atomic.Int32) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			count.Add(1)
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("proxied"))
		}))
	}
	p1, p2 := proxy(&first), proxy(&second)
	defer p1.Close()
	defer p2.Close()

	fetch := NewWebFetch(WebFetchConfig{Proxies: []string{p1.URL, p2.URL}})
	for i := 0; i < 2; i++ {
		input, _ := json.Marshal(map[string]string{"url": "http://target.invalid/page"})
		res, err := fetch.Call(context.Background(), input, nil)
		if err != nil || res.IsError {
			t.Fatalf("fetch %d failed: %v %+v", i, err, res)
		}
	}
	if first.Load() != 1 || second.Load() != 1 {
		t.Fatalf("proxy hits = (%d, %d), want (1, 1): the pool did not rotate", first.Load(), second.Load())
	}
}
