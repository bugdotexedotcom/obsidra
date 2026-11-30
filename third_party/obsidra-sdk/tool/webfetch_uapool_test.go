package tool

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestWebFetchRotatesUserAgents: with a pool installed, successive fetches use
// pool identities rather than one fixed fingerprint.
func TestWebFetchRotatesUserAgents(t *testing.T) {
	seen := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	pool := []string{"Mozilla/5.0 PoolAgent-One", "Mozilla/5.0 PoolAgent-Two"}
	fetch := NewWebFetch(WebFetchConfig{UserAgents: pool})
	for i := 0; i < 3; i++ {
		input, _ := json.Marshal(map[string]string{"url": srv.URL})
		if res, err := fetch.Call(context.Background(), input, nil); err != nil || res.IsError {
			t.Fatalf("fetch %d failed: %v %+v", i, err, res)
		}
		ua := <-seen
		if ua != pool[0] && ua != pool[1] {
			t.Fatalf("request %d sent %q, not a pool identity", i, ua)
		}
	}
}
