package recon

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func cdxRetryTestSource(t *testing.T, handler http.HandlerFunc) *cdxSource {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	old := cdxRetryBackoff
	cdxRetryBackoff = []time.Duration{0, 0}
	t.Cleanup(func() { cdxRetryBackoff = old })
	return &cdxSource{name: "wayback", client: server.Client(), base: base, fields: "timestamp,original,mimetype,statuscode,digest"}
}

// TestCDXFetchRetriesTransientUpstreamFailures: in the 3h run every archive recon
// attempt failed upstream (wayback 429 twice, commoncrawl 504) and the runs were
// recorded as failed with zero observations. A transient 429/5xx is worth two
// bounded retries before declaring the run dead.
func TestCDXFetchRetriesTransientUpstreamFailures(t *testing.T) {
	var attempts int32
	source := cdxRetryTestSource(t, func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&attempts, 1) < 3 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = io.WriteString(w, waybackPageOne)
	})
	records, err := source.fetch(context.Background(), sourceTarget{host: "example.test", scheme: "https"}, 1000, 0, false)
	if err != nil {
		t.Fatalf("transient upstream failures were not retried: %v", err)
	}
	if len(records) != 2 || atomic.LoadInt32(&attempts) != 3 {
		t.Fatalf("records=%d attempts=%d, want 2 records after 3 attempts", len(records), attempts)
	}
}

// TestCDXFetchGivesUpAfterBoundedRetries: permanent exhaustion must still fail the
// run (never silently mark it done) after a bounded number of attempts.
func TestCDXFetchGivesUpAfterBoundedRetries(t *testing.T) {
	var attempts int32
	source := cdxRetryTestSource(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&attempts, 1)
		w.WriteHeader(http.StatusBadGateway)
	})
	_, err := source.fetch(context.Background(), sourceTarget{host: "example.test", scheme: "https"}, 1000, 0, false)
	if err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("exhausted retries returned %v, want an upstream 502 error", err)
	}
	if got := atomic.LoadInt32(&attempts); got != 3 {
		t.Fatalf("attempts = %d, want 3 (initial + 2 retries)", got)
	}
}
