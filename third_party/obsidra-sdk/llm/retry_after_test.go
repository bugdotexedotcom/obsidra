package llm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// TestRetryAfterDelay: both RFC 9110 forms are understood, values are clamped,
// and rubbish or absences are not guessed at.
func TestRetryAfterDelay(t *testing.T) {
	mk := func(v string) *http.Response {
		h := http.Header{}
		if v != "" {
			h.Set("Retry-After", v)
		}
		return &http.Response{StatusCode: 429, Header: h}
	}
	if d, ok := retryAfterDelay(mk("2")); !ok || d != 2*time.Second {
		t.Fatalf("delta-seconds = (%v, %v), want 2s", d, ok)
	}
	if d, ok := retryAfterDelay(mk("0")); !ok || d != 0 {
		t.Fatalf("zero = (%v, %v), want 0", d, ok)
	}
	if d, ok := retryAfterDelay(mk("86400")); !ok || d != maxRetryAfter {
		t.Fatalf("huge = (%v, %v), want the cap %v", d, ok, maxRetryAfter)
	}
	if d, ok := retryAfterDelay(mk("soon")); ok {
		t.Fatalf("garbage = (%v, %v), want false", d, ok)
	}
	if _, ok := retryAfterDelay(mk("")); ok {
		t.Fatal("missing header reported as a delay")
	}
	if _, ok := retryAfterDelay(nil); ok {
		t.Fatal("nil response reported as a delay")
	}
	at := time.Now().Add(2 * time.Second).UTC().Format(http.TimeFormat)
	if d, ok := retryAfterDelay(mk(at)); !ok || d <= 0 || d > 3*time.Second {
		t.Fatalf("http-date = (%v, %v), want about 2s", d, ok)
	}
}

// TestDoStreamUsesRetryAfter: a 429 naming a wait shorter than the configured
// interval is retried after that wait, not after the interval.
func TestDoStreamUsesRetryAfter(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	cfg := Config{
		Format: FormatOpenAI, BaseURL: srv.URL, APIKey: "k", Model: "m",
		MaxRetries: 1, RetryInterval: 30 * time.Second,
		HTTPClient: http.DefaultClient,
	}
	started := time.Now()
	resp, err := doStream(context.Background(), cfg, srv.URL, []byte(`{}`), func(*http.Request) {}, "openai")
	if err != nil {
		t.Fatalf("doStream: %v", err)
	}
	resp.Body.Close()
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("retried after %v; the Retry-After header was not honoured over the 30s interval", elapsed)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls=%d, want 2", calls.Load())
	}
}
