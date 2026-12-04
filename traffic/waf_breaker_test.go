package traffic

import (
	"net/http"
	"testing"
	"time"
)

func TestWAFBreakerExponentialBackoffRetryAfterAndApp403Distinction(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	b := &WAFBreaker{
		hosts:  map[string]*wafBreakerState{},
		nowFn:  func() time.Time { return now },
		randFn: func() float64 { return 0.0 }, // deterministic zero jitter for exact assertions
	}

	// Plain application 403 (no WAF header) must NOT trip the circuit breaker.
	if d := b.ObserveResponse("api.example.com", 403, http.Header{"Content-Type": []string{"application/json"}}); d != 0 {
		t.Fatalf("plain app 403 should not trip WAF breaker, got cooldown %v", d)
	}
	// Ordinary Cloudflare-proxied 403 (Server: cloudflare + Cf-Ray, no Cf-Mitigated)
	// is an application-level 403 and must NOT freeze workers in a 60s WAF cooldown.
	if d := b.ObserveResponse("api.example.com", 403, http.Header{
		"Server":       []string{"cloudflare"},
		"Cf-Ray":       []string{"8f1234567890abcd-SIN"},
		"Content-Type": []string{"application/json"},
	}); d != 0 {
		t.Fatalf("ordinary Cloudflare-proxied 403 should not trip WAF breaker, got cooldown %v", d)
	}

	// First 429 trips 2s backoff; second trips 4s; third trips 8s.
	if d := b.ObserveResponse("api.example.com", 429, nil); d != 2*time.Second {
		t.Fatalf("1st 429 cooldown = %v, want 2s", d)
	}
	if rem := b.CooldownRemaining("api.example.com"); rem != 2*time.Second {
		t.Fatalf("CooldownRemaining = %v, want 2s", rem)
	}
	now = now.Add(3 * time.Second)
	if d := b.ObserveResponse("api.example.com", 429, nil); d != 4*time.Second {
		t.Fatalf("2nd 429 cooldown = %v, want 4s", d)
	}
	now = now.Add(5 * time.Second)
	// WAF-fingerprinted 403 (Cloudflare mitigated) continues escalating to 8s.
	if d := b.ObserveResponse("api.example.com", 403, http.Header{"Cf-Mitigated": []string{"challenge"}}); d != 8*time.Second {
		t.Fatalf("3rd throttle (CF 403) cooldown = %v, want 8s", d)
	}

	// Retry-After larger than backoff must be honored (capped at 60s).
	now = now.Add(9 * time.Second)
	if d := b.ObserveResponse("api.example.com", 429, http.Header{"Retry-After": []string{"30"}}); d != 30*time.Second {
		t.Fatalf("Retry-After 30s cooldown = %v, want 30s", d)
	}

	// 200 OK resets consecutive streak back to 2s on next throttle.
	now = now.Add(35 * time.Second)
	b.ObserveResponse("api.example.com", 200, nil)
	if d := b.ObserveResponse("api.example.com", 503, nil); d != 2*time.Second {
		t.Fatalf("post-200 reset 503 cooldown = %v, want 2s", d)
	}
}
