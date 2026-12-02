package egress

import (
	"net/http"
	"strings"
	"testing"
)

func TestDetectBotCheckpoint(t *testing.T) {
	for _, tc := range []struct {
		name     string
		status   int
		header   map[string]string
		body     string
		ok       bool
		provider string
	}{
		{name: "vercel header", status: 403, header: map[string]string{"X-Vercel-Mitigated": "1"}, ok: true, provider: "vercel"},
		{name: "cloudflare challenge", status: 429, header: map[string]string{"Cf-Mitigated": "challenge"}, ok: true, provider: "cloudflare"},
		{name: "aws waf challenge", status: 503, header: map[string]string{"x-amzn-waf-action": "CHALLENGE"}, ok: true, provider: "aws-waf"},
		{name: "vercel html marker", status: 403, body: "<html>Vercel Security Checkpoint</html>", ok: true, provider: "vercel"},
		{name: "cf header on 200 is not a checkpoint", status: 200, header: map[string]string{"Cf-Mitigated": "challenge"}},
		{name: "plain 403 is not a checkpoint", status: 403, header: map[string]string{"Retry-After": "5"}},
		{name: "500 is not a checkpoint", status: 500, header: map[string]string{"X-Vercel-Mitigated": "1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			for k, v := range tc.header {
				h.Set(k, v)
			}
			got, ok := DetectBotCheckpoint(tc.status, h, tc.body)
			if ok != tc.ok {
				t.Fatalf("DetectBotCheckpoint ok = %v, want %v (%+v)", ok, tc.ok, got)
			}
			if ok && got.Provider != tc.provider {
				t.Fatalf("provider = %q, want %q", got.Provider, tc.provider)
			}
			if ok && !strings.Contains(got.Error(), "browser tooling") {
				t.Fatalf("error must point at browser tooling, got %q", got.Error())
			}
		})
	}
}

// TestCheckpointBodyReplaysPrefix: peeking the body for a marker must not eat the
// bytes the caller then reads.
func TestCheckpointBodyReplaysPrefix(t *testing.T) {
	resp := &http.Response{StatusCode: 403, Header: http.Header{}, Body: http.NoBody}
	body := "prefix-bytes"
	resp.Body = ioNopCloser{strings.NewReader(body)}
	c, ok := detectResponseBotCheckpoint(resp)
	if ok {
		t.Fatalf("plain 403 body is not a checkpoint, got %+v", c)
	}
	buf := make([]byte, len(body))
	if _, err := resp.Body.Read(buf); err != nil && err.Error() != "EOF" {
		t.Fatalf("read after peek: %v", err)
	}
	if string(buf) != body {
		t.Fatalf("body after peek = %q, want %q", string(buf), body)
	}
}

type ioNopCloser struct{ *strings.Reader }

func (ioNopCloser) Close() error { return nil }
