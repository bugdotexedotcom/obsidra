package llm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestModelRequestsCarryACommonBrowserIdentity: the gateway sees a normal
// browser UA, never the SDK or the platform. This is a private deployment, so
// outbound traffic must not identify itself.
func TestModelRequestsCarryACommonBrowserIdentity(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := Config{Format: FormatOpenAI, BaseURL: srv.URL, APIKey: "k", Model: "m", HTTPClient: http.DefaultClient}
	resp, err := doStream(context.Background(), cfg, srv.URL, []byte(`{}`), func(*http.Request) {}, "openai")
	if err != nil {
		t.Fatalf("doStream: %v", err)
	}
	resp.Body.Close()
	if got != commonUserAgent {
		t.Fatalf("model request UA = %q, want %q", got, commonUserAgent)
	}
	if strings.Contains(strings.ToLower(got), "upstream-sdk") || strings.Contains(strings.ToLower(got), "obsidra") {
		t.Fatalf("model request UA identifies the platform: %q", got)
	}
}
