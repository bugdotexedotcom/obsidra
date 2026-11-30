package enrich

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

const commonChromeUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"

func TestHTTPUsesCommonUserAgent(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		t.Setenv("OBSIDRA_HTTP_USER_AGENT", "")
		if err := os.Unsetenv("OBSIDRA_HTTP_USER_AGENT"); err != nil {
			t.Fatalf("unset OBSIDRA_HTTP_USER_AGENT: %v", err)
		}

		got := captureEnrichmentUserAgent(t)
		if got == "obsidra-enrich/1.0" {
			t.Fatalf("User-Agent = %q, want the common assessment user agent", got)
		}
		if got != commonChromeUserAgent {
			t.Fatalf("User-Agent = %q, want %q", got, commonChromeUserAgent)
		}
	})

	t.Run("environment override", func(t *testing.T) {
		t.Setenv("OBSIDRA_HTTP_USER_AGENT", "environment-agent")

		if got := captureEnrichmentUserAgent(t); got != "environment-agent" {
			t.Fatalf("User-Agent = %q, want %q", got, "environment-agent")
		}
	})
}

func captureEnrichmentUserAgent(t *testing.T) string {
	t.Helper()
	userAgent := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userAgent <- r.Header.Get("User-Agent")
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("hijack connection: %v", err)
			return
		}
		_ = conn.Close()
	}))
	defer server.Close()

	engine := &Engine{client: server.Client()}
	engine.doHTTP(1, server.URL)
	return <-userAgent
}
