package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

const testCustomToolChromeUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"

func TestRunHTTPToolDefaultUserAgent(t *testing.T) {
	unsetCustomToolUserAgentEnv(t)

	got := captureCustomToolUserAgent(t, nil)
	if strings.HasPrefix(got, "Go-http-client") {
		t.Fatalf("native HTTP tool sent Go default User-Agent %q", got)
	}
	if got != testCustomToolChromeUserAgent {
		t.Fatalf("User-Agent = %q, want common Chrome value %q", got, testCustomToolChromeUserAgent)
	}
}

func TestRunHTTPToolEnvironmentUserAgent(t *testing.T) {
	t.Setenv("OBSIDRA_HTTP_USER_AGENT", "environment-agent")

	got := captureCustomToolUserAgent(t, nil)
	if got != "environment-agent" {
		t.Fatalf("User-Agent = %q, want environment override %q", got, "environment-agent")
	}
}

func TestRunHTTPToolCustomUserAgent(t *testing.T) {
	t.Setenv("OBSIDRA_HTTP_USER_AGENT", "environment-agent")

	got := captureCustomToolUserAgent(t, map[string]string{"User-Agent": "custom-tool-agent"})
	if got != "custom-tool-agent" {
		t.Fatalf("User-Agent = %q, want explicit custom value %q", got, "custom-tool-agent")
	}
}

func captureCustomToolUserAgent(t *testing.T, headers map[string]string) string {
	t.Helper()
	allowLoopbackCustomTool(t)

	userAgents := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userAgents <- r.UserAgent()
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	execRaw, err := json.Marshal(map[string]any{
		"method":  http.MethodGet,
		"url":     srv.URL,
		"headers": headers,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := (&Server{}).runHTTPTool(context.Background(), execRaw, map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	if result.IsError {
		t.Fatalf("runHTTPTool returned an error: %s", result.Flatten())
	}
	return <-userAgents
}

func unsetCustomToolUserAgentEnv(t *testing.T) {
	t.Helper()
	value, existed := os.LookupEnv("OBSIDRA_HTTP_USER_AGENT")
	if err := os.Unsetenv("OBSIDRA_HTTP_USER_AGENT"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv("OBSIDRA_HTTP_USER_AGENT", value)
		} else {
			_ = os.Unsetenv("OBSIDRA_HTTP_USER_AGENT")
		}
	})
}
