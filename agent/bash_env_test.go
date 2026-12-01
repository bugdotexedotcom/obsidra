package agent

import (
	"strings"
	"testing"
)

// TestProxyEnvExportsBrowserUserAgent: shell tools receive one common browser identity
// per run (UA / OBSIDRA_USER_AGENT), even when no proxy is configured, so `-A "$UA"`
// skills and bare curl/wget calls do not advertise the tooling.
func TestProxyEnvExportsBrowserUserAgent(t *testing.T) {
	env := proxyEnv("", "")
	var ua, obsidraUA string
	for _, kv := range env {
		switch {
		case strings.HasPrefix(kv, "UA="):
			ua = strings.TrimPrefix(kv, "UA=")
		case strings.HasPrefix(kv, "OBSIDRA_USER_AGENT="):
			obsidraUA = strings.TrimPrefix(kv, "OBSIDRA_USER_AGENT=")
		}
	}
	if ua == "" || obsidraUA == "" {
		t.Fatalf("UA/OBSIDRA_USER_AGENT missing from bash env: %v", env)
	}
	if ua != obsidraUA {
		t.Fatalf("two different identities in one run: %q vs %q", ua, obsidraUA)
	}
	if !strings.Contains(ua, "Mozilla/5.0") || (!strings.Contains(ua, "AppleWebKit") && !strings.Contains(ua, "Gecko/")) {
		t.Fatalf("UA %q is not browser-shaped", ua)
	}
	// Proxy entries still appear when a proxy is configured.
	proxied := proxyEnv("127.0.0.1:8788", "")
	found := false
	for _, kv := range proxied {
		if strings.HasPrefix(kv, "HTTP_PROXY=127.0.0.1:8788") {
			found = true
		}
	}
	if !found {
		t.Fatalf("proxy env missing: %v", proxied)
	}
}
