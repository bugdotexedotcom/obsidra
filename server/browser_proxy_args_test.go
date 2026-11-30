package server

import (
	"strings"
	"testing"
)

// The browser MCP is pointed at the capture proxy when recording is on, and the proxy re-signs TLS
// with a CA of its own. Chromium does not read NODE_EXTRA_CA_CERTS or SSL_CERT_FILE, so a lane given
// only the proxy flag answers every HTTPS navigation with net::ERR_CERT_AUTHORITY_INVALID. Measured
// against the pinned Playwright: without the flag a page load fails with that error, with it the same
// page returns 200.
func TestBrowserProxyArgsTrustTheCaptureCA(t *testing.T) {
	const proxy, cert = "http://127.0.0.1:8788", "/app/data/traffic/_ca/mitmproxy-ca-cert.pem"

	args, env := browserProxyArgs([]string{"--headless", "--proxy-server", "http://old:1", "--ignore-https-errors"}, proxy, cert)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--proxy-server "+proxy) {
		t.Fatalf("proxy flag missing or stale: %v", args)
	}
	for _, a := range args {
		if strings.Contains(a, "http://old:1") {
			t.Fatalf("stale proxy value survived: %v", args)
		}
	}
	if !strings.Contains(joined, "--ignore-https-errors") {
		t.Fatalf("capture lane must accept the re-signed certificate, got %v", args)
	}
	if strings.Count(joined, "--ignore-https-errors") != 1 {
		t.Fatalf("flag duplicated: %v", args)
	}
	if env["NODE_EXTRA_CA_CERTS"] != cert {
		t.Fatalf("node-side CA env = %q", env["NODE_EXTRA_CA_CERTS"])
	}
	if !strings.Contains(joined, "--headless") {
		t.Fatalf("unrelated args dropped: %v", args)
	}

	// Capture off: the proxy, the certificate flag and the CA env all go away, so a broken capture
	// state cannot leave the browser trusting every certificate afterwards.
	args, env = browserProxyArgs(args, "", "")
	joined = strings.Join(args, " ")
	if strings.Contains(joined, "--proxy-server") || strings.Contains(joined, "--ignore-https-errors") {
		t.Fatalf("capture off left capture args behind: %v", args)
	}
	if _, ok := env["NODE_EXTRA_CA_CERTS"]; ok {
		t.Fatalf("capture off left the CA env behind: %v", env)
	}

	// Idempotent: the sync runs on every state change and must not accumulate flags.
	first, _ := browserProxyArgs([]string{"--headless"}, proxy, cert)
	second, _ := browserProxyArgs(first, proxy, cert)
	if strings.Join(first, " ") != strings.Join(second, " ") {
		t.Fatalf("not idempotent:\n %v\n %v", first, second)
	}
}
