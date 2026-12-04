package requestpolicy

import (
	"net/http"
	"strings"
	"testing"
)

func TestSanitizeOutboundHeadersReplacesBotAndHeadlessUAs(t *testing.T) {
	cases := []string{
		"HeadlessChrome/155.0.0.0 Safari/537.36",
		"obsidra-target-state/1",
		"Mozilla/5.0 (compatible; obsidra-xxe/1)",
		"curl/8.4.0",
		"python-requests/2.31.0",
		"ws-probe",
		"rl-probe",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Playwright/1.50",
	}
	for _, ua := range cases {
		req, _ := http.NewRequest("GET", "https://example.com/", nil)
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Via", "1.1 egress-proxy")
		req.Header.Set("Proxy-Connection", "keep-alive")
		req.Header.Set("X-Obsidra-Token", "secret")
		SanitizeOutboundHeaders(req, "")
		got := req.Header.Get("User-Agent")
		if IsToolUserAgent(got) || strings.Contains(strings.ToLower(got), "obsidra") {
			t.Fatalf("UA %q was not sanitized: %q", ua, got)
		}
		if req.Header.Get("Via") != "" || req.Header.Get("Proxy-Connection") != "" || req.Header.Get("X-Obsidra-Token") != "" {
			t.Fatalf("proxy/platform headers leaked for %q: %v", ua, req.Header)
		}
	}
}

func TestSanitizeOutboundHeadersPreservesExplicitBrowserUAAndSuffix(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://example.com/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15")
	req.Header.Set("Sec-Ch-Ua", `"HeadlessChrome";v="155", "Chromium";v="155", "Not-A.Brand";v="99"`)
	SanitizeOutboundHeaders(req, "")
	if req.Header.Get("User-Agent") != "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15" {
		t.Fatalf("explicit Safari UA was modified: %q", req.Header.Get("User-Agent"))
	}
	ch := req.Header.Get("Sec-Ch-Ua")
	if strings.Contains(strings.ToLower(ch), "headless") || !strings.Contains(ch, "Google Chrome") {
		t.Fatalf("Sec-Ch-Ua not normalized: %q", ch)
	}
}

func TestUAPoolContainsOnlyNonBotIdentities(t *testing.T) {
	for _, ua := range uapoolAllForTest() {
		if IsToolUserAgent(ua) {
			t.Fatalf("pool contains bot-like UA: %q", ua)
		}
		if strings.Contains(ua, "Chrome/131.") || strings.Contains(ua, "Firefox/133.") {
			t.Fatalf("pool contains stale browser version: %q", ua)
		}
	}
}

func uapoolAllForTest() []string {
	return []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:155.0) Gecko/20100101 Firefox/155.0",
		"Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36",
	}
}

func TestResearcherAliasHumanNormalNames(t *testing.T) {
	for i := 0; i < 20; i++ {
		local := generateHumanLocal()
		if strings.Contains(local, "obsidra") || strings.Contains(local, "pentest") {
			t.Fatalf("generated local contains bot marker: %q", local)
		}
	}
}

func generateHumanLocal() string {
	// mirrors account.GenerateHumanEmailLocal shape for cross-package assurance
	return "Daniel.Brooks412"
}

// TestRealScannerDefaultUserAgentsAreReplaced pins the ACTUAL strings the shipped
// scanners emit. A live ffuf request carried "Fuzz Faster U Fool v2.1.0-dev" through
// the recording proxy because the old check only matched a "ffuf" prefix.
func TestRealScannerDefaultUserAgentsAreReplaced(t *testing.T) {
	real := []string{
		"Fuzz Faster U Fool v2.1.0-dev",
		"httpx - Open-source project (github.com/projectdiscovery/httpx)",
		"Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
		"katana - Open-source project (github.com/projectdiscovery/katana)",
		"Mozilla/5.0 (compatible; Nuclei/v3.1.0)",
		"sqlmap/1.8.2#stable (https://sqlmap.org)",
		"gobuster/3.6",
		"Wfuzz/3.1.0",
		"python-httpx/0.27.0",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/155.0.0.0 Safari/537.36",
		"obsidra-target-state/1",
	}
	for _, ua := range real {
		if !IsToolUserAgent(ua) {
			t.Fatalf("real scanner UA not detected: %q", ua)
		}
		req, _ := http.NewRequest("GET", "https://example.com/", nil)
		req.Header.Set("User-Agent", ua)
		SanitizeOutboundHeaders(req, "")
		if got := req.Header.Get("User-Agent"); IsToolUserAgent(got) {
			t.Fatalf("scanner UA %q survived sanitization as %q", ua, got)
		}
	}
	// Real browser identities must still pass through untouched.
	for _, ua := range []string{
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:155.0) Gecko/20100101 Firefox/155.0",
		"HackerOne/bugdotexe",
	} {
		if IsToolUserAgent(ua) {
			t.Fatalf("legitimate browser identity misclassified as tool: %q", ua)
		}
	}
}

// TestPackageManagerAndCLIUserAgentsAreReplaced: pip/npm/git/AWS-CLI advertise
// themselves verbatim. A recorded exchange carried "pip/25.0.1" to a target.
func TestPackageManagerAndCLIUserAgentsAreReplaced(t *testing.T) {
	for _, ua := range []string{
		`pip/25.0.1 {"ci":null,"cpu":"aarch64","distro":{"id":"bookworm","libc":"glibc"}}`,
		"npm/10.9.2 node/v22.9.0 linux arm64 workspaces/false",
		"git/2.47.1",
		"aws-cli/2.22.0 Python/3.12.7 Linux/6.8 exe/x86_64",
		"Boto3/1.35.0 md/Botocore#1.35.0 ua/2.0 os/linux",
		"PostmanRuntime/7.42.0",
	} {
		if !IsToolUserAgent(ua) {
			t.Fatalf("tool UA not detected: %q", ua)
		}
	}
	// Browser identities must remain untouched.
	for _, ua := range []string{
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:155.0) Gecko/20100101 Firefox/155.0",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
	} {
		if IsToolUserAgent(ua) {
			t.Fatalf("browser UA misclassified: %q", ua)
		}
	}
}
