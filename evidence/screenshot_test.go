package evidence

import (
	"context"
	"strings"
	"testing"
)

func TestRenderEvidenceHTMLRedactsEscapesXSSAndHighlights(t *testing.T) {
	in := ScreenshotInput{
		Method:     "GET",
		URL:        "https://api.example.com/v1/users/991?xss=<script>alert(1)</script>",
		Status:     200,
		Role:       "proof",
		Severity:   "high",
		Title:      "IDOR exposes victim PII",
		Note:       "Account A token reads Account B email",
		CapturedAt: 1733300000,
		ReqHead: "GET /v1/users/991 HTTP/1.1\r\n" +
			"Host: api.example.com\r\n" +
			"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload.sig9f2a\r\n" +
			"Cookie: session_id=supersecretcookie1234; _ga=GA1.2.99\r\n" +
			"X-API-Key: live_api_key_9876543210",
		RespHead: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: sid=topsecretvalue9999; HttpOnly; Path=/",
		RespBody: `{"id":991,"email":"victim@example.com","xss":"<img src=x onerror=alert(1)>","admin":true}`,
	}

	doc, height := RenderEvidenceHTML(in, ScreenshotOptions{
		Theme:      "dark",
		Layout:     "split",
		Redact:     true,
		Highlights: []string{"victim@example.com", "<script>alert(1)</script>"},
	})
	if height < minScreenshotHeight || height > maxScreenshotHeight {
		t.Fatalf("unexpected height %d", height)
	}
	// CSP must forbid all scripts and external network loads.
	if !strings.Contains(doc, `default-src 'none'`) {
		t.Fatalf("missing strict CSP in rendered HTML")
	}
	// Untrusted XSS payloads must NEVER appear unescaped.
	if strings.Contains(doc, "<script>alert(1)</script>") || strings.Contains(doc, "<img src=x onerror=alert(1)>") {
		t.Fatalf("raw unescaped HTML/XSS leaked into screenshot HTML")
	}
	// Secrets must be masked while preserving scheme and Set-Cookie attributes.
	if strings.Contains(doc, "secretpayload") || strings.Contains(doc, "supersecretcookie1234") ||
		strings.Contains(doc, "live_api_key_9876543210") || strings.Contains(doc, "topsecretvalue9999") {
		t.Fatalf("secret header values leaked when redact=true")
	}
	if !strings.Contains(doc, "Bearer eyJh••••••9f2a") {
		t.Fatalf("expected masked Bearer prefix/suffix in HTML")
	}
	if !strings.Contains(doc, "HttpOnly; Path=/") {
		t.Fatalf("Set-Cookie attributes should remain visible when redacting value")
	}
	// Highlighted proof markers must appear wrapped in <mark>.
	if !strings.Contains(doc, "<mark>victim@example.com</mark>") {
		t.Fatalf("expected <mark> around victim@example.com")
	}
	if !strings.Contains(doc, "<mark>&lt;script&gt;alert(1)&lt;/script&gt;</mark>") {
		t.Fatalf("expected escaped <mark> around XSS string")
	}
	// JSON pretty-printing + syntax spans must be present.
	if !strings.Contains(doc, `class="jk"`) || !strings.Contains(doc, `class="jb"`) {
		t.Fatalf("expected JSON syntax-highlighting classes")
	}
}

func TestRenderEvidencePNGProducesValidPNGWhenChromeAvailable(t *testing.T) {
	if _, err := findChromiumBinary(); err != nil {
		t.Skipf("no Chromium installed on host (%v); container test will exercise PNG capture", err)
	}
	png, err := RenderEvidencePNG(context.Background(), ScreenshotInput{
		Method:   "POST",
		URL:      "https://api.example.com/v1/transfer",
		Status:   200,
		Role:     "proof",
		Severity: "critical",
		Title:    "Unauthorized Fund Transfer",
		ReqHead:  "POST /v1/transfer HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer tok_1234567890abcd",
		ReqBody:  `{"from_account":1001,"to_account":2002,"amount":500}`,
		RespHead: "HTTP/1.1 200 OK\r\nContent-Type: application/json",
		RespBody: `{"ok":true,"tx_id":"tx_9981"}`,
	}, ScreenshotOptions{Theme: "dark", Redact: true, Highlights: []string{"tx_9981"}})
	if err != nil {
		t.Fatalf("RenderEvidencePNG: %v", err)
	}
	if len(png) < 1000 || string(png[:8]) != "\x89PNG\r\n\x1a\n" {
		t.Fatalf("invalid PNG output: len=%d", len(png))
	}
}
