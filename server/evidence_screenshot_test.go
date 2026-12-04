package server

import (
	"net/http/httptest"
	"testing"
)

func TestParseScreenshotOptionsAndSplitRawHTTPMessage(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/traffic/exchange/screenshot?id=ex1&theme=light&layout=stacked&redact=true&width=1280&highlight=victim@acme.com,admin", nil)
	opts := parseScreenshotOptions(r)
	if opts.Theme != "light" || opts.Layout != "stacked" || !opts.Redact || opts.Width != 1280 {
		t.Fatalf("unexpected opts: %+v", opts)
	}
	if len(opts.Highlights) != 2 || opts.Highlights[0] != "victim@acme.com" || opts.Highlights[1] != "admin" {
		t.Fatalf("unexpected highlights: %v", opts.Highlights)
	}

	head, body := splitRawHTTPMessage("GET /v1/me HTTP/1.1\r\nHost: api.test\r\n\r\n{\"id\":1}")
	if head != "GET /v1/me HTTP/1.1\r\nHost: api.test" || body != `{"id":1}` {
		t.Fatalf("splitRawHTTPMessage = (%q, %q)", head, body)
	}
}
