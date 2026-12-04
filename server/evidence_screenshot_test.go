package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParseScreenshotOptionsGETAndPOST(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/api/traffic/exchange/screenshot?id=ex1&layout=stacked&width_mode=a4&redact=true&redact_mode=opaque&highlight=victim@acme.com,admin", nil)
	opts := parseScreenshotOptions(r)
	if opts.Layout != "stacked" || opts.WidthMode != "a4" || opts.Width != 595 || !opts.Redact || opts.RedactMode != "opaque" {
		t.Fatalf("unexpected GET opts: %+v", opts)
	}
	if len(opts.HighlightRules) != 2 || opts.HighlightRules[0].Pattern != "victim@acme.com" || opts.HighlightRules[1].Pattern != "admin" {
		t.Fatalf("unexpected highlight rules: %+v", opts.HighlightRules)
	}

	postBody := `{"layout":"side_by_side","width_mode":"full","headers_to_hide":["Accept","CF-RAY"],"redact":true,"redact_mode":"blur","highlight_rules":[{"pattern":"InvalidArgument","target":"response","mode":"rectangle","color":"#ef4444"}],"redaction_rules":[{"pattern":"secret_\\d+","target":"request","mode":"replace","match_mode":"regex","replacement":"[MASKED]"}]}`
	pr := httptest.NewRequest(http.MethodPost, "/api/traffic/exchange/screenshot?id=ex1", bytes.NewBufferString(postBody))
	popts := parseScreenshotOptions(pr)
	if popts.Layout != "horizontal" || popts.Width != 1280 || len(popts.HideHeaders) != 2 {
		t.Fatalf("unexpected POST opts: %+v", popts)
	}
	if len(popts.HighlightRules) != 1 || popts.HighlightRules[0].Mode != "rectangle" || popts.HighlightRules[0].Color != "#ef4444" {
		t.Fatalf("unexpected POST highlight rules: %+v", popts.HighlightRules)
	}
	if len(popts.RedactionRules) != 1 || popts.RedactionRules[0].Mode != "replace" || popts.RedactionRules[0].Replacement != "[MASKED]" {
		t.Fatalf("unexpected POST redaction rules: %+v", popts.RedactionRules)
	}

	head, body := splitRawHTTPMessage("GET /v1/me HTTP/1.1\r\nHost: api.test\r\n\r\n{\"id\":1}")
	if head != "GET /v1/me HTTP/1.1\r\nHost: api.test" || body != `{"id":1}` {
		t.Fatalf("splitRawHTTPMessage = (%q, %q)", head, body)
	}
}
