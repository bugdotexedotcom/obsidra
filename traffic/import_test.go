package traffic

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	actool "obsidra-sdk/tool"
)

// validBrowserExchange is the smallest exchange every validation case mutates.
func validBrowserExchange() BrowserExchange {
	return BrowserExchange{
		URL:     "https://example.test/api/items?x=1",
		Method:  "POST",
		Headers: []ImportHeader{{Name: ":authority", Value: "example.test"}, {Name: "Content-Type", Value: "application/json"}},
		Body:    `{"a":1}`,
		Status:  201,
		ResponseHeaders: []ImportHeader{
			{Name: "Content-Type", Value: "application/json"},
		},
		ResponseBody: `{"ok":true}`,
	}
}

func importHeaderSet(count int) []ImportHeader {
	out := make([]ImportHeader, 0, count)
	for i := 0; i < count; i++ {
		out = append(out, ImportHeader{Name: fmt.Sprintf("X-Test-%d", i), Value: "v"})
	}
	return out
}

func TestBrowserImportRejectsInvalidExchanges(t *testing.T) {
	tr, _ := openTraffic(t)
	cases := []struct {
		name   string
		mutate func(*BrowserExchange)
		want   string
	}{
		{"bad scheme", func(ex *BrowserExchange) { ex.URL = "ftp://example.test/x" }, "scheme"},
		{"missing scheme", func(ex *BrowserExchange) { ex.URL = "example.test/x" }, "scheme"},
		{"userinfo", func(ex *BrowserExchange) { ex.URL = "https://user:secret@example.test/x" }, "credentials"},
		{"no host", func(ex *BrowserExchange) { ex.URL = "https:///x" }, "url"},
		{"overlong url", func(ex *BrowserExchange) { ex.URL = "https://example.test/" + strings.Repeat("a", 8192) }, "exceeds"},
		{"control char in url", func(ex *BrowserExchange) { ex.URL = "https://example.test/a\x00b" }, "url"},
		{"crlf in url", func(ex *BrowserExchange) { ex.URL = "https://example.test/a\r\nHost: evil.test" }, "url"},
		{"empty method", func(ex *BrowserExchange) { ex.Method = "" }, "method"},
		{"method with space", func(ex *BrowserExchange) { ex.Method = "PO ST" }, "method"},
		{"method with slash", func(ex *BrowserExchange) { ex.Method = "GET/x" }, "method"},
		{"request header crlf", func(ex *BrowserExchange) {
			ex.Headers = append(ex.Headers, ImportHeader{Name: "X-Test", Value: "ok\r\nX-Injected: 1"})
		}, "header"},
		{"request header name crlf", func(ex *BrowserExchange) {
			ex.Headers = append(ex.Headers, ImportHeader{Name: "X-Test\r\nX-Injected", Value: "v"})
		}, "header"},
		{"request header nul", func(ex *BrowserExchange) {
			ex.Headers = append(ex.Headers, ImportHeader{Name: "X-Test", Value: "a\x00b"})
		}, "header"},
		{"response header crlf", func(ex *BrowserExchange) {
			ex.ResponseHeaders = append(ex.ResponseHeaders, ImportHeader{Name: "X-Test", Value: "ok\r\nX-Injected: 1"})
		}, "header"},
		{"too many request headers", func(ex *BrowserExchange) { ex.Headers = importHeaderSet(201) }, "too many"},
		{"too many response headers", func(ex *BrowserExchange) { ex.ResponseHeaders = importHeaderSet(201) }, "too many"},
		{"oversized request header", func(ex *BrowserExchange) {
			ex.Headers = append(ex.Headers, ImportHeader{Name: "X-Test", Value: strings.Repeat("a", 64<<10)})
		}, "exceed"},
		{"oversized response header", func(ex *BrowserExchange) {
			ex.ResponseHeaders = append(ex.ResponseHeaders, ImportHeader{Name: "X-Test", Value: strings.Repeat("a", 64<<10)})
		}, "exceed"},
		{"oversized request body", func(ex *BrowserExchange) { ex.Body = strings.Repeat("b", 512<<10+1) }, "exceeds"},
		{"oversized response body", func(ex *BrowserExchange) { ex.ResponseBody = strings.Repeat("b", 512<<10+1) }, "exceeds"},
		{"status too low", func(ex *BrowserExchange) { ex.Status = -1 }, "status"},
		{"status too high", func(ex *BrowserExchange) { ex.Status = 600 }, "status"},
		{"status zero with response headers", func(ex *BrowserExchange) { ex.Status = 0 }, "status"},
	}
	if _, _, err := tr.ImportBrowserExchange(context.Background(), validBrowserExchange()); err != nil {
		t.Fatalf("baseline exchange must import: %v", err)
	}
	before, err := tr.Count()
	if err != nil || before != 1 {
		t.Fatalf("baseline count=%d err=%v", before, err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ex := validBrowserExchange()
			tc.mutate(&ex)
			_, _, err := tr.ImportBrowserExchange(context.Background(), ex)
			if err == nil {
				t.Fatalf("invalid exchange was accepted")
			}
			if !strings.Contains(strings.ToLower(err.Error()), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
			if n, _ := tr.Count(); n != before {
				t.Fatalf("rejected exchange was stored: count %d, want %d", n, before)
			}
		})
	}
}

func TestBrowserImportStoresCanonicalExchangeOnce(t *testing.T) {
	tr, _ := openTraffic(t)
	ex := validBrowserExchange()
	id, created, err := tr.ImportBrowserExchange(context.Background(), ex)
	if err != nil || !created {
		t.Fatalf("import id=%q created=%v err=%v", id, created, err)
	}
	if !IsImportedTrafficID(id) || !strings.HasPrefix(id, ImportedTrafficIDPrefix) {
		t.Fatalf("imported id %q does not carry the provenance prefix", id)
	}
	again, createdAgain, err := tr.ImportBrowserExchange(context.Background(), ex)
	if err != nil || createdAgain || again != id {
		t.Fatalf("second import id=%q created=%v err=%v, want id=%q created=false", again, createdAgain, err, id)
	}
	count, err := tr.Count()
	if err != nil || count != 1 {
		t.Fatalf("count=%d err=%v, want exactly 1 row", count, err)
	}
	req, resp, err := tr.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"POST /api/items?x=1 HTTP/1.1\r\n",
		"\r\nHost: example.test\r\n",
		"Content-Type: application/json\r\n",
		`{"a":1}`,
	} {
		if !strings.Contains(req, want) {
			t.Fatalf("canonical request missing %q:\n%s", want, req)
		}
	}
	if strings.Contains(req, ":authority") {
		t.Fatalf("HTTP/2 pseudo header leaked into the canonical request:\n%s", req)
	}
	for _, want := range []string{"HTTP/1.1 201\r\n", "Content-Type: application/json\r\n", `{"ok":true}`} {
		if !strings.Contains(resp, want) {
			t.Fatalf("canonical response missing %q:\n%s", want, resp)
		}
	}
	rows, err := tr.Search("example.test", 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("search rows=%d err=%v", len(rows), err)
	}
	row := rows[0]
	if row.ID != id || row.Method != "POST" || row.URL != ex.URL || row.Host != "example.test" || !IsImportedTrafficID(row.ID) {
		t.Fatalf("stored row lost canonical provenance: %+v", row)
	}
}

func TestBrowserImportTrafficGetCarriesCaveat(t *testing.T) {
	tr, _ := openTraffic(t)
	id, _, err := tr.ImportBrowserExchange(context.Background(), validBrowserExchange())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,1,'captured.test','GET','/','http://captured.test/',200,'text/plain',0,0,'')`, "1700000000-0001"); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head) VALUES(?,'GET / HTTP/1.1','HTTP/1.1 200 OK')`, "1700000000-0001"); err != nil {
		t.Fatal(err)
	}
	get := trafficTestTool(t, tr, "traffic_get")
	imported := trafficGetText(t, get, id)
	if !strings.Contains(imported, ImportedTrafficCaveat) {
		t.Fatalf("traffic_get hid the import caveat:\n%s", imported)
	}
	if !strings.Contains(imported, "=== REQUEST ===") {
		t.Fatalf("traffic_get note replaced the payload:\n%s", imported)
	}
	captured := trafficGetText(t, get, "1700000000-0001")
	if strings.Contains(captured, ImportedTrafficCaveat) {
		t.Fatalf("proxy-captured row falsely carried the import caveat:\n%s", captured)
	}
}

func TestBrowserImportWithoutResponse(t *testing.T) {
	tr, _ := openTraffic(t)
	ex := validBrowserExchange()
	ex.Status = 0
	ex.ResponseHeaders = nil
	ex.ResponseBody = ""
	id, created, err := tr.ImportBrowserExchange(context.Background(), ex)
	if err != nil || !created {
		t.Fatalf("request-only import id=%q created=%v err=%v", id, created, err)
	}
	req, resp, err := tr.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(req, "POST /api/items?x=1 HTTP/1.1\r\n") {
		t.Fatalf("request-only import lost the request: %q", req)
	}
	if strings.Contains(resp, "HTTP/1.1") {
		t.Fatalf("request-only import invented a response: %q", resp)
	}
}

func trafficTestTool(t *testing.T, tr *Traffic, name string) actool.CoreTool {
	t.Helper()
	for _, tool := range tr.Tools() {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("missing traffic tool %q", name)
	return nil
}

func trafficGetText(t *testing.T, get actool.CoreTool, id string) string {
	t.Helper()
	raw, _ := json.Marshal(map[string]string{"id": id})
	res, err := get.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return res.Flatten()
}
