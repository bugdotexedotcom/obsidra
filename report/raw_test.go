package report

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"strconv"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// gzipForTest encodes a body the way a target would put it on the wire.
func gzipForTest(t *testing.T, body string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(body)); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

// zlibForTest encodes a body the way a server answering "Content-Encoding:
// deflate" normally does.
func zlibForTest(t *testing.T, body string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write([]byte(body)); err != nil {
		t.Fatalf("zlib write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zlib close: %v", err)
	}
	return buf.Bytes()
}

// flateForTest encodes a raw deflate stream, the nonstandard form some servers
// send under "Content-Encoding: deflate".
func flateForTest(t *testing.T, body string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		t.Fatalf("flate writer: %v", err)
	}
	if _, err := zw.Write([]byte(body)); err != nil {
		t.Fatalf("flate write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("flate close: %v", err)
	}
	return buf.Bytes()
}

// renderOneExchange renders a finding whose proof is one captured exchange, the
// same path a real report takes.
func renderOneExchange(t *testing.T, x CapturedExchange) string {
	t.Helper()
	return Markdown(Input{
		Title:       "Example engagement",
		Goal:        "prove the bug",
		GeneratedAt: time.Unix(0, 0),
		Findings:    []*db.Node{findingNode(t, idorPayload)},
		Evidence:    func(*db.Node) []CapturedExchange { return []CapturedExchange{x} },
	})
}

// packetFences extracts the rendered HTTP packet blocks from a report.
func packetFences(markdown string) []string {
	var out []string
	var cur []string
	inFence := false
	for _, line := range strings.Split(markdown, "\n") {
		trimmed := strings.TrimSpace(line)
		if !inFence {
			if trimmed == "```http" || trimmed == "~~~~http" {
				inFence, cur = true, nil
			}
			continue
		}
		if trimmed == "```" || trimmed == "~~~~" {
			out = append(out, strings.Join(cur, "\n"))
			inFence = false
			continue
		}
		cur = append(cur, line)
	}
	return out
}

// TestPacketsFrameTheBodyTheyEmit checks the invariant a replay depends on:
// every packet declares exactly one Content-Length, no Transfer-Encoding, and
// the declared length is the length of the body text that follows the blank
// line. It is the structural twin of the case table above.
func TestPacketsFrameTheBodyTheyEmit(t *testing.T) {
	cases := []struct {
		name     string
		exchange CapturedExchange
	}{
		{
			name: "plain text body",
			exchange: CapturedExchange{
				Role: "proof", Method: "POST", URL: "https://a.example.test/form", Status: 200,
				ReqHead:  "POST /form HTTP/1.1\nHost: a.example.test\nContent-Length: 9999\nContent-Type: text/plain\n",
				RespHead: "HTTP/1.1 200 OK\nContent-Length: 9999\nContent-Type: text/plain\n",
				ReqBody:  []byte("line one\r\nline two"),
				RespBody: []byte("done"),
			},
		},
		{
			name: "gzip request and response bodies",
			exchange: CapturedExchange{
				Role: "proof", Method: "POST", URL: "https://a.example.test/gz", Status: 200,
				ReqHead:  "POST /gz HTTP/1.1\nHost: a.example.test\nContent-Encoding: gzip\nContent-Length: 9999\n",
				RespHead: "HTTP/1.1 200 OK\nContent-Encoding: gzip\nContent-Length: 9999\n",
				ReqBody:  gzipForTest(t, "request payload"),
				RespBody: gzipForTest(t, "response payload"),
			},
		},
		{
			name: "omitted bodies carry no framing",
			exchange: CapturedExchange{
				Role: "proof", Method: "POST", URL: "https://a.example.test/huge", Status: 200,
				ReqHead:  "POST /huge HTTP/1.1\nHost: a.example.test\nContent-Length: 9999\n",
				RespHead: "HTTP/1.1 200 OK\nContent-Length: 9999\n",
				ReqBody:  bytes.Repeat([]byte("A"), 2<<20),
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, packet := range packetFences(renderOneExchange(t, tc.exchange)) {
				head, body, _ := strings.Cut(packet, "\n\n")
				var lengths []int
				for _, line := range strings.Split(head, "\n")[1:] {
					name, value, ok := strings.Cut(line, ":")
					if !ok {
						t.Fatalf("packet header line is not a header: %q\n%s", line, packet)
					}
					switch strings.ToLower(strings.TrimSpace(name)) {
					case "content-length":
						n, err := strconv.Atoi(strings.TrimSpace(value))
						if err != nil {
							t.Fatalf("unparseable Content-Length %q\n%s", value, packet)
						}
						lengths = append(lengths, n)
					case "transfer-encoding":
						t.Fatalf("stale Transfer-Encoding survived:\n%s", packet)
					}
				}
				switch {
				case len(lengths) > 1:
					t.Fatalf("packet declares Content-Length %d times:\n%s", len(lengths), packet)
				case len(body) > 0 && len(lengths) == 0:
					t.Fatalf("packet carries a body but no Content-Length:\n%s", packet)
				case len(body) == 0 && len(lengths) > 0:
					t.Fatalf("packet declares Content-Length with no body:\n%s", packet)
				case len(lengths) == 1 && lengths[0] != len(body):
					t.Fatalf("Content-Length %d does not match emitted body of %d bytes:\n%s", lengths[0], len(body), packet)
				}
			}
		})
	}
}

// TestCapturedPacketsAreReplayable pins the packet contract: framing headers
// describe the body we emit, a decodable compressed body is decoded, an
// unrepresentable body is omitted with a note instead of truncated, and a
// response never gains a status line the capture does not have. Every rendered
// document must stay acceptable to the delivery gate.
func TestCapturedPacketsAreReplayable(t *testing.T) {
	gzipped := gzipForTest(t, `{"a":1}`)
	deflated := zlibForTest(t, `{"d":1}`)
	binary := []byte{0x89, 'P', 'N', 'G', 0x00, 0x01, 'r', 'e', 's', 't'}
	huge := bytes.Repeat([]byte("A"), 2<<20)
	truncated := bytes.Repeat([]byte("B"), 1000)

	cases := []struct {
		name         string
		exchange     CapturedExchange
		wantContains []string
		wantMissing  []string
		wantHosts    int
	}{
		{
			name: "gzip request body is decoded and reframed",
			exchange: CapturedExchange{
				Role: "proof", Method: "POST", URL: "https://a.example.test/api/x", Status: 200,
				ReqHead:  "POST /api/x HTTP/1.1\nHost: a.example.test\nContent-Encoding: gzip\nContent-Length: 9999\nContent-Type: application/json\n",
				RespHead: "HTTP/1.1 200 OK\nContent-Type: application/json\n",
				ReqBody:  gzipped,
			},
			wantContains: []string{"POST /api/x HTTP/1.1", "Host: a.example.test", `{"a":1}`, "Content-Length: 7"},
			wantMissing:  []string{"Content-Encoding", "9999"},
			wantHosts:    1,
		},
		{
			name: "stale content length and transfer encoding are replaced",
			exchange: CapturedExchange{
				Role: "proof", Method: "PUT", URL: "https://a.example.test/api/x", Status: 200,
				ReqHead:  "PUT /api/x HTTP/1.1\nHost: a.example.test\nContent-Length: 9999\nTransfer-Encoding: chunked\nContent-Type: text/plain\n",
				RespHead: "HTTP/1.1 200 OK\nContent-Type: text/plain\n",
				ReqBody:  []byte("hello=world"),
			},
			wantContains: []string{"PUT /api/x HTTP/1.1", "Content-Length: 11", "hello=world"},
			wantMissing:  []string{"Transfer-Encoding", "9999"},
			wantHosts:    1,
		},
		{
			name: "missing host is filled from the finding URL",
			exchange: CapturedExchange{
				Role: "proof", Method: "GET", URL: "https://api.example.test:8443/a", Status: 200,
				ReqHead:  "GET /a HTTP/1.1\nContent-Type: text/plain\n",
				RespHead: "HTTP/1.1 200 OK\nContent-Type: text/plain\n",
			},
			wantContains: []string{"GET /a HTTP/1.1\nHost: api.example.test:8443"},
			wantHosts:    1,
		},
		{
			name: "captured host is kept and not duplicated",
			exchange: CapturedExchange{
				Role: "proof", Method: "GET", URL: "https://other.example.test/a", Status: 200,
				ReqHead:  "GET /a HTTP/1.1\nHost: captured.example.test\n",
				RespHead: "HTTP/1.1 200 OK\nContent-Type: text/plain\n",
			},
			wantContains: []string{"Host: captured.example.test"},
			wantMissing:  []string{"Host: other.example.test"},
			wantHosts:    1,
		},
		{
			name: "binary request body is omitted with a note",
			exchange: CapturedExchange{
				Role: "proof", Method: "POST", URL: "https://a.example.test/upload", Status: 200,
				ReqHead:  "POST /upload HTTP/1.1\nHost: a.example.test\nContent-Type: application/octet-stream\n",
				RespHead: "HTTP/1.1 200 OK\nContent-Type: text/plain\n",
				ReqBody:  binary,
			},
			wantContains: []string{"POST /upload HTTP/1.1", "binary", "omitted"},
			wantMissing:  []string{"rest", "Content-Length:"},
			wantHosts:    1,
		},
		{
			name: "body over the replay cap is omitted, not truncated",
			exchange: CapturedExchange{
				Role: "proof", Method: "POST", URL: "https://a.example.test/huge", Status: 200,
				ReqHead:  "POST /huge HTTP/1.1\nHost: a.example.test\nContent-Type: text/plain\n",
				RespHead: "HTTP/1.1 200 OK\nContent-Type: text/plain\n",
				ReqBody:  huge,
			},
			wantContains: []string{"POST /huge HTTP/1.1", "replay cap", "omitted"},
			wantMissing:  []string{strings.Repeat("A", 64), "Content-Length:"},
			wantHosts:    1,
		},
		{
			name: "truncated capture body is omitted, not replayed short",
			exchange: CapturedExchange{
				Role: "proof", Method: "POST", URL: "https://a.example.test/trunc", Status: 200,
				ReqHead:  "POST /trunc HTTP/1.1\nHost: a.example.test\nContent-Type: text/plain\n",
				RespHead: "HTTP/1.1 200 OK\nContent-Type: text/plain\n",
				ReqBody:  truncated, ReqBodyTruncated: true,
			},
			wantContains: []string{"truncated", "omitted"},
			wantMissing:  []string{strings.Repeat("B", 64), "Content-Length:"},
			wantHosts:    1,
		},
		{
			name: "content coding we cannot decode is omitted with a note",
			exchange: CapturedExchange{
				Role: "proof", Method: "POST", URL: "https://a.example.test/api/x", Status: 200,
				ReqHead:  "POST /api/x HTTP/1.1\nHost: a.example.test\nContent-Encoding: br\nContent-Type: text/plain\n",
				RespHead: "HTTP/1.1 200 OK\nContent-Type: text/plain\n",
				ReqBody:  []byte("\x1b\x02\x80compressed"),
			},
			wantContains: []string{"br", "omitted"},
			wantMissing:  []string{"Content-Encoding: br"},
			wantHosts:    1,
		},
		{
			name: "gzip response body is decoded and reframed",
			exchange: CapturedExchange{
				Role: "proof", Method: "GET", URL: "https://a.example.test/api/x", Status: 200,
				ReqHead:  "GET /api/x HTTP/1.1\nHost: a.example.test\n",
				RespHead: "HTTP/1.1 200 OK\nContent-Encoding: gzip\nContent-Length: 9999\nContent-Type: application/json\n",
				RespBody: gzipForTest(t, `{"ok":true}`),
			},
			wantContains: []string{"HTTP/1.1 200 OK", `{"ok":true}`, "Content-Length: 11"},
			wantMissing:  []string{"Content-Encoding", "9999"},
			wantHosts:    1,
		},
		{
			name: "deflate request body is decoded and reframed",
			exchange: CapturedExchange{
				Role: "proof", Method: "POST", URL: "https://a.example.test/api/d", Status: 200,
				ReqHead:  "POST /api/d HTTP/1.1\nHost: a.example.test\nContent-Encoding: deflate\nContent-Type: application/json\n",
				RespHead: "HTTP/1.1 200 OK\nContent-Type: text/plain\n",
				ReqBody:  deflated,
			},
			wantContains: []string{`{"d":1}`, "Content-Length: 7"},
			wantMissing:  []string{"Content-Encoding"},
			wantHosts:    1,
		},
		{
			name: "raw deflate request body is decoded and reframed",
			exchange: CapturedExchange{
				Role: "proof", Method: "POST", URL: "https://a.example.test/api/f", Status: 200,
				ReqHead:  "POST /api/f HTTP/1.1\nHost: a.example.test\nContent-Encoding: deflate\nContent-Type: application/json\n",
				RespHead: "HTTP/1.1 200 OK\nContent-Type: text/plain\n",
				ReqBody:  flateForTest(t, `{"f":1}`),
			},
			wantContains: []string{`{"f":1}`, "Content-Length: 7"},
			wantMissing:  []string{"Content-Encoding"},
			wantHosts:    1,
		},
		{
			name: "plain text body round-trips with corrected framing",
			exchange: CapturedExchange{
				Role: "proof", Method: "POST", URL: "https://a.example.test/form", Status: 200,
				ReqHead:  "POST /form HTTP/1.1\nHost: a.example.test\nContent-Length: 9999\nContent-Type: application/x-www-form-urlencoded\n",
				RespHead: "HTTP/1.1 200 OK\nContent-Type: text/plain\n",
				ReqBody:  []byte("a=1&b=2"),
			},
			wantContains: []string{"a=1&b=2", "Content-Length: 7"},
			wantMissing:  []string{"9999"},
			wantHosts:    1,
		},
		{
			name: "no status line is invented when the capture has none",
			exchange: CapturedExchange{
				Role: "proof", Method: "GET", URL: "https://a.example.test/a", Status: 200,
				ReqHead:  "GET /a HTTP/1.1\nHost: a.example.test\n",
				RespHead: "Content-Type: text/plain\n",
			},
			wantContains: []string{"GET /a HTTP/1.1", "no status line"},
			wantMissing:  []string{"HTTP/1.1 200", "HTTP/1.1 200 OK"},
			wantHosts:    1,
		},
		{
			name: "empty response head is omitted rather than given a status line",
			exchange: CapturedExchange{
				Role: "proof", Method: "GET", URL: "https://a.example.test/empty", Status: 200,
				ReqHead:  "GET /empty HTTP/1.1\nHost: a.example.test\n",
				RespHead: "",
			},
			wantContains: []string{"GET /empty HTTP/1.1", "no status line"},
			wantMissing:  []string{"HTTP/1.1 200"},
			wantHosts:    1,
		},
		{
			name: "captured status line without an HTTP version is kept with its reason",
			exchange: CapturedExchange{
				Role: "proof", Method: "GET", URL: "https://a.example.test/a", Status: 403,
				ReqHead:  "GET /a HTTP/1.1\nHost: a.example.test\n",
				RespHead: "HTTP 403 Forbidden\nContent-Type: text/plain\n",
			},
			wantContains: []string{"HTTP/1.1 403 Forbidden"},
			wantHosts:    1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := renderOneExchange(t, tc.exchange)
			for _, want := range tc.wantContains {
				if !strings.Contains(out, want) {
					t.Fatalf("report does not contain %q:\n%s", want, out)
				}
			}
			for _, unwanted := range tc.wantMissing {
				if strings.Contains(out, unwanted) {
					t.Fatalf("report contains %q:\n%s", unwanted, out)
				}
			}
			if tc.wantHosts > 0 {
				if got := strings.Count(out, "Host:"); got != tc.wantHosts {
					t.Fatalf("report has %d Host headers, want %d:\n%s", got, tc.wantHosts, out)
				}
			}
			if res := Gate(out); !res.OK() {
				t.Fatalf("gate rejected the rendered packet: %+v\n%s", res, out)
			}
		})
	}
}
