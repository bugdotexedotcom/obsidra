package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"strings"
	"testing"
	"time"
)

func gzipBytesForTest(t *testing.T, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestRecentExchangeSignalsPopulatesBodySnippetAndDecompressesGzip(t *testing.T) {
	tr, _ := openTraffic(t)
	defer tr.Close()

	// 1. Plaintext response
	plainFlow := newFlow("learn.example.com", "GET", "/v1/plain", nil,
		[]byte(`{"status":"ok","marker":"plain_death_signal"}`),
		withRespType("application/json"), withStatus(200))
	tr.record(plainFlow)

	// 2. Gzip-compressed response
	gzBody := gzipBytesForTest(t, []byte(`{"status":"blocked","marker":"gzip_death_signal"}`))
	gzFlow := newFlow("learn.example.com", "POST", "/v1/gzip", nil, gzBody,
		withRespType("application/json"), withStatus(403))
	gzFlow.Response.Header.Set("Content-Encoding", "gzip")
	tr.record(gzFlow)

	// 3. Oversized response (>4096 bytes) must be truncated to <= 4096 bytes
	bigBody := []byte(strings.Repeat("A", 5000) + "TAIL_MARKER")
	bigFlow := newFlow("learn.example.com", "GET", "/v1/big", nil, bigBody,
		withRespType("text/plain"), withStatus(200))
	tr.record(bigFlow)

	sigs, err := tr.RecentExchangeSignals(context.Background(), time.Now().Add(-time.Hour), 50)
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]ExchangeSignal{}
	for _, s := range sigs {
		byPath[s.Path] = s
	}

	if got := byPath["/v1/plain"].BodySnippet; !strings.Contains(got, "plain_death_signal") {
		t.Fatalf("plain BodySnippet = %q, want substring plain_death_signal", got)
	}
	if got := byPath["/v1/gzip"].BodySnippet; !strings.Contains(got, "gzip_death_signal") {
		t.Fatalf("gzip BodySnippet = %q, want substring gzip_death_signal", got)
	}
	if got := byPath["/v1/big"].BodySnippet; len(got) == 0 || len(got) > 4096 || strings.Contains(got, "TAIL_MARKER") {
		t.Fatalf("oversized BodySnippet len=%d (contains tail=%v), want 1..4096 without tail", len(got), strings.Contains(got, "TAIL_MARKER"))
	}
}
