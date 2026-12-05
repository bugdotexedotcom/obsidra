package server

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGzipMiddlewareCompressesJSONAndBypassesSSE(t *testing.T) {
	mux := http.NewServeMux()
	payload := strings.Repeat(`{"id":1,"name":"shopify","status":"running"},`, 200)
	mux.HandleFunc("/api/tasks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("[" + payload + "{}]"))
	})
	mux.HandleFunc("/api/exploration/activity/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: hello\n\n"))
	})

	h := gzipMiddleware(mux)

	// 1. JSON with Accept-Encoding: gzip -> compressed much smaller and decodes identically.
	req := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("expected Content-Encoding=gzip, got %q", got)
	}
	if rec.Body.Len() >= len(payload)/4 {
		t.Fatalf("expected strong gzip compression, got %d bytes vs raw %d", rec.Body.Len(), len(payload))
	}
	gr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil || string(decoded) != "["+payload+"{}]" {
		t.Fatalf("decoded body mismatch: err=%v len=%d", err, len(decoded))
	}

	// 2. SSE /stream endpoint -> never gzipped so streaming flushes immediately.
	reqSSE := httptest.NewRequest(http.MethodGet, "/api/exploration/activity/stream", nil)
	reqSSE.Header.Set("Accept-Encoding", "gzip")
	recSSE := httptest.NewRecorder()
	h.ServeHTTP(recSSE, reqSSE)
	if got := recSSE.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("SSE stream must bypass gzip, got Content-Encoding=%q", got)
	}
	if recSSE.Body.String() != "data: hello\n\n" {
		t.Fatalf("SSE body altered: %q", recSSE.Body.String())
	}
}
