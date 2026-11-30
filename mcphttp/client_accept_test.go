package mcphttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestSSERequestDeclaresJSONAccept: strict gateways reject a request whose
// Accept names only text/event-stream, because they answer errors as JSON. The
// stream request must declare both, like the JSON-RPC POST path already does.
func TestSSERequestDeclaresJSONAccept(t *testing.T) {
	accept := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accept <- r.Header.Get("Accept")
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		// Return at once: this test only inspects the request the client sent.
	}))
	defer srv.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = NewSSE(context.Background(), "sse-accept-test", srv.URL+"/sse", nil, false)
	}()

	select {
	case got := <-accept:
		if !strings.Contains(got, "application/json") {
			t.Fatalf("SSE request Accept = %q, want it to declare application/json as well", got)
		}
		if !strings.Contains(got, "text/event-stream") {
			t.Fatalf("SSE request Accept = %q, want text/event-stream kept", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no SSE request reached the test server")
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("NewSSE did not return after the stream ended")
	}
}

// TestSSEStreamStopsWhenCallerContextIsCancelled: the long-lived stream context
// must derive from the caller's, or cancelling the caller leaves the connection
// (and the server-side handler) alive forever.
func TestSSEStreamStopsWhenCallerContextIsCancelled(t *testing.T) {
	streamDone := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
			close(streamDone)
		case <-time.After(6 * time.Second):
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		_, _ = NewSSE(ctx, "sse-cancel-test", srv.URL+"/sse", nil, false)
	}()
	// Give the client time to establish the stream before cancelling it.
	time.Sleep(150 * time.Millisecond)
	cancel()

	select {
	case <-streamDone:
	case <-time.After(3 * time.Second):
		t.Fatal("the SSE stream outlived the caller's context")
	}
}
