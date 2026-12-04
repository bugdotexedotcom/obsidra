package mcphttp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLegacySSEClientDiscoverAndCall(t *testing.T) {
	var mu sync.Mutex
	var stream http.ResponseWriter
	var flusher http.Flusher
	sessions := make(map[string]bool)
	messages := make(chan []byte, 8)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			id := "test-session"
			mu.Lock()
			sessions[id] = true
			stream, flusher = w, w.(http.Flusher)
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			fmt.Fprintf(w, "event: endpoint\ndata: %s/message?sessionId=%s\n\n", "http://"+r.Host, id)
			flusher.Flush()
			for {
				select {
				case payload := <-messages:
					fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
					flusher.Flush()
				case <-r.Context().Done():
					return
				}
			}
		case "/message":
			mu.Lock()
			knownSession := sessions["test-session"]
			mu.Unlock()
			if r.URL.Query().Get("sessionId") != "test-session" || !knownSession {
				http.Error(w, "unknown session", http.StatusBadRequest)
				return
			}
			var req rpcRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			if req.ID == 0 {
				return
			}
			var result any
			switch req.Method {
			case "initialize":
				result = map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "test", "version": "1"}}
			case "tools/list":
				result = map[string]any{"tools": []any{map[string]any{"name": "echo", "description": "echo input", "inputSchema": map[string]any{"type": "object"}}}}
			case "tools/call":
				result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "ok"}}}
			default:
				result = map[string]any{}
			}
			resultJSON, err := json.Marshal(result)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			payload, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(resultJSON)})
			mu.Lock()
			streamReady := stream != nil
			mu.Unlock()
			if streamReady {
				messages <- payload
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", srv.URL+"/sse", map[string]string{"Authorization ": "Bearer test"}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tools, err := c.Tools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 || !strings.Contains(tools[0].Name(), "echo") {
		t.Fatalf("unexpected tools: %#v", tools)
	}
	got, err := c.Call(ctx, "echo", map[string]any{"value": "x"})
	if err != nil || got != "ok" {
		t.Fatalf("Call() = %q, %v", got, err)
	}
}

func TestReadSSEEndpointRejectsCrossOriginAndOversizedLine(t *testing.T) {
	base := "https://mcp.example.com:8443/sse"
	// Relative path resolves same-origin -> accepted
	if got, err := readSSEEndpoint(bufio.NewReader(strings.NewReader("event: endpoint\ndata: /message?id=1\n\n")), base); err != nil || got != "https://mcp.example.com:8443/message?id=1" {
		t.Fatalf("relative endpoint = (%q, %v)", got, err)
	}
	// Explicit same-origin -> accepted
	if got, err := readSSEEndpoint(bufio.NewReader(strings.NewReader("data: https://mcp.example.com:8443/message?id=2\n\n")), base); err != nil || got != "https://mcp.example.com:8443/message?id=2" {
		t.Fatalf("same-origin endpoint = (%q, %v)", got, err)
	}
	// Cross-origin host, scheme, port, and protocol-relative URLs -> MUST be rejected
	for _, evil := range []string{
		"https://attacker.example/steal",
		"//attacker.example/steal",
		"http://mcp.example.com:8443/message",
		"https://mcp.example.com:9443/message",
		"http://169.254.169.254/latest/meta-data/",
	} {
		if got, err := readSSEEndpoint(bufio.NewReader(strings.NewReader("data: "+evil+"\n\n")), base); err == nil {
			t.Fatalf("cross-origin endpoint %q was accepted as %q", evil, got)
		}
	}
	// Oversized line (> 4 MiB without newline) -> MUST be rejected
	huge := "data: /" + strings.Repeat("a", (4<<20)+1024) + "\n"
	if _, err := readSSEEndpoint(bufio.NewReader(strings.NewReader(huge)), base); err == nil {
		t.Fatal("oversized SSE endpoint line (>4 MiB) was accepted")
	}
}

func TestLegacyRoundTripUnblocksWhenStreamCloses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			fl := w.(http.Flusher)
			fmt.Fprintf(w, "event: endpoint\ndata: /message\n\n")
			fl.Flush()
			// Answer initialize, then wait for client close without answering tools/call
			<-r.Context().Done()
		case "/message":
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	defer srv.Close()

	// Construct client directly with an open streamDone channel and no server response on /message.
	c := &Client{
		server:     "test",
		url:        srv.URL + "/sse",
		http:       &http.Client{},
		legacySSE:  true,
		messageURL: srv.URL + "/message",
		streamDone: make(chan struct{}),
		pending:    make(map[int]chan *rpcResponse),
		streamErr:  make(chan error, 1),
	}

	done := make(chan error, 1)
	go func() {
		_, err := c.legacyRoundTrip(context.Background(), rpcRequest{JSONRPC: "2.0", ID: 1, Method: "tools/list"}, true)
		done <- err
	}()
	// Give legacyRoundTrip a moment to reach the select after POST 202.
	time.Sleep(100 * time.Millisecond)
	close(c.streamDone)

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error when stream closes")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("legacyRoundTrip hung after streamDone closed")
	}
}

func TestLegacyRoundTripPOSTHasTimeoutWhenClientTimeoutZero(t *testing.T) {
	prev := legacyPOSTTimeout
	legacyPOSTTimeout = 150 * time.Millisecond
	t.Cleanup(func() { legacyPOSTTimeout = prev })

	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(release)
		srv.Close()
	}()

	c := &Client{
		server:     "test",
		url:        srv.URL + "/sse",
		http:       &http.Client{Timeout: 0},
		legacySSE:  true,
		messageURL: srv.URL + "/message",
		streamDone: make(chan struct{}),
		pending:    make(map[int]chan *rpcResponse),
		streamErr:  make(chan error, 1),
	}

	start := time.Now()
	_, err := c.legacyRoundTrip(context.Background(), rpcRequest{JSONRPC: "2.0", ID: 1, Method: "tools/list"}, true)
	if err == nil {
		t.Fatal("expected POST timeout error")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("POST took too long to time out: %v", time.Since(start))
	}
}

func TestRoundTripCapsOversizedJSONResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"pad":"`))
		chunk := []byte(strings.Repeat("x", 1<<20))
		for i := 0; i < 18; i++ {
			_, _ = w.Write(chunk)
		}
		_, _ = w.Write([]byte(`"}}`))
	}))
	defer srv.Close()

	c := &Client{
		server: "test",
		url:    srv.URL,
		http:   &http.Client{Timeout: 5 * time.Second},
	}
	if _, err := c.roundTrip(context.Background(), rpcRequest{JSONRPC: "2.0", ID: 1, Method: "tools/list"}, true); err == nil {
		t.Fatal("oversized (>16 MiB) JSON response decoded cleanly, want decode error from LimitReader cap")
	}
}
