package mcphttp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// The client must not special-case serverInfo.name "obscura" anymore: the
// notification is sent to every server, and a rejection is tolerated while the
// session keeps working.
func TestObscuraNamedServerToleratesNotificationRejection(t *testing.T) {
	srv, notificationReceived := newInitializationCompatibilityServer(t, true)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := New(ctx, "obscura", srv.URL, map[string]string{"Authorization": "Bearer test"}, false)
	if err != nil {
		t.Fatalf("New() initialize failed: %v", err)
	}
	defer client.Close()

	if !notificationReceived() {
		t.Fatal("notifications/initialized was never sent to the server reporting serverInfo.name \"obscura\"")
	}

	tools, err := client.Tools(ctx)
	if err != nil {
		t.Fatalf("Tools() failed: %v", err)
	}
	if len(tools) != 1 || tools[0].Name() != "mcp__obscura__echo" {
		t.Fatalf("Tools() returned unexpected tools: %#v", tools)
	}

	got, err := client.Call(ctx, "echo", map[string]any{"value": "hello"})
	if err != nil {
		t.Fatalf("Call() failed: %v", err)
	}
	if got != "obscura tool text" {
		t.Fatalf("Call() text = %q, want %q", got, "obscura tool text")
	}
}

func TestNormalServerInitializeSendsInitializedNotification(t *testing.T) {
	srv, _ := newInitializationCompatibilityServer(t, false)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := New(ctx, "normal", srv.URL, map[string]string{"Authorization": "Bearer test"}, false)
	if err != nil {
		t.Fatalf("New() initialize failed: %v", err)
	}
	defer client.Close()

	if _, err := client.Tools(ctx); err != nil {
		t.Fatalf("Tools() after normal initialized notification failed: %v", err)
	}
}

// realObscuraNotificationBody is the exact answer the live Obscura server
// returns to notifications/initialized: HTTP 200 carrying a JSON-RPC error
// frame, while the session stays usable.
const realObscuraNotificationBody = `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request"}}`

// TestServerRejectingInitializedNotificationIsTolerated: the MCP spec requires
// clients to support servers that do not implement notifications/initialized,
// so a plain HTTP 400 rejection must not fail New(). The notification is still
// sent (the strict server would never answer 400 otherwise), and the client
// stays usable.
func TestServerRejectingInitializedNotificationIsTolerated(t *testing.T) {
	notificationSeen := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		switch req.Method {
		case "initialize":
			writeInitializationRPCResult(t, w, req.ID, map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "strict-server", "version": "1"},
			})
		case "notifications/initialized":
			select {
			case notificationSeen <- struct{}{}:
			default:
			}
			writeInitializationRPCError(w, req.ID, -32600, "Invalid Request", http.StatusBadRequest)
		case "tools/list":
			writeInitializationRPCResult(t, w, req.ID, map[string]any{
				"tools": []any{map[string]any{
					"name":        "echo",
					"description": "echo input",
					"inputSchema": map[string]any{"type": "object"},
				}},
			})
		default:
			writeInitializationRPCError(w, req.ID, -32601, "method not found", http.StatusOK)
		}
	}))
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := New(ctx, "strict-server", srv.URL, nil, false)
	if err != nil {
		t.Fatalf("New() failed although the rejected notification must be tolerated: %v", err)
	}
	defer client.Close()

	tools, err := client.Tools(ctx)
	if err != nil {
		t.Fatalf("Tools() failed after tolerated notification rejection: %v", err)
	}
	if len(tools) != 1 || tools[0].Name() != "mcp__strict-server__echo" {
		t.Fatalf("Tools() = %#v, want one tool mcp__strict-server__echo", tools)
	}

	select {
	case <-notificationSeen:
	default:
		t.Fatal("notifications/initialized was never sent; the client must keep sending it per spec")
	}
}

// TestObscuraRealShapeNotificationTolerance replays the behavior captured from
// the real Obscura server: initialize reports serverInfo "obscura-mcp" 0.2.7
// and notifications/initialized is answered HTTP 200 with a JSON-RPC error
// frame. New() and tools/list must keep succeeding. This is a faithfulness
// fixture, not a red test: today it passes because any 2xx is treated as
// success; it stays so a protocol change on either side is caught.
func TestObscuraRealShapeNotificationTolerance(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		switch req.Method {
		case "initialize":
			writeInitializationRPCResult(t, w, req.ID, map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "obscura-mcp", "version": "0.2.7"},
			})
		case "notifications/initialized":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, realObscuraNotificationBody)
		case "tools/list":
			writeInitializationRPCResult(t, w, req.ID, map[string]any{
				"tools": []any{map[string]any{
					"name":        "echo",
					"description": "echo input",
					"inputSchema": map[string]any{"type": "object"},
				}},
			})
		default:
			writeInitializationRPCError(w, req.ID, -32601, "method not found", http.StatusOK)
		}
	}))
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := New(ctx, "obscura", srv.URL, nil, false)
	if err != nil {
		t.Fatalf("New() failed against the real Obscura response shape: %v", err)
	}
	defer client.Close()

	tools, err := client.Tools(ctx)
	if err != nil {
		t.Fatalf("Tools() failed against the real Obscura response shape: %v", err)
	}
	if len(tools) != 1 || tools[0].Name() != "mcp__obscura__echo" {
		t.Fatalf("Tools() = %#v, want one tool mcp__obscura__echo", tools)
	}
}

// TestServerRejectsNotificationAndClosesConnection: a server that answers
// notifications/initialized with HTTP 400 and then drops the connection must
// not break New(); the next request opens a fresh connection.
func TestServerRejectsNotificationAndClosesConnection(t *testing.T) {
	notificationSeen := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		switch req.Method {
		case "initialize":
			writeInitializationRPCResult(t, w, req.ID, map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "dropper", "version": "1"},
			})
		case "notifications/initialized":
			select {
			case notificationSeen <- struct{}{}:
			default:
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			conn, buf, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			fmt.Fprintf(buf, "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s",
				len(realObscuraNotificationBody), realObscuraNotificationBody)
			_ = buf.Flush()
			_ = conn.Close()
		case "tools/list":
			writeInitializationRPCResult(t, w, req.ID, map[string]any{
				"tools": []any{map[string]any{
					"name":        "echo",
					"description": "echo input",
					"inputSchema": map[string]any{"type": "object"},
				}},
			})
		default:
			writeInitializationRPCError(w, req.ID, -32601, "method not found", http.StatusOK)
		}
	}))
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := New(ctx, "dropper", srv.URL, nil, false)
	if err != nil {
		t.Fatalf("New() failed although a dropped notification must be tolerated: %v", err)
	}
	defer client.Close()

	select {
	case <-notificationSeen:
	default:
		t.Fatal("notifications/initialized was never sent")
	}

	if _, err := client.Tools(ctx); err != nil {
		t.Fatalf("Tools() failed after the server dropped the notification connection: %v", err)
	}
}

func TestToolJSONRPCErrorsRemainVisible(t *testing.T) {
	for _, method := range []string{"tools/list", "tools/call"} {
		t.Run(method, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req rpcRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				switch req.Method {
				case "initialize":
					writeInitializationRPCResult(t, w, req.ID, map[string]any{
						"protocolVersion": protocolVersion,
						"capabilities":    map[string]any{"tools": map[string]any{}},
						"serverInfo":      map[string]any{"name": "normal", "version": "1"},
					})
				case "notifications/initialized":
					w.WriteHeader(http.StatusAccepted)
				case method:
					writeInitializationRPCError(w, req.ID, -32001, "tool backend failed", http.StatusOK)
				default:
					writeInitializationRPCError(w, req.ID, -32601, "method not found", http.StatusOK)
				}
			}))
			t.Cleanup(srv.Close)

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			client, err := New(ctx, "normal", srv.URL, nil, false)
			if err != nil {
				t.Fatalf("New() initialize failed: %v", err)
			}
			defer client.Close()

			var text string
			if method == "tools/list" {
				_, err = client.Tools(ctx)
			} else {
				text, err = client.Call(ctx, "echo", map[string]any{"value": "hello"})
			}
			if err == nil {
				t.Fatalf("%s error was swallowed", method)
			}
			if got, want := err.Error(), "mcp rpc error -32001: tool backend failed"; got != want {
				t.Fatalf("%s error = %q, want %q", method, got, want)
			}
			if text != "" {
				t.Fatalf("%s returned text %q with a JSON-RPC error", method, text)
			}
		})
	}
}

func newInitializationCompatibilityServer(t *testing.T, obscura bool) (*httptest.Server, func() bool) {
	t.Helper()

	var mu sync.Mutex
	notificationReceived := false
	serverName := "normal"
	if obscura {
		serverName = "obscura"
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusOK)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test" {
			http.Error(w, "missing authorization", http.StatusUnauthorized)
			return
		}
		if got := r.Header.Get("MCP-Protocol-Version"); got != protocolVersion {
			http.Error(w, "missing protocol version", http.StatusBadRequest)
			return
		}

		var req rpcRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Method != "initialize" && r.Header.Get("Mcp-Session-Id") != "test-session" {
			writeInitializationRPCError(w, req.ID, -32600, "missing session", http.StatusBadRequest)
			return
		}

		switch req.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "test-session")
			writeInitializationRPCResult(t, w, req.ID, map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": serverName, "version": "1"},
			})
		case "notifications/initialized":
			mu.Lock()
			notificationReceived = true
			mu.Unlock()
			if obscura {
				// The Obscura incompatibility this fake models: the notification
				// is rejected with Invalid Request, yet the session keeps
				// working, so the client must tolerate the rejection.
				writeInitializationRPCError(w, req.ID, -32600, "Invalid Request", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			mu.Lock()
			ready := notificationReceived
			mu.Unlock()
			if !obscura && !ready {
				writeInitializationRPCError(w, req.ID, -32600, "initialized notification required", http.StatusOK)
				return
			}
			writeInitializationRPCResult(t, w, req.ID, map[string]any{
				"tools": []any{map[string]any{
					"name":        "echo",
					"description": "echo input",
					"inputSchema": map[string]any{"type": "object"},
				}},
			})
		case "tools/call":
			writeInitializationRPCResult(t, w, req.ID, map[string]any{
				"content": []any{map[string]any{"type": "text", "text": "obscura tool text"}},
				"isError": false,
			})
		default:
			writeInitializationRPCError(w, req.ID, -32601, "method not found", http.StatusOK)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return notificationReceived
	}
}

func writeInitializationRPCResult(t *testing.T, w http.ResponseWriter, id int, result any) {
	t.Helper()
	raw, err := json.Marshal(result)
	if err != nil {
		t.Errorf("marshal test result: %v", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(rpcResponse{JSONRPC: "2.0", ID: id, Result: raw}); err != nil {
		t.Errorf("encode test result: %v", err)
	}
}

func writeInitializationRPCError(w http.ResponseWriter, id, code int, message string, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &rpcError{Code: code, Message: message},
	})
}
