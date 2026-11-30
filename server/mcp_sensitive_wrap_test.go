package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
	"obsidra/mcphttp"
)

// Review finding p3-policy-01: the sensitive-call filter was an mcphttp hook, so
// it protected only the HTTP/SSE transports. The seeded `browser` MCP row is
// stdio, driven by the SDK's own client, which never consults the hook - a
// reviewer proved `browser_evaluate` reaching the backend while the authorizer
// denied everything. These tests pin the transport-neutral wrapper that closes
// it: the decision travels with the TOOL, not with the wire.

// recordTool is a CoreTool that records whether it actually ran.
type recordTool struct {
	name string
	ran  bool
}

func (t *recordTool) Name() string                    { return t.name }
func (t *recordTool) Description() string             { return "test tool" }
func (t *recordTool) Prompt() string                  { return "" }
func (t *recordTool) InputSchema() map[string]any     { return map[string]any{"type": "object"} }
func (t *recordTool) IsReadOnly(json.RawMessage) bool { return false }

func (t *recordTool) IsConcurrencySafe(json.RawMessage) bool { return false }

func (t *recordTool) CheckPermissions(context.Context, json.RawMessage, permission.Context) permission.Decision {
	return permission.Decision{}
}

func (t *recordTool) Call(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
	t.ran = true
	return actool.Text("executed"), nil
}

// denyAllFilter is an authorizer that refuses every sensitive call.
func denyAllFilter(context.Context, string, string, json.RawMessage) mcphttp.SensitiveCallVerdict {
	return mcphttp.SensitiveCallVerdict{Sensitive: true, Allowed: false, Reason: "denied by the test authorizer"}
}

func TestStdioSensitiveToolCannotBypassTheFilter(t *testing.T) {
	previous := mcphttp.CurrentSensitiveCallFilter()
	mcphttp.SetSensitiveCallFilter(denyAllFilter)
	t.Cleanup(func() { mcphttp.SetSensitiveCallFilter(previous) })

	inner := &recordTool{name: "browser_evaluate"}
	wrapped := wrapSensitiveMCPTool(inner, "browser")
	result, err := wrapped.Call(context.Background(), json.RawMessage(`{"function":"document.cookie"}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !result.IsError {
		t.Fatal("a denied sensitive call must return a typed refusal")
	}
	if !strings.Contains(result.Flatten(), "denied") {
		t.Fatalf("refusal text = %q, want the authorizer's reason", result.Flatten())
	}
	if inner.ran {
		t.Fatal("the sensitive call reached the stdio backend although the authorizer denied it")
	}
}

func TestSensitiveWrapperPassesAllowedCallsAndNoFilter(t *testing.T) {
	inner := &recordTool{name: "browser_snapshot"}
	// No filter installed: the wrapper must not invent a decision.
	mcphttp.SetSensitiveCallFilter(nil)
	wrapped := wrapSensitiveMCPTool(inner, "browser")
	if _, err := wrapped.Call(context.Background(), json.RawMessage(`{}`), &actool.ToolContext{}); err != nil {
		t.Fatalf("call without a filter: %v", err)
	}
	if !inner.ran {
		t.Fatal("without a filter the tool must run")
	}

	// An allowing filter lets the call through.
	previous := mcphttp.CurrentSensitiveCallFilter()
	mcphttp.SetSensitiveCallFilter(func(context.Context, string, string, json.RawMessage) mcphttp.SensitiveCallVerdict {
		return mcphttp.SensitiveCallVerdict{Sensitive: true, Allowed: true}
	})
	t.Cleanup(func() { mcphttp.SetSensitiveCallFilter(previous) })
	inner.ran = false
	if _, err := wrapped.Call(context.Background(), json.RawMessage(`{}`), &actool.ToolContext{}); err != nil {
		t.Fatalf("allowed call: %v", err)
	}
	if !inner.ran {
		t.Fatal("an allowed call must reach the engine")
	}
}

// stdioStubClient stands in for the SDK's stdio client: it implements only the
// mcpClient surface, so the predicate must not treat it as an mcphttp client.
type stdioStubClient struct{}

func (c *stdioStubClient) Tools(context.Context) ([]actool.CoreTool, error) { return nil, nil }
func (c *stdioStubClient) Close() error                                     { return nil }

func TestSensitiveCallEnforcingClientPredicate(t *testing.T) {
	if sensitiveCallEnforcingClient(&stdioStubClient{}) {
		t.Fatal("a stdio client must be treated as NOT enforcing the filter")
	}
}
