package server

import (
	"context"
	"encoding/json"

	"obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
	"obsidra/mcphttp"
)

// The browser sensitive-call filter is installed as an mcphttp hook, and
// mcphttp enforces it at call time for the HTTP/SSE transports. A stdio MCP
// server is driven by the SDK's own client, which has no such hook, so its
// tools - the seeded `browser` row (Playwright MCP) among them - bypassed the
// approval flow entirely: a reviewer proved `mcp__browser__browser_evaluate`
// reaching the backend while the authorizer denied everything.
//
// The transport must not be the enforcement point. This wrapper applies the
// same filter to every tool of a client that does not enforce it itself, so the
// policy is a property of the TOOL, not of the wire.

// sensitiveCallEnforcingClient reports whether the client enforces the
// sensitive-call filter at call time itself (the mcphttp transports do).
func sensitiveCallEnforcingClient(cl mcpClient) bool {
	switch cl.(type) {
	case *mcphttp.Client:
		return true
	default:
		return false
	}
}

// sensitiveToolWrapper decorates one MCP tool with the sensitive-call filter.
type sensitiveToolWrapper struct {
	inner  actool.CoreTool
	server string
}

func wrapSensitiveMCPTool(inner actool.CoreTool, server string) actool.CoreTool {
	if inner == nil {
		return inner
	}
	return &sensitiveToolWrapper{inner: inner, server: server}
}

func (w *sensitiveToolWrapper) Name() string                { return w.inner.Name() }
func (w *sensitiveToolWrapper) Description() string         { return w.inner.Description() }
func (w *sensitiveToolWrapper) Prompt() string              { return w.inner.Prompt() }
func (w *sensitiveToolWrapper) InputSchema() map[string]any { return w.inner.InputSchema() }

func (w *sensitiveToolWrapper) IsReadOnly(input json.RawMessage) bool {
	return w.inner.IsReadOnly(input)
}

func (w *sensitiveToolWrapper) IsConcurrencySafe(input json.RawMessage) bool {
	return w.inner.IsConcurrencySafe(input)
}

func (w *sensitiveToolWrapper) CheckPermissions(ctx context.Context, input json.RawMessage, pc permission.Context) permission.Decision {
	return w.inner.CheckPermissions(ctx, input, pc)
}

// Call enforces the sensitive-call filter before the request leaves for the
// engine and returns a typed refusal when it is denied - the same fail-closed
// shape mcphttp uses, so the agent sees one consistent contract on every
// transport.
func (w *sensitiveToolWrapper) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	filter := mcphttp.CurrentSensitiveCallFilter()
	if filter == nil {
		return w.inner.Call(ctx, input, tc)
	}
	verdict := filter(ctx, w.server, w.inner.Name(), input)
	if verdict.Sensitive && !verdict.Allowed {
		reason := verdict.Reason
		if reason == "" {
			reason = "this browser action needs explicit authorization"
		}
		return actool.Errorf("Error: " + reason), nil
	}
	return w.inner.Call(ctx, input, tc)
}
