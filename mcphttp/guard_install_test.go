package mcphttp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra-sdk/mcp"
)

// Audit fix (5e9b1b1): the sensitive-call policy was enforced only by server assembly, so
// a directly built MCP client bypassed it. Installing the filter now installs the SDK's
// pre-call guard, which is what protects every transport, including the stdio client this
// package does not drive. This asserts the INSTALLATION - the enforcement itself is pinned
// by the SDK's own guard tests.
func TestInstallingTheFilterInstallsTheSDKGuard(t *testing.T) {
	prior := CurrentSensitiveCallFilter()
	t.Cleanup(func() { SetSensitiveCallFilter(prior) })

	SetSensitiveCallFilter(func(context.Context, string, string, json.RawMessage) SensitiveCallVerdict {
		return SensitiveCallVerdict{Sensitive: true, Allowed: false, Reason: "denied by policy"}
	})
	err := mcp.GuardError(context.Background(), "browser", "browser_evaluate", json.RawMessage(`{}`))
	if err == nil {
		t.Fatal("installing a denying filter left the SDK guard permissive")
	}
	if !strings.Contains(err.Error(), "denied by policy") {
		t.Fatalf("guard error = %v", err)
	}

	// A filter that allows must not refuse.
	SetSensitiveCallFilter(func(context.Context, string, string, json.RawMessage) SensitiveCallVerdict {
		return SensitiveCallVerdict{Sensitive: true, Allowed: true}
	})
	if err := mcp.GuardError(context.Background(), "browser", "browser_evaluate", json.RawMessage(`{}`)); err != nil {
		t.Fatalf("an allowing verdict refused: %v", err)
	}

	// Clearing the filter must leave the guard permissive, or every MCP call would fail.
	SetSensitiveCallFilter(nil)
	if err := mcp.GuardError(context.Background(), "browser", "browser_evaluate", json.RawMessage(`{}`)); err != nil {
		t.Fatalf("a cleared filter still refused: %v", err)
	}
}
