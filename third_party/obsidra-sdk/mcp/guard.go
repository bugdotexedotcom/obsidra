package mcp

import (
	"context"
	"encoding/json"
	"sync"
)

// A remote MCP tool may need a policy decision before its request leaves the process -
// the browser tools, for instance, must reach the approval flow instead of the engine.
// The SDK cannot enforce a policy it does not know about, so it offers a hook: whoever
// installs the policy also installs the guard, and every client built afterwards is
// covered, whatever transport it uses.

var (
	callGuardMu sync.RWMutex
	callGuard   func(ctx context.Context, server, tool string, input json.RawMessage) error
)

// SetCallGuard installs the process-wide pre-call guard. Returning an error refuses the
// call and its message is shown to the agent; nil clears it.
func SetCallGuard(guard func(ctx context.Context, server, tool string, input json.RawMessage) error) {
	callGuardMu.Lock()
	defer callGuardMu.Unlock()
	callGuard = guard
}

// guardCall runs the installed guard, if any.
func guardCall(ctx context.Context, server, tool string, input json.RawMessage) error {
	callGuardMu.RLock()
	guard := callGuard
	callGuardMu.RUnlock()
	if guard == nil {
		return nil
	}
	return guard(ctx, server, tool, input)
}

// GuardError exposes the installed guard's verdict for one call. Host packages install a
// policy through their own API (mcphttp.SetSensitiveCallFilter calls SetCallGuard), so
// this is how they can assert their installation took effect without standing up a real
// MCP transport.
func GuardError(ctx context.Context, server, toolName string, input json.RawMessage) error {
	return guardCall(ctx, server, toolName, input)
}
