package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"obsidra-sdk/tool"
)

// The guard is the SDK's enforcement point for a policy the caller installs. It exists
// because a client can be constructed anywhere: the review proved a directly built stdio
// client reaching the browser engine while the authorizer denied everything, because the
// policy had only been applied by assembly-time wrapping.
func TestCallGuardRefusesBeforeTheBackendIsReached(t *testing.T) {
	SetCallGuard(func(_ context.Context, server, toolName string, _ json.RawMessage) error {
		if server == "browser" && toolName == "browser_evaluate" {
			return errors.New("deny everything")
		}
		return nil
	})
	t.Cleanup(func() { SetCallGuard(nil) })

	if err := guardCall(context.Background(), "browser", "browser_evaluate", json.RawMessage(`{}`)); err == nil {
		t.Fatal("the guard must refuse a denied tool")
	} else if !strings.Contains(err.Error(), "deny everything") {
		t.Fatalf("guard error = %v", err)
	}
	if err := guardCall(context.Background(), "browser", "browser_navigate", json.RawMessage(`{}`)); err != nil {
		t.Fatalf("an unguarded tool must pass: %v", err)
	}

	// Clearing the guard restores pass-through.
	SetCallGuard(nil)
	if err := guardCall(context.Background(), "browser", "browser_evaluate", json.RawMessage(`{}`)); err != nil {
		t.Fatalf("a cleared guard must not refuse: %v", err)
	}
}

// A refused call returns a tool error to the agent and never invokes the inner call: this
// pins the shape the wrap() Run uses.
func TestGuardedToolReturnsAnErrorResult(t *testing.T) {
	SetCallGuard(func(context.Context, string, string, json.RawMessage) error {
		return errors.New("blocked by policy")
	})
	t.Cleanup(func() { SetCallGuard(nil) })

	var ran bool
	spec := tool.Spec{
		Name: "mcp__browser__browser_evaluate",
		Run: func(ctx context.Context, in json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			// Mirrors the SDK's wrap(): guard first, inner call second.
			if err := guardCall(ctx, "browser", "browser_evaluate", in); err != nil {
				return tool.Errorf("Error: " + err.Error()), nil
			}
			ran = true
			return tool.Result{}, nil
		},
	}
	res, err := tool.Build(spec).Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if ran {
		t.Fatal("the guarded call reached the inner tool")
	}
	if res.IsError == false {
		t.Fatalf("a refusal must be an error result, got %+v", res)
	}
}
