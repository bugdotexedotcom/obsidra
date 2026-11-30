package guard

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"obsidra-sdk/hook"
	"obsidra/db"
	"obsidra/intercept"
)

// TestGuardMatchesRulesAgainstResolvedPaths: the guard passes the run's working
// directory into rule matching, so a rule written for an absolute path also
// catches a relative argument that resolves to it.
func TestGuardMatchesRulesAgainstResolvedPaths(t *testing.T) {
	dsn := os.Getenv("OBSIDRA_PG_DSN")
	if dsn == "" {
		t.Skip("OBSIDRA_PG_DSN is required for guard database tests")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	rule, err := d.CreateInterceptRule("path-resolution-test", "tool_input", "string", "/app/jwt.key",
		"deny", "control-plane secret", 500, true, false, 0, "deny")
	if err != nil {
		t.Fatalf("create rule: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteInterceptRule(rule.ID) })

	ic := intercept.New(d)
	g := NewWithInterceptor(ic)
	input, _ := json.Marshal(map[string]string{"command": "cat ../../jwt.key"})
	ev := hook.Event{Type: hook.PreToolUse, ToolName: "Bash", Input: input}
	ctx := intercept.WithTaskContext(context.Background(), "guard-path-resolution", "worker-path", nil)

	if res := g.preToolUse(ctx, ev); res.Decision == "block" {
		t.Fatalf("without a bound working directory the relative call must not match the absolute rule: %+v", res)
	}
	ctx = intercept.WithReviewWorkingDirectory(ctx, "/app/tasks/x")
	if res := g.preToolUse(ctx, ev); res.Decision != "block" {
		t.Fatalf("the traversal resolves to the rule's path but was not blocked: %+v", res)
	}
}
