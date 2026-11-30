package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"obsidra-sdk/hook"
	"obsidra/db"
	"obsidra/intercept"
)

// defaultAllowDB opens the shared test database for the guard tests that need
// one, skipping when it is not configured.
func defaultAllowDB(t *testing.T) *db.DB {
	t.Helper()
	dsn := os.Getenv("OBSIDRA_PG_DSN")
	if dsn == "" {
		t.Skip("OBSIDRA_PG_DSN is required for guard database tests")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// TestDefaultAllowFallsThroughToTheAuditChain: the ordinary majority case, a
// tool call that matches no rule with the judge disabled, used to leave no
// persisted trace at all. It must be recorded and chained like any other allow.
func TestDefaultAllowFallsThroughToTheAuditChain(t *testing.T) {
	d := defaultAllowDB(t)
	ic := intercept.New(d)
	g := NewWithInterceptor(ic)

	taskID := fmt.Sprintf("guard-default-allow-%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, taskID) })
	ctx := intercept.WithTaskContext(context.Background(), taskID, "worker-default-allow", nil)

	input, _ := json.Marshal(map[string]string{"command": "echo guard-default-allow-fixture"})
	ev := hook.Event{Type: hook.PreToolUse, ToolName: "Bash", Input: input}
	if res := g.preToolUse(ctx, ev); res.Decision == "block" {
		t.Fatalf("an inert Bash call was blocked: %+v", res)
	}

	var reason, status string
	err := d.QueryRow(`SELECT reason, status FROM intercept_pending WHERE task_id=$1 ORDER BY id DESC LIMIT 1`, taskID).
		Scan(&reason, &status)
	if err != nil {
		t.Fatalf("no audit row was written for the default-allow fallthrough: %v", err)
	}
	if status != "allowed" {
		t.Fatalf("audit row status = %q, want allowed", status)
	}
	if reason != intercept.DefaultAllowReason() {
		t.Fatalf("audit row reason = %q, want the default-allow marker %q", reason, intercept.DefaultAllowReason())
	}

	var links int64
	if err := d.QueryRow(`SELECT count(*) FROM audit_chain_log WHERE task_id=$1`, taskID).Scan(&links); err != nil {
		t.Fatalf("count chain links: %v", err)
	}
	if links != 1 {
		t.Fatalf("audit chain links for the task = %d, want 1", links)
	}
	res, err := d.VerifyAuditChain()
	if err != nil || !res.OK {
		t.Fatalf("VerifyAuditChain = %+v, %v; the default-allow link must not break the chain", res, err)
	}
}
