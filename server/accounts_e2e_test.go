package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"obsidra/agent"
	"obsidra/db"
)

// End-to-end through the real wiring: the resolved account tool registers inside a task,
// the vault on disk records the task identity, and the HTTP registry filtered by that task
// returns the row. This is the seam the per-side unit tests cannot prove on their own.
func TestAccountsRegistryShowsAToolRegistrationForItsTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	t.Setenv("HOME", t.TempDir())

	priorResolve := agent.CurrentToolResolve()
	priorAuthorize := agent.AuthorizeAccountAction
	priorLoader := agent.AccountConfigLoader
	t.Cleanup(func() {
		agent.SetToolResolve(priorResolve)
		agent.AuthorizeAccountAction = priorAuthorize
		agent.AccountConfigLoader = priorLoader
		_ = m.pg.SetBool(settingAccountAutoApprove, false)
		_ = m.pg.SetSetting(settingTestEmailProvider, "")
	})
	// The registration cooldown is deliberately shared through the settings table, so a
	// rerun within 60s would otherwise fail before the tool ever reaches the vault.
	const cooldownKey = "account_register_last_attempt"
	t.Cleanup(func() { _ = m.pg.SetSetting(cooldownKey, "") })
	if err := m.pg.SetSetting(cooldownKey, ""); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting(settingTestEmailProvider, "manual"); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetBool(settingAccountAutoApprove, true); err != nil {
		t.Fatal(err)
	}
	wireToolsWithAccounts(m)

	s := &Server{m: m, jwtKey: []byte("accounts-e2e-test-key")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTaskWithOptions("accounts e2e task", "register a test account", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	taskID := mustTaskID(t, task.ID)
	// Test-account registration checks the host against the task's declared scope; declare
	// the host first (the previous permissive fallback allowed it without one).
	if _, err := m.pg.Assets().AddAgentScope(taskID, "subdomain", "e2e-attribution.test", "test target", "manual"); err != nil {
		t.Fatalf("declare target scope: %v", err)
	}

	accountTool := accountToolFromList(agent.ToolResolve(context.Background(), "worker", nil))
	if accountTool == nil {
		t.Fatal("the real runtime did not expose obsidra_test_account")
	}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	result, err := accountTool.Call(ctx, json.RawMessage(`{"action":"register","host":"e2e-attribution.test","email":"a@e2e-attribution.test"}`), nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	if result.IsError {
		t.Fatalf("register failed: %v", result)
	}

	code, body, raw := accountsRequest(t, s, token, http.MethodGet, "/api/accounts?task="+task.ID, nil)
	if code != http.StatusOK {
		t.Fatalf("list = %d: %s", code, raw)
	}
	if total, _ := body["total"].(float64); total != 1 {
		t.Fatalf("task filter returned %v rows: %s", body["total"], raw)
	}
	rows, _ := body["accounts"].([]any)
	row, _ := rows[0].(map[string]any)
	if rowHost, _ := row["host"].(string); rowHost != "e2e-attribution.test" {
		t.Fatalf("row host = %v", row["host"])
	}
	if rowTask, _ := row["task_id"].(float64); int64(rowTask) != taskID {
		t.Fatalf("row task_id = %v, want %d", row["task_id"], taskID)
	}
	if rowCreator, _ := row["created_by"].(string); rowCreator == "" {
		t.Fatalf("row created_by is empty: %v", row)
	}
	if _, leaked := row["password"]; leaked {
		t.Fatal("the list payload carried a password field")
	}
}
