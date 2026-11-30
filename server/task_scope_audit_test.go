package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"obsidra/db"
)

// TestTaskScopeAuditEndpointListsMutations covers the surfacing half of the scope
// audit: the trigger records every mutation, and the API returns it so an operator
// can see who widened a task's scope and why (the incident had no such record).
func TestTaskScopeAuditEndpointListsMutations(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	d := m.pg
	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("scope audit api %d", stamp), "goal", nil, 0, 0)
	if err != nil {
		m.Close()
		t.Fatalf("create task: %v", err)
	}
	domain := fmt.Sprintf("audit-api-%d.example", stamp)
	if _, err := d.Assets().AddAgentScope(task.ID, "root_domain", domain, "declared for the audit API test", "agent"); err != nil {
		m.Close()
		t.Fatalf("add scope: %v", err)
	}
	// The manager holds its tasks in memory; load this one so it resolves by id.
	m.LoadExisting()
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM task_scope WHERE task_id=$1`, task.ID) })
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM task_scope_audit WHERE task_id=$1`, task.ID) })
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	s := &Server{m: m}
	id := strconv.FormatInt(task.ID, 10)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+id+"/scope/audit", nil)
	req.SetPathValue("id", id)
	s.taskScopeAudit(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Audit []db.TaskScopeAudit `json:"audit"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v; body=%s", err, rec.Body.String())
	}
	if len(out.Audit) == 0 {
		t.Fatal("audit endpoint returned no rows after a scope mutation")
	}
	got := out.Audit[0]
	if got.Action != "add" || got.Actor != "agent" || got.Domain != domain || got.Reason != "declared for the audit API test" {
		t.Fatalf("unexpected audit row: %+v", got)
	}
}
