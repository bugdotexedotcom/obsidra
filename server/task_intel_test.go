package server

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestTaskIntelEndpoint(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTask("intel", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteFindings: true}) })
	if _, err := m.pg.AddFinding(tid, 0, "idor", "issue", "high", "s", "", "worker", nil); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m, jwtKey: []byte("intel-test-key")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	get := func(id string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/api/tasks/"+id+"/intel", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	w := get(task.ID)
	if w.Code != 200 {
		t.Fatalf("intel = %d, body %s", w.Code, w.Body.String())
	}
	var intel struct {
		TaskID          int64            `json:"task_id"`
		FindingsByClass map[string]int64 `json:"findings_by_class"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &intel); err != nil {
		t.Fatal(err)
	}
	if intel.TaskID != tid || intel.FindingsByClass["idor"] != 1 {
		t.Fatalf("intel = %+v", intel)
	}
	if w := get("999999"); w.Code != 404 {
		t.Fatalf("unknown intel = %d, want 404", w.Code)
	}
}
