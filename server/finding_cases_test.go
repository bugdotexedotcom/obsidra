package server

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"testing"
)

// TestTaskFindingCasesEndpoint: the API returns one case per issue with its
// primary and duplicate members; an unknown task is a 404.
func TestTaskFindingCasesEndpoint(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTask("cases", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteFindings: true}) })
	if _, err := m.pg.AddFinding(tid, 0, "idor", "Invoice read", "high", "s", "", "worker", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.AddFinding(tid, 0, "idor", "invoice read", "high", "s", "", "worker", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.AddFinding(tid, 0, "xss", "Profile stored xss", "high", "s", "", "worker", nil); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m, jwtKey: []byte("cases-test-key")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	get := func(id string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/api/tasks/"+id+"/finding-cases", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	w := get(task.ID)
	if w.Code != 200 {
		t.Fatalf("cases = %d, body %s", w.Code, w.Body.String())
	}
	var body struct {
		Cases []struct {
			VulnClass string `json:"vulnclass"`
			Members   []struct {
				Role string `json:"role"`
			} `json:"members"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Cases) != 2 {
		t.Fatalf("cases = %+v, want idor and xss", body.Cases)
	}
	if len(body.Cases[0].Members) != 2 || body.Cases[0].Members[0].Role != "primary" {
		t.Fatalf("idor case = %+v", body.Cases[0])
	}
	if w := get("999999"); w.Code != 404 {
		t.Fatalf("unknown task cases = %d, want 404", w.Code)
	}
}
