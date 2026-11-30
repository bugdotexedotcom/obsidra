package server

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"testing"
)

// TestTaskReviewEndpoint: a settled task exposes its audit; an unsettled or
// unknown one is a 404, not an empty object.
func TestTaskReviewEndpoint(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTask("review me", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	s := &Server{m: m, jwtKey: []byte("review-test-key")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	get := func(id string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/api/tasks/"+id+"/review", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}

	if w := get(task.ID); w.Code != 404 {
		t.Fatalf("unsettled review = %d, want 404; body %s", w.Code, w.Body.String())
	}
	if _, err := m.pg.RecordTaskReview(t.Context(), tid); err != nil {
		t.Fatal(err)
	}
	w := get(task.ID)
	if w.Code != 200 {
		t.Fatalf("review = %d, body %s", w.Code, w.Body.String())
	}
	var review struct {
		TaskID int64  `json:"task_id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &review); err != nil {
		t.Fatal(err)
	}
	if review.TaskID != tid || review.Status == "" {
		t.Fatalf("review body = %+v", review)
	}
	if w := get("999999"); w.Code != 404 {
		t.Fatalf("unknown review = %d, want 404", w.Code)
	}
}
