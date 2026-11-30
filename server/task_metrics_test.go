package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"obsidra/db"
)

// The single-task endpoint feeds the detail page and must expose the same
// aggregates as the task list, not taskDTO's zero-value token fields.
func TestTaskDetailMatchesListTokenMetrics(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// Registered as a cleanup, not deferred: a deferred Close runs before every
	// t.Cleanup, so the database cleanups below would hit a closed pool, fail
	// silently and strand their rows in the shared test database.
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("detail token metrics", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = m.pg.DeleteTask(taskID) })

	input, output, cacheRead, cacheWrite := 11, 7, 13, 17
	if _, err := task.Store.AppendActivity(db.Activity{
		Worker: "planner", Kind: "result", Summary: "metered run",
		InputTokens: &input, OutputTokens: &output,
		CacheReadTokens: &cacheRead, CacheWriteTokens: &cacheWrite,
	}); err != nil {
		t.Fatal(err)
	}

	s := newQuietServer(t, m, t.TempDir(), t.TempDir(), t.TempDir())
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	type metrics struct {
		Tokens TokenTotalDTO `json:"tokens"`
	}
	get := func(path string, out any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("GET %s: decode: %v", path, err)
		}
	}
	var single metrics
	get("/api/tasks/"+task.ID, &single)

	want := TokenTotalDTO{InputTokens: input, OutputTokens: output, CacheReadTokens: cacheRead, CacheWriteTokens: cacheWrite}
	var listRaw struct {
		Tasks []struct {
			ID     string        `json:"id"`
			Tokens TokenTotalDTO `json:"tokens"`
		} `json:"tasks"`
	}
	get("/api/tasks", &listRaw)
	var listed *TokenTotalDTO
	for _, item := range listRaw.Tasks {
		if item.ID == task.ID {
			v := item.Tokens
			listed = &v
			break
		}
	}
	if listed == nil {
		t.Fatal("created task missing from list")
	}
	if *listed != want {
		t.Fatalf("fixture failed: list tokens=%+v want=%+v", *listed, want)
	}
	if single.Tokens != *listed {
		t.Fatalf("single-task tokens=%+v, list tokens=%+v", single.Tokens, *listed)
	}
}
