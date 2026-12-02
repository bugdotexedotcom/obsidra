package server

import (
	"encoding/json"
	"net/http"
	"time"
)

// taskUpdateTimeout changes a live task's wall-clock budget without a restart.
// The engine updates PostgreSQL and its in-memory deadline map atomically; the
// already-running deadline coordinator re-arms on its next cycle (≤30s).
//
//	POST /api/tasks/{id}/timeout {"extend_seconds":1800}      add 30m to the clock
//	POST /api/tasks/{id}/timeout {"timeout_seconds":7200}     set a 2h budget from first run
//	POST /api/tasks/{id}/timeout {"timeout_seconds":0}        remove the limit
func (s *Server) taskUpdateTimeout(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		ExtendSeconds  *int `json:"extend_seconds"`
		TimeoutSeconds *int `json:"timeout_seconds"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON body")
		return
	}
	extend, absolute := 0, -1
	switch {
	case req.ExtendSeconds != nil && *req.ExtendSeconds > 0:
		extend = *req.ExtendSeconds
	case req.TimeoutSeconds != nil && *req.TimeoutSeconds >= 0:
		absolute = *req.TimeoutSeconds
	default:
		writeErr(w, 400, "provide extend_seconds > 0 to add time, or timeout_seconds >= 0 to set/remove the budget")
		return
	}
	timeout, deadlineUnix, err := s.engine.ExtendTaskTimeout(t.ID, extend, absolute)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	resp := map[string]any{
		"task_id":         t.ID,
		"timeout_seconds": timeout,
		"deadline_unix":   deadlineUnix,
	}
	if deadlineUnix > 0 {
		resp["deadline_at"] = time.Unix(deadlineUnix, 0).UTC().Format(time.RFC3339)
		resp["remaining_seconds"] = max(0, int(time.Until(time.Unix(deadlineUnix, 0)).Seconds()))
	} else {
		resp["note"] = "time limit removed; the task runs until its goals are proven"
	}
	writeJSON(w, 200, resp)
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
