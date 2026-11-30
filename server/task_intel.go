package server

import (
	"net/http"
	"strconv"
)

// GET /api/tasks/{id}/intel — one read-only rollup of the task's graph and
// findings, for the UI and for prompt context.
func (s *Server) taskIntel(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	if task, err := s.m.pg.GetTask(id); err != nil || task == nil {
		writeErr(w, 404, "task not found")
		return
	}
	intel, err := s.m.pg.BuildTaskIntel(r.Context(), id)
	if err != nil {
		writeErr(w, 500, "failed to build task intel: "+err.Error())
		return
	}
	writeJSON(w, 200, intel)
}
