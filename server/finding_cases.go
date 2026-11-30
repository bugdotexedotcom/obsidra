package server

import (
	"net/http"
	"strconv"

	"obsidra/db"
)

// GET /api/tasks/{id}/finding-cases — the task's consolidated cases, so a human
// sees one row per issue instead of one per worker report.
func (s *Server) taskFindingCases(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	if task, err := s.m.pg.GetTask(id); err != nil || task == nil {
		writeErr(w, 404, "task not found")
		return
	}
	cases, err := s.m.pg.ListFindingCases(r.Context(), id)
	if err != nil {
		writeErr(w, 500, "failed to read finding cases: "+err.Error())
		return
	}
	if cases == nil {
		cases = []db.FindingCase{} // JSON array, not null
	}
	writeJSON(w, 200, map[string]any{"task_id": id, "cases": cases})
}
