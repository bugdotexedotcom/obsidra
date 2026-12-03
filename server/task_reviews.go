package server

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strconv"

	"obsidra/db"
)

// recordSettlementReview persists the deterministic state audit after a terminal
// status was won. Best effort: settlement must not fail because the audit write
// did, but a failure is logged.
func (e *Engine) recordSettlementReview(ctx context.Context, taskID string) {
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || e.m == nil || e.m.pg == nil {
		return
	}
	if _, err := e.m.pg.RecordTaskReview(ctx, id); err != nil {
		log.Printf("[settlement] task %s review record failed: %v", taskID, err)
	}
}

// GET /api/tasks/{id}/review — the settlement audit, or 404 when the task has
// not settled yet.
func (s *Server) taskReview(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	review, err := s.m.pg.GetTaskReview(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "no settlement review recorded for this task")
		return
	}
	if err != nil {
		writeErr(w, 500, "failed to read settlement review: "+err.Error())
		return
	}
	writeJSON(w, 200, review)
}

// GET /api/tasks/{id}/factory-metrics — live deterministic step allocation,
// token re-read economics (steps × context), blocked recall gaps, and top
// context-bloat tools for any running or completed task.
func (s *Server) taskFactoryMetrics(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	review, err := s.m.pg.BuildTaskReview(r.Context(), id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, review)
}

var _ = db.TaskReview{}
