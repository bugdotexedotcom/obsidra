package server

import (
	"encoding/json"
	"net/http"
)

// POST /api/traffic/compact — runs incremental (or full) SQLite compaction on
// the traffic index so multi-GB deleted rows stop slowing container restarts.
func (s *Server) compactTrafficIndex(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.Traffic() == nil {
		writeErr(w, 503, "traffic store unavailable")
		return
	}
	var req struct {
		Full bool `json:"full"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	res, err := s.m.Traffic().CompactIndex(r.Context(), req.Full)
	if err != nil {
		writeErr(w, 500, "traffic compact failed: "+err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// POST /api/findings/cleanup-orphans — quarantines orphaned pending findings
// whose owning task was deleted (task_id IS NULL) so the triage queue stays clean.
func (s *Server) cleanupOrphanPendingFindings(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	res, err := s.m.pg.ExecContext(r.Context(), `
UPDATE findings
SET status = 'quarantined',
    acceptance_reason = COALESCE(NULLIF(acceptance_reason,''), 'orphaned pending finding from deleted task')
WHERE task_id IS NULL AND status = 'pending'`)
	if err != nil {
		writeErr(w, 500, "cleanup orphans failed: "+err.Error())
		return
	}
	n, _ := res.RowsAffected()
	writeJSON(w, 200, map[string]any{"cleaned_orphans": n})
}
