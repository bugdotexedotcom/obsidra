package server

import (
	"net/http"
	"strconv"
	"strings"

	"obsidra/db"
	"obsidra/traffic"
)

// maxBrowserImportBody caps the JSON envelope around one imported exchange. Two
// 512 KiB bodies plus canonicalized headers fit well inside 2 MiB, and the
// importer enforces its own per-field limits after decoding.
const maxBrowserImportBody = 2 << 20

// browserImportRequest is the JSON body accepted by browserImportExchange. An
// import always belongs to a task: the hint and the optional intent live in that
// task's exploration graph.
type browserImportRequest struct {
	TaskID       string                  `json:"task_id"`
	Exchange     traffic.BrowserExchange `json:"exchange"`
	CreateIntent bool                    `json:"create_intent"`
}

// browserImportExchange records one exchange a hunter captured manually in their
// own browser. It never sends the request; it validates the supplied bytes,
// stores them with a provenance-carrying traffic id, anchors that exchange to an
// endpoint asset, and adds the hint (plus an optional intent) to the task graph.
// Intent creation requires traffic recording, because a worker can only read the
// imported exchange through traffic_get while recording is enabled.
func (s *Server) browserImportExchange(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBrowserImportBody)
	var req browserImportRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid browser import request: "+err.Error())
		return
	}
	t, ok := s.m.Task(strings.TrimSpace(req.TaskID))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusConflict, "traffic store unavailable: start Obsidra with the recording proxy enabled")
		return
	}
	if req.CreateIntent && !s.m.TrafficEnabled() {
		writeErr(w, http.StatusConflict, "traffic capture must be enabled before an imported exchange can become an exploration intent, because workers read it with traffic_get")
		return
	}
	if t.Store == nil {
		writeErr(w, http.StatusInternalServerError, "task has no exploration store")
		return
	}
	id, created, err := tr.ImportBrowserExchange(r.Context(), req.Exchange)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	assetID, err := s.m.Assets().UpsertEndpoint(db.UpsertEndpointReq{URL: req.Exchange.URL, Method: req.Exchange.Method, TaskID: taskID})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "traffic saved as "+id+"; endpoint import failed: "+err.Error())
		return
	}
	hintID, intentID, err := t.Store.BrowserImport(id, req.Exchange.Method, req.Exchange.URL, assetID, req.CreateIntent)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "traffic saved as "+id+"; graph import failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"traffic_id": id,
		"new":        created,
		"hint_id":    hintID,
		"intent_id":  intentID,
	})
}
