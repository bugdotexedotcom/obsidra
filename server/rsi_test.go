package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"obsidra/db"
)

func TestTaskOutcomeAndSkillGapRoutes(t *testing.T) {
	s, seed, request := trafficEvidenceServer(t)
	f, err := s.m.pg.GetFinding(seed.FindingID)
	if err != nil || f == nil || f.TaskID == nil {
		t.Fatalf("seed finding: %v %+v", err, f)
	}
	taskID := *f.TaskID

	rec := request("GET", fmt.Sprintf("/api/tasks/%d/outcome", taskID), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("outcome status=%d body=%s", rec.Code, rec.Body.String())
	}
	var outcome db.TaskOutcome
	if err := json.Unmarshal(rec.Body.Bytes(), &outcome); err != nil {
		t.Fatal(err)
	}
	if outcome.TaskID != taskID || outcome.Findings.Total != 1 {
		t.Fatalf("outcome=%+v", outcome)
	}

	rec = request("GET", "/api/skill-gaps?limit=5", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("skill gaps status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = request("GET", fmt.Sprintf("/api/tasks/%d/lessons", taskID), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("lessons status=%d body=%s", rec.Code, rec.Body.String())
	}
}
