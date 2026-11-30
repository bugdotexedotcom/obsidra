package server

import (
	"strings"
	"testing"
)

// Pins the record the UI matches to show a long planner turn as alive.
func TestGeneratingActivityIsOneStatusRecord(t *testing.T) {
	a := generatingActivity("planner", "Planning round")
	if a.Kind != "generating" {
		t.Fatalf("kind = %q, want generating", a.Kind)
	}
	if a.Worker != "planner" {
		t.Fatalf("worker = %q, want planner", a.Worker)
	}
	if !strings.Contains(a.Summary, "Planning round") || !strings.Contains(a.Summary, "model call in progress") {
		t.Fatalf("summary = %q, want the label and the in-progress wording", a.Summary)
	}
	if a.Tool != "" || a.ToolUseID != "" {
		t.Fatalf("a status record must not look like a tool call: %+v", a)
	}
}
