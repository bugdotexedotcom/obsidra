package server

import (
	"encoding/json"
	"testing"
)

func TestSettlementCoverageMarksDoneOnlyAndRespectsInputID(t *testing.T) {
	if !shouldMarkCoverageForSettlement("done") {
		t.Fatal("done state must mark canonical coverage")
	}
	for _, st := range []string{"exhausted", "blocked", "stopped", "open", "running", ""} {
		if shouldMarkCoverageForSettlement(st) {
			t.Fatalf("non-done terminal state %q must not mark canonical coverage as tested", st)
		}
	}
	if got := intentInputIDOf(json.RawMessage(`{"summary":"test param","input_id":42}`)); got != 42 {
		t.Fatalf("intentInputIDOf = %d, want 42", got)
	}
	if got := intentInputIDOf(json.RawMessage(`{"summary":"route-wide"}`)); got != 0 {
		t.Fatalf("intentInputIDOf without input_id = %d, want 0", got)
	}
}

func TestWriteToolsIncludesAllRealWorkerPersistenceTools(t *testing.T) {
	required := []string{
		"record_fact",
		"report_finding",
		"insert_assets",
		"record_capability",
		"propose_hypothesis",
		"record_coverage",
		"update_finding_escalation",
		"record_learning",
		"upsert_hypothesis",
	}
	for _, name := range required {
		if !writeTools[name] {
			t.Errorf("writeTools is missing real worker write tool %q", name)
		}
	}
}
