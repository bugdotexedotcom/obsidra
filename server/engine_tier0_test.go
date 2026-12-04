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

func TestSelectPreferredTaskProfileHonorsFastAndAltVendorOnTaskChains(t *testing.T) {
	chain := []int64{10, 11, 12, 13}
	models := map[int64]string{
		10: "glm-5.3",
		11: "glm-5.3-pro",
		12: "deepseek-flash",
		13: "claude-sonnet-4-6",
	}
	modelOf := func(id int64) string { return models[id] }
	exhausted := map[int64]bool{}

	if got := selectPreferredTaskProfile(10, chain, exhausted, modelOf, "fast"); got != 12 {
		t.Fatalf("fast pref on task chain = %d, want 12 (deepseek-flash)", got)
	}
	if got := selectPreferredTaskProfile(10, chain, exhausted, modelOf, "alt_vendor"); got != 12 {
		t.Fatalf("alt_vendor pref on task chain = %d, want 12 (different family from glm)", got)
	}
	// When fast/deepseek profile #12 is exhausted, alt_vendor falls forward to #13 (claude).
	exhausted[12] = true
	if got := selectPreferredTaskProfile(10, chain, exhausted, modelOf, "alt_vendor"); got != 13 {
		t.Fatalf("alt_vendor with #12 exhausted = %d, want 13 (claude-sonnet)", got)
	}
	// Default preference keeps active profile #10.
	if got := selectPreferredTaskProfile(10, chain, exhausted, modelOf, ""); got != 10 {
		t.Fatalf("default pref = %d, want active 10", got)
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
