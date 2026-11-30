package db

import (
	"encoding/json"
	"testing"
)

// TestFrontierOrdersByExpectedValue: the frontier is claimed in score order, so the cheap
// high-payout direction is dispatched before a low-value one even when the low-value one was
// created first with a higher ad-hoc priority.
func TestFrontierOrdersByExpectedValue(t *testing.T) {
	d := costDB(t)
	expID, err := d.CreateExploration("ev frontier", "order by value")
	if err != nil {
		t.Fatal(err)
	}
	st := d.Exploration(expID)

	// Created first, high ad-hoc priority, low expected value.
	low, err := st.AddIntent(map[string]any{"summary": "cheap low-value check", "vuln_class": "info-disclosure"}, 99, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	high, err := st.AddIntent(map[string]any{"summary": "idor sweep", "vuln_class": "idor"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	fr, err := st.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(fr) != 2 {
		t.Fatalf("frontier = %d intents, want 2", len(fr))
	}
	if fr[0].ID != high {
		t.Fatalf("frontier[0] = #%d, want the idor intent #%d (low-value = #%d, priority 99)", fr[0].ID, high, low)
	}
	// The score is persisted and exposed in the payload for auditability.
	var score float64
	if err := d.QueryRow(`SELECT ev_score FROM exploration_nodes WHERE id=$1`, high).Scan(&score); err != nil {
		t.Fatal(err)
	}
	if score <= 0 {
		t.Fatalf("persisted ev_score = %v, want positive", score)
	}
	var payload map[string]any
	if err := json.Unmarshal(fr[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if _, ok := payload["ev"]; !ok {
		t.Fatalf("the scored basis must be visible in the intent payload: %s", fr[0].Payload)
	}
}

// TestFrontierTieBreakKeepsPlannerPriority: equal expected value falls back to the planner's
// own priority, so scoring does not throw away its judgement.
func TestFrontierTieBreakKeepsPlannerPriority(t *testing.T) {
	d := costDB(t)
	expID, err := d.CreateExploration("ev tie", "tie break")
	if err != nil {
		t.Fatal(err)
	}
	st := d.Exploration(expID)
	first, err := st.AddIntent(map[string]any{"summary": "xss low priority", "vuln_class": "xss"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	second, err := st.AddIntent(map[string]any{"summary": "xss high priority", "vuln_class": "xss"}, 9, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	fr, err := st.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(fr) != 2 || fr[0].ID != second || fr[1].ID != first {
		t.Fatalf("tie order = [%d,%d], want the higher priority #%d first", fr[0].ID, fr[1].ID, second)
	}
}
