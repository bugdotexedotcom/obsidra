package db

import "testing"

// TestIntentEscalationFromSummary: an escalation intent whose ids were written as
// prose must still yield the structured values the worker path keys on.
func TestIntentEscalationFromSummary(t *testing.T) {
	summary := "vuln class: information-disclosure — bounded escalation for standalone finding 913. " +
		"escalation_finding_id: 913. escalation_hypothesis: the gate-ordering flaw may extend past resolution into a handler. " +
		"expected_impact: cross-tenant data access."
	id, hyp := IntentEscalationFromSummary(summary)
	if id != 913 {
		t.Fatalf("finding id = %d, want 913", id)
	}
	if hyp == "" || hyp[:len("the gate-ordering flaw")] != "the gate-ordering flaw" {
		t.Fatalf("hypothesis = %q", hyp)
	}
	if id, hyp := IntentEscalationFromSummary("plain direction without escalation fields"); id != 0 || hyp != "" {
		t.Fatalf("plain summary recovered (%d, %q)", id, hyp)
	}
}
