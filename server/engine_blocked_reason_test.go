package server

import (
	"testing"

	"obsidra-sdk/harness"
	"obsidra/db"
)

// TestTerminalBlockedReason: an intent that ends exhausted/blocked must persist a
// reason. In the 3h run, 48 exhausted intents had an empty reason, so the planner
// could not tell budget exhaustion from a dead end.
func TestTerminalBlockedReason(t *testing.T) {
	cases := []struct {
		state  string
		reason harness.TerminalReason
		want   string
	}{
		{"exhausted", harness.ReasonTimeout, db.IntentBlockedTimeBudget},
		{"exhausted", harness.ReasonMaxTurns, db.IntentBlockedStepCap},
		{"blocked", harness.TerminalReason("error"), db.IntentBlockedRunError},
		{"done", harness.TerminalReason("completed"), ""},
		{"exhausted", harness.TerminalReason("completed"), ""},
	}
	for _, c := range cases {
		if got := terminalBlockedReason(c.state, c.reason); got != c.want {
			t.Errorf("terminalBlockedReason(%q,%q) = %q, want %q", c.state, c.reason, got, c.want)
		}
	}
}
