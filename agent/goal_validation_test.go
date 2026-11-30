package agent

import (
	"strings"
	"testing"
)

// TestValidateGoalItem: a goal without an observable success criterion is not accepted;
// structured goals are.
func TestValidateGoalItem(t *testing.T) {
	if err := validateGoalItem(goalItem{Text: "Find bugs"}); err == nil {
		t.Fatal("goal without success_criteria must be rejected")
	}
	if err := validateGoalItem(goalItem{}); err == nil {
		t.Fatal("empty goal must be rejected")
	}
	ok := goalItem{Text: "On api.example.test demonstrate cross-tenant IDOR", SuccessCriteria: "A verified finding on api.example.test with a reproducible PoC", BudgetMaxIntents: 10}
	if err := validateGoalItem(ok); err != nil {
		t.Fatalf("structured goal rejected: %v", err)
	}
}

// TestValidateGoalItemRejectsOverBroadGoals: goals are product areas, not host lists or
// essay-length hypotheses; classes/mechanisms belong to checks/intents.
func TestValidateGoalItemRejectsOverBroadGoals(t *testing.T) {
	tooManyHosts := goalItem{
		Text:             "Prove IDOR on the web platform",
		SuccessCriteria:  "cross-account data exposure proven with recorded traffic",
		Target:           []string{"a.example.test", "b.example.test", "c.example.test", "d.example.test", "e.example.test"},
		BudgetMaxIntents: 12,
	}
	if err := validateGoalItem(tooManyHosts); err == nil {
		t.Fatal("goal with 5 targets must be rejected (split into product areas)")
	}
	longText := goalItem{
		Text:             strings.Repeat("prove authorization flaws on every host ", 12),
		SuccessCriteria:  "cross-account data exposure proven with recorded traffic",
		Target:           []string{"a.example.test"},
		BudgetMaxIntents: 12,
	}
	if err := validateGoalItem(longText); err == nil {
		t.Fatal("goal text over 400 chars must be rejected")
	}
}
