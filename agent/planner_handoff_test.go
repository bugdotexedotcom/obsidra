package agent

import (
	"context"
	"strings"
	"testing"

	"obsidra-sdk/llm"
	actool "obsidra-sdk/tool"
)

// TestRenderPlannerHandoff: a handoff is framed as the model's own note to
// verify, and an absent one contributes nothing.
func TestRenderPlannerHandoff(t *testing.T) {
	if got := renderPlannerHandoff("  "); got != "" {
		t.Fatalf("blank handoff rendered %q", got)
	}
	got := renderPlannerHandoff("probe the export endpoint next")
	if !strings.Contains(got, "export endpoint") || !strings.Contains(got, "verify before trusting") {
		t.Fatalf("handoff block = %q", got)
	}
}

// TestPlannerPlanReturnsRoundRationaleForHandoffWhenGoalNotMet verifies that a
// non-terminal planning round returns the planner's round rationale as reason
// so engine.go's SavePlannerHandoff persists it across rounds instead of
// receiving an empty string whenever GoalMet is false.
func TestPlannerPlanReturnsRoundRationaleForHandoffWhenGoalNotMet(t *testing.T) {
	wantRationale := "Dispatched auth-matrix differential on /api/v2/invoices; waiting on worker B."
	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: wantRationale}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}}
	p := NewPlanner(provider, "test-model", t.TempDir(), nil, 0, 1)
	met, reason, err := p.Plan(context.Background(), 1, nil, nil, "Find IDOR in billing API", nil, nil)
	if err != nil {
		t.Fatalf("Plan returned error: %v", err)
	}
	if met {
		t.Fatal("Plan reported met=true without prove_goal")
	}
	if reason != wantRationale {
		t.Fatalf("Plan reason = %q, want %q (empty reason causes SavePlannerHandoff to drop every round handoff)", reason, wantRationale)
	}
}

func TestMarshalAndRestorePlannerTodosRoundTripsAcrossCacheEviction(t *testing.T) {
	store1 := actool.NewTodoStore()
	store1.Set([]actool.Todo{
		{Content: "Register two tenants via obsidra_test_account", Status: actool.TodoCompleted},
		{Content: "Replay /api/v2/invoices/{id} across tenant_alpha and tenant_beta", Status: actool.TodoInProgress},
	})
	raw := marshalPlannerTodos(store1.List())
	if raw == "" {
		t.Fatal("marshalPlannerTodos returned empty JSON for non-empty todo list")
	}

	store2 := actool.NewTodoStore()
	restorePlannerTodos(store2, raw)
	got := store2.List()
	if len(got) != 2 || got[0].Content != "Register two tenants via obsidra_test_account" || got[1].Status != actool.TodoInProgress {
		t.Fatalf("restored todos = %+v, want 2 items with preserved status", got)
	}
}

func TestPlannerDefaultRoundTimeoutIsBounded(t *testing.T) {
	dur, clamped := clampMaxDuration(0, defaultPlannerRoundTimeout)
	if dur <= 0 {
		t.Fatalf("planner round MaxDuration = %v, want positive bounded timeout so a hung LLM stream cannot freeze the task for hours", dur)
	}
	if clamped {
		t.Fatal("unbounded task should not report deadline-clamped=true")
	}
}
