package db

import (
	"context"
	"strings"
	"testing"
)

// TestPlannerHandoffRoundTrip: the latest round's rationale is what the next
// round reads, an empty one is ignored, and a new handoff replaces the old.
func TestPlannerHandoffRoundTrip(t *testing.T) {
	d := reviewDB(t)
	ctx := context.Background()
	expID, err := d.CreateExploration("handoff", "goal")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := d.PlannerHandoff(ctx, expID); err != nil || ok {
		t.Fatalf("fresh handoff = (_, %v, %v), want none", ok, err)
	}
	if err := d.SavePlannerHandoff(ctx, expID, "first attempt: probe the login flow"); err != nil {
		t.Fatal(err)
	}
	got, ok, err := d.PlannerHandoff(ctx, expID)
	if err != nil || !ok || !strings.Contains(got, "login flow") {
		t.Fatalf("handoff = (%q, %v, %v)", got, ok, err)
	}
	if err := d.SavePlannerHandoff(ctx, expID, "   "); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := d.PlannerHandoff(ctx, expID); !strings.Contains(got, "login flow") {
		t.Fatalf("blank handoff overwrote the previous one: %q", got)
	}
	if err := d.SavePlannerHandoff(ctx, expID, "second: the export endpoint leaks ids"); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := d.PlannerHandoff(ctx, expID); !strings.Contains(got, "export endpoint") {
		t.Fatalf("handoff did not update: %q", got)
	}
}
