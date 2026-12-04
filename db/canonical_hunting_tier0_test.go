package db

import (
	"context"
	"testing"
)

func TestHypothesisBlockedStateDoesNotMarkCoordinatesTested(t *testing.T) {
	if !shouldMarkHypothesisCoordinatesTested("refuted") {
		t.Fatal("refuted hypothesis must mark canonical coordinates tested")
	}
	for _, st := range []string{"blocked", "proposed", "open", ""} {
		if shouldMarkHypothesisCoordinatesTested(st) {
			t.Fatalf("hypothesis state %q must not permanently mark canonical inputs tested", st)
		}
	}
}

func TestMarkInputTestedAndBlockedHypothesisLivePG(t *testing.T) {
	d := openScratchDB(t, "_tier0_pg")
	ctx := context.Background()
	task, err := d.CreateTask("tier0-pg", "Test https://api.example.com/v1/users", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) }()

	routeID, err := d.IngestCanonicalEndpoint(ctx, task.ID, nil,
		"https://api.example.com/v1/users", "PATCH", "test",
		[]map[string]any{
			{"name": "id", "location": "query"},
			{"name": "role", "location": "json_path"},
		})
	if err != nil || routeID == 0 {
		t.Fatalf("IngestCanonicalEndpoint: routeID=%d err=%v", routeID, err)
	}

	untested, err := d.UntestedCanonicalInputs(ctx, task.ID, 10)
	if err != nil || len(untested) != 2 {
		t.Fatalf("initial untested inputs = %+v (err=%v), want 2", untested, err)
	}
	var idInput, roleInput CanonicalInput
	for _, in := range untested {
		if in.ParamName == "id" {
			idInput = in
		} else if in.ParamName == "role" {
			roleInput = in
		}
	}
	if idInput.ID == 0 || roleInput.ID == 0 {
		t.Fatalf("expected both id and role inputs, got %+v", untested)
	}

	// MarkInputTested marks ONLY the specific input_id, leaving sibling param role untested.
	n, err := d.MarkInputTested(ctx, task.ID, idInput.ID, "idor")
	if err != nil || n != 1 {
		t.Fatalf("MarkInputTested(id) = (%d, %v), want (1, nil)", n, err)
	}
	afterOne, err := d.UntestedCanonicalInputs(ctx, task.ID, 10)
	if err != nil || len(afterOne) != 1 || afterOne[0].ID != roleInput.ID {
		t.Fatalf("untested after single input mark = %+v (err=%v), want only role input #%d", afterOne, err, roleInput.ID)
	}

	// Closing a hypothesis as blocked (waf_filtered) must NOT mark role tested.
	hypID, err := d.ProposeHypothesis(ctx, Hypothesis{
		TaskID: task.ID, ExplorationID: task.ExplorationID,
		VulnClass: "mass-assignment", ClaimSummary: "role field writable", InputID: &roleInput.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CloseHypothesis(ctx, hypID, "blocked", "WAF blocked PATCH body", "waf_filtered"); err != nil {
		t.Fatal(err)
	}
	afterBlocked, err := d.UntestedCanonicalInputs(ctx, task.ID, 10)
	if err != nil || len(afterBlocked) != 1 || afterBlocked[0].ID != roleInput.ID {
		t.Fatalf("blocked hypothesis must not mark role tested: untested=%+v err=%v", afterBlocked, err)
	}

	// Reopening and closing as refuted (clean_negative) DOES mark role tested.
	if _, err := d.ReopenHypothesis(ctx, hypID, "WAF bypass confirmed", "retry with chunked JSON"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CloseHypothesis(ctx, hypID, "refuted", "backend strips role field", "clean_negative"); err != nil {
		t.Fatal(err)
	}
	afterRefuted, err := d.UntestedCanonicalInputs(ctx, task.ID, 10)
	if err != nil || len(afterRefuted) != 0 {
		t.Fatalf("refuted hypothesis must mark role tested: untested=%+v err=%v", afterRefuted, err)
	}
}
