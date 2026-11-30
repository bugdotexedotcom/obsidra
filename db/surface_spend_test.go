package db

import "testing"

// TestSurfaceSpendAutoCloses: spend accumulates per surface and reaching the threshold
// writes out_of_budget once; a pre-existing verified verdict is never overwritten.
func TestSurfaceSpendAutoCloses(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("spend", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	prev := AutoOutOfBudgetIntents
	AutoOutOfBudgetIntents = 3
	t.Cleanup(func() { AutoOutOfBudgetIntents = prev })
	surface := "cert-api.portal.example.test/mfa"
	for i := 1; i <= 3; i++ {
		spend, closed, err := as.RecordSurfaceIntentSpend(task.ID, surface)
		if err != nil || spend != i {
			t.Fatalf("spend %d = %d closed=%v err=%v", i, spend, closed, err)
		}
		if closed != (i == 3) {
			t.Fatalf("closed at spend %d = %v, want %v", i, closed, i == 3)
		}
	}
	var verdict string
	if err := d.QueryRow(`SELECT verdict FROM surface_verdict WHERE task_id=$1 AND surface=$2`, task.ID, surface).Scan(&verdict); err != nil {
		t.Fatal(err)
	}
	if verdict != VerdictOutOfBudget {
		t.Fatalf("verdict = %q, want out_of_budget", verdict)
	}
	// A verified surface must not be downgraded by spend.
	if _, _, err := as.SetSurfaceVerdict(task.ID, "www-cert.example.test/paynow", VerdictVerified, "finding"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, _, err := as.RecordSurfaceIntentSpend(task.ID, "www-cert.example.test/paynow"); err != nil {
			t.Fatal(err)
		}
	}
	var kept string
	if err := d.QueryRow(`SELECT verdict FROM surface_verdict WHERE task_id=$1 AND surface=$2`, task.ID, "www-cert.example.test/paynow").Scan(&kept); err != nil {
		t.Fatal(err)
	}
	if kept != VerdictVerified {
		t.Fatalf("verified verdict overwritten to %q", kept)
	}
}

// TestAddIntentRecordsSurfaceSpend: a planner intent anchored on an endpoint accounts
// spend for that surface without any explicit call.
func TestAddIntentRecordsSurfaceSpend(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("intent-spend", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	assetID, err := as.UpsertEndpoint(UpsertEndpointReq{URL: "https://cert-api.portal.example.test/mfa/api/profile", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	if _, err := store.AddIntent(map[string]any{"summary": "probe mfa"}, 5, []int64{assetID}, "planner"); err != nil {
		t.Fatal(err)
	}
	if got := as.SurfaceSpendFor(task.ID, "cert-api.portal.example.test/mfa"); got != 1 {
		t.Fatalf("surface spend = %d, want 1", got)
	}
}

// TestAddIntentRefusedOnClosedSurface: closure is binding, not advisory. An intent on
// an out_of_budget surface is rejected; verified/open/mixed surfaces still accept.
func TestAddIntentRefusedOnClosedSurface(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("intent-closed", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	closedAsset, err := as.UpsertEndpoint(UpsertEndpointReq{URL: "https://cert-api.portal.example.test/mfa/api/profile", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	openAsset, err := as.UpsertEndpoint(UpsertEndpointReq{URL: "https://www-cert.example.test/paynow/index", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	if _, _, err := as.SetSurfaceVerdict(task.ID, "cert-api.portal.example.test/mfa", VerdictOutOfBudget, "8 intents no finding"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddIntent(map[string]any{"summary": "retry mfa"}, 5, []int64{closedAsset}, "planner"); err == nil {
		t.Fatal("intent on an out_of_budget surface must be refused")
	}
	// Mixed closed+open surface: allowed (work moves between trees).
	if _, err := store.AddIntent(map[string]any{"summary": "mixed"}, 5, []int64{closedAsset, openAsset}, "planner"); err != nil {
		t.Fatalf("mixed open/closed intent refused: %v", err)
	}
	// verified is not closed to new intents.
	if _, _, err := as.SetSurfaceVerdict(task.ID, "www-cert.example.test/paynow", VerdictVerified, "finding"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddIntent(map[string]any{"summary": "retest paynow"}, 5, []int64{openAsset}, "planner"); err != nil {
		t.Fatalf("verified surface refused new intent: %v", err)
	}
}
