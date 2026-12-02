package db

import (
	"context"
	"testing"
)

// The coverage ledger: an intent that completes must mark its class against the
// canonical inputs of the routes it was anchored to, idempotently — before this write
// path existed, tested_classes was a schema column no code ever wrote.
func TestMarkInputsTestedForIntent(t *testing.T) {
	d := openScratchDB(t, "_canonical_ledger_it")
	// The goal names the test host: a scope-less task authorizes only hosts its
	// own description/goal names (explicit-target fallback), and ingest refuses
	// anything else.
	task, err := d.CreateTask("ledger", "Test https://api.example.com/api", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) }()

	routeID, err := d.IngestCanonicalEndpoint(context.Background(), task.ID, nil,
		"https://api.example.com/api/v3/145681539/products", "GET", "test", []map[string]any{{"name": "id", "location": "query"}})
	if err != nil {
		t.Fatal(err)
	}
	// Anchor the intent to an asset, then link the route to that asset.
	assetID, err := d.Assets().UpsertEndpoint(UpsertEndpointReq{
		URL: "https://api.example.com/api/v3/145681539/products", Method: "GET", TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE canonical_routes SET asset_id=$1 WHERE id=$2`, assetID, routeID); err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddNode(KindIntent, map[string]any{"summary": "test idor on the products route"}, 0, "open", "planner", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}

	n, err := d.MarkInputsTestedForIntent(context.Background(), task.ID, intentID, "idor")
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no canonical input was marked tested")
	}
	untested, err := d.UntestedCanonicalInputs(context.Background(), task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(untested) != 0 {
		t.Fatalf("untested inputs remain: %+v", untested)
	}
	// Idempotent: a second mark with the same class is a no-op, with a new class it unions.
	if _, err := d.MarkInputsTestedForIntent(context.Background(), task.ID, intentID, "idor"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.MarkInputsTestedForIntent(context.Background(), task.ID, intentID, "sqli"); err != nil {
		t.Fatal(err)
	}
	var classes stringArray
	if err := d.QueryRow(`SELECT tested_classes FROM canonical_inputs WHERE route_id=$1`, routeID).Scan(&classes); err != nil {
		t.Fatal(err)
	}
	if len(classes) != 2 {
		t.Fatalf("tested_classes = %v, want [idor sqli]", classes)
	}
}

func TestScoreWildcardHostRanksStagingAndUntestedAuthHosts(t *testing.T) {
	flagship := WildcardHostScore{
		Authority:      "www.target.com",
		TotalRoutes:    12,
		AuthRoutes:     0,
		TotalInputs:    2,
		UntestedInputs: 1,
		ObjectIDInputs: 0,
	}
	stagingAPI := WildcardHostScore{
		Authority:      "staging-admin-api.target.com",
		TotalRoutes:    8,
		AuthRoutes:     5,
		TotalInputs:    14,
		UntestedInputs: 10,
		ObjectIDInputs: 4,
	}
	ScoreWildcardHost(&flagship)
	ScoreWildcardHost(&stagingAPI)
	if stagingAPI.Score <= flagship.Score {
		t.Fatalf("expected staging-admin-api (%d) > www (%d)", stagingAPI.Score, flagship.Score)
	}
	if len(stagingAPI.NoveltyTags) < 3 {
		t.Fatalf("expected novelty tags [staging admin api], got %v", stagingAPI.NoveltyTags)
	}
	if len(flagship.NoveltyTags) != 0 {
		t.Fatalf("expected no novelty tags for www.target.com, got %v", flagship.NoveltyTags)
	}
}

func TestTemplatePathAndDeriveCanonicalCollapsesPrefixedObjectIDs(t *testing.T) {
	cases := []struct {
		raw      string
		wantPath string
		wantObj  bool
	}{
		{"https://api.example.com/v1/work-orders/WO_2da66aa2b7027d0a", "/v1/work-orders/{id}", true},
		{"https://api.example.com/v1/agreements/AGR-d54f72a71b8a/claims", "/v1/agreements/{id}/claims", true},
		{"https://api.example.com/v1/customers/cus_9s6XKzkNRiz8i3", "/v1/customers/{id}", true},
		{"https://api.example.com/v1/rounds/round_c8fec161/status", "/v1/rounds/{id}/status", true},
		{"https://api.example.com/v1/users/user_01J8X9A2B3C4", "/v1/users/{id}", true},
		// Normal route words MUST NOT be collapsed.
		{"https://api.example.com/v1/me/api-credentials", "/v1/me/api-credentials", false},
		{"https://api.example.com/v1/work-orders/export_summary", "/v1/work-orders/export_summary", false},
	}
	for _, tc := range cases {
		_, gotPath, inputs := DeriveCanonicalRouteAndInputs(tc.raw, "GET", nil)
		if gotPath != tc.wantPath {
			t.Fatalf("DeriveCanonicalRouteAndInputs(%q) path = %q, want %q", tc.raw, gotPath, tc.wantPath)
		}
		hasObj := false
		for _, in := range inputs {
			if in.IsObjectID && in.Location == "path" {
				hasObj = true
			}
		}
		if hasObj != tc.wantObj {
			t.Fatalf("DeriveCanonicalRouteAndInputs(%q) hasObj = %v, want %v (inputs=%+v)", tc.raw, hasObj, tc.wantObj, inputs)
		}
	}
}
