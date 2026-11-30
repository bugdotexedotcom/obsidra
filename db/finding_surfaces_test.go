package db

import (
	"context"
	"testing"
)

// TestSurfaceForURL: one granularity shared with the planner verdict tool.
func TestSurfaceForURL(t *testing.T) {
	cases := map[string]string{
		"https://cert-api.portal.example.test/mfa/api/profile": "cert-api.portal.example.test/mfa",
		"https://www-cert.example.test/DCPAdmin/api/Login":     "www-cert.example.test/dcpadmin",
		"https://www-cert.example.test/":                       "www-cert.example.test",
		"not a url":                                            "",
	}
	for raw, want := range cases {
		if got := SurfaceForURL(raw); got != want {
			t.Fatalf("SurfaceForURL(%q) = %q, want %q", raw, got, want)
		}
	}
}

// TestFindingAutoClosesSurface: recording a finding anchored on an endpoint closes its
// surface as verified automatically.
func TestFindingAutoClosesSurface(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("auto-verdict", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	assetID, err := as.UpsertEndpoint(UpsertEndpointReq{
		URL: "https://cert-api.portal.example.test/mfa/api/profile", Method: "POST", TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	in := RecordFindingInput{
		TaskID: task.ID, ExplorationID: 0, VulnClass: "auth-bypass", Name: "MFA profile takeover",
		Severity: "high", Summary: "s", Evidence: "e", Worker: "test", AssetIDs: []int64{assetID},
	}
	// ExplorationStore.RecordFinding stamps its own exploration; use the tx path with
	// the task's real exploration instead.
	store := d.Exploration(task.ExplorationID)
	if _, err := store.RecordFinding(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	var verdict string
	if err := d.QueryRow(`SELECT verdict FROM surface_verdict WHERE task_id=$1 AND surface=$2`,
		task.ID, "cert-api.portal.example.test/mfa").Scan(&verdict); err != nil {
		t.Fatalf("surface verdict not written: %v", err)
	}
	if verdict != VerdictVerified {
		t.Fatalf("verdict = %q, want verified", verdict)
	}
}
