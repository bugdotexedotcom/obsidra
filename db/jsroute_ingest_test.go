package db

import "testing"

// TestIngestRouteAssets: mined routes become endpoint assets linked to the task and
// re-ingesting does not duplicate them.
func TestIngestRouteAssets(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("js-routes", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	routes := []string{"/mfa/api/profile", "/router/api/kiosks", "/patronportal/onboarding/v1/enrollment/ssn"}
	n, err := d.IngestRouteAssets(task.ID, "cert-api.portal.example.test", routes)
	if err != nil || n != 3 {
		t.Fatalf("ingest = %d,%v want 3", n, err)
	}
	count := func() int {
		var c int
		if err := d.QueryRow(`SELECT count(*) FROM assets a JOIN task_asset_links l ON l.asset_id=a.id
WHERE l.task_id=$1 AND a.type='endpoint' AND a.url LIKE 'https://cert-api.portal.example.test/%'`, task.ID).Scan(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	if got := count(); got != 3 {
		t.Fatalf("endpoint assets = %d, want 3", got)
	}
	if _, err := d.IngestRouteAssets(task.ID, "cert-api.portal.example.test", routes); err != nil {
		t.Fatal(err)
	}
	if got := count(); got != 3 {
		t.Fatalf("after re-ingest endpoint assets = %d, want 3", got)
	}
}
