package db

import (
	"encoding/json"
	"fmt"
	"testing"
)

// TestTaskCoverageCountsObservedTemplates: the coverage payload must carry the number
// of distinct (host, method, template) request shapes, not only asset anchoring.
func TestTaskCoverageCountsObservedTemplates(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("coverage-templates", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var expID int64
	if err := d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, task.ID).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	details := []string{
		"host=lab method=GET template=/login status=200",
		"host=lab method=GET template=/login status=404",
		"host=lab method=POST template=/transfer status=200",
		"host=lab method=GET template=/blog status=200",
		"no host here",
	}
	for _, detail := range details {
		payload, _ := json.Marshal(map[string]any{"detail": detail})
		if _, err := d.Exec(`INSERT INTO exploration_nodes(exploration_id,kind,payload,state,origin) VALUES($1,'fact',$2,'confirmed','observation')`, expID, string(payload)); err != nil {
			t.Fatal(err)
		}
	}
	cov, err := d.Assets().TaskCoverage(task.ID, expID)
	if err != nil {
		t.Fatal(err)
	}
	if cov.ObservedTemplates != 3 {
		t.Fatalf("observed templates = %d, want 3", cov.ObservedTemplates)
	}
	// The task page reads TaskCoverageWithSources, not TaskCoverage: both paths must
	// report the route-level figure or the UI silently shows 0.
	live, err := d.Assets().TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if live.ObservedTemplates != 3 {
		t.Fatalf("live coverage observed templates = %d, want 3", live.ObservedTemplates)
	}
	_ = fmt.Sprint(cov)
}
