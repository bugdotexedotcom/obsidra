package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func reviewDB(t *testing.T) *DB {
	t.Helper()
	return openScratchDB(t, "_review_it")
}

// TestTaskReviewRecordsSettledState: the review captures what was left open,
// what was confirmed and what was found, and can be read back exactly as stored.
func TestTaskReviewRecordsSettledState(t *testing.T) {
	d := reviewDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("review", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO findings(task_id, vulnclass, severity, summary, worker, status)
VALUES($1, 'idor', 'high', 'real', 'worker', 'pending')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO findings(task_id, vulnclass, severity, summary, worker, status)
VALUES($1, 'idor', 'high', 'noise', 'worker', 'false_positive')`, task.ID); err != nil {
		t.Fatal(err)
	}
	built, err := d.BuildTaskReview(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if built.QualifyingFindings != 1 || built.FalsePositives != 1 {
		t.Fatalf("counts = %+v", built)
	}
	recorded, err := d.RecordTaskReview(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if recorded.ReviewedAt.IsZero() {
		t.Fatal("review has no timestamp")
	}
	got, err := d.GetTaskReview(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, recorded) {
		t.Fatalf("stored review = %+v, want %+v", got, recorded)
	}
	// Re-recording replaces instead of duplicating.
	again, err := d.RecordTaskReview(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if again.TaskID != task.ID {
		t.Fatalf("second record = %+v", again)
	}
	if _, err := d.GetTaskReview(ctx, 999999); !errors.Is(err, sql.ErrNoRows) && !strings.Contains(err.Error(), "no rows") {
		t.Fatalf("unknown task review error = %v", err)
	}
}

// TestTaskReviewCountsGoalsAndFacts: the goals/facts columns read the exploration
// node states, so a review shows dangling goals after settlement.
func TestTaskReviewCountsGoalsAndFacts(t *testing.T) {
	d := reviewDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("goals", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var explorationID int64
	if err := d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, task.ID).Scan(&explorationID); err != nil {
		t.Fatal(err)
	}
	insertNode := func(kind, state string) {
		payload, _ := json.Marshal(map[string]any{"title": "node"})
		if _, err := d.Exec(`INSERT INTO exploration_nodes(exploration_id, kind, payload, state) VALUES($1,$2,$3,$4)`,
			explorationID, kind, payload, state); err != nil {
			t.Fatal(err)
		}
	}
	insertNode("goal", "open")
	insertNode("goal", "met")
	insertNode("fact", "confirmed")
	built, err := d.BuildTaskReview(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if built.OpenGoals != 1 || built.MetGoals != 1 || built.ConfirmedFacts != 1 {
		t.Fatalf("goal/fact counts = %+v", built)
	}
}
