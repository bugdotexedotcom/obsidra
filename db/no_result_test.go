package db

import (
	"context"
	"testing"
	"time"
)

func noResultDB(t *testing.T) *DB {
	t.Helper()
	return openScratchDB(t, "_noresult_it")
}

// TestNoResultWindowPersistsAndNormalizes: the configured idle window survives
// creation and is floored so a sub-minute window cannot stop a task immediately.
func TestNoResultWindowPersistsAndNormalizes(t *testing.T) {
	d := noResultDB(t)
	task, err := d.CreateTaskWithOptions("idle window", "goal", TaskCreateOptions{NoResultSeconds: 90})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	if task.NoResultSeconds != 90 {
		t.Fatalf("NoResultSeconds = %d, want 90", task.NoResultSeconds)
	}
	short, err := d.CreateTaskWithOptions("short window", "goal", TaskCreateOptions{NoResultSeconds: 30})
	if err != nil {
		t.Fatal(err)
	}
	if short.NoResultSeconds != 60 {
		t.Fatalf("30s window = %d, want it floored to 60", short.NoResultSeconds)
	}
}

// TestQualifyingFindingsAndCheckpoint: only real findings count, and the
// checkpoint can be claimed exactly once so two coordinators cannot both stop the
// task.
func TestQualifyingFindingsAndCheckpoint(t *testing.T) {
	d := noResultDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("checkpoint", "goal", TaskCreateOptions{NoResultSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := d.LastQualifyingFindingAt(ctx, task.ID); err != nil || ok {
		t.Fatalf("fresh task last finding = (_, %v, %v), want none", ok, err)
	}
	if claimed, err := d.ClaimNoResultCheckpoint(ctx, task.ID); err != nil || !claimed {
		t.Fatalf("first claim = (%v, %v), want true", claimed, err)
	}
	if claimed, err := d.ClaimNoResultCheckpoint(ctx, task.ID); err != nil || claimed {
		t.Fatalf("second claim = (%v, %v), want false", claimed, err)
	}

	other, err := d.CreateTaskWithOptions("findings", "goal", TaskCreateOptions{NoResultSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO findings(task_id, vulnclass, severity, summary, worker, status)
VALUES($1, 'idor', 'high', 'a finding', 'worker', 'pending')`, other.ID); err != nil {
		t.Fatalf("insert finding: %v", err)
	}
	last, ok, err := d.LastQualifyingFindingAt(ctx, other.ID)
	if err != nil || !ok {
		t.Fatalf("last finding = (%v, %v, %v)", last, ok, err)
	}
	if time.Since(last) > time.Minute {
		t.Fatalf("last finding %v is too old", last)
	}
	if _, err := d.Exec(`INSERT INTO findings(task_id, vulnclass, severity, summary, worker, status)
VALUES($1, 'idor', 'high', 'false positive', 'worker', 'false_positive')`, other.ID); err != nil {
		t.Fatal(err)
	}
	after, ok, err := d.LastQualifyingFindingAt(ctx, other.ID)
	if err != nil || !ok || after.Sub(last) < 0 {
		t.Fatalf("a false positive moved the checkpoint: (%v, %v, %v)", after, ok, err)
	}
	if checked, err := d.NoResultChecked(ctx, task.ID); err != nil || !checked {
		t.Fatalf("NoResultChecked = (%v, %v), want true after the claim", checked, err)
	}
}
