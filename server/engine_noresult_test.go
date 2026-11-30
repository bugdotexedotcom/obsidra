package server

import (
	"context"
	"strconv"
	"testing"
	"time"

	"obsidra/db"
)

// TestNoResultDue: the idle checkpoint fires when a task has had no qualifying
// finding for the configured window, a new finding resets it, a claimed
// checkpoint stays claimed, and the feature is off at zero.
func TestNoResultDue(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	ctx := context.Background()
	d := m.pg
	task, err := d.CreateTaskWithOptions("idle due", "goal", db.TaskCreateOptions{NoResultSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	// Registered after Close's cleanup, so it runs first, while the pool is open.
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	e := &Engine{m: m}
	stale := &Task{
		ID: strconv.FormatInt(task.ID, 10), CreatedAt: time.Now().Add(-2 * time.Minute).Unix(),
		NoResultSeconds: 60,
	}
	if due, err := e.noResultDue(ctx, stale); err != nil || !due {
		t.Fatalf("noResultDue(stale) = (%v, %v), want true", due, err)
	}
	if due, err := e.noResultDue(ctx, &Task{ID: stale.ID, CreatedAt: stale.CreatedAt}); err != nil || due {
		t.Fatalf("noResultDue(window 0) = (%v, %v), want false", due, err)
	}

	if _, err := d.Exec(`INSERT INTO findings(task_id, vulnclass, severity, summary, worker, status)
VALUES($1, 'idor', 'high', 'fresh finding', 'worker', 'pending')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if due, err := e.noResultDue(ctx, stale); err != nil || due {
		t.Fatalf("noResultDue(fresh finding) = (%v, %v), want false", due, err)
	}

	if claimed, err := d.ClaimNoResultCheckpoint(ctx, task.ID); err != nil || !claimed {
		t.Fatalf("claim = (%v, %v)", claimed, err)
	}
	if due, err := e.noResultDue(ctx, stale); err != nil || due {
		t.Fatalf("noResultDue(after claim) = (%v, %v), want false", due, err)
	}
}
