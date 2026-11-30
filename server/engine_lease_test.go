package server

import (
	"context"
	"testing"
	"time"
)

// TestReclaimStaleIntentsRecoversACrashedRun: the crash-recovery half of the claim lease.
// A running intent whose heartbeat stopped (the process died) must go back to the frontier
// and wake the planner; a live intent must not be touched.
func TestReclaimStaleIntentsRecoversACrashedRun(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.PG() == nil {
		t.Skip("no database")
	}
	task, err := m.CreateTask("lease", "recover a crashed claim", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := task.Store
	staleID, err := store.AddIntent(map[string]any{"summary": "dead run"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	liveID, err := store.AddIntent(map[string]any{"summary": "live run"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := store.ClaimIntent(staleID, "worker-dead"); !ok {
		t.Fatal("claim stale")
	}
	if ok, _ := store.ClaimIntent(liveID, "worker-live"); !ok {
		t.Fatal("claim live")
	}
	// The dead worker's heartbeat stopped beyond the lease window.
	if _, err := m.PG().Exec(`UPDATE exploration_nodes SET heartbeat_at = now() - interval '10 minutes' WHERE id=$1`, staleID); err != nil {
		t.Fatal(err)
	}
	// The live worker keeps its lease current.
	if ok, err := store.HeartbeatIntent(liveID, "worker-live"); err != nil || !ok {
		t.Fatalf("live heartbeat = %v %v", ok, err)
	}

	eng := &Engine{}
	eng.reclaimStaleIntents(task)

	stale, err := store.GetNode(staleID)
	if err != nil {
		t.Fatal(err)
	}
	if stale.State != "open" || stale.Owner != "" {
		t.Fatalf("crashed claim = state %q owner %q, want open/unowned", stale.State, stale.Owner)
	}
	live, err := store.GetNode(liveID)
	if err != nil {
		t.Fatal(err)
	}
	if live.State != "running" || live.Owner != "worker-live" {
		t.Fatalf("live claim = state %q owner %q, must not be reclaimed", live.State, live.Owner)
	}
}

// TestReapIsRateLimited: the reaper runs on the idle worker tick, so it must not issue a
// query on every single loop iteration.
func TestReapIsRateLimited(t *testing.T) {
	eng := &Engine{}
	if !eng.reapDue("task-a") {
		t.Fatal("the first reap must be allowed")
	}
	if eng.reapDue("task-a") {
		t.Fatal("a second reap inside the interval must be suppressed")
	}
	if !eng.reapDue("task-b") {
		t.Fatal("rate limiting must be per task")
	}
	// After the interval it is allowed again.
	eng.reapLast.Store("task-a", time.Now().Add(-2*intentReapInterval))
	if !eng.reapDue("task-a") {
		t.Fatal("a reap after the interval must be allowed")
	}
}

// TestReaperLoopReclaimsWithoutWorkerActivity: task 498 stalled because the reaper only
// ran on an idle worker tick, so four wedged workers meant phantom 'running' intents
// forever. The independent reaper loop must reclaim an expired claim by itself.
func TestReaperLoopReclaimsWithoutWorkerActivity(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.PG() == nil {
		t.Skip("no database")
	}
	task, err := m.CreateTask("reaper-independent", "reclaim without workers", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := task.Store
	id, err := store.AddIntent(map[string]any{"summary": "wedged run"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := store.ClaimIntent(id, "work#1"); !ok {
		t.Fatal("claim")
	}
	if _, err := m.PG().Exec(`UPDATE exploration_nodes SET heartbeat_at = now() - interval '10 minutes' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	prev := intentReapInterval
	intentReapInterval = 25 * time.Millisecond
	t.Cleanup(func() { intentReapInterval = prev })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng := &Engine{m: m}
	go eng.reaperLoop(ctx, task)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		node, err := store.GetNode(id)
		if err != nil {
			t.Fatal(err)
		}
		if node.State == "open" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("independent reaper never reclaimed the wedged intent")
}
