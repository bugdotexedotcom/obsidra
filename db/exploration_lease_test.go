package db

import (
	"context"
	"testing"
	"time"
)

// leaseStore returns an exploration store with one open intent.
func leaseStore(t *testing.T, d *DB) (*ExplorationStore, int64) {
	t.Helper()
	task, err := d.CreateTask("lease", "claim lease", nil, 0, 0)
	_ = task
	if err != nil {
		t.Fatal(err)
	}
	expID, err := d.CreateExploration("lease test", "claim lease")
	if err != nil {
		t.Fatal(err)
	}
	st := d.Exploration(expID)
	id, err := st.AddIntent(map[string]any{"summary": "test the lease"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	return st, id
}

// TestClaimStartsTheLease: a claim stamps claimed_at and heartbeat_at so the reaper can
// tell a live run from a dead one.
func TestClaimStartsTheLease(t *testing.T) {
	d := costDB(t)
	st, id := leaseStore(t, d)
	ok, err := st.ClaimIntent(id, "worker-1")
	if err != nil || !ok {
		t.Fatalf("claim = %v, %v", ok, err)
	}
	var claimed, beat *time.Time
	if err := d.QueryRow(`SELECT claimed_at, heartbeat_at FROM exploration_nodes WHERE id=$1`, id).Scan(&claimed, &beat); err != nil {
		t.Fatal(err)
	}
	if claimed == nil || beat == nil {
		t.Fatalf("claimed_at=%v heartbeat_at=%v, want both stamped", claimed, beat)
	}
}

// TestHeartbeatAndReclaim: a live claim survives the reaper (its heartbeat advances), a
// dead claim is returned to the frontier and can be claimed again, and a zero lease is
// refused instead of reclaiming everything.
func TestHeartbeatAndReclaim(t *testing.T) {
	d := costDB(t)
	ctx := context.Background()
	st, id := leaseStore(t, d)
	if ok, _ := st.ClaimIntent(id, "worker-1"); !ok {
		t.Fatal("claim failed")
	}

	// A fresh claim is not stale.
	if ids, err := st.ReclaimStaleIntents(time.Minute); err != nil || len(ids) != 0 {
		t.Fatalf("reclaimed a fresh claim: %v %v", ids, err)
	}
	// Another owner cannot heartbeat it, and the real owner can.
	if ok, _ := st.HeartbeatIntent(id, "someone-else"); ok {
		t.Fatal("a different owner refreshed the lease")
	}
	if ok, err := st.HeartbeatIntent(id, "worker-1"); err != nil || !ok {
		t.Fatalf("owner heartbeat = %v, %v", ok, err)
	}
	// Age the lease past the window, as a crashed process would.
	if _, err := d.ExecContext(ctx, `UPDATE exploration_nodes SET heartbeat_at = now() - interval '5 minutes' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if ids, err := st.ReclaimStaleIntents(time.Minute); err != nil || len(ids) != 1 || ids[0] != id {
		t.Fatalf("reclaim = %v, %v; want the stale intent", ids, err)
	}
	n, err := st.GetNode(id)
	if err != nil {
		t.Fatal(err)
	}
	if n.State != "open" || n.Owner != "" {
		t.Fatalf("reclaimed intent = state %q owner %q, want open with no owner", n.State, n.Owner)
	}
	// The reclaimed intent is claimable again, by anyone.
	if ok, _ := st.ClaimIntent(id, "worker-2"); !ok {
		t.Fatal("the reclaimed intent could not be claimed")
	}
	if _, err := st.ReclaimStaleIntents(0); err == nil {
		t.Fatal("a zero lease must be refused, not treated as reclaim-everything")
	}
}
