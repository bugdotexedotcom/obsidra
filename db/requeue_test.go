package db

import "testing"

// TestRequeueInterruptedIntents: shutdown returns running intents of live tasks to the
// frontier, but leaves paused tasks alone (their resume path owns them).
func TestRequeueInterruptedIntents(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	live, err := d.CreateTask("live task", "requeue", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	paused, err := d.CreateTask("paused task", "requeue", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id IN ($1,$2)`, live.ExplorationID, paused.ExplorationID)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id IN ($1,$2)`, live.ID, paused.ID)
	})
	if _, err := d.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, paused.ID); err != nil {
		t.Fatal(err)
	}
	liveIntent, err := d.Exploration(live.ExplorationID).AddNode("intent", map[string]any{"summary": "running"}, 0, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	pausedIntent, err := d.Exploration(paused.ExplorationID).AddNode("intent", map[string]any{"summary": "running"}, 0, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	n, err := d.RequeueInterruptedIntents(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if n < 1 {
		t.Fatalf("requeued %d, want >=1", n)
	}
	liveNode, _ := d.Exploration(live.ExplorationID).GetNode(liveIntent)
	if liveNode == nil || liveNode.State != "open" {
		t.Fatalf("live intent state = %+v, want open", liveNode)
	}
	pausedNode, _ := d.Exploration(paused.ExplorationID).GetNode(pausedIntent)
	if pausedNode == nil || pausedNode.State != "running" {
		t.Fatalf("paused intent state = %+v, want untouched running", pausedNode)
	}
}
