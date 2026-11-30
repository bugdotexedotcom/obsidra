package agent

import (
	"context"
	"encoding/json"
	"testing"

	"obsidra/db"
)

// TestCompletionGateBlocksProveGoalWithOpenWork is the regression for the AtomStore
// completion: with a broad goal and an open intent, prove_goal used to mark the goal met
// and the task complete. Now the last-goal proof is refused until the intent is closed.
func TestCompletionGateBlocksProveGoalWithOpenWork(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("completion gate integration", "Find as many exploitable security issues as possible.", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	store := d.Exploration(task.ExplorationID)

	goalID, err := store.AddNode(db.KindGoal, map[string]any{"text": "Find as many exploitable security issues as possible."}, 0, "open", "system", nil)
	if err != nil {
		t.Fatal(err)
	}
	factID, err := store.AddNode(db.KindFact, map[string]any{"summary": "test fact", "detail": "evidence"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := store.AddNode(db.KindIntent, map[string]any{"summary": "untested direction"}, 0, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.as = d.Assets()
	prove := ts.proveGoal()

	in, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": factID, "reason": "test"})
	res, err := prove.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("prove_goal completed while an intent was still open")
	}
	if g, _ := store.GetNode(goalID); g == nil || g.State == "met" {
		t.Fatalf("goal was marked met despite the open intent")
	}

	// Close the open intent: now the last-goal proof may complete.
	if err := store.SetNodeState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	res, err = prove.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("prove_goal still refused after the intent closed: %s", res.Flatten())
	}
	if !ts.GoalMet {
		t.Fatal("last goal met but GoalMet not set")
	}
}
