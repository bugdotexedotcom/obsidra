package server

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"

	"obsidra/agent"
	"obsidra/db"
)

// newGoalsFixture gives a manager plus the slice of Server the goal-seeding paths need
// (engine + live context), without New()'s background goroutine set. That is deliberate: the
// restore loop iterates every task in the shared database, so the tests exercise the seeding
// decision directly instead of dragging unrelated leftover tasks into a live engine.
func newGoalsFixture(t *testing.T) (*Server, *Manager) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, chatBusy: map[string]bool{}}
	t.Cleanup(func() {
		for _, task := range m.List() {
			s.engine.StopTask(task.ID)
		}
		cancel()
		m.Close()
	})
	return s, m
}

// newGoalTask creates a real task with no goal nodes, the state a restart can leave behind.
func newGoalTask(t *testing.T, m *Manager, description, goal string) *Task {
	t.Helper()
	task, err := m.CreateTask(description, goal, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	return task
}

// goalNodes lists the task's goal nodes.
func goalNodes(t *testing.T, task *Task) []*db.Node {
	t.Helper()
	goals, err := task.Store.ListByKind(db.KindGoal, 20)
	if err != nil {
		t.Fatalf("list goals: %v", err)
	}
	return goals
}

// engineStarted reports whether the engine has a runtime for the task (i.e. its loop runs).
func engineStarted(s *Server, task *Task) bool {
	s.engine.runtimeMu.Lock()
	defer s.engine.runtimeMu.Unlock()
	_, ok := s.engine.runtimes[task.ID]
	return ok
}

// goalNodeText reads the text a seeded goal node carries.
func goalNodeText(t *testing.T, node *db.Node) string {
	t.Helper()
	payload := map[string]any{}
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatalf("decode goal payload: %v", err)
	}
	text, _ := payload["text"].(string)
	return text
}

// Re-running the seeding pass must not duplicate goals: it runs from admission, from the
// restart reseed, and could run from a retried admission, and every duplicate is a goal the
// planner has to judge.
func TestCreateGoalsIsIdempotent(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	// A targets-only description takes the deterministic default-goal path, no LLM call.
	task := newGoalTask(t, m, "target.example", "")

	first := (&Server{}).createGoals(context.Background(), task, nil)
	if len(first) != 1 {
		t.Fatalf("first seeding produced %d specs, want 1", len(first))
	}
	if goals := goalNodes(t, task); len(goals) != 1 {
		t.Fatalf("after first seeding goals = %d, want 1", len(goals))
	}
	second := (&Server{}).createGoals(context.Background(), task, nil)
	if len(second) != 0 {
		t.Fatalf("re-seeding produced %d specs, want none", len(second))
	}
	if goals := goalNodes(t, task); len(goals) != 1 {
		t.Fatalf("re-seeding duplicated goals: %d, want 1", len(goals))
	}
	if text := goalNodeText(t, goalNodes(t, task)[0]); text != agent.DefaultHuntGoal {
		t.Fatalf("goal text = %q, want the default hunt goal", text)
	}
}

// A restored task with no goals must have them materialized before it resumes, exactly once,
// and the seeding pass must NOT start the engine: the restore loop decides separately whether
// the task may run (a paused task must stay idle).
func TestSeedRestoredGoalsSeedsAGoalLessTaskOnceAndDoesNotStartTheEngine(t *testing.T) {
	s, m := newGoalsFixture(t)
	task := newGoalTask(t, m, "target.example", "")
	if goals := goalNodes(t, task); len(goals) != 0 {
		t.Fatalf("fixture task already has %d goals", len(goals))
	}

	if !s.seedRestoredGoals(task) {
		t.Fatal("a goal-less restored task was resumed without seeding its goals")
	}
	if engineStarted(s, task) {
		t.Fatal("seeding started the engine; the restore loop owns that decision")
	}
	goals := goalNodes(t, task)
	if len(goals) != 1 {
		t.Fatalf("after the reseed goals = %d, want 1", len(goals))
	}
	if text := goalNodeText(t, goals[0]); text != agent.DefaultHuntGoal {
		t.Fatalf("reseeded goal text = %q, want the default hunt goal", text)
	}
	// A second restore pass (a repeated call, or the idempotent seeding pass running again)
	// must add nothing.
	if s.seedRestoredGoals(task) {
		t.Fatal("a task that already has goals was seeded again")
	}
	if got := len(goalNodes(t, task)); got != 1 {
		t.Fatalf("second seeding duplicated goals: %d, want 1", got)
	}
	if engineStarted(s, task) {
		t.Fatal("a no-op seeding pass started the engine")
	}
}

// There is nothing to derive goals from when the task carries no goal and no description; such
// a task must resume normally rather than loop through a seeding pass that can do nothing.
func TestSeedRestoredGoalsIgnoresTasksWithNothingToDeriveFrom(t *testing.T) {
	s, m := newGoalsFixture(t)
	task := newGoalTask(t, m, "target.example", "")
	// Blank the in-memory text the way a legacy row with neither field would arrive.
	task.Goal, task.Description = "", ""
	if s.seedRestoredGoals(task) {
		t.Fatal("a task with no goal and no description was seeded")
	}
	if goals := goalNodes(t, task); len(goals) != 0 {
		t.Fatalf("a textless task grew %d goals", len(goals))
	}
}
