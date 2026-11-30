package server

import (
	"strconv"
	"testing"
	"time"
)

// reviveTask seeds a task, gives it a spent timeout budget, marks it terminal, and then
// revives it through the same admission path a follow-up uses.
func reviveTask(t *testing.T, m *Manager, terminal string) (*Task, taskLifecycleState) {
	t.Helper()
	rec, err := m.CreateTask("revival "+terminal, "prove the clock resets", nil, 3600, 0)
	if err != nil {
		t.Fatal(err)
	}
	// First run happened long ago and its budget was already consumed: the deadline is in
	// the past, exactly like a task that ran to its wall-clock limit before finishing.
	pastFirst := time.Now().Add(-3 * time.Hour)
	pastDeadline := time.Now().Add(-2 * time.Hour)
	if _, err := m.PG().Exec(`UPDATE tasks SET first_run_at=$2, deadline_at=$3, status=$4, completed_at=now() WHERE id=$1`,
		rec.ID, pastFirst, pastDeadline, terminal); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyTaskAdmission(rec.ID, terminal, "running", false, "resume", false); err != nil {
		t.Fatal(err)
	}
	revived, ok := m.Task(rec.ID)
	if !ok {
		t.Fatal("the revived task is missing from the manager")
	}
	return revived, revived.lifecycleSnapshot()
}

// TestRevivedTaskGetsAFreshRunClock: a task that finished, failed or timed out and is then
// revived with more work must not keep the previous run's spent deadline. The upstream platform
// v1.0.5 fixed exactly this for done/failed/timeout: keeping the old clock cut the next
// worker's budget to the remaining seconds, which was often already zero.
func TestRevivedTaskGetsAFreshRunClock(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.PG() == nil {
		t.Skip("no database")
	}

	for _, terminal := range []string{"done", "failed", "timeout"} {
		t.Run(terminal, func(t *testing.T) {
			_, got := reviveTask(t, m, terminal)
			if got.FirstRunAt != 0 {
				t.Fatalf("%s revival kept first_run_at=%d; the next run must stamp its own", terminal, got.FirstRunAt)
			}
			if got.DeadlineAt != 0 {
				t.Fatalf("%s revival kept deadline_at=%d; a spent deadline silently starves the next run", terminal, got.DeadlineAt)
			}
		})
	}

	// And the next real run must then receive the FULL configured budget, not the stale one.
	t.Run("full budget after revival", func(t *testing.T) {
		task, _ := reviveTask(t, m, "failed")
		numeric, err := strconv.ParseInt(task.ID, 10, 64)
		if err != nil {
			t.Fatalf("task id %q: %v", task.ID, err)
		}
		deadline, err := m.PG().StampFirstRun(numeric, 3600)
		if err != nil {
			t.Fatal(err)
		}
		if deadline == nil {
			t.Fatal("the revived run got no deadline at all")
		}
		remaining := time.Until(*deadline)
		if remaining < 55*time.Minute {
			t.Fatalf("revived run budget = %v, want the full 3600s budget", remaining)
		}
	})
}
