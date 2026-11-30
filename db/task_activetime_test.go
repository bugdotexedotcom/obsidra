package db

import (
	"context"
	"testing"
	"time"
)

// TestPauseFreezesActiveTime: run duration must count time the task worked, so a
// pause closes the current span into active_seconds and stops the clock; a resume
// opens a new span. Without this, a task paused overnight reported the paused hours
// as run time.
func TestPauseFreezesActiveTime(t *testing.T) {
	d := costDB(t)
	task, err := d.CreateTaskWithOptions("dur", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// A fresh task is running: its clock is open.
	if at, err := d.ActiveSecondsByExploration(); err != nil {
		t.Fatal(err)
	} else if got := at[task.ExplorationID]; got.Since == 0 {
		t.Fatalf("a new task must have an open clock, got %+v", got)
	}

	// Let the task "run" for a moment so pausing has something to bank.
	time.Sleep(1100 * time.Millisecond)

	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	first, err := d.ActiveSecondsByExploration()
	if err != nil {
		t.Fatal(err)
	}
	span := first[task.ExplorationID]
	if span.Since != 0 {
		t.Fatalf("a paused task must not have an open clock: %+v", span)
	}
	// The span that ran before the pause must have been banked, not discarded:
	// without this check, deleting the accumulation still passes every assertion below.
	if span.Seconds < 1 {
		t.Fatalf("pausing must bank the elapsed running span, got %v seconds", span.Seconds)
	}
	if pausedAt, _ := d.TaskPausedAt(task.ExplorationID); pausedAt == 0 {
		t.Fatal("pausing must record when it happened")
	}

	// Time passing while paused must not grow the number.
	time.Sleep(1100 * time.Millisecond)
	second, err := d.ActiveSecondsByExploration()
	if err != nil {
		t.Fatal(err)
	}
	if second[task.ExplorationID].Seconds > span.Seconds+0.05 {
		t.Fatalf("active time grew while paused: %v -> %v", span.Seconds, second[task.ExplorationID].Seconds)
	}

	// Resuming opens a new span; completing closes it.
	if err := d.SetPaused(task.ID, false); err != nil {
		t.Fatal(err)
	}
	resumed, _ := d.ActiveSecondsByExploration()
	if resumed[task.ExplorationID].Since == 0 {
		t.Fatal("resuming must reopen the clock")
	}
	if pausedAt, _ := d.TaskPausedAt(task.ExplorationID); pausedAt != 0 {
		t.Fatal("resuming must clear paused_at")
	}
	time.Sleep(1100 * time.Millisecond)
	if err := d.SetStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	done, _ := d.ActiveSecondsByExploration()
	if done[task.ExplorationID].Since != 0 {
		t.Fatalf("a finished task must close its clock: %+v", done[task.ExplorationID])
	}
	if done[task.ExplorationID].Seconds < 1 {
		t.Fatalf("the resumed span was not added on completion: %v", done[task.ExplorationID].Seconds)
	}
	_ = context.Background()
}
