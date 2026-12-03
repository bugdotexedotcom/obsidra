package server

import (
	"context"
	"testing"
)

// A paused task must never keep talking to its target. The target-state monitor
// used to keep issuing GET https://<host>/ every 60s for every paused task
// (observed live: nine paused engagements still probing real bounty targets
// while zero intents were running), because the loop only checked for a terminal
// status and Engine.Pause does not stop the task's routine goroutines.
func TestTargetStateTickSkipsProbeWhilePaused(t *testing.T) {
	e := NewEngine(nil)
	task := &Task{ID: "77"}
	e.Pause(task.ID, nil) // user pause: the monitor must stop contacting the target
	probes := 0
	probe := func(context.Context, *Task, string) { probes++ }

	host := e.targetStateTick(context.Background(), task, "app.example.test", probe)
	if probes != 0 {
		t.Fatalf("paused task probed its target %d time(s); pause must stop target contact", probes)
	}
	if host != "app.example.test" {
		// The host is retained so a resume probes immediately instead of waiting
		// for a later scope read.
		t.Fatalf("paused task lost its target host: %q", host)
	}

	// Unpause → the monitor must probe again.
	e.paused.Delete(task.ID)
	e.targetStateTick(context.Background(), task, host, probe)
	if probes != 1 {
		t.Fatalf("active task probe count = %d, want 1", probes)
	}
}
