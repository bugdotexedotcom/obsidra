package agent

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// TestSteerWorkNotRunningIsGuidance: the planner steered intents that had already
// finished and got a raw tool error ("intent 9610 has no running work right now").
// A finished intent is a normal race, not a failure: report it as guidance.
func TestSteerWorkNotRunningIsGuidance(t *testing.T) {
	res := steerWorkOutcome(9610, fmt.Errorf("%w: intent 9610 has no running work right now", ErrWorkNotRunning))
	if res.IsError {
		t.Fatalf("finished-intent steer reported a tool error: %q", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "no longer running") {
		t.Fatalf("guidance text missing: %q", res.Flatten())
	}
	// Other steer failures keep their error behaviour.
	res = steerWorkOutcome(7, errors.New("transport down"))
	if !res.IsError {
		t.Fatalf("a real steer failure was hidden: %q", res.Flatten())
	}
}
