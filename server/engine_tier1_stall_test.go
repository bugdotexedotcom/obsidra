package server

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSteerHooksAutoStallNudgeFiresOnceAfterProbeThresholdWithoutWrites(t *testing.T) {
	gate := newWriteGate(defaultProbedNoWriteNudges, 3, 10*time.Minute)
	h := steerHooks{
		drain: func() (string, bool) { return "", false },
		gate:  gate,
	}

	// First 3 probes proceed normally.
	for i := 0; i < 3; i++ {
		blocked, _, _ := h.PreToolUse(context.Background(), "Bash", nil)
		if blocked {
			t.Fatalf("probe #%d unexpectedly blocked before threshold", i+1)
		}
		h.PostToolUse(context.Background(), "Bash", nil, nil, false)
	}

	// 4th probe hits the auto-stall nudge once.
	blocked, msg, _ := h.PreToolUse(context.Background(), "Bash", nil)
	if !blocked || !strings.Contains(msg, "[auto stall check]") {
		t.Fatalf("4th probe without write = (%v, %q), want auto stall check nudge", blocked, msg)
	}

	// Write tools are NEVER blocked by the stall nudge.
	blockedWrite, _, _ := h.PreToolUse(context.Background(), "record_fact", nil)
	if blockedWrite {
		t.Fatal("write tool record_fact must never be blocked by stall nudge")
	}

	// Nudge fires at most once per run.
	blockedAgain, _, _ := h.PreToolUse(context.Background(), "Bash", nil)
	if blockedAgain {
		t.Fatal("auto stall nudge must fire at most once per run")
	}
}

func TestSteerHooksAutoStallNudgeDisarmedOnceWorkerWrites(t *testing.T) {
	gate := newWriteGate(defaultProbedNoWriteNudges, 2, 10*time.Minute)
	h := steerHooks{
		drain: func() (string, bool) { return "", false },
		gate:  gate,
	}
	h.PostToolUse(context.Background(), "Bash", nil, nil, false)
	h.PostToolUse(context.Background(), "record_fact", nil, nil, false)
	h.PostToolUse(context.Background(), "Bash", nil, nil, false)

	if blocked, msg, _ := h.PreToolUse(context.Background(), "Bash", nil); blocked {
		t.Fatalf("worker that already wrote must not be stall-nudged: %q", msg)
	}
	if !gate.wrote.Load() {
		t.Fatal("expected wrote flag to be set")
	}
	// Ensure legacy gate without probeCount stays nil-safe.
	legacy := steerHooks{
		drain: func() (string, bool) { return "", false },
		gate:  &writeGate{probed: new(atomic.Bool), wrote: new(atomic.Bool), nudges: new(atomic.Int64), limit: 2},
	}
	if blocked, _, _ := legacy.PreToolUse(context.Background(), "Bash", nil); blocked {
		t.Fatal("legacy nil-probeCount gate must not block")
	}
}
