package server

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"obsidra-sdk/harness"
	"obsidra-sdk/llm"

	"obsidra/agent"
)

func newGate(limit int) (steerHooks, *writeGate) {
	g := &writeGate{probed: new(atomic.Bool), wrote: new(atomic.Bool), nudges: new(atomic.Int64), limit: limit}
	return steerHooks{nudges: &atomic.Int64{}, limit: defaultEmptyTurnNudges, label: "worker-1 · #1", gate: g}, g
}

func normalSettlement() []llm.Message {
	return []llm.Message{{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}}
}

// The whole point: a run that probed and persisted nothing must not settle silently. It is
// pushed once or twice to write its result down, then allowed to stop.
func TestWriteGateNudgesProbeWithoutWrite(t *testing.T) {
	h, _ := newGate(2)
	h.PostToolUse(context.Background(), "Bash", nil, nil, false)
	h.PostToolUse(context.Background(), "WebFetch", nil, nil, false)

	for i := 1; i <= 2; i++ {
		prevent, blocking, _ := h.Stop(context.Background(), normalSettlement())
		if prevent {
			t.Fatal("the gate must not hard-stop the run")
		}
		if len(blocking) != 1 || blocking[0] != probedNoWriteNudge {
			t.Fatalf("nudge %d: blocking = %v", i, blocking)
		}
	}
	// Cap reached: settlement is allowed, and the run is not nudged again.
	prevent, blocking, _ := h.Stop(context.Background(), normalSettlement())
	if prevent || len(blocking) != 0 {
		t.Fatalf("past the cap the run must settle: prevent=%v blocking=%v", prevent, blocking)
	}
}

// A run that wrote a fact is done as far as this gate is concerned, even after probing.
func TestWriteGateSilentWhenSomethingWasWritten(t *testing.T) {
	h, g := newGate(2)
	h.PostToolUse(context.Background(), "Bash", nil, nil, false)
	h.PostToolUse(context.Background(), "record_fact", nil, nil, false)
	if !g.wrote.Load() {
		t.Fatal("record_fact must count as a write")
	}
	if _, blocking, _ := h.Stop(context.Background(), normalSettlement()); len(blocking) != 0 {
		t.Fatalf("a run that wrote must not be nudged: %v", blocking)
	}
}

// A run that only called write tools has nothing to be nudged about: nothing was probed.
func TestWriteGateSilentWhenOnlyWritesHappened(t *testing.T) {
	h, _ := newGate(2)
	h.PostToolUse(context.Background(), "report_finding", nil, nil, false)
	if _, blocking, _ := h.Stop(context.Background(), normalSettlement()); len(blocking) != 0 {
		t.Fatalf("write-only run nudged: %v", blocking)
	}
}

// An unwired gate (nil) keeps the old behaviour, and the empty-turn layer still wins when
// it already decided to nudge, so the two do not stack.
func TestWriteGateNilAndEmptyTurnInteraction(t *testing.T) {
	plain := steerHooks{nudges: &atomic.Int64{}, limit: defaultEmptyTurnNudges}
	if _, blocking, _ := plain.Stop(context.Background(), normalSettlement()); len(blocking) != 0 {
		t.Fatalf("an unwired gate must not nudge: %v", blocking)
	}
	h, _ := newGate(2)
	h.PostToolUse(context.Background(), "Bash", nil, nil, false)
	empty := []llm.Message{{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.ContentBlock{Type: llm.BlockThinking, Thinking: "hmm"}}}}
	_, blocking, _ := h.Stop(context.Background(), empty)
	if len(blocking) != 1 || blocking[0] != emptyTurnNudge {
		t.Fatalf("the empty-turn nudge must win over the write gate: %v", blocking)
	}
}

// The nudge must not invite fabrication: it names the honest exits.
func TestProbedNoWriteNudgeDoesNotInviteFabrication(t *testing.T) {
	for _, want := range []string{"record_fact", "insert_assets", "Do not invent a finding", "negative result"} {
		if !strings.Contains(probedNoWriteNudge, want) {
			t.Errorf("nudge must mention %q", want)
		}
	}
	if strings.Contains(probedNoWriteNudge, "upsert_asset") {
		t.Error("nudge must not reference nonexistent tool upsert_asset")
	}
	if strings.ContainsAny(probedNoWriteNudge, "\u2013\u2014") {
		t.Error("nudge must not contain typographic dashes")
	}
}

// The gate has to end the intent honestly, not just log. These cases pin when a run counts
// as having produced nothing versus keeping its own terminal meaning.
func TestWriteGateFailedVerdict(t *testing.T) {
	cases := []struct {
		name     string
		reason   harness.TerminalReason
		wrote    agent.WriteCounts
		probed   bool
		gateWrot bool
		nudges   int64
		limit    int
		want     bool
	}{
		// The case the gate exists for: normal finish, probes, nothing written, nudges spent.
		{"probed, nothing written, cap reached", "completed", agent.WriteCounts{}, true, false, 2, 2, true},
		// Still inside the nudge budget: the run is being pushed, not judged yet.
		{"probed, nothing written, budget left", "completed", agent.WriteCounts{}, true, false, 1, 2, false},
		// A write of any kind is a result.
		{"a fact was written", "completed", agent.WriteCounts{Facts: 1}, true, true, 2, 2, false},
		// No probes means the model answered in text; nothing to judge.
		{"no probes at all", "completed", agent.WriteCounts{}, false, false, 0, 2, false},
		// Cancelled or capped runs are not judged by this gate.
		{"max turns", "max_turns", agent.WriteCounts{}, true, false, 2, 2, false},
		{"timeout", "timeout", agent.WriteCounts{}, true, false, 2, 2, false},
		{"model error", "model_error", agent.WriteCounts{}, true, false, 2, 2, false},
		// A disabled gate never judges anything.
		{"gate off", "completed", agent.WriteCounts{}, true, false, 5, 0, false},
	}
	for _, c := range cases {
		g := &writeGate{probed: new(atomic.Bool), wrote: new(atomic.Bool), nudges: new(atomic.Int64), limit: c.limit}
		g.probed.Store(c.probed)
		g.wrote.Store(c.gateWrot)
		g.nudges.Store(c.nudges)
		got := writeGateFailed(c.reason, c.wrote, g)
		if got != c.want {
			t.Errorf("%s: writeGateFailed = %v, want %v", c.name, got, c.want)
		}
	}
	// A nil gate is safe.
	if writeGateFailed("completed", agent.WriteCounts{}, nil) {
		t.Error("a nil gate must not fail a run")
	}
}
