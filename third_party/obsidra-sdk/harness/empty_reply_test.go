package harness

import (
	"strings"
	"testing"

	"obsidra-sdk/llm"
	"obsidra-sdk/permission"
	"obsidra-sdk/tool"
)

// emptyTurn is a model turn that ends normally without any text or tool call:
// exactly what makes a long autonomous run stall with nothing to show the user.
func emptyTurn() []llm.StreamEvent {
	return []llm.StreamEvent{
		{Type: llm.SEMessageDelta, StopReason: "end_turn"},
		{Type: llm.SEMessageStop},
	}
}

// TestEmptyReplyRecoveryContinuesWork: with the host requiring a final text and
// opting into recovery, an empty reply gets one recovery prompt and the model
// keeps its tools, so work continues instead of the run ending silently.
func TestEmptyReplyRecoveryContinuesWork(t *testing.T) {
	m := &scriptedModel{turns: [][]llm.StreamEvent{emptyTurn(), textTurn("done")}}
	in := QueryInput{
		Messages:                []llm.Message{llm.UserText("go")},
		Tools:                   tool.NewRegistry(tool.NewBash()),
		PermissionMode:          permission.ModeBypass,
		WorkingDir:              t.TempDir(),
		RequireFinalText:        true,
		ContinueAfterEmptyReply: true,
	}
	term := drain(t, in, QueryDeps{CallModel: m.call})
	if m.calls != 2 {
		t.Fatalf("model calls = %d, want 2 (empty reply then recovery)", m.calls)
	}
	if term.Reason != ReasonCompleted || term.Text != "done" {
		t.Fatalf("terminal = (%v, %q), want completed with the recovered text", term.Reason, term.Text)
	}
	found := false
	for _, msg := range term.Messages {
		for _, c := range msg.Content {
			if strings.Contains(c.Text, "previous turn ended without any text") {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("the recovery prompt was not injected into the conversation")
	}
}

// TestEmptyReplyWithoutOptionsEnds: without the option pair the historical
// behavior is unchanged; an empty reply completes the run.
func TestEmptyReplyWithoutOptionsEnds(t *testing.T) {
	m := &scriptedModel{turns: [][]llm.StreamEvent{emptyTurn(), textTurn("never reached")}}
	in := QueryInput{Tools: tool.NewRegistry(tool.NewBash()), PermissionMode: permission.ModeBypass, WorkingDir: t.TempDir()}
	term := drain(t, in, QueryDeps{CallModel: m.call})
	if m.calls != 1 || term.Text != "" {
		t.Fatalf("calls=%d text=%q, want a single empty completion", m.calls, term.Text)
	}
}

// TestEmptyReplyRecoveryIsBounded: a model that keeps returning nothing must
// not keep the run alive forever; recoveries are capped.
func TestEmptyReplyRecoveryIsBounded(t *testing.T) {
	m := &scriptedModel{turns: [][]llm.StreamEvent{emptyTurn(), emptyTurn(), emptyTurn(), emptyTurn()}}
	in := QueryInput{
		Tools:                   tool.NewRegistry(tool.NewBash()),
		PermissionMode:          permission.ModeBypass,
		WorkingDir:              t.TempDir(),
		RequireFinalText:        true,
		ContinueAfterEmptyReply: true,
	}
	term := drain(t, in, QueryDeps{CallModel: m.call})
	if want := 1 + maxEmptyReplyRecoveries; m.calls != want {
		t.Fatalf("model calls = %d, want %d", m.calls, want)
	}
	if term.Reason != ReasonCompleted || term.Text != "" {
		t.Fatalf("terminal = (%v, %q), want a plain completion after the cap", term.Reason, term.Text)
	}
}

// TestEmptyReplyRecoveryResetsAfterToolTurn: a productive turn renews the
// recovery budget, so an occasional blank turn does not exhaust it for the whole
// run.
func TestEmptyReplyRecoveryResetsAfterToolTurn(t *testing.T) {
	m := &scriptedModel{turns: [][]llm.StreamEvent{
		emptyTurn(),
		toolTurn("a", "Bash", `{"command":"echo 1"}`),
		emptyTurn(),
		textTurn("done"),
	}}
	in := QueryInput{
		Tools:                   tool.NewRegistry(tool.NewBash()),
		PermissionMode:          permission.ModeBypass,
		WorkingDir:              t.TempDir(),
		RequireFinalText:        true,
		ContinueAfterEmptyReply: true,
	}
	term := drain(t, in, QueryDeps{CallModel: m.call})
	if m.calls != 4 {
		t.Fatalf("model calls = %d, want 4", m.calls)
	}
	if term.Reason != ReasonCompleted || term.Text != "done" {
		t.Fatalf("terminal = (%v, %q)", term.Reason, term.Text)
	}
}

// TestEmptyReplyRecoveryNeedsRequireFinalText: recovery is part of the final-text
// contract; enabling it alone does not change behavior.
func TestEmptyReplyRecoveryNeedsRequireFinalText(t *testing.T) {
	m := &scriptedModel{turns: [][]llm.StreamEvent{emptyTurn(), textTurn("never reached")}}
	in := QueryInput{
		Tools:                   tool.NewRegistry(tool.NewBash()),
		PermissionMode:          permission.ModeBypass,
		WorkingDir:              t.TempDir(),
		ContinueAfterEmptyReply: true,
	}
	term := drain(t, in, QueryDeps{CallModel: m.call})
	if m.calls != 1 {
		t.Fatalf("model calls = %d, want 1 without RequireFinalText", m.calls)
	}
	if term.Text != "" {
		t.Fatalf("text = %q", term.Text)
	}
}
