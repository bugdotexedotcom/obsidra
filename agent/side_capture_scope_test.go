package agent

import (
	"context"
	"testing"

	"obsidra/runctx"
)

// A task-triggered conversation run carries BOTH a conv- session id and task RunInfo.
// sidequestion.Parent must then be conversation-scoped ONLY: the DB check constraint
// side_question_sessions_check accepts exactly one scope (conversation XOR task+exploration).
// Live symptom this guards: "[btw] checkpoint persistence: ERROR: ... violates check
// constraint side_question_sessions_check (SQLSTATE 23514)" thousands of times per hour.
func TestSideParentFromConversationRunIsConversationScopedOnly(t *testing.T) {
	ctx := runctx.With(context.Background(), runctx.Info{
		SessionID:     "conv-1176",
		TaskID:        2536,
		ExplorationID: 2841,
		IntentID:      0,
	})
	p, ok := sideParentFromRun(ctx)
	if !ok {
		t.Fatal("expected a side-channel parent for a conversation run")
	}
	if p.ConversationID != 1176 {
		t.Fatalf("ConversationID = %d, want 1176", p.ConversationID)
	}
	if p.TaskID != 0 || p.ExplorationID != 0 || p.IntentID != 0 {
		t.Fatalf("conversation parent must not carry task scope, got task=%d exp=%d intent=%d",
			p.TaskID, p.ExplorationID, p.IntentID)
	}
}

// Worker/task runs (no conv- session) must keep the task+exploration scope.
func TestSideParentFromWorkerRunKeepsTaskScope(t *testing.T) {
	ctx := runctx.With(context.Background(), runctx.Info{
		SessionID:     "task-2536-exp-2841-worker-i9",
		TaskID:        2536,
		ExplorationID: 2841,
		IntentID:      9,
	})
	p, ok := sideParentFromRun(ctx)
	if !ok {
		t.Fatal("expected a side-channel parent for a worker run")
	}
	if p.TaskID != 2536 || p.ExplorationID != 2841 || p.IntentID != 9 || p.ConversationID != 0 {
		t.Fatalf("unexpected worker parent: %+v", p)
	}
}

// A run with neither a conversation session nor a full task scope has no side channel.
func TestSideParentWithoutScopeIsRejected(t *testing.T) {
	ctx := runctx.With(context.Background(), runctx.Info{SessionID: "orphan", TaskID: 7})
	if _, ok := sideParentFromRun(ctx); ok {
		t.Fatal("a run without conversation or task+exploration must not get a side channel (the DB constraint would reject it)")
	}
}
