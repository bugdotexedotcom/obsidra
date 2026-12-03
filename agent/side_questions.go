package agent

import (
	"context"
	"strconv"
	"strings"

	"obsidra-sdk/agentcore"
	"obsidra/sidequestion"
)

// sideParentFromRun derives the side-channel parent for a run and normalises it to exactly
// one scope, mirroring the DB check constraint side_question_sessions_check:
//
//	conversation-scoped : conversation_id set, task/exploration/intent NULL
//	task-scoped         : task_id + exploration_id set, conversation NULL
//
// A task-triggered conversation run (session "conv-N" plus RunInfo{TaskID,ExplorationID})
// carries both; persisting both violated the constraint and produced thousands of
// "[btw] checkpoint persistence: ERROR ... SQLSTATE 23514" lines per hour. ok=false means
// the run has no usable scope, so no side channel is attached.
func sideParentFromRun(ctx context.Context) (sidequestion.Parent, bool) {
	ri := RunInfoFrom(ctx)
	p := sidequestion.Parent{TaskID: ri.TaskID, ExplorationID: ri.ExplorationID, IntentID: ri.IntentID}
	if strings.HasPrefix(ri.SessionID, "conv-") {
		p.ConversationID, _ = strconv.ParseInt(strings.TrimPrefix(ri.SessionID, "conv-"), 10, 64)
	}
	if p.ConversationID > 0 {
		// Conversation runs are conversation-scoped only. Task attribution stays in RunInfo
		// for the tools; it must not leak into the side-session row.
		return sidequestion.Parent{ConversationID: p.ConversationID}, true
	}
	if p.TaskID == 0 || p.ExplorationID == 0 {
		return sidequestion.Parent{}, false
	}
	return p, true
}

func attachSideCapture(ctx context.Context, opts *agentcore.Options) context.Context {
	p, ok := sideParentFromRun(ctx)
	if !ok {
		return ctx
	}
	ctx, opts.Deps = sidequestion.Attach(ctx, p, opts.Deps, opts.Provider)
	return ctx
}
