package server

import (
	"context"
	"strconv"

	"obsidra/llmrec"
)

// Background analysis lanes (deep JS reverse engineering, cold component owner,
// goal derivation) run outside agentcore's per-intent session loop, so nothing
// attaches a session id to their context. Without an explicit tag their spend
// landed in llm_usage with task_id=” AND worker=” — measured live as 11,799
// calls averaging 38K input tokens ($8.66) that could not be attributed to any
// engagement or subsystem, which hid the js-deep-re retry loop behind a generic
// "other" line in the cost feed.
//
// analysisLLMContext attaches both halves of the attribution contract: the task
// registry id (empty for global callers = unattributed but honest, never a
// fabricated id) and the lane label the ledger groups it under.
func analysisLLMContext(ctx context.Context, taskID int64, worker string) context.Context {
	if taskID > 0 {
		ctx = llmrec.WithTaskID(ctx, strconv.FormatInt(taskID, 10))
	}
	return llmrec.WithWorker(ctx, worker)
}
