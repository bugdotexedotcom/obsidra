package server

import (
	"context"
	"testing"

	"obsidra/llmrec"
)

// Background LLM lanes must carry their task id and lane label, otherwise their
// spend lands in the llm_usage <NO_TASK_ID>/<empty worker> bucket — measured live
// as 11,799 calls and $8.66 that could not be attributed to any engagement or
// subsystem, which hid the js-deep-re retry loop behind a generic "other" line.
func TestAnalysisLLMContextCarriesTaskAndWorker(t *testing.T) {
	ctx := analysisLLMContext(context.Background(), 2524, "js_deep_re")
	if got := llmrec.TaskIDFrom(ctx); got != "2524" {
		t.Fatalf("TaskIDFrom = %q, want 2524", got)
	}
	if got := llmrec.WorkerFrom(ctx); got != "js_deep_re" {
		t.Fatalf("WorkerFrom = %q, want js_deep_re", got)
	}

	// A zero task id (global, non-task caller) keeps the lane label but no task.
	ctx = analysisLLMContext(context.Background(), 0, "cold_owner")
	if got := llmrec.TaskIDFrom(ctx); got != "" {
		t.Fatalf("TaskIDFrom for task 0 = %q, want empty", got)
	}
	if got := llmrec.WorkerFrom(ctx); got != "cold_owner" {
		t.Fatalf("WorkerFrom = %q, want cold_owner", got)
	}
}
