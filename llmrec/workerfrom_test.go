package llmrec

import (
	"context"
	"testing"
)

// WorkerFrom is the exported read side of the lane label that WithWorker sets.
// The usage ledger needs it so a caller can assert its own attribution instead
// of silently recording an empty worker (the js-deep-re / cold-owner lanes did
// exactly that and buried $8.66 of spend in the unattributed bucket).
func TestWorkerFromReturnsExplicitLane(t *testing.T) {
	if got := WorkerFrom(context.Background()); got != "" {
		t.Fatalf("WorkerFrom(background) = %q, want empty", got)
	}
	ctx := WithWorker(WithTaskID(context.Background(), " 42 "), " js_deep_re ")
	if got := WorkerFrom(ctx); got != "js_deep_re" {
		t.Fatalf("WorkerFrom = %q, want js_deep_re", got)
	}
	if got := TaskIDFrom(ctx); got != "42" {
		t.Fatalf("TaskIDFrom = %q, want 42", got)
	}
}
