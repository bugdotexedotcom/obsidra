package agent

import (
	"strings"
	"testing"
	"time"
)

// TestWorkerBudgetBlockStatesTheRealLimits: the worker must know its wall-clock
// budget, the Bash foreground timeout, and the write-back rule, because it is cut
// off mid-tool otherwise.
func TestWorkerBudgetBlockStatesTheRealLimits(t *testing.T) {
	block := workerBudgetBlock(20 * time.Minute)
	for _, want := range []string{"20 minutes", "tool execution interrupted", "2 minutes", "TaskOutput", "Write each fact"} {
		if !strings.Contains(block, want) {
			t.Fatalf("budget block is missing %q:\n%s", want, block)
		}
	}
	if workerBudgetBlock(0) != "" {
		t.Fatal("an unlimited run must not claim a budget")
	}
	if !strings.Contains(workerBudgetBlock(30*time.Second), "1 minute of wall clock") {
		t.Fatal("sub-minute budgets must round to a positive minute")
	}
}
