package db

import "testing"

// TestCostByTaskGroupsSpendPerTask: the task list shows a Spend column, so the ledger
// must aggregate money per task id and count unpriced calls separately (a call with no
// known price is not free).
func TestCostByTaskGroupsSpendPerTask(t *testing.T) {
	d := costDB(t)
	insert := func(taskID, model string, cost *float64, source string) {
		t.Helper()
		if err := d.InsertLLMUsage(&LLMUsage{TaskID: taskID, Model: model, InputTokens: 5,
			CostUSD: cost, CostSource: source, Status: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	insert("369", "m", f(0.25), "provider")
	insert("369", "m", f(0.75), "provider")
	insert("369", "m", nil, "unknown")
	insert("370", "m", f(0.5), "estimated")
	insert("370", "", nil, "no_usage") // failed call: not unpriced usage

	byTask, err := d.CostByTask()
	if err != nil {
		t.Fatal(err)
	}
	if got := byTask["369"]; got.CostUSD < 0.999 || got.CostUSD > 1.001 || got.UnpricedCalls != 1 {
		t.Fatalf("task 369 = %+v, want 1.00 with 1 unpriced", got)
	}
	if got := byTask["370"]; got.CostUSD != 0.5 || got.UnpricedCalls != 0 {
		t.Fatalf("task 370 = %+v, want 0.50 with 0 unpriced", got)
	}
	one, err := d.TaskCostFor("369")
	if err != nil {
		t.Fatal(err)
	}
	if one.CostUSD < 0.999 || one.UnpricedCalls != 1 {
		t.Fatalf("TaskCostFor = %+v", one)
	}
}
