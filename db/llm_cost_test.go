package db

import (
	"testing"

	"time"
)

// costDB is a scratch database of its own with the metering table in place. The
// table is created by EnsureLLMUsageTable (the app calls it at startup), not by
// schema.sql. A database of its own keeps these tests independent of whatever
// rows the other suites leave in theirs.
func costDB(t *testing.T) *DB {
	t.Helper()
	d := openScratchDB(t, "_cost_it")
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("ensure llm_usage: %v", err)
	}
	// The scratch database is shared by the tests in this package.
	if _, err := d.Exec(`DELETE FROM llm_usage`); err != nil {
		t.Fatalf("clear llm_usage: %v", err)
	}
	return d
}

// insertUsage writes one metering row with an optional cost.
func insertUsage(t *testing.T, d *DB, taskID, model string, cost *float64, source string) {
	t.Helper()
	if err := d.InsertLLMUsage(&LLMUsage{
		TaskID: taskID, Model: model, InputTokens: 100, OutputTokens: 10,
		CostUSD: cost, CostSource: source, Status: "ok",
	}); err != nil {
		t.Fatalf("insert usage: %v", err)
	}
}

func f(v float64) *float64 { return &v }

// TestTokenByModelReportsCost: a task's per-model rows carry the summed cost and
// the number of calls whose price is unknown, so a consumer can show a total and
// say how much of it is unpriced instead of counting unknown as free.
func TestTokenByModelReportsCost(t *testing.T) {
	d := costDB(t)
	insertUsage(t, d, "t1", "model-a", f(0.25), "provider")
	insertUsage(t, d, "t1", "model-a", f(0.75), "provider")
	insertUsage(t, d, "t1", "model-a", nil, "unknown")
	insertUsage(t, d, "t1", "model-b", f(0.10), "estimated")

	stats, err := d.TokenByModel("t1")
	if err != nil {
		t.Fatal(err)
	}
	byModel := map[string]ModelTokenStat{}
	for _, s := range stats {
		byModel[s.Model] = s
	}
	a := byModel["model-a"]
	if a.Calls != 3 {
		t.Fatalf("model-a calls = %d, want 3", a.Calls)
	}
	if a.CostUSD < 0.999 || a.CostUSD > 1.001 {
		t.Fatalf("model-a cost = %v, want 1.00", a.CostUSD)
	}
	if a.UnpricedCalls != 1 {
		t.Fatalf("model-a unpriced = %d, want 1", a.UnpricedCalls)
	}
	b := byModel["model-b"]
	if b.CostUSD < 0.099 || b.CostUSD > 0.101 || b.UnpricedCalls != 0 {
		t.Fatalf("model-b = %+v", b)
	}
}

// TestUsageCostTotals: the global/task total excludes unknown-priced calls from the
// money figure and reports them separately, so the number is never silently short.
func TestUsageCostTotals(t *testing.T) {
	d := costDB(t)
	insertUsage(t, d, "t1", "m", f(1.5), "provider")
	insertUsage(t, d, "t1", "m", nil, "unknown")
	insertUsage(t, d, "t2", "m", f(0.5), "provider")

	all, err := d.UsageCostTotals("")
	if err != nil {
		t.Fatal(err)
	}
	if all.CostUSD < 1.999 || all.CostUSD > 2.001 || all.PricedCalls != 2 || all.UnpricedCalls != 1 {
		t.Fatalf("global totals = %+v", all)
	}
	one, err := d.UsageCostTotals("t1")
	if err != nil {
		t.Fatal(err)
	}
	if one.CostUSD < 1.499 || one.CostUSD > 1.501 || one.UnpricedCalls != 1 {
		t.Fatalf("task totals = %+v", one)
	}
}

// TestUsageCostTotalsWindow: the same totals restricted to a time window, which is
// what a dashboard card wants.
func TestUsageCostTotalsWindow(t *testing.T) {
	d := costDB(t)
	insertUsage(t, d, "", "m", f(2.0), "provider")
	since := time.Now().Add(time.Hour)
	totals, err := d.UsageCostTotalsSince(since)
	if err != nil {
		t.Fatal(err)
	}
	if totals.CostUSD != 0 || totals.PricedCalls != 0 {
		t.Fatalf("future window = %+v, want empty", totals)
	}
	all, err := d.UsageCostTotalsSince(time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if all.CostUSD < 1.999 {
		t.Fatalf("last hour = %+v", all)
	}
}
