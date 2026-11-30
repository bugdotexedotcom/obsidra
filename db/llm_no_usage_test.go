package db

import "testing"

// TestUnpricedCountsIgnoreCallsWithNoTokens: a failed call carries cost_source
// "no_usage"; it must not be reported as unpriced usage (there is nothing to price).
func TestUnpricedCountsIgnoreCallsWithNoTokens(t *testing.T) {
	d := costDB(t)
	if err := d.InsertLLMUsage(&LLMUsage{Model: "m", Status: "error", CostUSD: nil, CostSource: "no_usage"}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertLLMUsage(&LLMUsage{Model: "m", InputTokens: 10, Status: "ok", CostUSD: nil, CostSource: "unknown"}); err != nil {
		t.Fatal(err)
	}
	totals, err := d.UsageCostTotals("")
	if err != nil {
		t.Fatal(err)
	}
	if totals.UnpricedCalls != 1 {
		t.Fatalf("unpriced = %d, want 1 (the no_usage row must not count)", totals.UnpricedCalls)
	}
}
