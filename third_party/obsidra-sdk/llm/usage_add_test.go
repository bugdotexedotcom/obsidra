package llm

import "testing"

// TestUsageAddKeepsBillingMetadata: events are folded with Add, and the provider's
// billed cost, generation id and serving model arrive on the LAST event while tokens
// may arrive earlier. Add must carry them, or the metering layer only ever sees
// tokens and has to guess the price from a rate table — which is exactly what made
// every streamed call record cost_source=estimated/unknown.
func TestUsageAddKeepsBillingMetadata(t *testing.T) {
	cost := 0.00000474804
	var u Usage
	// First event: input tokens only, as Anthropic-style streams do.
	u.Add(Usage{InputTokens: 85, CacheReadTokens: 10})
	// Final event: output tokens plus the provider's billing metadata.
	u.Add(Usage{OutputTokens: 8, CostUSD: &cost, GenerationID: "gen-abc", ActualModel: "deepseek/deepseek-v4-flash-0731"})

	if u.InputTokens != 85 || u.OutputTokens != 8 || u.CacheReadTokens != 10 {
		t.Fatalf("tokens folded wrong: %+v", u)
	}
	if u.CostUSD == nil || *u.CostUSD != cost {
		t.Fatalf("provider cost was dropped: %v", u.CostUSD)
	}
	if u.GenerationID != "gen-abc" {
		t.Fatalf("generation id was dropped: %q", u.GenerationID)
	}
	if u.ActualModel != "deepseek/deepseek-v4-flash-0731" {
		t.Fatalf("actual model was dropped: %q", u.ActualModel)
	}
}

// TestUsageAddKeepsEarlierCostWhenLaterEventHasNone: a provider that reports cost on
// the start event must not lose it when later deltas carry no cost.
func TestUsageAddKeepsEarlierCostWhenLaterEventHasNone(t *testing.T) {
	cost := 0.5
	var u Usage
	u.Add(Usage{InputTokens: 1, CostUSD: &cost})
	u.Add(Usage{OutputTokens: 2})
	if u.CostUSD == nil || *u.CostUSD != cost {
		t.Fatalf("earlier provider cost was cleared: %v", u.CostUSD)
	}
}
