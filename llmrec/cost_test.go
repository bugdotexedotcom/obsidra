package llmrec

import (
	"testing"

	"obsidra-sdk/llm"
)

// withFeedRates seeds the price table the way the daily feed does. Prices are data
// with a source, not a pinned table, so every estimate test sets both.
func withFeedRates(t *testing.T) {
	t.Helper()
	SetLearnedRatesWithSource(map[string]Rate{
		"~deepseek/deepseek-flash-latest": {InputPerM: 0.036, OutputPerM: 0.5, CacheReadPerM: 0.01},
		"xiaomi/mimo-v2.6-pro":            {InputPerM: 0.435, OutputPerM: 0.87, CacheReadPerM: 0.0036},
	}, "feed")
	t.Cleanup(func() { SetLearnedRatesWithSource(map[string]Rate{}, "feed") })
}

// The error this must not make: Usage.InputTokens includes the cached subset, so applying the full
// input rate to all of it overcharges by the cached share, which is most of the volume here.
func TestCostChargesCachedTokensOnceAtTheCacheRate(t *testing.T) {
	withFeedRates(t)
	usage := llm.Usage{InputTokens: 1_000_000, CacheReadTokens: 900_000, OutputTokens: 10_000}
	cost, source := Cost("~deepseek/deepseek-flash-latest", usage)
	if source != "feed" {
		t.Fatalf("source = %q, want feed", source)
	}
	// 100k miss * 0.036/M + 900k cached * 0.01/M + 10k output * 0.5/M = 0.0036 + 0.009 + 0.005
	const want = 0.0176
	if cost == nil || *cost < want-1e-9 || *cost > want+1e-9 {
		t.Fatalf("cost = %v, want %v", cost, want)
	}
	// The naive figure (every input token at the input rate) would be 0.041, more than double.
}

// A provider-reported cost is authoritative: it already accounts for its own cache and routing.
func TestCostPrefersTheProviderFigure(t *testing.T) {
	withFeedRates(t)
	reported := 0.1234
	cost, source := Cost("~deepseek/deepseek-flash-latest", llm.Usage{InputTokens: 1000, CostUSD: &reported})
	if source != "provider" || cost == nil || *cost != reported {
		t.Fatalf("cost = %v source = %q", cost, source)
	}
	// The serving model wins over the requested one when pricing an estimate.
	cost, source = Cost("~deepseek/deepseek-flash-latest", llm.Usage{InputTokens: 1_000_000, ActualModel: "xiaomi/mimo-v2.6-pro"})
	if source != "feed" || cost == nil || *cost < 0.43 || *cost > 0.44 {
		t.Fatalf("actual-model pricing = %v source = %q", cost, source)
	}
}

// An unpriced model must be unknown, never zero: a cost report that counts it as free is a lie.
func TestCostOfAnUnpricedModelIsUnknown(t *testing.T) {
	withFeedRates(t)
	cost, source := Cost("accounts/fireworks/routers/deepseek-flash-latest", llm.Usage{InputTokens: 5000, OutputTokens: 100})
	if source != "unknown" {
		t.Fatalf("source = %q", source)
	}
	if cost != nil {
		t.Fatalf("unknown cost must be nil, got %v", *cost)
	}
	// Cached tokens can never exceed input; a provider that sends more must not produce a
	// negative miss count and therefore a negative charge.
	cost, _ = Cost("~deepseek/deepseek-flash-latest", llm.Usage{InputTokens: 100, CacheReadTokens: 5000})
	if cost == nil || *cost < 0 {
		t.Fatalf("negative input charge: %v", cost)
	}
}

// TestCostOfACallWithNoTokensIsNotMoney: a failed call has nothing to price. Reporting
// it as an estimated zero implies a priced call, and counting it as unpriced implies
// missing money; it is neither.
func TestCostOfACallWithNoTokensIsNotMoney(t *testing.T) {
	SetLearnedRates(map[string]Rate{"m": {InputPerM: 1, OutputPerM: 2}})
	defer SetLearnedRates(map[string]Rate{})
	cost, source := Cost("m", llm.Usage{})
	if cost != nil {
		t.Fatalf("cost = %v, want nil", *cost)
	}
	if source != CostSourceNoUsage {
		t.Fatalf("source = %q, want %q", source, CostSourceNoUsage)
	}
}
