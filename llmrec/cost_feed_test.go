package llmrec

import (
	"testing"

	"obsidra-sdk/llm"
)

// TestFeedRatesCarryTheirSource: prices change daily, so rates are data with a
// source, not a pinned table. A call priced from the feed must say "feed" (not a
// generic "estimated"), so an operator can tell a live price feed from a guess.
func TestFeedRatesCarryTheirSource(t *testing.T) {
	SetFeedRates(map[string]Rate{
		"deepseek/deepseek-v4.1-flash": {InputPerM: 1, OutputPerM: 2, CacheReadPerM: 0.5},
	})
	t.Cleanup(func() { SetFeedRates(map[string]Rate{}) })

	cost, source := Cost("deepseek-v4.1-flash", llm.Usage{InputTokens: 1_000_000, OutputTokens: 1_000_000})
	if source != "feed" {
		t.Fatalf("source = %q, want feed", source)
	}
	if cost == nil || *cost < 2.999 || *cost > 3.001 {
		t.Fatalf("cost = %v, want 3", cost)
	}
}

// TestFeedMatchesProviderPrefixedModel: the feed publishes provider-prefixed ids
// while the profile names the bare model. A single provider prefix may be ignored.
func TestFeedMatchesProviderPrefixedModel(t *testing.T) {
	SetFeedRates(map[string]Rate{
		"deepseek/deepseek-v4.1-flash": {InputPerM: 1},
	})
	t.Cleanup(func() { SetFeedRates(map[string]Rate{}) })
	if _, source := Cost("~deepseek/deepseek-v4.1-flash", llm.Usage{InputTokens: 1}); source != "feed" {
		t.Fatalf("prefixed model not matched: %q", source)
	}
	// A multi-segment foreign id must not be aliased by base name.
	if _, source := Cost("accounts/fireworks/routers/deepseek-v4.1-flash", llm.Usage{InputTokens: 1}); source != "unknown" {
		t.Fatalf("foreign id was mispriced as %q", source)
	}
}
