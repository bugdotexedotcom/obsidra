package llmpool

import (
	"context"
	"testing"

	"obsidra-sdk/llm"
)

func TestPoolOrderHonorsFastAndAltVendorPreferences(t *testing.T) {
	p := New([]*Member{
		{ID: 1, Name: "primary-glm", Model: "glm-5.3", Rank: RankActive},
		{ID: 2, Name: "backup-glm", Model: "glm-5.3-pro", Rank: 10},
		{ID: 3, Name: "ds-flash", Model: "deepseek-flash", Rank: 5},
		{ID: 4, Name: "claude-sonnet", Model: "claude-sonnet-4-6", Rank: 4},
	}, NewRegistry(nil, nil))

	req := llm.CompletionRequest{}

	// Default preserves normal chain head.
	def := p.orderForContext(context.Background(), req)
	if def[0].ID != 1 {
		t.Fatalf("default head = %d, want 1", def[0].ID)
	}

	// Fast preference promotes flash/mini/haiku tier to the front, keeping others as fallback.
	fast := p.orderForContext(WithPreference(context.Background(), PreferenceFast), req)
	if fast[0].ID != 3 || len(fast) != 4 {
		t.Fatalf("fast order = %d (len %d), want head=3 len=4", fast[0].ID, len(fast))
	}

	// Alt-vendor preference skips same-family backup-glm (#2) and promotes another vendor (#3 or #4).
	alt := p.orderForContext(WithPreference(context.Background(), PreferenceAltVendor), req)
	if ModelFamily(alt[0].Model) == ModelFamily("glm-5.3") {
		t.Fatalf("alt_vendor head = %s (same family as glm-5.3), want a different model family", alt[0].Model)
	}
	if len(alt) != 4 {
		t.Fatalf("alt_vendor len = %d, want all 4 members retained for failover", len(alt))
	}
}
