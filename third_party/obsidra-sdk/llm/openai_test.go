package llm

import (
	"strings"
	"testing"
)

// The provider's own billing metadata is what makes cost accurate: the generation id lets the host
// fetch the final charge, the model is what actually served the request (routers resolve aliases),
// and usage.cost is the provider's figure rather than our arithmetic.
func TestOpenAIParsesProviderBillingMetadata(t *testing.T) {
	raw := []byte(`{
		"id": "gen-abc123",
		"model": "deepseek/deepseek-flash-2026",
		"choices": [{"message": {"role": "assistant", "content": "hi"}, "finish_reason": "stop"}],
		"usage": {"prompt_tokens": 1000, "completion_tokens": 50,
		          "prompt_tokens_details": {"cached_tokens": 900}, "cost": 0.00234}
	}`)
	_, _, usage, err := parseOpenAIResponse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if usage.GenerationID != "gen-abc123" {
		t.Errorf("generation id = %q", usage.GenerationID)
	}
	if usage.ActualModel != "deepseek/deepseek-flash-2026" {
		t.Errorf("actual model = %q", usage.ActualModel)
	}
	if usage.CostUSD == nil || *usage.CostUSD != 0.00234 {
		t.Errorf("provider cost = %v", usage.CostUSD)
	}
	if usage.InputTokens != 1000 || usage.CacheReadTokens != 900 {
		t.Errorf("tokens = %+v", usage)
	}
	// A provider that reports no cost leaves it nil, so the host estimates instead of assuming zero.
	raw = []byte(`{"id":"g2","model":"m","choices":[{"message":{"content":"x"}}],"usage":{"prompt_tokens":5,"completion_tokens":2}}`)
	_, _, usage, err = parseOpenAIResponse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if usage.CostUSD != nil {
		t.Errorf("cost must stay nil when unreported, got %v", *usage.CostUSD)
	}
	if usage.GenerationID != "g2" {
		t.Errorf("generation id = %q", usage.GenerationID)
	}
}

// The usage-accounting request field is opt-in: strict OpenAI-compatible servers reject unknown
// fields, so only a provider configured for it may receive one.
func TestUsageAccountingRequestIsOptIn(t *testing.T) {
	on := &openaiProvider{cfg: Config{Format: FormatOpenAI, Model: "m", UsageAccounting: true}}
	body, err := on.buildBody(CompletionRequest{Messages: []Message{{Role: RoleUser, Content: []ContentBlock{{Type: BlockText, Text: "x"}}}}}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"usage":{"include":true}`) {
		t.Fatalf("accounting not requested: %s", body)
	}
	off := &openaiProvider{cfg: Config{Format: FormatOpenAI, Model: "m"}}
	body, err = off.buildBody(CompletionRequest{Messages: []Message{{Role: RoleUser, Content: []ContentBlock{{Type: BlockText, Text: "x"}}}}}, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), `"include":true`) {
		t.Fatalf("accounting requested without opt-in: %s", body)
	}
}
