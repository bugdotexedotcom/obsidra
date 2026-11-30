package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"obsidra-sdk/llm"
	"obsidra/llmrec"
)

// TestFetchPriceFeedParsesLiteLLMAndOpenRouter: the deployment's default route
// publishes no prices, so cost accounting needs an external daily feed. Both feed
// shapes are accepted; prices change, so the feed (not a pinned table) is the source.
func TestFetchPriceFeedParsesLiteLLMAndOpenRouter(t *testing.T) {
	litellm := `{
	  "deepseek/deepseek-v4.1-flash": {"input_cost_per_token": 0.0000001, "output_cost_per_token": 0.0000004, "cache_read_input_token_cost": 0.00000001},
	  "free-model": {"input_cost_per_token": 0, "output_cost_per_token": 0}
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(litellm)) }))
	defer srv.Close()

	rates, err := fetchPriceFeed(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := rates["deepseek/deepseek-v4.1-flash"]
	if !ok {
		t.Fatalf("feed model missing: %+v", rates)
	}
	if r.InputPerM != 0.1 || r.OutputPerM != 0.4 || r.CacheReadPerM != 0.01 {
		t.Fatalf("rates = %+v, want 0.1/0.4/0.01 per M", r)
	}
	if _, ok := rates["free-model"]; ok {
		t.Fatal("a free / unpriced model must stay unknown, not be recorded as free")
	}

	openrouter := `{"data":[{"id":"deepseek/deepseek-v4.1-flash","pricing":{"prompt":"0.0000001","completion":"0.0000004","input_cache_read":"0.00000001"}}]}`
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(openrouter)) }))
	defer srv2.Close()
	rates, err = fetchPriceFeed(context.Background(), srv2.Client(), srv2.URL)
	if err != nil {
		t.Fatal(err)
	}
	if r := rates["deepseek/deepseek-v4.1-flash"]; r.InputPerM != 0.1 || r.OutputPerM != 0.4 {
		t.Fatalf("openrouter-shaped feed rates = %+v", r)
	}
}

// TestFetchPriceFeedFromFile keeps offline deployments workable: the source may be
// a local JSON file dropped by the operator.
func TestFetchPriceFeedFromFile(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/prices.json"
	if err := os.WriteFile(path, []byte(`{"m":{"input_cost_per_token":0.0000002,"output_cost_per_token":0.0000003}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	rates, err := fetchPriceFeed(context.Background(), http.DefaultClient, path)
	if err != nil {
		t.Fatal(err)
	}
	if r := rates["m"]; r.InputPerM != 0.2 || r.OutputPerM != 0.3 {
		t.Fatalf("file feed rates = %+v", r)
	}
}

// TestFeedPricesTheDeploymentModel: the default route (Opencode Go) publishes no
// prices and its model is unprefixed in the profile. The live feed carries
// opencode_go/deepseek-v4.1-flash; single-prefix aliasing must connect the two, or
// every call on the default route stays "unknown" forever.
func TestFeedPricesTheDeploymentModel(t *testing.T) {
	feed := `{"opencode_go/deepseek-v4.1-flash":{"input_cost_per_token":0.0000003,"output_cost_per_token":0.0000012,"cache_read_input_token_cost":0.000000006}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(feed)) }))
	defer srv.Close()

	rates, err := fetchPriceFeed(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	llmrec.SetFeedRates(rates)
	t.Cleanup(func() { llmrec.SetFeedRates(map[string]llmrec.Rate{}) })

	cost, source := llmrec.Cost("deepseek-v4.1-flash", llm.Usage{InputTokens: 1_000_000, OutputTokens: 1_000_000})
	if source != "feed" {
		t.Fatalf("source = %q, want feed", source)
	}
	if cost == nil || *cost < 1.49 || *cost > 1.51 {
		t.Fatalf("cost = %v, want 1.5 (0.3 input + 1.2 output)", cost)
	}
}
