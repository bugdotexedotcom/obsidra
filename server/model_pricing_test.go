package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"obsidra/llmrec"
)

// A real pricing object as OpenRouter returns it (per token, decimal strings).
const catalogueFixture = `{"data":[
 {"id":"deepseek/deepseek-v4-flash-0731","pricing":{"prompt":"0.0000000443","completion":"0.0000003","input_cache_read":"0.000000035"}},
 {"id":"xiaomi/mimo-v2.6-pro","pricing":{"prompt":"0.000000435","completion":"0.00000087","input_cache_read":"0.0000000036"}},
 {"id":"free/router","pricing":{"prompt":"0","completion":"0"}}
]}`

func TestFetchCatalogueRatesConvertsPerTokenToPerMillion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-key" {
			t.Errorf("catalogue request must carry the key, got %q", r.Header.Get("Authorization"))
		}
		_, _ = w.Write([]byte(catalogueFixture))
	}))
	defer srv.Close()

	rates, err := fetchCatalogueRates(context.Background(), srv.Client(), srv.URL+"/v1", "test-key")
	if err != nil {
		t.Fatal(err)
	}
	got, ok := rates["deepseek/deepseek-v4-flash-0731"]
	if !ok {
		t.Fatalf("model missing from the learned table: %v", rates)
	}
	// 0.0000000443/token → 0.0443 per million; the same conversion for the others.
	if got.InputPerM < 0.0442 || got.InputPerM > 0.0444 {
		t.Fatalf("input rate = %v, want 0.0443", got.InputPerM)
	}
	if got.OutputPerM < 0.299 || got.OutputPerM > 0.301 {
		t.Fatalf("output rate = %v, want 0.3", got.OutputPerM)
	}
	if got.CacheReadPerM < 0.0349 || got.CacheReadPerM > 0.0351 {
		t.Fatalf("cache rate = %v, want 0.035", got.CacheReadPerM)
	}
	// A free router must stay unpriced: "cost 0" would make the total silently short.
	if _, ok := rates["free/router"]; ok {
		t.Fatal("an unpriced model must not be learned as free")
	}
}

// TestCostUsesLearnedCatalogueRate is the point of the whole exercise: the model this
// deployment actually runs is priced from the provider's catalogue, not "unknown".
func TestCostUsesLearnedCatalogueRate(t *testing.T) {
	llmrec.SetLearnedRates(map[string]llmrec.Rate{
		"deepseek/deepseek-v4-flash-0731": {InputPerM: 0.0443, OutputPerM: 0.3, CacheReadPerM: 0.035},
	})
	defer llmrec.SetLearnedRates(map[string]llmrec.Rate{})

	cost, source := llmrec.Cost("deepseek/deepseek-v4-flash-0731", usageOf(1_000_000, 1_000_000, 0))
	if source != "estimated" || cost == nil {
		t.Fatalf("cost=%v source=%q, want an estimate", cost, source)
	}
	// 1M input at 0.0443 + 1M output at 0.3 = 0.3443
	if *cost < 0.344 || *cost > 0.345 {
		t.Fatalf("cost = %v, want ~0.3443", *cost)
	}
}
