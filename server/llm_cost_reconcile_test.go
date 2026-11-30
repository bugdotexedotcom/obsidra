package server

import "testing"

// TestOpenRouterGenerationCost: the provider's generation record carries the real charge;
// a missing data object, missing total_cost or malformed JSON must not be treated as $0.
func TestOpenRouterGenerationCost(t *testing.T) {
	cost, ok := openRouterGenerationCost([]byte(`{"data":{"id":"gen-1","total_cost":0.000443589}}`))
	if !ok || cost != 0.000443589 {
		t.Fatalf("cost = %v, ok = %v", cost, ok)
	}
	if _, ok := openRouterGenerationCost([]byte(`{"data":{"id":"gen-1"}}`)); ok {
		t.Fatal("missing total_cost was accepted")
	}
	if _, ok := openRouterGenerationCost([]byte(`not json`)); ok {
		t.Fatal("malformed body was accepted")
	}
	if _, ok := openRouterGenerationCost([]byte(`{"error":"not found"}`)); ok {
		t.Fatal("error body was accepted")
	}
}
