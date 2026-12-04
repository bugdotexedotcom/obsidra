package db

import "testing"

func TestHypothesisBlockedStateDoesNotMarkCoordinatesTested(t *testing.T) {
	if !shouldMarkHypothesisCoordinatesTested("refuted") {
		t.Fatal("refuted hypothesis must mark canonical coordinates tested")
	}
	for _, st := range []string{"blocked", "proposed", "open", ""} {
		if shouldMarkHypothesisCoordinatesTested(st) {
			t.Fatalf("hypothesis state %q must not permanently mark canonical inputs tested", st)
		}
	}
}
