package server

import (
	"errors"
	"testing"

	"obsidra/db"

	"obsidra-sdk/harness"
)

// TestShouldRequeueModelError: provider outages requeue a barely-attempted intent once
// instead of marking it blocked; the marker stops repeated requeues, and chain
// exhaustion keeps its existing blocked/quota handling.
func TestShouldRequeueModelError(t *testing.T) {
	if !shouldRequeueModelError(harness.ReasonModelError, errors.New("provider 502"), &db.Node{}) {
		t.Fatal("first model_error must requeue")
	}
	marked := &db.Node{BlockedReason: "model_error_requeued"}
	if shouldRequeueModelError(harness.ReasonModelError, errors.New("provider 502"), marked) {
		t.Fatal("an already-requeued intent must not spin")
	}
	if shouldRequeueModelError(harness.ReasonMaxTurns, errors.New("x"), &db.Node{}) {
		t.Fatal("non-model-error terminals must not requeue")
	}
	if shouldRequeueModelError(harness.ReasonModelError, nil, &db.Node{}) {
		t.Fatal("a nil error is not an outage")
	}
}
