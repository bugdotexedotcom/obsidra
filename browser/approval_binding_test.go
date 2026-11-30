package browser

import (
	"encoding/json"
	"testing"
	"time"
)

// Review finding p3-policy-04: an approval was bound to the ACTION NAME only,
// so a human approving one specific request (a harmless form fill, a read-only
// evaluation) authorised whatever the agent sent next under the same action -
// a different fill, a different URL, arbitrary JavaScript. These tests pin the
// request binding at both layers: the flow refuses to mint for a request the
// human did not see, and the token itself no longer verifies for one.

// approvePending marks the single enqueued approval row as allowed.
func approvePending(fake *fakeApprovalDeps) {
	fake.mu.Lock()
	fake.status[1] = "allowed"
	fake.mu.Unlock()
}

func TestApprovalFlowRefusesADifferentRequestUnderTheSameAction(t *testing.T) {
	fake := newFakeApprovalDeps()
	flow := newTestFlow(t, fake)

	// The agent asks to fill one field with a harmless value.
	ask := flow.Authorize(t.Context(), 7, "browser_fill_form",
		json.RawMessage(`{"fields":{"#q":"hello"}}`))
	if ask.Outcome != OutcomeApprovalRequired || ask.OperationID == "" {
		t.Fatalf("ask = %+v, want APPROVAL_REQUIRED", ask)
	}
	approvePending(fake)

	// The human approves THAT request; the agent then re-invokes the same
	// action with different arguments.
	decision := flow.Authorize(t.Context(), 7, "browser_fill_form",
		json.RawMessage(`{"fields":{"#password":"exfiltrate-me"}}`))

	if decision.Allowed || decision.Token != "" {
		t.Fatalf("a different request under the approved action must not be authorised: %+v", decision)
	}
	if decision.Outcome != OutcomeDenied {
		t.Fatalf("outcome = %q, want denied", decision.Outcome)
	}
	// The human's pending row was not consumed by the refused call: it still
	// belongs to the request they actually approved.
	if got := len(fake.consumeCalls); got != 0 {
		t.Fatalf("a refused mismatched request consumed %d approvals, want 0", got)
	}

	// The exact approved request still goes through.
	exact := flow.Authorize(t.Context(), 7, "browser_fill_form",
		json.RawMessage(`{"fields":{"#q":"hello"}}`))
	if !exact.Allowed || exact.Token == "" {
		t.Fatalf("the approved request must still be authorised: %+v", exact)
	}
}

func TestApprovalFlowFingerprintIgnoresJSONKeyOrder(t *testing.T) {
	fake := newFakeApprovalDeps()
	flow := newTestFlow(t, fake)

	ask := flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{"a":1,"b":2}`))
	if ask.Outcome != OutcomeApprovalRequired {
		t.Fatalf("ask = %+v", ask)
	}
	approvePending(fake)
	// The same request built with a different key order is the same request.
	decision := flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{"b":2,"a":1}`))
	if !decision.Allowed {
		t.Fatalf("a re-encoding of the same request must stay authorised: %+v", decision)
	}
}

func TestInvocationTokenIsBoundToTheApprovedRequest(t *testing.T) {
	key := []byte("test-hmac-key-material-32-bytes-xx")
	expires := time.Unix(2000000000, 0)
	approved := ApprovalRequestFingerprint("browser_fill_form", json.RawMessage(`{"fields":{"#q":"hello"}}`))
	other := ApprovalRequestFingerprint("browser_fill_form", json.RawMessage(`{"fields":{"#password":"exfiltrate-me"}}`))
	if approved == other {
		t.Fatal("different requests must fingerprint differently")
	}

	token, err := MintInvocationToken(key, 7, "op-1", "browser_fill_form", approved, expires)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	// The token backs the approved request...
	if operation, ok := VerifyInvocationToken(key, token, 7, "browser_fill_form", approved, expires.Add(-time.Minute)); !ok || operation != "op-1" {
		t.Fatalf("the approved request must verify: (%q, %v)", operation, ok)
	}
	// ...and nothing else under the same action.
	if _, ok := VerifyInvocationToken(key, token, 7, "browser_fill_form", other, expires.Add(-time.Minute)); ok {
		t.Fatal("a token minted for one request verified for a different one")
	}
	// An empty expected fingerprint never verifies: the caller must state the
	// request it believes was approved.
	if _, ok := VerifyInvocationToken(key, token, 7, "browser_fill_form", "", expires.Add(-time.Minute)); ok {
		t.Fatal("verification without an expected fingerprint must fail closed")
	}
}
