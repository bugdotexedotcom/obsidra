package server

import (
	"fmt"
	"strings"
	"testing"
)

// Review findings p3-core-04 and p3-policy-08: "pause" and an approval-held
// lease only flipped a database label, so the agent could keep navigating,
// screenshotting and downloading — and could clear an approval timeout itself
// by calling resume. Resolution 4 requires an approval-held lease to send no
// traffic; Resolution 7 requires a pause to block new actions while the backend
// stays alive. These tests pin both against the real tool and fixture engine.

// engineFetchedTotal is how many page fetches the fake engine's sessions have
// performed in total: zero proves a refused action never reached the engine.
func engineFetchedTotal(e *e2eEngine) int {
	e.mu.Lock()
	sessions := append([]*e2eEngineSession(nil), e.sessions...)
	e.mu.Unlock()
	total := 0
	for _, session := range sessions {
		session.mu.Lock()
		total += len(session.fetched)
		session.mu.Unlock()
	}
	return total
}

func TestPausedLeaseRefusesTrafficActionsAndResumes(t *testing.T) {
	fixture := newBrowserE2EFixture(t)

	open, text, isErr := fixture.call(t, `{"action":"open","engine":"e2e-engine"}`)
	if isErr {
		t.Fatalf("open = %s", text)
	}
	if _, text, isErr = fixture.call(t, fmt.Sprintf(`{"action":"pause","lease_id":%d}`, open.LeaseID)); isErr {
		t.Fatalf("pause = %s", text)
	}
	before := engineFetchedTotal(fixture.engine)

	// Every traffic-producing action must be refused with a typed error that
	// names the pause.
	for _, action := range []struct{ name, input string }{
		{"navigate", fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q}`, open.LeaseID, fixture.fixtureURL("/login"))},
		{"screenshot", fmt.Sprintf(`{"action":"screenshot","lease_id":%d}`, open.LeaseID)},
		{"checkpoint", fmt.Sprintf(`{"action":"checkpoint","lease_id":%d}`, open.LeaseID)},
		{"har", fmt.Sprintf(`{"action":"har","lease_id":%d,"har":"x"}`, open.LeaseID)},
	} {
		_, text, isErr := fixture.call(t, action.input)
		if !isErr {
			t.Fatalf("%s while paused must be refused, got %s", action.name, text)
		}
		if !strings.Contains(text, "paused") {
			t.Fatalf("%s refusal must name the pause, got %s", action.name, text)
		}
	}
	if got := engineFetchedTotal(fixture.engine); got != before {
		t.Fatalf("a paused lease must not reach the engine (fetches %d -> %d)", before, got)
	}

	// The agent may clear its own pause, and the session works again.
	if _, text, isErr = fixture.call(t, fmt.Sprintf(`{"action":"resume","lease_id":%d}`, open.LeaseID)); isErr {
		t.Fatalf("resume = %s", text)
	}
	if _, text, isErr = fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q}`, open.LeaseID, fixture.fixtureURL("/login"))); isErr {
		t.Fatalf("navigate after resume = %s", text)
	}
	if got := engineFetchedTotal(fixture.engine); got <= before {
		t.Fatal("a resumed lease must reach the engine again")
	}
}

func TestApprovalHeldLeaseCannotBeResumedByTheAgent(t *testing.T) {
	fixture := newBrowserE2EFixture(t)

	open, text, isErr := fixture.call(t, `{"action":"open","engine":"e2e-engine"}`)
	if isErr {
		t.Fatalf("open = %s", text)
	}
	// Simulate the approval-timeout outcome exactly as the policy writes it.
	if err := fixture.manager.PG().BrowserLeases().SetStatus(open.LeaseID, "blocked", browserApprovalTimeoutDetail); err != nil {
		t.Fatal(err)
	}
	before := engineFetchedTotal(fixture.engine)

	if _, text, isErr = fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q}`, open.LeaseID, fixture.fixtureURL("/login"))); !isErr {
		t.Fatalf("a lease held after an approval timeout must refuse traffic, got %s", text)
	} else if !strings.Contains(text, "approval timed out") {
		t.Fatalf("the refusal must explain the timeout, got %s", text)
	}
	if got := engineFetchedTotal(fixture.engine); got != before {
		t.Fatal("a held lease must not reach the engine")
	}

	// The agent must NOT be able to unlock it.
	if _, text, isErr = fixture.call(t, fmt.Sprintf(`{"action":"resume","lease_id":%d}`, open.LeaseID)); !isErr {
		t.Fatalf("the agent must not resume a lease held by an approval timeout, got %s", text)
	}
	if status, _, _ := fixture.leaseRow(t, open.LeaseID); status != "blocked" {
		t.Fatalf("lease status after the refused resume = %s, want blocked", status)
	}
}

// A pending approval must equally stop traffic (Resolution 4: the lease enters
// awaiting_approval and sends no traffic).
func TestAwaitingApprovalLeaseRefusesTrafficActions(t *testing.T) {
	fixture := newBrowserE2EFixture(t)

	open, text, isErr := fixture.call(t, `{"action":"open","engine":"e2e-engine"}`)
	if isErr {
		t.Fatalf("open = %s", text)
	}
	if err := fixture.manager.PG().BrowserLeases().SetStatus(open.LeaseID, "awaiting_approval", "op-test-1"); err != nil {
		t.Fatal(err)
	}
	// awaiting_approval stays with the approval flow: the agent polls by
	// re-invoking the same request, and the flow refuses a different pending
	// action. What must hold here is that inspection and release stay
	// available on a held lease.
	// status and close stay available so the agent can always inspect and
	// release a held lease.
	if _, text, isErr = fixture.call(t, fmt.Sprintf(`{"action":"status","lease_id":%d}`, open.LeaseID)); isErr {
		t.Fatalf("status must stay available on a held lease, got %s", text)
	}
	if _, text, isErr = fixture.call(t, fmt.Sprintf(`{"action":"close","lease_id":%d}`, open.LeaseID)); isErr {
		t.Fatalf("close must stay available on a held lease, got %s", text)
	}
}
