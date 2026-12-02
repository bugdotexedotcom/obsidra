package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

// TestCapabilityLedgerUnverifiedCannotProveGoalAndVerifiedCan is the acceptance
// criterion carried over from ARTEX #613: a capability is a power the operator has
// over the target (not a permission granted to the agent); it is stored `verified`
// only when a finding/fact or traffic reference proves it, and an unproven
// capability must not close a goal.
func TestCapabilityLedgerUnverifiedCannotProveGoalAndVerifiedCan(t *testing.T) {
	ts, d, _ := discoveryToolSet(t)
	store := ts.ts

	goalID, err := store.AddNode(db.KindGoal, map[string]any{
		"text": "Prove an account-takeover chain on app.lab.local", "min_severity": "high",
	}, 0, "open", "goals", nil)
	if err != nil {
		t.Fatal(err)
	}

	// 1. A capability with no proving reference is stored unverified.
	res, err := ts.recordCapability().Call(context.Background(), json.RawMessage(`{
		"status":"held","holder":"member_session","verb":"impersonate_edge","object":"internal-origin",
		"evidence":"guessed header","confidence":"inferred"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("record_capability (unverified) failed: %v %s", err, res.Flatten())
	}
	var unver struct {
		ID       int64 `json:"id"`
		Verified bool  `json:"verified"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &unver); err != nil || unver.Verified {
		t.Fatalf("capability without proving refs must be unverified, got %s", res.Flatten())
	}

	// 2. prove_goal refuses it and keeps the goal open.
	prove, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": unver.ID, "reason": "claimed capability"})
	pres, err := ts.proveGoal().Call(context.Background(), prove, nil)
	plow := strings.ToLower(pres.Flatten())
	if err != nil || !pres.IsError || !(strings.Contains(plow, "not verified") || strings.Contains(plow, "unverified")) {
		t.Fatalf("unverified capability must not prove a goal, got err=%v isError=%v res=%s", err, pres.IsError, pres.Flatten())
	}
	if g, _ := store.GetNode(goalID); g == nil || g.State == "met" {
		t.Fatal("goal was marked met by an unverified capability")
	}

	// 3. A capability proven by a confirmed fact is stored verified.
	factID, err := store.AddNode(db.KindFact, map[string]any{
		"summary": "POST /api/v1/certificates/upload accepted a foreign cert id and returned the enrolment token",
		"source":  "tool_output", "confidence": "observed",
	}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	verBody, _ := json.Marshal(map[string]any{
		"status": "held", "holder": "member_session", "verb": "supersede_cert", "object": "foreign_cert",
		"evidence": "POST /api/v1/certificates/upload returned the enrolment token", "confidence": "observed",
		"proving_ids": []int64{factID},
	})
	vres, err := ts.recordCapability().Call(context.Background(), verBody, nil)
	if err != nil || vres.IsError {
		t.Fatalf("record_capability (verified) failed: %v %s", err, vres.Flatten())
	}
	var ver struct {
		ID       int64 `json:"id"`
		Verified bool  `json:"verified"`
	}
	if err := json.Unmarshal([]byte(vres.Flatten()), &ver); err != nil || !ver.Verified {
		t.Fatalf("capability with a proving fact must be verified, got %s", vres.Flatten())
	}

	// 4. The overview separates held from required so the planner sees both.
	if _, err := ts.recordCapability().Call(context.Background(), json.RawMessage(`{
		"status":"required","holder":"edge_peer","verb":"present_enrolment","object":"X-Estate-Peer",
		"evidence":"required for the internal origin","confidence":"inferred"}`), nil); err != nil {
		t.Fatal(err)
	}
	held, required, closed := ts.capabilityOverview()
	if len(held) != 2 || len(required) != 1 || len(closed) != 0 {
		t.Fatalf("capability overview held=%d required=%d closed=%d, want 2/1/0", len(held), len(required), len(closed))
	}

	// 5. Closing a capability requires a reason and lands in the closed bucket.
	noReason, _ := ts.recordCapability().Call(context.Background(), json.RawMessage(`{
		"status":"closed","holder":"member_session","verb":"impersonate_edge","object":"internal-origin",
		"evidence":"edge rejects forged identity headers","confidence":"observed"}`), nil)
	if !noReason.IsError || !strings.Contains(noReason.Flatten(), "close_reason") {
		t.Fatalf("closing a capability without a reason must be refused, got %s", noReason.Flatten())
	}
	cres, _ := ts.recordCapability().Call(context.Background(), json.RawMessage(`{
		"status":"closed","holder":"member_session","verb":"impersonate_edge","object":"internal-origin",
		"evidence":"edge rejects forged identity headers","confidence":"observed","close_reason":"header_ignored"}`), nil)
	if cres.IsError {
		t.Fatalf("closing a capability with a reason failed: %s", cres.Flatten())
	}
	if _, _, closedNow := ts.capabilityOverview(); len(closedNow) != 1 {
		t.Fatalf("closed capabilities = %d, want 1", len(closedNow))
	}
	var closedRes struct {
		ID       int64 `json:"id"`
		Verified bool  `json:"verified"`
	}
	if err := json.Unmarshal([]byte(cres.Flatten()), &closedRes); err != nil || closedRes.Verified {
		t.Fatalf("a closed capability must never be verified, got %s", cres.Flatten())
	}

	// 6. A closed (hence unverified) capability cannot prove the goal either.
	cbody, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": closedRes.ID, "reason": "capability closed"})
	cpres, _ := ts.proveGoal().Call(context.Background(), cbody, nil)
	if !cpres.IsError || !strings.Contains(strings.ToLower(cpres.Flatten()), "not verified") {
		t.Fatalf("a closed capability must not prove a goal, got %s", cpres.Flatten())
	}
	_ = d
}
