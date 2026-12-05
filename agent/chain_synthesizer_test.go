package agent

import (
	"encoding/json"
	"testing"

	"obsidra/db"
)

func TestWorkerToolsIncludesRecordCapability(t *testing.T) {
	ts := &ToolSet{}
	found := false
	for _, tool := range ts.WorkerTools() {
		if tool.Name() == "record_capability" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("WorkerTools() is missing record_capability — workers must be able to record primitives and tokens directly")
	}
}

func TestSynthesizeChainOpportunitiesPairsPrimitivesWithConsumers(t *testing.T) {
	mustJSON := func(v any) json.RawMessage {
		b, _ := json.Marshal(v)
		return b
	}

	opps := SynthesizeChainOpportunities(ChainSynthesisInput{
		HeldCapabilities: []map[string]any{
			{"id": int64(10), "holder": "member_session", "verb": "mint_token", "object": "registrar_approval", "verified": true},
		},
		RequiredCapabilities: []map[string]any{
			{"id": int64(11), "holder": "registrar", "verb": "approve", "object": "registrar_approval"},
		},
		Findings: []*db.Node{
			{ID: 101, Kind: db.KindFinding, Payload: mustJSON(map[string]any{
				"severity":  "low",
				"vulnclass": "open-redirect",
				"summary":   "Open redirect on /login?next= allows arbitrary external URL",
			})},
			{ID: 102, Kind: db.KindFinding, Payload: mustJSON(map[string]any{
				"severity":  "critical",
				"vulnclass": "rce",
				"summary":   "Already critical RCE — should not be re-chained",
			})},
		},
		Hints: []*db.Node{
			{ID: 201, Kind: db.KindHint, Payload: mustJSON(map[string]any{
				"text": "JS mining leads: postMessage-listener: postMessage-listener | cloud-storage: https://acme-backups.s3.amazonaws.com/db.sql",
			})},
		},
		Facts: []*db.Node{
			{ID: 301, Kind: db.KindFact, Payload: mustJSON(map[string]any{
				"summary": "Unauthenticated SSRF primitive via webhook URL fetches internal hosts",
			})},
		},
		CapabilityGates: []db.CapabilityGateRow{
			{Host: "api.target.test", Method: "POST", URLTemplate: "/v1/admin/approve", GateCode: "registrar_approval_only", Principal: "registrar"},
		},
		Routes: []db.CanonicalRoute{
			{Authority: "auth.target.test", Method: "GET", PathTemplate: "/oauth/authorize"},
			{Authority: "internal.target.test", Method: "POST", PathTemplate: "/admin/users"},
			{Authority: "api.target.test", Method: "POST", PathTemplate: "/v1/account/api-keys"},
		},
	}, 8)

	if len(opps) < 4 {
		t.Fatalf("expected at least 4 synthesized chain opportunities, got %d: %+v", len(opps), opps)
	}
	// Verify descending EV order and presence of key chain patterns.
	patterns := map[string]bool{}
	for i, o := range opps {
		patterns[o.Pattern] = true
		if i > 0 && opps[i-1].Score < o.Score {
			t.Fatalf("opportunities not sorted descending by ev_score: %+v", opps)
		}
	}
	for _, want := range []string{
		"held_capability_satisfies_required_step",
		"redirect_to_oauth_token_theft",
		"ssrf_to_internal_or_admin_reach",
		"js_mined_cloud_storage_to_data_or_write_takeover",
	} {
		if !patterns[want] {
			t.Fatalf("missing expected chain pattern %q in %+v", want, opps)
		}
	}
}

func TestSynthesizeChainOpportunitiesEmitsStageCScalePassForMediumFindings(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"severity":  "medium",
		"vulnclass": "business-logic",
		"summary":   "Coupon endpoint applies $5 discount twice on /v1/checkout",
	})
	opps := SynthesizeChainOpportunities(ChainSynthesisInput{
		Findings: []*db.Node{{ID: 501, Kind: db.KindFinding, Payload: raw}},
	}, 8)
	found := false
	for _, o := range opps {
		if o.Pattern == "stage_c_medium_scale_pass" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected stage_c_medium_scale_pass for confirmed medium finding, got %+v", opps)
	}
}

func TestSynthesizeChainOpportunitiesPairsArbitraryHeldCapabilitiesAgainstGates(t *testing.T) {
	opps := SynthesizeChainOpportunities(ChainSynthesisInput{
		HeldCapabilities: []map[string]any{
			{"summary": "attacker bypassed billing plan quota check on enterprise tier", "verb": "entitlement_bypass", "object": "billing.target.com"},
		},
		CapabilityGates: []db.CapabilityGateRow{
			{Method: "POST", URLTemplate: "/v1/billing/enterprise/export", GateCode: "enterprise_plan_required", Principal: "billing_admin"},
		},
	}, 8)
	found := false
	for _, o := range opps {
		if o.Pattern == "held_capability_to_target_gate" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected class-agnostic held_capability_to_target_gate opportunity, got %+v", opps)
	}
}
