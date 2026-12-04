package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"obsidra/db"
	"obsidra/llmpool"
)

func TestResolveIntentTierAndBudget(t *testing.T) {
	cases := []struct {
		name    string
		payload map[string]any
		want    IntentTier
	}{
		{"explicit scout", map[string]any{"summary": "profile host", "tier": "scout"}, TierScout},
		{"explicit alt_vendor", map[string]any{"summary": "test idor", "tier": "alt_vendor"}, TierAltVendor},
		{"escalation infers chain_lead", map[string]any{"summary": "escalate finding #4", "escalation_finding_id": 4}, TierChainLead},
		{"checkpoint continuation infers chain_lead", map[string]any{"summary": "continue hop 3", "continuation_checkpoint_id": 99}, TierChainLead},
		{"delta scout infers scout", map[string]any{"summary": "4-minute delta-scout on admin.example.com"}, TierScout},
		{"recheck infers alt_vendor", map[string]any{"summary": "re-check negative SSRF on webhook"}, TierAltVendor},
		{"normal intent stays standard", map[string]any{"summary": "Test SQLi on /search?q="}, TierStandard},
	}
	for _, tc := range cases {
		raw, _ := json.Marshal(tc.payload)
		got := ResolveIntentTier(&db.Node{Payload: raw})
		if got != tc.want {
			t.Errorf("%s: ResolveIntentTier = %q, want %q", tc.name, got, tc.want)
		}
	}

	// Scout gets 4m cap + compact window + fast preference.
	scoutDur, scoutWin, scoutPref := TierBudget(TierScout, 20*time.Minute, 200_000)
	if scoutDur != 4*time.Minute || scoutWin > 32_000 || scoutPref != llmpool.PreferenceFast {
		t.Fatalf("scout budget = (%v, %d, %v), want (4m, <=32000, fast)", scoutDur, scoutWin, scoutPref)
	}

	// Chain lead gets >=35m cap + >=128K window (bounded by model window).
	leadDur, leadWin, leadPref := TierBudget(TierChainLead, 20*time.Minute, 200_000)
	if leadDur < 35*time.Minute || leadWin < 128_000 || leadPref != llmpool.PreferenceDefault {
		t.Fatalf("chain_lead budget = (%v, %d, %v), want (>=35m, >=128000, default)", leadDur, leadWin, leadPref)
	}

	// Alt vendor requests cross-vendor preference.
	_, _, altPref := TierBudget(TierAltVendor, 20*time.Minute, 200_000)
	if altPref != llmpool.PreferenceAltVendor {
		t.Fatalf("alt_vendor pref = %v, want alt_vendor", altPref)
	}

	if g := tierGuidanceBlock(TierScout); !strings.Contains(strings.ToLower(g), "4 minutes") {
		t.Fatalf("scout guidance missing 4-minute cap: %q", g)
	}
	if g := tierGuidanceBlock(TierChainLead); !strings.Contains(g, "spawn_subprobe") {
		t.Fatalf("chain_lead guidance missing spawn_subprobe: %q", g)
	}
}

func TestBuildIntentPayloadPersistsCanonicalCoordinatesAndTier(t *testing.T) {
	p := buildCanonicalIntentPayloadFields(intentItem{
		HypothesisID: json.RawMessage(`5`),
		RouteID:      json.RawMessage(`17`),
		InputID:      json.RawMessage(`42`),
		Tier:         "scout",
	})
	if p["hypothesis_id"] != int64(5) || p["route_id"] != int64(17) || p["input_id"] != int64(42) || p["tier"] != "scout" {
		t.Fatalf("canonical intent payload fields = %+v, want hypothesis_id=5 route_id=17 input_id=42 tier=scout", p)
	}
}

func TestCandidatePrereqTierInferenceAndGuidance(t *testing.T) {
	rawExplicit, _ := json.Marshal(map[string]any{"summary": "hunt victim UUID", "tier": "candidate_prereq"})
	if got := ResolveIntentTier(&db.Node{Payload: rawExplicit}); got != TierCandidatePrereq {
		t.Fatalf("explicit candidate_prereq = %q, want %q", got, TierCandidatePrereq)
	}
	rawInferred, _ := json.Marshal(map[string]any{"summary": "CANDIDATE prerequisite-first hunt for victim order UUID on /api/orders"})
	if got := ResolveIntentTier(&db.Node{Payload: rawInferred}); got != TierCandidatePrereq {
		t.Fatalf("inferred candidate_prereq = %q, want %q", got, TierCandidatePrereq)
	}
	g := tierGuidanceBlock(TierCandidatePrereq)
	for _, want := range []string{"CANDIDATE prerequisite-first", "Account B", "disproof"} {
		if !strings.Contains(g, want) {
			t.Errorf("candidate_prereq guidance missing %q:\n%s", want, g)
		}
	}
}

func TestMethodologyContractsIncludeBidirectionalABAndSacrificialTail(t *testing.T) {
	idorContract := renderClassMethodologyContract("idor")
	for _, want := range []string{"Bidirectional", "B->A", "Owned-test-account trap"} {
		if !strings.Contains(idorContract, want) {
			t.Errorf("idor methodology contract missing %q:\n%s", want, idorContract)
		}
	}
	if !strings.Contains(accountWorkerGuidance, "Sacrificial Account B") || !strings.Contains(accountWorkerGuidance, "never mutate the same account concurrently") {
		t.Errorf("accountWorkerGuidance missing sacrificial-B tail or mutation exclusivity:\n%s", accountWorkerGuidance)
	}
	credContract := renderClassMethodologyContract("secret-exposure")
	if !strings.Contains(credContract, "no-payload") {
		t.Errorf("secret-exposure contract missing safe no-payload authority probe:\n%s", credContract)
	}
	blContract := renderClassMethodologyContract("business-logic")
	if !strings.Contains(blContract, "downstream trust consumer") {
		t.Errorf("business-logic contract missing downstream trust consumer gate:\n%s", blContract)
	}
}
