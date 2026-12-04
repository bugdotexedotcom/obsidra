package agent

import (
	"strings"
	"testing"

	"obsidra/db"
)

func TestBuildPlannerBlindspotAuditCatchesWideScopeFixationTrapBurnAndScoutUnderuse(t *testing.T) {
	overview := map[string]any{
		"findings_total": 1,
		"facts":          10,
		"class_coverage": map[string]any{
			"dispatched_by_class": map[string]int{
				"idor":        4,
				"auth-bypass": 4,
				"xss":         4,
			},
		},
		"wide_scope_portfolio": map[string]any{
			"total_hosts_in_scope":     42,
			"unprobed_hosts":           25,
			"total_host_intents_spent": 20,
			"top_host_by_spend":        "my.ecwid.com",
			"top_host_spend_share_pct": 60,
			"trap_intents_spent":       5,
			"scout_intents_dispatched": 0,
			"unprobed_scout_candidates": []db.WildcardHostScore{
				{Authority: "eap-api-dev.rgbk.com"},
				{Authority: "account.enerbank.com"},
			},
			"saturated_hosts": []db.WildcardHostScore{
				{Authority: "my.ecwid.com"},
			},
		},
	}

	got := BuildPlannerBlindspotAudit(overview, 3)
	for _, needle := range []string{
		"Wide-scope host fixation",
		"my.ecwid.com consumed 60%",
		"Low-EV trap burn",
		"Scout funnel unused",
		"eap-api-dev.rgbk.com",
		"Saturated hosts",
	} {
		if !strings.Contains(got, needle) {
			t.Fatalf("expected blindspot audit to contain %q, got:\n%s", needle, got)
		}
	}

	// Healthy wide-scope task with scout usage, balanced spend, and 0 trap burn stays quiet on round 3.
	healthy := map[string]any{
		"findings_total": 2,
		"facts":          12,
		"class_coverage": map[string]any{
			"dispatched_by_class": map[string]int{"idor": 3, "auth-bypass": 3, "xss": 3},
		},
		"wide_scope_portfolio": map[string]any{
			"total_hosts_in_scope":     20,
			"unprobed_hosts":           4,
			"total_host_intents_spent": 12,
			"top_host_by_spend":        "api-a.target.com",
			"top_host_spend_share_pct": 25,
			"trap_intents_spent":       0,
			"scout_intents_dispatched": 4,
		},
	}
	if gotHealthy := BuildPlannerBlindspotAudit(healthy, 3); gotHealthy != "" {
		t.Fatalf("expected empty audit for healthy wide-scope run, got:\n%s", gotHealthy)
	}
}

func TestSynthesizeTransferOpportunitiesCrossRootEnvAndStackSkipsTraps(t *testing.T) {
	caps := []map[string]any{
		{
			"id":       int64(7),
			"verified": true,
			"holder":   "anon",
			"verb":     "bypass_edge_or_waf",
			"object":   "eap-api.regions.com",
		},
	}
	portfolio := []PortfolioHostInfo{
		{Authority: "eap-api.regions.com", Technologies: []string{"MuleSoft", "Cloudflare"}, Status: "commit_priority"},
		{Authority: "eap-api-dev.rgbk.com", Technologies: []string{"MuleSoft"}, Status: "unprobed_scout"},
		{Authority: "portal.enerbank.com", Technologies: []string{"MuleSoft"}, Status: "unprobed_scout"},
		{Authority: "careers.regions.com", Technologies: []string{"Cloudflare"}, Status: "low_ev_trap"},
		{Authority: "www.sabal.com", Technologies: []string{"Cloudflare"}, Status: "low_ev_trap"},
	}

	got := SynthesizeTransferOpportunitiesWithPortfolio(caps, nil, nil, portfolio, 10)
	hasEnvPair := false
	hasStackPeer := false
	for _, op := range got {
		if op.TargetHost == "careers.regions.com" || op.TargetHost == "www.sabal.com" {
			t.Fatalf("low_ev_trap host %s must NOT receive transfer opportunity: %+v", op.TargetHost, op)
		}
		if op.Kind == "cross_root_env_transfer" && op.TargetHost == "eap-api-dev.rgbk.com" {
			hasEnvPair = true
		}
		if op.Kind == "cross_host_stack_transfer" && op.TargetHost == "portal.enerbank.com" {
			hasStackPeer = true
		}
	}
	if !hasEnvPair {
		t.Fatalf("expected cross_root_env_transfer to eap-api-dev.rgbk.com, got %+v", got)
	}
	if !hasStackPeer {
		t.Fatalf("expected cross_host_stack_transfer to portal.enerbank.com via MuleSoft, got %+v", got)
	}
}
