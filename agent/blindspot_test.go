package agent

import (
	"strings"
	"testing"
)

func TestBuildPlannerBlindspotAuditDetectsClassMonocultureAndBlockedHypotheses(t *testing.T) {
	overview := map[string]any{
		"findings_total": 0,
		"class_coverage": map[string]any{
			"dispatched_by_class": map[string]int{
				"auth-bypass": 12,
				"idor":        8,
				"xss":         2,
			},
			"recommended_untested_classes": []map[string]string{
				{"class": "oauth-oidc", "reason": "OAuth routes observed"},
				{"class": "race-condition", "reason": "Billing redeem route observed"},
			},
		},
		"closed_hypotheses": []map[string]any{
			{"id": int64(5), "state": "blocked", "vuln_class": "idor", "close_reason": "waf_filtered on JSON"},
		},
		"sites_without_endpoints": []string{"https://partner.example.com"},
	}

	audit := BuildPlannerBlindspotAudit(overview, 3)
	if audit == "" {
		t.Fatal("expected blindspot audit to fire on severe class monoculture (91% top-2)")
	}
	for _, want := range []string{
		"Blindspot & Divergence Audit",
		"auth-bypass",
		"oauth-oidc",
		"race-condition",
		"waf_filtered",
		"partner.example.com",
		"alt_vendor",
	} {
		if !strings.Contains(audit, want) {
			t.Errorf("blindspot audit missing %q:\n%s", want, audit)
		}
	}

	// Balanced early round with no monoculture and no plateau should stay quiet.
	quiet := BuildPlannerBlindspotAudit(map[string]any{
		"findings_total": 2,
		"class_coverage": map[string]any{
			"dispatched_by_class": map[string]int{"idor": 2, "xss": 2, "ssrf": 2, "oauth-oidc": 2},
		},
	}, 2)
	if quiet != "" {
		t.Fatalf("expected quiet audit on balanced non-periodic round, got:\n%s", quiet)
	}
}
