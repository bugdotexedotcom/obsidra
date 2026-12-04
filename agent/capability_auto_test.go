package agent

import (
	"testing"

	"obsidra/db"
)

func TestExtractHeldCapabilitiesRejectsNegativeAndInferredFacts(t *testing.T) {
	negatives := []struct {
		summary    string
		detail     string
		confidence string
	}{
		{"IDOR not vulnerable on https://api.example.com/v1/orders/123: 403 Forbidden, ownership enforced", "", "observed"},
		{"No open redirect found on https://auth.example.com/login?next=", "", "observed"},
		{"Blocked by WAF on https://app.example.com/search; XSS payload filtered", "", "observed"},
		{"Possible SSRF on https://api.example.com/webhook (needs OOB confirmation)", "", "inferred"},
		// Exact live regressions from Task #2 (Facts #392 and #409) that falsely stamped held verified capabilities:
		{
			"Identity provisioning for the business Privy app is server-side disabled (email OTP and SIWE both return 400 user_does_not_exist), so no valid Privy Bearer token could be minted and the x-business-id BOLA/object-ID tests cannot be executed on *.plasma.org",
			"POST /api/v1/siwe/authenticate returned 400 user_does_not_exist; no Bearer token obtained.",
			"observed",
		},
		{
			"Business account/token acquisition is blocked at the producer: the public waitlist is a client-side lead form whose BFF application endpoint (POST /web/application) still requires a Bearer token (401 even with origin=website_waitlist)",
			"Admin invite required on https://privy.business.plasma.org; authenticated endpoints return 401.",
			"observed",
		},
		{
			"Privy token minting still blocked: SIWE signup with mode=login-or-sign-up returns user_does_not_exist",
			"https://privy.business.plasma.org returned 200 on init nonce, then 400 Account not found on authenticate.",
			"observed",
		},
	}
	for _, tc := range negatives {
		got := ExtractHeldCapabilitiesFromText(tc.summary, tc.detail, "", tc.confidence, false)
		if len(got) != 0 {
			t.Fatalf("ExtractHeldCapabilitiesFromText(%q, conf=%q) = %+v, want none", tc.summary, tc.confidence, got)
		}
	}
}

func TestExtractHeldCapabilitiesExtractsPrimitivesAndFeedsChainSynthesizer(t *testing.T) {
	// 1. Observed WAF bypass fact
	wafCaps := ExtractHeldCapabilitiesFromText(
		"Confirmed WAF bypass on https://api.example.com/admin/export using ..;/ path normalization (returned 200)",
		"GET https://api.example.com/public/..;/admin/export bypassed edge ACL",
		"",
		"observed",
		false,
	)
	if len(wafCaps) == 0 || wafCaps[0].Verb != "bypass_edge_or_waf" || wafCaps[0].Object != "api.example.com" {
		t.Fatalf("wafCaps = %+v, want verb=bypass_edge_or_waf object=api.example.com", wafCaps)
	}

	// 2. Confirmed open-redirect finding -> feeds SynthesizeChainOpportunities into OAuth ATO chain
	redCaps := ExtractHeldCapabilitiesFromText(
		"Confirmed open redirect on https://auth.example.com/callback?next=https://evil.test",
		"302 Location: https://evil.test",
		"open-redirect",
		"observed",
		true,
	)
	if len(redCaps) == 0 || redCaps[0].Verb != "open_redirect" {
		t.Fatalf("redCaps = %+v, want verb=open_redirect", redCaps)
	}

	// 3. Confirmed leaked admin/bearer token -> pairs with admin capability gate in SynthesizeChainOpportunities
	tokCaps := ExtractHeldCapabilitiesFromText(
		"Extracted valid admin bearer JWT token for https://admin.example.com/api/v1/users",
		"Authorization: Bearer eyJ... returned 200 admin user list",
		"auth-bypass",
		"observed",
		true,
	)
	if len(tokCaps) == 0 {
		t.Fatalf("expected token/admin capability extraction, got none")
	}
	held := []map[string]any{{
		"id":     int64(101),
		"holder": tokCaps[0].Holder,
		"verb":   tokCaps[0].Verb,
		"object": tokCaps[0].Object,
	}}
	opps := SynthesizeChainOpportunities(ChainSynthesisInput{
		HeldCapabilities: held,
		CapabilityGates: []db.CapabilityGateRow{
			{GateCode: "admin_required", Host: "admin.example.com", Method: "POST", URLTemplate: "/api/v1/admin/roles", Principal: "admin"},
		},
		Routes: []db.CanonicalRoute{
			{Authority: "auth.example.com", Method: "GET", PathTemplate: "/oauth/authorize"},
		},
	}, 8)
	if len(opps) == 0 {
		t.Fatalf("expected auto-extracted capability %+v to synthesize a chain opportunity", held[0])
	}
}
