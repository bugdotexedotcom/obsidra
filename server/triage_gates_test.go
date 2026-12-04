package server

import (
	"strings"
	"testing"

	"obsidra/db"
)

func TestValidateAcceptPreconditionsEnforcesLedgerAndBusinessIntent(t *testing.T) {
	// All reachable + security_bug passes.
	okLedger := []PrerequisiteLedgerRow{
		{Prerequisite: "victim order_id", AcquisitionStep: "leaked via GET /api/public/feed", Status: "reachable"},
	}
	if err := validateAcceptPreconditions(okLedger, "security_bug"); err != nil {
		t.Fatalf("valid reachable ledger rejected: %v", err)
	}
	if err := validateAcceptPreconditions(okLedger, "intended_but_overexposed"); err != nil {
		t.Fatalf("intended_but_overexposed must be allowed to accept: %v", err)
	}

	// Unreachable prerequisite (Owned-Test-Account Trap) MUST block acceptance.
	badLedger := []PrerequisiteLedgerRow{
		{Prerequisite: "victim UUIDv4", AcquisitionStep: "copied from Account B", Status: "not_reachable"},
	}
	if err := validateAcceptPreconditions(badLedger, "security_bug"); err == nil || !strings.Contains(err.Error(), "not_reachable") {
		t.Fatalf("not_reachable prerequisite must refuse accepted, got %v", err)
	}

	// Blocked prerequisite MUST block acceptance.
	blockedLedger := []PrerequisiteLedgerRow{
		{Prerequisite: "admin role", Status: "blocked"},
	}
	if err := validateAcceptPreconditions(blockedLedger, "security_bug"); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("blocked prerequisite must refuse accepted, got %v", err)
	}

	// Intended business behavior or unclear intent MUST block acceptance.
	if err := validateAcceptPreconditions(okLedger, "intended_behavior"); err == nil || !strings.Contains(err.Error(), "intended_behavior") {
		t.Fatalf("intended_behavior must refuse accepted, got %v", err)
	}
	if err := validateAcceptPreconditions(okLedger, "unclear"); err == nil || !strings.Contains(err.Error(), "unclear") {
		t.Fatalf("unclear business_intent must refuse accepted, got %v", err)
	}
}

func TestValidateDuplicateConvergenceEnforcesMaterialContribution(t *testing.T) {
	// Distinct security boundary cannot be closed as duplicate.
	if err := validateDuplicateConvergence("distinct_security_boundary", nil); err == nil {
		t.Fatal("distinct_security_boundary must refuse duplicate status")
	}
	// strengthens_canonical requires non-empty unique_material_facts.
	if err := validateDuplicateConvergence("strengthens_canonical", nil); err == nil {
		t.Fatal("strengthens_canonical without unique_material_facts must fail")
	}
	if err := validateDuplicateConvergence("strengthens_canonical", []string{"proves unauthenticated reach without victim session"}); err != nil {
		t.Fatalf("valid strengthens_canonical rejected: %v", err)
	}
	if err := validateDuplicateConvergence("none", nil); err != nil {
		t.Fatalf("none contribution rejected: %v", err)
	}
}

func TestEvaluateSubmissionReadinessAppliesResearcherFloors(t *testing.T) {
	// 1. Medium SSRF fails researcher High/Critical floor.
	ssrfMed := EvaluateSubmissionReadiness(SubmissionReadinessInput{
		VulnClass: "ssrf",
		Severity:  "medium",
		Report:    "SSRF pings external callback server on webhook URL.",
	})
	if ssrfMed.Verdict != ReadinessNo || ssrfMed.FloorReason != "ssrf_below_researcher_floor" {
		t.Fatalf("medium SSRF readiness = %+v, want NO / ssrf_below_researcher_floor", ssrfMed)
	}

	// 2. High SSRF with concrete internal impact passes.
	ssrfHigh := EvaluateSubmissionReadiness(SubmissionReadinessInput{
		VulnClass:      "ssrf",
		Severity:       "high",
		Report:         "SSRF reads AWS IMDS credentials from 169.254.169.254 via webhook redirect.",
		BusinessIntent: "security_bug",
		Prerequisites:  []PrerequisiteLedgerRow{{Prerequisite: "authenticated user", AcquisitionStep: "self-signup", Status: "reachable"}},
	})
	if ssrfHigh.Verdict != ReadinessYes {
		t.Fatalf("high SSRF readiness = %+v, want YES", ssrfHigh)
	}

	// 3. Pure DoS / lockout fails researcher policy even at High severity.
	dos := EvaluateSubmissionReadiness(SubmissionReadinessInput{
		VulnClass: "denial-of-service",
		Severity:  "high",
		Report:    "Sending 5 invalid login requests locks out any user account permanently.",
		PureDoS:   true,
	})
	if dos.Verdict != ReadinessNo || dos.FloorReason != "pure_dos_rejected" {
		t.Fatalf("pure DoS readiness = %+v, want NO / pure_dos_rejected", dos)
	}

	// 4. Below-medium severity (Low/Info) fails submission floor.
	low := EvaluateSubmissionReadiness(SubmissionReadinessInput{
		VulnClass: "info-disclosure",
		Severity:  "low",
		Report:    "Server banner discloses nginx 1.24.",
	})
	if low.Verdict != ReadinessNo || low.FloorReason != "below_medium_submission_floor" {
		t.Fatalf("low severity readiness = %+v, want NO / below_medium_submission_floor", low)
	}

	// 5. Blocked prerequisite returns CANNOT_DECIDE_SAFELY.
	blocked := EvaluateSubmissionReadiness(SubmissionReadinessInput{
		VulnClass:     "idor",
		Severity:      "high",
		Report:        "Cross-tenant read of internal support ticket.",
		Prerequisites: []PrerequisiteLedgerRow{{Prerequisite: "internal viewer consumer", Status: "blocked"}},
	})
	if blocked.Verdict != ReadinessCannotDecideSafely {
		t.Fatalf("blocked prereq readiness = %+v, want CANNOT_DECIDE_SAFELY", blocked)
	}

	// 6. Over-long report (>1500 words) emits compression warning.
	longReport := strings.Repeat("word ", 1600)
	over := EvaluateSubmissionReadiness(SubmissionReadinessInput{
		VulnClass: "idor",
		Severity:  "high",
		Report:    longReport,
	})
	if over.Verdict != ReadinessNotYet || len(over.Warnings) == 0 {
		t.Fatalf("over-long report readiness = %+v, want NOT_YET with compression warning", over)
	}
}

func TestTriagerPromptIncludesHostileTriageGatesAndCompressionRules(t *testing.T) {
	for _, want := range []string{
		"Owned-test-account trap",
		"prerequisite_ledger",
		"business_intent",
		"Self-only state",
		"SSRF",
		"strengthens_canonical",
		"1,500",
	} {
		if !strings.Contains(triagerHostileGateV2Addition, want) {
			t.Errorf("triagerHostileGateV2Addition missing %q", want)
		}
	}
}

func TestBuildNeedsEvidenceHintRoutesCandidatePrerequisiteFirst(t *testing.T) {
	f := &db.DBFinding{ID: 88, VulnClass: "idor", Name: "Cross-tenant order read"}
	hint := buildNeedsEvidenceHint(f, "UUIDv4 acquisition unproven", []string{"Prove attacker A can obtain victim B order UUID"})
	for _, want := range []string{"CANDIDATE prerequisite-first", `tier="candidate_prereq"`, "#88"} {
		if !strings.Contains(hint, want) {
			t.Errorf("needs_evidence hint missing %q:\n%s", want, hint)
		}
	}
}
