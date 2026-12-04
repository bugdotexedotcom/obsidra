package server

import (
	"fmt"
	"regexp"
	"strings"

	"obsidra/db"
)

var (
	uuidPatternRe             = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	rateLimitOutcomeProofRe   = regexp.MustCompile(`(?i)\b(voucher|coupon|gift.?card|promo.?code|redeemable|valid code|account compromised|account takeover|otp guessed|code guessed|valid credential|bypassed 2fa|bypassed mfa|hijacked)\b`)
)

func isPureDoSClass(vc string) bool {
	switch strings.ToLower(strings.TrimSpace(vc)) {
	case "denial-of-service", "dos", "account-lockout-dos", "resource-exhaustion", "resource-exhaustion-dos":
		return true
	}
	return false
}

// PrerequisiteLedgerRow records one attacker prerequisite required to reproduce a
// finding end-to-end (victim identifier, token, role, state, or interaction).
// Owning test accounts A & B proves the authorization mechanic, never attacker
// acquisition of victim B's opaque identifiers.
type PrerequisiteLedgerRow struct {
	Prerequisite    string `json:"prerequisite"`
	AcquisitionStep string `json:"acquisition_step,omitempty"`
	Status          string `json:"status"` // reachable | not_reachable | blocked
}

func validateAcceptPreconditions(ledger []PrerequisiteLedgerRow, businessIntent string) error {
	for i, row := range ledger {
		st := strings.ToLower(strings.TrimSpace(row.Status))
		switch st {
		case "reachable":
			continue
		case "not_reachable":
			return fmt.Errorf("cannot accept finding: prerequisite #%d (%s) is not_reachable from a real attacker starting state; route to needs_evidence (CANDIDATE prerequisite-first hunt) if acquisition paths remain untested, or quarantined if already exhausted", i+1, strings.TrimSpace(row.Prerequisite))
		case "blocked":
			return fmt.Errorf("cannot accept finding: prerequisite #%d (%s) is blocked; record the exact blocker and route to needs_evidence or needs_review instead of accepted", i+1, strings.TrimSpace(row.Prerequisite))
		default:
			return fmt.Errorf("invalid prerequisite_ledger[%d].status %q (must be reachable, not_reachable, or blocked)", i, row.Status)
		}
	}

	bi := strings.ToLower(strings.TrimSpace(businessIntent))
	switch bi {
	case "", "security_bug", "intended_but_overexposed":
		return nil
	case "intended_behavior":
		return fmt.Errorf("cannot accept finding: business_intent is intended_behavior; quarantine as intended product behavior instead of accepted")
	case "unclear":
		return fmt.Errorf("cannot accept finding: business_intent is unclear; research official product docs/UI or route to needs_evidence naming the exact intent question")
	default:
		return fmt.Errorf("invalid business_intent %q (must be security_bug, intended_but_overexposed, intended_behavior, or unclear)", businessIntent)
	}
}

func validateDuplicateConvergence(contribution string, uniqueFacts []string) error {
	c := strings.ToLower(strings.TrimSpace(contribution))
	switch c {
	case "", "none":
		return nil
	case "distinct_security_boundary":
		return fmt.Errorf("refusing duplicate: material_contribution=distinct_security_boundary indicates a separate root cause or trust boundary that must remain its own finding")
	case "strengthens_canonical":
		nonEmpty := 0
		for _, f := range uniqueFacts {
			if strings.TrimSpace(f) != "" {
				nonEmpty++
			}
		}
		if nonEmpty == 0 {
			return fmt.Errorf("material_contribution=strengthens_canonical requires at least one concrete entry in unique_material_facts")
		}
		return nil
	default:
		return fmt.Errorf("invalid material_contribution %q (must be none, strengthens_canonical, or distinct_security_boundary)", contribution)
	}
}

// SubmissionReadinessVerdict mirrors the four-state pre-submit gate
// (YES | NO | NOT_YET | CANNOT_DECIDE_SAFELY).
type SubmissionReadiness string

const (
	ReadinessYes                SubmissionReadiness = "YES"
	ReadinessNo                 SubmissionReadiness = "NO"
	ReadinessNotYet             SubmissionReadiness = "NOT_YET"
	ReadinessCannotDecideSafely SubmissionReadiness = "CANNOT_DECIDE_SAFELY"
)

const MaxTriagerReportWords = 1500

type SubmissionReadinessInput struct {
	VulnClass               string                  `json:"vuln_class"`
	Severity                string                  `json:"severity"`
	Report                  string                  `json:"report"`
	BusinessIntent          string                  `json:"business_intent,omitempty"`
	Prerequisites           []PrerequisiteLedgerRow `json:"prerequisites,omitempty"`
	PureDoS                 bool                    `json:"pure_dos,omitempty"`
	SessionSwap             bool                    `json:"session_swap,omitempty"`
	SelfOnlyState           bool                    `json:"self_only_state,omitempty"`
	HasEscalationHypothesis bool                    `json:"has_escalation_hypothesis,omitempty"`
}

type SubmissionReadinessResult struct {
	Verdict     SubmissionReadiness `json:"verdict"`
	FloorReason string              `json:"floor_reason,omitempty"`
	WordCount   int                 `json:"word_count"`
	Blockers    []string            `json:"blockers,omitempty"`
	Warnings    []string            `json:"warnings,omitempty"`
}

// EvaluateSubmissionReadiness runs deterministic researcher submission-floor and
// quality checks on a report before submission without altering honest technical
// severity.
func EvaluateSubmissionReadiness(in SubmissionReadinessInput) SubmissionReadinessResult {
	res := SubmissionReadinessResult{
		Verdict:   ReadinessYes,
		WordCount: len(strings.Fields(in.Report)),
	}
	sev := strings.ToLower(strings.TrimSpace(in.Severity))
	rawVC := strings.ToLower(strings.TrimSpace(in.VulnClass))
	vc := db.NormalizeIntentClass(rawVC)
	if vc == "" {
		vc = rawVC
	}

	if in.PureDoS || isPureDoSClass(rawVC) || isPureDoSClass(vc) {
		res.Verdict = ReadinessNo
		res.FloorReason = "pure_dos_rejected"
		res.Blockers = append(res.Blockers, "pure denial-of-service/lockout/flooding without independent non-DoS impact is rejected by researcher submission policy")
		return res
	}
	if in.SelfOnlyState {
		res.Verdict = ReadinessNo
		res.FloorReason = "self_only_state_no_downstream_consumer"
		res.Blockers = append(res.Blockers, "self-only state modification without a proven downstream trust consumer is below submission floor")
		return res
	}
	if in.SessionSwap && sev != "high" && sev != "critical" {
		res.Verdict = ReadinessNo
		res.FloorReason = "session_swap_below_researcher_floor"
		res.Blockers = append(res.Blockers, "login CSRF / attacker-account session swap is not ATO and requires a proven Medium+ post-swap victim consequence")
		return res
	}
	if strings.ToLower(strings.TrimSpace(in.BusinessIntent)) == "intended_behavior" {
		res.Verdict = ReadinessNo
		res.FloorReason = "intended_behavior"
		res.Blockers = append(res.Blockers, "behavior matches documented public/intended product functionality")
		return res
	}
	for _, row := range in.Prerequisites {
		st := strings.ToLower(strings.TrimSpace(row.Status))
		if st == "not_reachable" {
			res.Verdict = ReadinessNo
			res.FloorReason = "prerequisite_not_reachable"
			res.Blockers = append(res.Blockers, fmt.Sprintf("attacker prerequisite %q is not reachable from attacker starting state", row.Prerequisite))
			return res
		}
		if st == "blocked" {
			res.Verdict = ReadinessCannotDecideSafely
			res.FloorReason = "prerequisite_blocked"
			res.Blockers = append(res.Blockers, fmt.Sprintf("prerequisite %q is blocked by safety, scope, or external validation constraint", row.Prerequisite))
			return res
		}
	}
	if sev == "low" || sev == "info" || sev == "informational" {
		if in.HasEscalationHypothesis {
			res.Verdict = ReadinessNotYet
			res.FloorReason = "below_medium_pending_escalation"
			res.Warnings = append(res.Warnings, fmt.Sprintf("severity %q is below the Medium submission floor; queued for escalation chaining before external submission", sev))
		} else {
			res.Verdict = ReadinessNo
			res.FloorReason = "below_medium_submission_floor"
			res.Blockers = append(res.Blockers, fmt.Sprintf("final honest severity %q is below the Medium submission floor", sev))
			return res
		}
	}
	if vc == "ssrf" && sev != "high" && sev != "critical" {
		if in.HasEscalationHypothesis {
			res.Verdict = ReadinessNotYet
			res.FloorReason = "ssrf_pending_escalation"
			res.Warnings = append(res.Warnings, fmt.Sprintf("SSRF severity %q is below High/Critical submission floor; escalate internal/IMDS/file impact before submitting", sev))
		} else {
			res.Verdict = ReadinessNo
			res.FloorReason = "ssrf_below_researcher_floor"
			res.Blockers = append(res.Blockers, fmt.Sprintf("SSRF final technical severity %q is below the High/Critical researcher SSRF submission floor", sev))
			return res
		}
	}

	if res.WordCount == 0 {
		res.Verdict = ReadinessNotYet
		res.Blockers = append(res.Blockers, "report body is empty")
		return res
	}
	if strings.ToLower(strings.TrimSpace(in.BusinessIntent)) == "unclear" {
		res.Verdict = ReadinessNotYet
		res.Blockers = append(res.Blockers, "business intent is unclear; check official product documentation and public UI first")
		return res
	}
	if (rawVC == "insufficient-anti-automation" || vc == "insufficient-anti-automation") && !rateLimitOutcomeProofRe.MatchString(in.Report) {
		res.Verdict = ReadinessNotYet
		res.FloorReason = "rate_limit_hardening_miss"
		res.Blockers = append(res.Blockers, "rate-limit / anti-automation gap without demonstrated compromise or low-entropy redeemable value extraction is a hardening miss")
	}
	if (vc == "idor" || vc == "auth-bypass") && len(in.Prerequisites) == 0 && uuidPatternRe.MatchString(in.Report) {
		res.Warnings = append(res.Warnings, "Owned-test-account trap check: report references a UUID; confirm attacker-reachable UUID acquisition in prerequisite_ledger rather than copying from Account B")
	}
	if res.WordCount > MaxTriagerReportWords {
		if res.Verdict == ReadinessYes {
			res.Verdict = ReadinessNotYet
		}
		res.Warnings = append(res.Warnings, fmt.Sprintf("report is %d words (hard max %d; target 500-1000 words — compress lab metadata out of Summary/Impact)", res.WordCount, MaxTriagerReportWords))
	}
	return res
}
