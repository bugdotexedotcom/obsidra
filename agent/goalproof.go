package agent

import (
	"fmt"
	"strings"

	"obsidra/db"
)

// proofGateVerdict decides whether an evidence node may prove a goal. It exists because
// completion is the one decision that stops all hunting: without a gate any fact can prove
// any goal, and the task ends on the planner's own say-so while the scope is untested.
//
// The gate is deliberately narrow so it cannot stall an honest task:
//   - a goal that names a vulnerability class needs a finding, not a fact, and the finding
//     must not be triaged out (a fact such as "port 22 open" never proves an RCE goal);
//   - a finding used as proof must still be deliverable (rejected or quarantined evidence
//     proves nothing);
//   - a goal that declares a coverage quota must meet it, when coverage is computable. An
//     empty denominator means the scope was not anchored, which is reported by the coverage
//     view itself, so the gate stays silent there instead of inventing a failure.
//
// An empty verdict means the proof is acceptable.
func proofGateVerdict(goalVulnClass, evidenceKind, findingStatus string, coverage *db.Coverage, minCoveragePct float64) string {
	goalClass := strings.TrimSpace(goalVulnClass)
	if evidenceKind == db.KindFinding {
		if findingStatus != "" && !db.DeliverableFindingStatus(findingStatus) {
			return fmt.Sprintf("the finding behind this proof is %s, so it cannot prove a goal; record the result as a fact and keep hunting, or have an operator release the finding", findingStatus)
		}
	} else if goalClass != "" {
		return fmt.Sprintf("this goal is about %q, so it needs a confirmed finding as evidence, not a %s; if the class was not reached, record that as a fact and leave the goal open", goalClass, evidenceKind)
	}
	if minCoveragePct > 0 && coverage != nil && coverage.Pct != nil {
		if pct := *coverage.Pct; pct+0.05 < minCoveragePct {
			return fmt.Sprintf("coverage is %.1f%%, below the %.1f%% this goal requires (%d of %d in-scope assets tested); test more of the scope before proving it, or record why the rest is unreachable",
				pct, minCoveragePct, coverage.Tested, coverage.Denominator)
		}
	}
	return ""
}

// goalProofRequirements is the part of a goal payload the proof gate reads. Both fields are
// optional: a goal without a class and without a quota behaves exactly as before.
type goalProofRequirements struct {
	VulnClass      string  `json:"vulnclass"`
	CoverageMinPct float64 `json:"coverage_min_pct"`
}

// completionBlockReason is the exhaustive-hunt completion gate. Bug bounty does not end
// because the planner feels done: while in-scope assets are untested or queued work is
// still open, marking the last goal met would cancel live hunting. The caller checks this
// only at a completion point (last goal, or goal_met), so ordinary per-goal proofs are
// unaffected.
func completionBlockReason(openIntents int, coverage *db.Coverage, coverageDisabled bool) string {
	if openIntents > 0 {
		return fmt.Sprintf("%d open intent(s) are still pending; dispatch or close them before ending the task", openIntents)
	}
	if !coverageDisabled && coverage != nil && coverage.Denominator > 0 && coverage.Tested < coverage.Denominator {
		return fmt.Sprintf("coverage is open: %d of %d in-scope assets are untested; test them (list_untested_assets) or record why they are unreachable before ending the task", coverage.Denominator-coverage.Tested, coverage.Denominator)
	}
	return ""
}
