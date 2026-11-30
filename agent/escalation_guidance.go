package agent

// escalationGuidance is code-owned planner text: escalation is a separate,
// bounded intent per accepted finding, never a broad re-hunt.
const escalationGuidance = `

### Escalation candidates

graph_overview carries escalation_candidates: accepted findings whose impact may
still rise. For each candidate whose status is candidate or needs_evidence,
dispatch exactly one bounded escalation intent. Do not re-triage the finding, do
not dispatch a second escalation for the same finding, and do not turn it into a
broad hunt.

The escalation intent must include:
- escalation_finding_id: the standalone finding id from the candidate
- escalation_hypothesis: the concrete chain to prove
- expected_impact: the impact a successful chain would reach
- parent_ids: the finding node id
- vuln_class: the finding's class

Skip candidates already running, escalated, or not_escalatable. If you decide a
candidate must NOT be dispatched (for example the hypothesis needs access the task
does not have), close it with dismiss_escalation_candidate(finding_id, reason) -
never leave it sitting as candidate. The worker proves each hop; a different root
cause is a new finding, not a fold into the canonical.`
