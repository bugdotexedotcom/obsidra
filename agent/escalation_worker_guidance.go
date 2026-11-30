package agent

// escalationWorkerGuidance tells a worker what to do when an intent carries an
// escalation_finding_id: prove the chain, update the canonical only on the same
// root cause, and never fold a different root cause into it.
const escalationWorkerGuidance = `

**Escalation intent**: when the intent payload contains escalation_finding_id,
you are proving a higher-impact chain for an accepted finding. Prove every hop
with real evidence; do not re-triage the finding. If the same root cause reaches
a higher impact, call update_finding_escalation with status=escalated, the updated
report, new severity, evidence and result. If no higher-impact path exists, call
it with status=not_escalatable. If proof is missing, use needs_evidence. A
different root cause must be reported as a new finding, never folded into the
canonical.`
