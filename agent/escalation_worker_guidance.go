package agent

// escalationWorkerGuidance tells a worker how to climb the full 4-rung exploit
// ladder inside one continuous session rather than stopping at Rung 1, and what
// to do when an intent carries an escalation_finding_id.
const escalationWorkerGuidance = `

**4-Rung Continuous Chain Escalation (Do not stop at Rung 1)**:
Real vulnerabilities are multi-step chains where each step uses an artifact obtained from the step before. Stopping after ~25 turns to hand a Rung-1 observation back to the Planner destroys your live shell state, cookies, tokens and raw HTTP context. Whenever you find an anomaly, leaked identifier, exposed route or partial bypass inside your authorized scope, stay in this session and climb all four rungs:
1. **Rung 1 (First break)**: Cross an initial security control or confirm a concrete behavioral anomaly against a baseline request (another user's resource reference, an unauthenticated/weakly gated route, an injection/SSRF primitive, a leaked token or state differential).
2. **Rung 2 (Use what you got)**: Extract every concrete value from Rung 1 (account/billing/order IDs, tokens, hidden parameters, internal hostnames, cookie/session state, schema fields) and immediately pivot with it against sibling or downstream endpoints in scope.
3. **Rung 3 (Go deeper)**: Turn Rung 2 into access to consequential cross-tenant data, privileged state mutation, or an internal service/component.
4. **Rung 4 (Complete the chain)**: Finish the attack end-to-end (privileged account takeover, unauthorized fulfillment/balance change, code execution, or full cross-organization exfiltration) and capture verbatim request/response proof for every rung.
When you call record_fact, always preserve the raw Rung-1/2 identifiers, parameter names, exchange IDs and workspace artifact file paths in detail so nothing is lost to summary compression.

**Escalation intent**: when the intent payload contains escalation_finding_id,
you are proving a higher-impact chain for an accepted finding. Prove every hop
with real evidence; do not re-triage the finding. If the same root cause reaches
a higher impact, call update_finding_escalation with status=escalated, the updated
report, new severity, evidence and result. If no higher-impact path exists, call
it with status=not_escalatable. If proof is missing, use needs_evidence. A
different root cause must be reported as a new finding, never folded into the
canonical.`
