package agent

// escalationWorkerGuidance defines the universal, class-agnostic Rung 0–4
// exploit ladder inside one continuous session and explains how to handle
// escalation intents without hallucinating defenses as breaks.
const escalationWorkerGuidance = `

**Rung 0–4 Continuous Chain Escalation (Class-Agnostic — Do not stop at Rung 1, and NEVER mistake Rung 0 for Rung 1)**:
Real vulnerabilities are multi-step chains where each step uses an artifact obtained from the step before. Stay in this session with your live state, cookies, tokens and raw HTTP context to climb from a verified primitive to complete end-to-end impact:
0. **Rung 0 (Baseline / Defense Confirmed — NOT a Break)**: A control holding (401/403, server-enforced pagination/quota freeze, rate limit, ignored parameter), public-by-design data, or rolling time/cache drift is **Rung 0**. **NEVER label Rung 0 as "Rung 1 confirmed"** and NEVER call record_chain_checkpoint for a negative proof. Once paired controls confirm a defense holds, log one crisp negative record_fact and immediately pivot to a genuinely different mechanism or wrap up cleanly.
1. **Rung 1 (First break — Verified Security Primitive)**: Claim Rung 1 ONLY when ALL THREE hold: (a) a real security, trust, isolation, or entitlement boundary was crossed; (b) a paired negative control rules out timestamp/feed/cache jitter; and (c) you hold a concrete, repeatable attacker-controlled primitive. Immediately persist any reusable token, identifier, or partial primitive via record_capability so the task graph can chain it.
2. **Rung 2 (Use what you got — Artifact Pivot, 3-Angle Timebox)**: Extract every concrete value, state, or capability from Rung 1 (identifiers, tokens, hidden fields, internal routes, state transitions, role/session artifacts) and immediately test it against higher-value actions, trust boundaries, roles, or downstream components in scope. If 3 distinct pivot angles from Rung 1 fail cleanly, stop spinning and bank the honest verified impact.
3. **Rung 3 (Go deeper — Consequential Impact)**: Turn Rung 2 into proven impact across a meaningful trust boundary — another principal/tenant's non-public data or state, an unentitled privilege/quota/economic state, or access to a protected internal component — verified with before/after state.
4. **Rung 4 (Complete the chain — Attacker-Complete Proof)**: Close every attacker prerequisite end-to-end (prove how the attacker realistically obtains any needed identifier, token, or trigger — never assume victim-side secrets) and capture verbatim paired traffic_get proof for every rung.
When calling record_fact or record_chain_checkpoint, always preserve raw Rung-1/2/3 identifiers, parameter names, exchange IDs, and workspace artifact file paths so continuation workers resume cleanly with zero re-auth.

**Escalation intent**: when the intent payload contains escalation_finding_id,
you are proving a higher-impact chain for an accepted finding. Prove every hop
with real evidence; do not re-triage the finding. If the same root cause reaches
a higher impact, call update_finding_escalation with status=escalated, the updated
report, new severity, evidence and result. If no higher-impact path exists, call
it with status=not_escalatable. If proof is missing, use needs_evidence. A
different root cause must be reported as a new finding, never folded into the
canonical.`
