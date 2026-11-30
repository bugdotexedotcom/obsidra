---
name: prerequisite-validation
category: methodology
aliases: ["prerequisite-gate", "candidate-gating", "escalation-gating"]
description: Gate each finding behind the attacker prerequisite it needs before escalation, and keep escalation evidence-only with a capped worker set
depends_on: [assumption-ledger, independent-triage-gate]
---

# Prerequisite Validation

Turn only fully proven findings into submission-ready reports. A finding that
needs something the attacker does not have yet is a candidate, not a finding:
name the prerequisite, gate the escalation on acquiring it, and never test
around the gap or substitute a weaker proof to make it look proven.

## Two Classes of Finding

- **Proven** — the chain runs end to end with the evidence already captured. It
  enters normal validation and escalation.
- **Candidate** — the impact is plausible but depends on a named prerequisite
  (a leaked token, a second tenant, a live victim session, an internal host, a
  specific role). It must pass its prerequisite gate first.

Do not escalate a candidate. Do not test around its missing prerequisite. Do
not substitute a weaker proof to make it look proven. The gate is the
difference between a report that survives triage and one that is closed as
speculative.

## The Prerequisite Gate

For each prerequisite, record one verdict via `record_fact`:

- `held` — the artifact proving it exists is recorded and replayable (a
  captured token that authenticates, a tenant you control, a role you hold).
- `blocked` — the exact control that prevents acquisition, with its evidence
  (the WAF rule, the tenant-isolation check, the role requirement). A blocked
  prerequisite caps the finding at its current proven impact.
- `not_applicable` — the finding does not actually depend on it; say why.

A candidate becomes proven only when every listed prerequisite is `held` or
`not_applicable`. One `blocked` verdict means the finding is reported at the
level the current evidence supports — or parked.

## Ledger Discipline

Each prerequisite fact carries: the finding it gates, the artifact (its own
evidence id), the verdict, and the actor that recorded it. Build the ledger at
discovery time, not at report time: the moment a chain's next step needs
something you do not hold, record the prerequisite and stop the chain there.
Planned follow-ups that acquire a prerequisite are normal intents
(`add_intent`: "acquire X via Y") — they are not part of the finding's proof
until they succeed and their artifact is recorded.

## Escalation Rules

1. **Evidence-only.** Every escalation step runs from captured evidence: the
   token you recorded, the request pair you hold. Nothing is assumed from the
   model's reconstruction of "what must be there".
2. **Capped worker set.** Escalation intents carry an explicit worker cap
   (usually one) and a step budget: a chain that needs "a bit more exploring"
   is a new intent, not an open-ended escalation.
3. **One prerequisite at a time.** An escalation intent names the single
   prerequisite it acquires or demonstrates; combined demonstrations hide
   which step actually failed.
4. **Stop conditions.** A prerequisite that stays `blocked` after its
   acquisition intent completed stops the chain. Record the cap and move to
   the next finding; re-opening requires a new signal (a config change, a new
   leak), not patience.

## Worked Examples

**IDOR needing a second tenant.** Prerequisite: control of a tenant-B account.
`held` if the engagement provides two test accounts (both recorded);
otherwise the acquisition intent is "provision tenant-B test account through
the platform's account tooling" — the finding stays parked until that returns
an artifact. Never substitute "tenant-B's ids appear in a response" for the
read itself.

**SSRF needing internal reach.** Prerequisite: the egress path from the
vulnerable service to the internal target. `held` with the captured internal
response (or an OOB callback from the internal network); `blocked` with the
response showing the egress filter. "The URL is accepted" is neither — the
finding is blind-SSRF at most until internal reach is demonstrated.

**Privilege escalation needing an admin session.** Prerequisite: any account
with the target role. `held` only with a recorded session of that role
(engagement-provided or legitimately registered). Impact statements that begin
"an admin could..." are prerequisites, not impact.

**Race needing concurrent observers.** Prerequisite: the ability to hold two
concurrent authenticated sessions (or the platform's account pair). Without
it, the race is a code-level hypothesis — park it with the mechanism evidence.

## Interaction with the Rest of the Pipeline

- The planner treats parked candidates as gated facts: they do not re-enter
  the queue until their prerequisite verdict changes.
- `independent-triage-gate` sees only proven findings; a candidate that
  reaches triage with an unresolved prerequisite is a pipeline bug — send it
  back, do not soften it.
- The report gate (`GET /api/report/validate` on the operator side) checks
  structure; this gate runs before it and checks substance: the report's
  impact line must cite a prerequisite that is `held`.

## False Positives

- Treating scope documents as prerequisites: in-scope hosts and
  engagement-provided accounts are `held` by definition — do not clutter the
  ledger with them; record the scope reference once.
- Prerequisites invented from impact prose ("a victim must click"): if the
  class is client-side by nature (XSS, CSRF), the victim interaction is part
  of the class's standard proof, not a gate — only gate what your chain
  genuinely cannot yet perform.
- Double-gating a chain you already ran end to end: if the full chain
  completed with captured evidence, every prerequisite was de facto held;
  record them retroactively as `held` with the existing artifact ids.

## Related Skills

- `independent-triage-gate` (the verification pass after this gate)
- `finding-report-writing` (writing impact at the proven level)
- `proof-of-impact` (what evidence the impact line requires)
- `program-intelligence` (triage rejections that trace back to ungated
  candidates)
