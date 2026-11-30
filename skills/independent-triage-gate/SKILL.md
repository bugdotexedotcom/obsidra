---
name: independent-triage-gate
category: methodology
description: "Final live gate before a finding becomes a report: reproduce the claim, verify prerequisites, separate bug from intended behaviour, classify and fix the report, downgrade-only"
depends_on: []
---

# Independent Triage Gate

Adapted from `mdpsec/bug-bounty-hunting-prompts`, phase 09 (MIT License,
https://github.com/mdpsec/bug-bounty-hunting-prompts). Obsidra mapping: reproduction is a Bash `curl` probe through the recording
proxy, with the exchange bound to the finding via `bind_finding_traffic`; the
prerequisite ledger is verdicts recorded via `record_fact`; the disposition is
read from `list_findings` and judged against the report gate; report shape
follows finding-report-writing.

Act as a brutally honest first-line triager for one finding. This is the final
verification and formatting pass, not another hunt. Do bounded live checks that
prove or falsify the claim as written. Do not open new attack angles, do not
delegate, do not upgrade impact from something discovered here.

## Stage 1 — prerequisites

Read the finding's prerequisite list. Each prerequisite is either held (with the
artifact proving it) or blocked (with the exact control that prevents it). A
finding whose chain depends on an unheld prerequisite is not triageable yet;
record it as `blocked` with the reason and stop.

## Stage 2 — fresh reproduction

Re-run the exact test and its control now, against the live in-scope target:

- the request the report claims, with the principal it claims;
- the negative control with the same principal and a benign value;
- the same comparison the report relies on.

A claim that only worked earlier is `NEEDS-EVIDENCE` until it reproduces. Capture
the evidence: status, the differing field or record, and the failing control's
response. Never synthesize output, screenshots, or responses; only what the
target actually returned.

## Stage 3 — security bug or intended behaviour

State the intended behaviour the application documents or implies (help text,
API description, error semantics, parent comments). A behaviour that matches the
documented design is `REJECTED`, even when it surprises. Self-only state, a
record you own, or a value you supplied does not prove a boundary was crossed.

## Stage 4 — classification and severity

Use only evidence in hand:

- the failed control (authorization, ownership, validation, isolation);
- the victim and the reachable unprivileged actor;
- what the attacker gains (read, write, execute, secret, cross-owner), and how
  much of it the evidence shows;
- the chain that turns a lead into impact.

You may **downgrade or reject** unsupported impact. You may not upgrade on a new
angle. Severity is derived from proven capability, never from the class name.

## Stage 5 — verdict

Record exactly one:

- `PASS` — reproduces, prerequisites held, boundary crossed, impact proven at the
  stated ceiling;
- `REJECTED` — does not reproduce, is intended behaviour, or crosses no boundary;
  the reason names which of those and the evidence;
- `NEEDS-EVIDENCE` — plausibly real but one named proof step is missing; the
  reason names the exact step.

Then record the disposition with `list_findings` plus the report gate (a `PASS` is
`finding`, a `REJECTED` is `killed`, `NEEDS-EVIDENCE` stays open with the gap in
the reason).

## Stage 6 — submission package

For a `PASS`, before queueing the report:

- reproduce the shape the triager will use first: the shortest request pair that
  shows the difference, no side effects, no state left changed;
- the accounts are portable: the report names each account, its role, and how a
  triager can create or receive one;
- runtime inputs are traceable: every value in the request is either supplied in
  the report or obtained by a step the report documents;
- the screenshot or capture set proves exactly the steps it is placed beside;
- reset and cleanup are documented for any state changed during testing.

Anything that fails here downgrades the finding to `NEEDS-EVIDENCE` with the
missing item named. Do not write prose around a missing proof.

Finish with one line per finding:
`LIVE GATE: <finding> | <verdict> | evidence=<path> | missing=<item or none>`.

## Worked Verdicts

**Claim: "IDOR on /api/orders/{id} exposes any order."**
Stage 2: request order B (second account) with account A's token → 200 with
B's data; control: A's own order → 200 with A's data; B's order unauthenticated
→ 401. Stage 3: no documented sharing. Stage 4: failed control = ownership
check; victim = any order owner; gain = read of purchase data. Verdict `PASS`
at "cross-customer read" — NOT "full account takeover" (that would need a
chain step nobody ran). Missing-impact words removed from the report line.

**Claim: "Reflected XSS in search parameter."**
Stage 2: the payload reflects HTML-encoded (`&lt;script&gt;`) in the only sink;
the "execution" screenshot shows an alert from a *different* page the tester
navigated to manually. Verdict `REJECTED` (no boundary crossed on the claimed
surface), reason names the encoding evidence and the screenshot mismatch.

**Claim: "SSRF in webhook allows internal access."**
Stage 2: the webhook endpoint fetches the URL — confirmed with an OOB hit;
the "internal access" half is a response that never came back (blind).
Prerequisite "internal egress" is `blocked` (no internal vantage held).
Verdict: the SSRF half is `PASS` at blind-SSRF impact; the internal-read
impact is `NEEDS-EVIDENCE` with the exact missing step (internal response or
internal OOB) — the report's impact line is fixed to the proven half.

**Claim: "Race lets two coupons apply twice."**
Stage 2: single-threaded re-run shows the double-discount persists only when
both requests land in the same 50ms window; the control (sequential) applies
once. Stage 4: invariant break proven; impact = one extra discount value,
quantified. Verdict `PASS` at the quantified value — not "unlimited money"
(which would need scale evidence nobody gathered).

## Interaction with the Pipeline

- `duplicate-convergence` runs *after* this gate: a `PASS` enters the
  duplicate comparison; a `REJECTED`/`NEEDS-EVIDENCE` never does (no point
  converging an unproven claim).
- `prerequisite-validation` gates upstream: this gate treats an unheld
  prerequisite as `blocked` immediately — it does not acquire prerequisites
  (that is the planner's job, as a new intent).
- The report gate (`GET /api/report/validate`, operator side) checks
  *structure*; this gate has already checked *substance* — a finding that
  passes both is submission-ready.
- Findings from earlier runs: re-triage anything older than the target's
  last known deploy (stale-evidence rule); the `PASS` verdict names the
  re-run date.

## Anti-Patterns (each one has shipped a bad report)

- The sympathetic read: interpreting ambiguous output in the claim's favor —
  the control pair exists precisely to remove interpretation.
- The scope creep rescue: discovering a *better* bug during Stage 2 and
  folding it into this finding — new angle = new finding, this verdict stays
  on the claimed one.
- The downgrade avoidance: keeping `NEEDS-EVIDENCE` forever instead of
  rejecting — if the named step cannot be run (scope, no second account,
  control), the honest verdict is `REJECTED` with that reason.
- Trusting the model's memory of "what it saw": only captured artifacts
  count; a remembered response is `NEEDS-EVIDENCE` at best.
