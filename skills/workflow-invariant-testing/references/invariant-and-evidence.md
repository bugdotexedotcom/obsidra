# Invariant Derivation and Evidence Standard

The reference behind Step 2 and Step 5 of `SKILL.md`. Part 1 shows how to get from a
workflow fact to a falsifiable invariant. Part 2 instantiates the ten classes against the
checkout example. Part 3 is the evidence standard: what must be on disk for a logic claim
to be reportable. Part 4 covers ledger and settlement reads, and Part 5 the evidence a
race needs. Part 6 has the templates.

## Part 1: Deriving the Invariant

Five routes reach an invariant. Use whichever the evidence already supports, then state the
result in the form below. The route matters less than the witness: if you cannot name the
server value that would differ, you do not yet have an invariant.

| Route | Procedure | What it yields |
|---|---|---|
| Value flow | Pick a security-relevant value (price, balance, entitlement, role, ownership, counter). List every endpoint that writes it and every endpoint that reads it and then acts | The constraint that must hold across all of them |
| Ordering | Reconstruct the intended sequence; state "step n impossible before n-1" and "abandoning rolls back" | Lifecycle and rollback invariants |
| State storage | For each mutable fact ask where it lives: row, session, client, cache, derived view | Which copy to attack and which copy to read |
| Mutation type | Ask whether the operation edits an existing row or appends a new one | Collision potential: edits collide, appends usually only overrun |
| Key identity | Find the lookup key of each operation; two operations collide only if they share the key | The pair worth racing |

Derivation worksheet, one row per invariant. Fill it before sending anything.

| Field | Meaning | Example |
|---|---|---|
| `id` | stable handle used in notes and the claim ledger | INV-2 |
| object | the entity and fact under test | coupon redemption |
| source | where the intended rule comes from: policy, UI copy, traffic, bundle, error string, domain equation | pricing copy plus coupon state read |
| sentence | the invariant as a falsifiable sentence | one coupon gives one redemption per account |
| witness | the server read that differs if it fails | coupon state shows two redemptions |
| falsifier | the cheapest request or pair | replay the apply-coupon request after payment |
| control | the legitimate run that must show it holding | second account applies the same code once |
| cost | requests and identities needed | two accounts, four requests |
| status | open, holds, violated, blocked | open |

Statement discipline:

- One claim per sentence. "The coupon can be redeemed twice and the credit is spendable"
  is two claims and two evidences.
- Name the witness in the sentence or immediately after it. An invariant with no readable
  witness is not testable.
- Keep the actor and the object explicit. "The system does not enforce the limit" is not a
  claim; "account B can redeem the code account A already used" is.
- Do not encode a mechanism you have not observed. State the rule the design implies, then
  let the experiment decide the mechanism.

## Part 2: The Ten Classes, Instantiated

The example is the checkout machine from `SKILL.md`: cart, coupon, quote, payment, invoice,
refund, approval. Each row shows the class sentence, the server witness, and the pass and
fail observation.

| Class | Sentence instantiated | Witness | Cheapest experiment | Pass / fail |
|---|---|---|---|---|
| Arithmetic, rounding | Invoice total equals the sum of server-priced lines minus discount plus tax | invoice total and its lines | split into the smallest parts that land off the minor unit | lines sum to the total / parts exceed it |
| Lifecycle order | An order reaches paid only from payment_pending and only through a valid webhook | payment list and order state | call the paid-state action on an unpaid order | refused and state unchanged / state or invoice appears |
| Authorization per transition | The refund execution requires the support role, re-checked at execution | refund record and the caller's membership | replay the execution with a customer session and the captured body | denied / refund settles |
| Tenant and ownership | The invoice resolves inside the caller's tenant at execution time | invoice read under each tenant | swap the invoice id into the other tenant's request | denied / the other tenant's invoice returns |
| Entitlement and plan | The paid feature requires an active entitlement at the moment of use | entitlement endpoint | downgrade, keep the old session, call the gated endpoint | denied / feature still serves |
| Idempotency | One checkout submit yields one order, same key or not | order list count for the cart | duplicate submit with the same key and with a new key | one order or stored result / two orders |
| Ledger conservation | Captured minus refunded equals the refundable amount | payment, refund and ledger reads | refund at the cap then request one more minor unit | refused or clamped / sum exceeds capture |
| Refund and credit caps | No refund precedes its capture and none exceeds it | refund record against payment record | refund before capture, then refund above it | refused / record appears above or before capture |
| Approval separation | The approver differs from the requester and approves the version submitted | approval record and object version | self-approve, then mutate after submit and execute | mismatch refused / execution succeeds |
| Time windows | Expiry and trial reset are judged on server time and the durable identity | order and trial state reads | one owned identity axis at a boundary | server decides / reset succeeds |

Two rules cut across the classes. First, the witness is read from a server endpoint, not
from the response that performed the write. Second, the control is planned before the
falsifier, because the control is what decides whether the observation means anything.

## Part 3: The Evidence Standard

A logic finding is reportable when a server read shows the unintended state. Everything in
this part exists to make that checkable by a reader who was not present.

### The claim ledger

One row per claim, written before the report. A claim with no completed row is not written.

| Claim | Identity | Crossing request | Witness read (endpoint) | Before | After | Control | Traffic id | Verdict |
|---|---|---|---|---|---|---|---|---|
| INV-2 second redemption | account A | replay apply-coupon after payment | coupon state | one redemption | two redemptions | account B single use | the proof id | violated |

The ledger forces the one-fact-per-claim rule: a row has one before, one after and one
control. Compound claims fail to fit and are split.

### Required artifacts

| Element | Requirement | Rejection condition |
|---|---|---|
| Baseline | the legitimate state before the probe, from a named endpoint | no baseline, or a baseline taken after the crossing |
| Control | the legitimate run of the same action that must hold | no control, or a control from a different identity than the claim needs |
| Crossing | the exact request or pair, with identity and timestamps | a paraphrase of the request, or a screenshot without bytes |
| Delta read | the after state from a different endpoint than the write | the write's own response used as the delta |
| Second read | a fresh session or second token still sees the delta | a value that only the writing session shows |
| Surface | which read confirmed it: object, list, export, invoice, ledger, refund or approval record, entitlement, admin view, notification | a rendered interface with no network read behind it |
| Unit | the unit the delta is measured in: minor units, count of redemptions, days of entitlement | a percentage or a screenshot label |

### Server-state delta procedure

1. Read the baseline from the endpoint that will witness the delta, and name it.
2. Read the same fact from a second surface as corroboration.
3. Perform the crossing with the exact request you will report.
4. Read the witness again from the same endpoint, then from a different endpoint than the
   one used to write.
5. Re-read from a fresh session or a second token. A delta that disappears is session state,
   cache or an echo.
6. Check that the delta survives the stated settlement window. Pending state is not a delta
   unless the invariant is about pending state.
7. Compute the delta arithmetic yourself and write it in the ledger row.

Read surfaces, in order of strength: the object's own read endpoint; a list or export that
is generated server-side; invoice, ledger, refund or approval records; the entitlement
endpoint; an admin or support view; a notification that contains a server-generated value.
The rendered page is never the surface; if it is the only renderer, capture the network
response behind it in `browser_session` and cite that.

### Negative controls

| Control | What it proves | Shape |
|---|---|---|
| Legitimate-state control | the invariant holds in the normal case | the same action with a legitimate object and no tampering |
| Sequential control | the limit exists; a duplicate is not just accepted twice | the same request twice sequentially, second correctly refused |
| Second-principal control | the effect crosses the boundary the claim names | the same request from another identity or tenant, correctly refused |
| Absent-control probe | the guard is genuinely absent rather than a different error | the same request without the credential or in the wrong state |

Absent controls and 401/403/404 reading belong to `negative-testing`; this file only fixes
which control belongs beside which claim.

### Evidence grades and permitted actions

| Grade | Definition | Permitted action |
|---|---|---|
| E0 | single anomaly, not repeatable | lead only |
| E1 | repeatable deviation from a benchmarked baseline, control passing | expand the matrix |
| E2 | the mechanism is understood and predicts a new observation that confirms | escalate, search for the higher rung |
| E3 | a durable server state changed in the unintended way, reproduced | reportable candidate |
| E4 | E3 plus the harm the program pays for, self-contained repro | submit |

The grading authority is `research-provenance`; `triage-validity` owns the acceptance gate.
Do not submit below E3, and do not upgrade a grade because the class is valuable.

### Write-back

For each invariant, `record_fact` carries the sentence and verdict in `summary`, the
baseline and after reads in `detail`, one line of key evidence in `evidence`, and
`observed` only when the read was direct. When reporting, `report_finding` takes the
findings, evidence and impact prose; `traffic_refs` carry the baseline, proof and
verification ids in reproduction order. Bind the crossing and both reads; never guess an
id from a host name or timestamp.

## Part 4: Ledger and Settlement Reads

Money invariants are arithmetic on records, so read the records rather than the balance.

Settlement states, in order: authorized, captured, settled, refunded, reversed, disputed.
An invariant that names "paid" must say which state it means. Pending is not captured;
authorized is not settled. A refund that appears before capture is a finding only if the
program's settlement model does not allow it; read the policy before calling it.

Conservation equations to check against the server reads:

- displayed balance equals the sum of credits minus the sum of debits;
- reserved plus available equals total;
- refunds plus credits never exceed captured;
- the derived view equals the sum of ledger events for the same period;
- a settled event is immutable: no later write rewrites its amount.

Read the ledger through its own endpoint or export, not through the balance widget. When
the two disagree, the ledger is the stronger witness and the divergence itself is the
finding: read both again after the next worker interval and state which one moved. Keep
the arithmetic in minor units and state the currency exponent, because a zero-exponent or
three-exponent currency turns a visible rounding into a different count of units.

Reversals deserve their own baseline: a reversal that restores the balance but leaves the
entitlement active is a finding about the entitlement, not about the ledger, and it is
proved from the entitlement endpoint.

## Part 5: Race Evidence

The race shape is: benchmark, perturb, diff, and the diff must sit in the state, not in the
response mix. `race-conditions` owns the synchronisation; this part fixes the evidence.

1. Sequential baseline including the side-effect count: one request, one effect.
2. Sequential negative control: the second request alone is refused.
3. Minimum pair, or a trio when three requests must interleave; one session per request.
4. Read the state after the batch from a different endpoint than the one raced.
5. Compute the excess delta: accepted operations times the single-action effect.
6. Repeat once on restored state before believing it; a one-off is a candidate.
7. Stop after three batches with no deviation and no second-order change; record blocked.

Not evidence: a duplicate 200, an error-body 200, a response-time difference, a duplicate
notification, a second row that no surface reads, or a state that converges when read
again. Those are leads. The evidence is an excess durable effect with the arithmetic shown
and a control that proves the single-action expectation.

For the deferred case, the observable is second-order: a later read, a notification, a
reconciliation report. Keep the hypothesis open as blocked rather than rejected, and say
plainly that no live signal exists. Do not add load to force a window; a dry pair is a
reason to change the mechanism, not the pressure.

## Part 6: Templates

### Claim ledger row

```text
claim:      <one sentence, one observation>
invariant:  <INV-id and its sentence>
identity:   <the account, tenant and role used>
control:    <the legitimate run and its result>
crossing:   <method URL, body summary, timestamp, traffic id>
before:     <endpoint and value>
after:      <endpoint and value, second read included>
delta:      <the arithmetic in the stated unit>
verdict:    holds | violated | blocked
```

### Report evidence block

- The invariant in one sentence, and the class it belongs to.
- The control: identity, request and result.
- The crossing: identity, request and result, with the traffic id.
- The delta: endpoint, before value, after value, arithmetic, unit.
- The durability read: fresh session or second token, and what it showed.
- The impact at the rung proved, with the demonstrated repeats and the bound.
- What was not proved, stated as a sentence rather than implied.

### Pre-report checklist

- One fact per claim; every claim has a ledger row.
- The delta is server-read, from a different endpoint than the write, and survives a fresh
  session.
- The control passes and is named.
- The unit is stated; no volume is invented.
- The sibling paths and the other surfaces were either tested or explicitly listed as not
  tested.
- The duplicate check ran, and the retest of any shipped fix used the original falsifier.

Derivation sources are owned by `invariant-extraction` and `blackbox-invariant-discovery`;
the absent-control doctrine by `negative-testing`; the ledger and settlement quirks by
`payment-ecommerce`, `card-funding-logic` and `fintech`; the acceptance gate by
`triage-validity`.
