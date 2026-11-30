---
name: blackbox-invariant-discovery
category: methodology
description: Derive state variables and invariants from UI behavior, API responses, and errors when no source code is available
depends_on: [business-logic-mapper, state-machine-traversal, invariant-fuzzing]
---

# Black-Box Invariant Discovery

`invariant-extraction` reads ORM models and migrations. A fully black-box target gives you none of that. You still need invariants: the rules that must hold across state changes. This skill derives them from what the product shows and refuses to do: labels, counters, quotas, totals, status transitions, error messages, and the difference between two principals' views.

Use it before `invariant-fuzzing`; that skill tests invariants, this one finds them without source.

## When to Use

- No source/repository access; only UI and HTTP responses.
- The product has numeric or stateful objects: seats, credits, quotas, inventory, balances, totals, versions, approvals, limits.
- You need a business-logic hypothesis that is testable with valid actions, not a guess.
- You have at least one account; two accounts unlock authorization invariants.

## Sources of Invariants

| Source | What it reveals |
| --- | --- |
| UI labels/tooltips | "2 of 5 seats used", "expires in 7 days", "only the owner can..." |
| API response fields | counters, totals, status, version, owner/tenant IDs, timestamps |
| Error messages | "quota exceeded", "already redeemed", "not pending", "cannot cancel" |
| State transitions | buttons/endpoints that appear only in certain states |
| Receipts/exports | immutable records of what the system believes happened |
| Audit/log views | ordering, actor, timestamps, before/after values |
| Two-principal views | what changes when the actor changes, not the object |
| Pricing/quota pages | advertised limits that the system must enforce |

Treat marketing copy as a claim, not an invariant. The API/UI behavior is the evidence.

## Step 1: Name the Stateful Object

For each object, record:

- **Identity**: what makes it unique (ID, slug, tenant + ID).
- **Fields**: status, owner, quantity, total, version, timestamps.
- **Lifecycle**: observed states and the actions that move between them.
- **Actors**: who can create/read/update/delete/approve/transfer.
- **Limits**: advertised or observed bounds (max seats, one coupon, 24h expiry).

Example:

```text
Object: team
Fields: id, owner_id, plan, seats_total, seats_used, status
States: active, suspended, deleted
Actions: invite, accept, remove, cancel_invite, change_plan
Limits: seats_used <= seats_total; only owner/admin can invite
```

## Step 2: Infer Invariants

Write each as a falsifiable assertion:

- **Conservation**: `seats_used == count(active members)`; `sum(line_items) == total`.
- **Bounds**: `0 <= seats_used <= seats_total`; `discount <= subtotal`.
- **Monotonicity**: `version` never decreases; audit offset only grows.
- **Authorization**: after removing a member, that member cannot read team data.
- **Temporal**: an invite cannot be accepted after expiry; step 2 cannot run before step 1.
- **Cross-system**: UI count matches export count; cached count matches API after mutation.

Mark confidence:

- `observed` — seen in a response/UI.
- `inferred` — derived from labels/behavior but not yet tested.
- `assumed` — plausible but no evidence; do not report from this alone.

## Step 3: Build the Transition Table

| State | Action | Next state | Actor | Observed? |
| --- | --- | --- | --- | --- |
| active | invite | active (pending invite) | owner | yes |
| active | remove | active | owner | yes |
| suspended | invite | ? | owner | untested |

`?` is a test target. A transition that succeeds from the wrong state is a candidate.

## Step 4: Test with Valid Actions

Do not fuzz invalid JSON; use the product as intended and observe the invariant:

1. Snapshot the object (`GET`).
2. Perform one valid action.
3. Snapshot again.
4. Assert the invariant.
5. Compare with a second principal where authorization is involved.

Examples:

- Invite beyond `seats_total`; check `seats_used`.
- Accept an invite after removing the invitee; check membership.
- Cancel an order after shipping; check status and refund.
- Apply a coupon twice; check total and usage count.
- Transfer ownership; check old owner's access.

## Step 5: Test Sequences

Single actions often preserve invariants; sequences break them:

- create → cancel → re-create with the same identifier.
- invite → remove → invite again (seat count leak).
- upgrade → downgrade → cancel (proration/credit).
- delete → restore → access old share link.
- retry a timed-out mutation with the same idempotency key.

Use `invariant-fuzzing` to generate bounded sequences from this model.

## Step 6: Two-Principal Checks

With two accounts, derive authorization invariants:

- A's object is not readable by B.
- B cannot mutate A's object, even with a valid action.
- Removing B's role revokes B's access on the next request (not after re-login).
- A's export/share does not include B's data.

Without a second principal, mark authorization invariants `untested`; do not infer them from UI hiding.

## Output

```json
{
  "object": "team",
  "invariants": [
    {"id": "I-01", "assertion": "seats_used <= seats_total", "confidence": "observed"},
    {"id": "I-02", "assertion": "removed member cannot read team", "confidence": "inferred"}
  ],
  "transitions": [{"from": "active", "action": "invite", "to": "active+pending", "actor": "owner"}],
  "tests": [{"invariant": "I-01", "sequence": ["invite x3 with total=2"], "result": "seats_used=3"}],
  "coverage": {"objects": 1, "invariants": 2, "tested": 1, "untested": 1}
}
```

## Rules

- Do not invent limits from marketing copy; verify in the API/UI.
- Do not call a UI-hidden action "missing authorization"; test the endpoint.
- Do not use destructive sequences on production; use a test tenant/lab.
- If an invariant is untested, say so; do not turn it into a finding.
- Prefer one clean sequence with a negative control over many noisy probes.

## Exit Criteria

- Each stateful object has fields, states, actors, and limits.
- Each invariant is falsifiable and labeled observed/inferred/assumed.
- At least one invariant is tested with a valid action and a before/after snapshot.
- Authorization invariants are tested with two principals or marked untested.
- Failing sequences are handed to `invariant-fuzzing` for minimization.

## Unknown Bug Classes

Do not force an unknown behavior into a known class. A class name is a label
applied after the violation is proven, not a prerequisite for testing. When no
vulnerability skill or class matrix fits, switch to property-based discovery.

### 1. Model the system, not the bug

For the surface under test, write down:

- **Objects**: ids, owner/tenant, status, counters, timestamps, version.
- **Principals**: anonymous, owner, other user, admin, service.
- **Actions**: create/read/update/delete/approve/transfer/export/invite.
- **States and transitions**: which action is legal from which state.
- **Claimed constraints**: labels, quotas, totals, uniqueness, expiry, order.

Each claimed constraint becomes a falsifiable **oracle**. The bug class may be
novel; the oracle is still testable.

### 2. Use invariant probes

a Markdown test matrix kept in the run notes
returns the 19 class-agnostic probes:

`identity`, `ownership`, `scope`, `privilege`, `ordering`, `completeness`,
`state`, `freshness`, `uniqueness`, `accounting`, `failure_atomicity`,
`idempotency`, `reference_integrity`, `authority_transfer`,
`trust_inheritance`, `visibility`, `denial`, `lifecycle`, `physical`.

These are not payload lists. They are questions:

- Can I make the system treat object A as object B?
- Can I act on another principal's object?
- Can I skip or reverse a required sequence?
- Can I repeat an action for a second effect?
- Can I leave state inconsistent after a partial failure?
- Can I read data through a side channel that the UI hides?

Record every probe with the exact action/payload/control/evidence. An unknown
class with all 19 probes is more defensible than a guessed CWE label with three
payloads.

### 3. Differential and metamorphic tests

For each oracle, compare two executions that should agree:

- same action, different principal (A vs B);
- same object, different method (GET vs POST/PUT/PATCH);
- same semantic input, different encoding (JSON vs form, case, unicode);
- same action, replay/retry with the same key;
- before/after state snapshot and export/UI/API representations;
- two environments/versions when both are in scope.

A difference is a candidate, not automatically a bug. Reproduce it with a
minimum proof before naming it.

### 4. Name the novel class after evidence

When the behavior does not match a known class:

```text
define the matrix as a Markdown table in the run notes
finding review(candidate_id=..., vuln_class="novel-parser-confusion",
               impact=..., victim=..., reachable=..., ceiling=...)
```

Use a descriptive label, not a fake CWE. Keep the invariant, the two executions,
and the evidence. The label can be normalized later if it maps to a known class.

### 5. Promote only after validation

A novel class is promoted to a skill/matrix only when:

- the minimum proof reproduces from a fresh session;
- a second principal or independent verifier confirms the consequence;
- the violating invariant is written as a falsifiable rule;
- the probe that found it is added to the Markdown matrix in the run notes.

Until then it is a hypothesis with a descriptive label, not a new methodology.
