---
name: invariant-fuzzing
category: methodology
description: Drive stateful properties through sequences of authorized actions, assert invariants after every step, and minimize the failing sequence
depends_on: [invariant-extraction, state-machine-traversal]
---

# Invariant Fuzzing

Single-request testing misses bugs that only appear after a sequence: a refund applied twice, a role revoked but still cached, a state transition that can be replayed, a quota that goes negative after a retry. Invariant fuzzing turns the state machine into a property test: generate valid action sequences, assert the invariant after every step, and shrink the first failure to a replayable minimum.

Use it after `invariant-extraction` has named the properties and the state machine is mapped.

## When to Use

- The target has measurable state: balances, quotas, counters, inventories, seats, credits, versions, approvals.
- Actions are idempotent/retryable, or a workflow has multiple steps.
- You suspect a race, replay, ordering, or rollback bug but cannot see it with one request.
- You have two or more authorized test identities and a lab/staging target.

## The Model

Define four things before writing a harness:

1. **State variables** — what must be conserved or monotonic (`balance`, `seats_used`, `status`, `owner_id`, `version`).
2. **Actions** — valid API calls with their preconditions (`create`, `reserve`, `cancel`, `retry`, `refund`, `transfer`, `approve`).
3. **Invariants** — properties that must hold after every action:
   - conservation: `sum(debits) == sum(credits)`
   - bounds: `0 <= used <= total`
   - monotonicity: `version` never decreases; audit offset only grows
   - authorization: after revoke, the old principal cannot act
   - temporal: step N cannot complete before N-1
4. **Principals** — at least two identities and one low-privilege identity; the bug often lives across them.

## Harness Pattern

```python
# Pseudocode: adapt to the target's API and the authorized test accounts.
state = seed()                    # create two tenants, two users, one object
for step in generate_sequence(state):
    action = choose_valid_action(state, step)
    before = snapshot(state)
    response = call(action)       # one request; no parallel load unless authorized
    after = snapshot(state)
    assert_authorization(action, before, after)
    assert_invariants(after)      # conservation, bounds, monotonicity, ownership
    if invariant_failed:
        return minimize(sequence_so_far)
```

Rules for the generator:

- Only generate actions whose preconditions are currently satisfied.
- Keep a bounded sequence (for example 5–12 steps) and a bounded number of runs; this is not a load test.
- Include retries, duplicate submits, cancel/refund reversals, and role/ownership changes.
- Run the same sequence as the owner (must pass) and as an unrelated principal (must fail at the authorization step).
- Log every request/response and the state snapshot; a failure without evidence is not reproducible.

## High-Value Sequences

| Sequence | Invariant it stresses |
| --- | --- |
| create → reserve → cancel → reserve again | seat/quota conservation, double-hold |
| submit → timeout → retry same idempotency key | exactly-once effect |
| approve → revoke role → act again | authorization revocation |
| transfer ownership → old owner exports | ownership/authorization propagation |
| refund → refund again / partial refunds | value conservation, bounds |
| delete → restore → access old share link | lifecycle/authorization |
| two sessions read-modify-write same row | lost update / race |
| change plan → prorate → cancel → re-subscribe | state/value invariants |

## Minimization

When an invariant fails, shrink the sequence:

1. Remove actions that are not needed for the failure.
2. Replace values with the smallest ones that still trigger it.
3. Reduce to one principal if the bug does not require two, but keep the negative control.
4. Re-run the minimized sequence from a clean seed at least twice; a non-deterministic failure needs a race harness, not a linear one.

The minimized sequence is the PoC. It should be replayable by a triager with the same test accounts and no prior context.

## Safety

- Run against a lab/staging copy or an explicitly authorized test tenant.
- No DoS, no high concurrency, no brute force. A race test uses the minimum parallel requests needed to demonstrate the interleaving and stops.
- Do not create many accounts or enumerate real user data.
- Clean up test objects where the API allows it; never leave a target in a broken state.
- If the only way to prove the bug is destructive, stop and report the hypothesis with the lab plan.

## Output

```json
{
  "invariant": "0 <= seats_used <= seats_total",
  "sequence": ["create_team(total=2)", "invite(a)", "invite(b)", "accept(a)", "cancel(b)", "invite(c)"],
  "observed": "seats_used=3, seats_total=2 after cancel+invite",
  "negative_control": "owner-only sequence keeps seats_used=2",
  "repro": "3/3 runs from clean seed",
  "minimized": ["invite(a)", "cancel(a)", "invite(b)", "invite(c)"],
  "impact": "over-provisioning beyond the paid seat count",
  "evidence": "runs/2026-10-18/probes/022.json"
}
```

## Exit Criteria

- The invariant is written as a numeric/boolean assertion, not a narrative.
- The sequence starts from a clean seed and is replayable.
- The negative control (owner or lower privilege) passes where the failing sequence fails.
- The failure reproduces at least twice, or is labeled flaky/racy with the interleaving.
- The minimized sequence is small enough to attach to a report.
- No destructive or high-volume testing occurred.
