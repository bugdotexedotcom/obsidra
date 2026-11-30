# Workflow Patterns: The Assumption Catalog

The reference behind Step 3 of `SKILL.md`. Every row is one assumption the design makes
about a workflow, the invariant that assumption implies, the cheapest test that can break
it, the evidence that makes the break a finding rather than a quirk, and the false positive
that kills it. Rows are grouped by the part of the machine they live in.

Order is the method. Run the cheapest numbered test first. One variable per run, a fresh
object per run, and a control run of the same action that must pass. The control is what
turns "it looked different" into a verdict; a result without it is a candidate, never a
finding.

Owner means the skill that owns the depth for that mechanic. This file owns only the
catalog: the assumption, its invariant, the experiment shape and the trap.

## How to Use a Row

1. Read the assumption. If the target's machine shows that assumption, the row applies.
2. Read the invariant. Rewrite it with the target's own noun: "one redemption per account",
   "refund never exceeds capture", "approver differs from requester".
3. Run test (a). If it produces the failure signal, go to the evidence column and collect
   exactly what it names before doing anything else.
4. If (a) passes, run (b) or (c) only when the row says they differ in mechanism from (a).
   Running the same mechanism with a new payload is not a new test.
5. Check the trap before writing. If the observed behaviour matches the trap, kill it.

## The Cost Ladder

| Rung | Cost | Experiment | Move on when |
|---|---|---|---|
| 0 | zero | read the server-computed value and its control | the value is server-derived and re-checked |
| 1 | one request | degenerate input: negative, zero, null, array, omitted | a hard validation error on a server-authoritative field |
| 2 | two requests | replay or reorder two steps | the later step is independently gated |
| 3 | two identities | swap the identifier or token across identities | the object is bound to the subject and re-checked |
| 4 | one pair | minimum concurrent pair or trio on the same key | no deviation and no second-order change |
| 5 | minutes | deferred: two conflicting writes with a delay | no second-order difference after the window |
| 6 | source | read the implementation, patch or changelog | not applicable |

Start at rungs 0 and 1 every time. Rung 3 is the highest-yield test in this corpus and
belongs before rung 4. Never use rung 4 to compensate for an unproven rung 2. When the
cheapest rung cannot produce the witness, the invariant may still be true but untestable
here: record it blocked rather than rejected.

## Verdict Vocabulary

Every test ends in one word, recorded so the report and the planner read the same thing.

- holds: the control passed and the falsifier produced no server state delta.
- violated: the falsifier produced a server-read delta the control did not.
- blocked: the experiment could not run: no second identity, no read endpoint, no policy
  permission, or a rate limit.
- not_applicable: the assumption is invisible in the machine, so the row does not apply.
- untested: the row was never attempted; say so instead of merging it into holds.

Write the verdict with one line of evidence through `record_fact`. Holds and untested are
not the same claim, and only a violated verdict can become a finding.

## A. State and Transition Assumptions

| # | Assumption the design makes | Invariant it implies | Exact test, cheapest first | Evidence that counts | False-positive trap | Owner |
|---|---|---|---|---|---|---|
| A1 | The client cannot skip a step because the UI hides it | A later transition is impossible until its predecessor succeeded | (a) call the last step directly on a fresh object; (b) call step N with step N-1 output omitted; (c) call step N with step N-1 output stale from an earlier object | the later state or its side effect exists without the predecessor, read from the object endpoint | a route or page that renders while the server refuses the transition | `state-machine-traversal` |
| A2 | The server, not the client, remembers progress | The durable state decides which steps remain | (a) replay the final request with a success artifact substituted into the response only; (b) flip a response boolean that names progress and then perform a privileged action | a server-accepted action after the substituted artifact, with the state read before and after | client-only advance that no server read reflects | `state-machine-traversal` |
| A3 | An action intended once cannot be applied twice | The transition is consumed atomically on first success | (a) send the same request twice sequentially; (b) re-send after a state read; (c) repeat from a second account | the second effect in a server read: count, balance, redemption row | a second 200 with no new durable row; an idempotent endpoint | `state-machine-traversal` |
| A4 | Abandoning a workflow rolls back what it started | No observer sees an abandoned flow's partial effects | (a) progress to each step, then abandon; (b) cancel at the last possible point; (c) resume with the same resume token after a delay; (d) resume as another identity | a durable side effect that survives abandonment, or a resume that duplicates the remaining writes | cleanup that runs later and removes it; verify the settled state, not the live one | `business-logic-mapper` |
| A5 | The object cannot change between quote and commit | The committed transaction uses the version the user saw | (a) freeze an intent (quote, booking, approval); (b) mutate the object through another surface; (c) execute the frozen intent | the executed record adopting the stale snapshot: price, quantity, recipient, approval | a server reprice that happens before the response; check the final record, not the response body | `business-logic-mapper` |
| A6 | Reaching a state means its side effect happened exactly once | Each state transition has one side effect | (a) call the transition and read the side-effect list; (b) call it again after the state read; (c) call it from a second surface | side-effect list count and state read agree; a mismatch either way is the finding | a side effect counted twice in a UI that queries two sources | `state-machine-traversal` |
| A7 | Deleting an object removes it from every path | A deleted object fails every read and write | (a) delete, then read by old id; (b) list and export; (c) update by old id; (d) re-create the same identifier; (e) restore after a dependent deletion | a successful read or write after deletion, or a new object that inherits old relationships | a read that returns the tombstone by design; a policy that reserves the identifier | this skill, `negative-testing` |

## B. Value and Arithmetic Assumptions

| # | Assumption the design makes | Invariant it implies | Exact test, cheapest first | Evidence that counts | False-positive trap | Owner |
|---|---|---|---|---|---|---|
| B1 | The amount the client sends is the amount the server uses | The charged amount comes from server data, not client fields | (a) change one amount field to a smaller value; (b) remove the amount field; (c) send a total that disagrees with the line items | invoice and payment record show the client value, not the server value | a server reprice visible in the response but not in the record; read the record | `payment-ecommerce` |
| B2 | Quantity is bounded and monotonic | Total is monotonic in quantity and quantity stays within bounds | (a) zero and negative quantity; (b) fractional and over-precision quantity; (c) maximum integer; (d) huge count | a signed total, a credit where a debit was intended, or a total that moves the wrong way | a rejected request that echoed an error in a 200 body | `payment-ecommerce`, `fintech` |
| B3 | Decimal arithmetic preserves value | Split amounts sum back to the whole within one minor unit | (a) split into many installments; (b) split into items with per-item rounding; (c) round-trip a currency conversion | the sum of parts differs from the total on the same server read; the remainder lands in the actor's favour | display rounding only; compare stored values, not rendered ones | `fintech` |
| B4 | One minor unit is one minor unit in every currency | The same arithmetic applies with each currency exponent | (a) a zero-exponent currency; (b) a three-exponent currency; (c) a currency switch mid-flow | the debit and credit disagree by a minor unit in a way that accumulates | a conversion fee that is documented and applied | this skill, `payment-ecommerce` |
| B5 | Totals are computed from the frozen version | The final record matches the version that was agreed | (a) add an item after payment; (b) remove an item after payment; (c) change the delivery address after payment | the fulfilment record contains the added item or the old address | a flow that deliberately re-validates at fulfilment and states the policy | `payment-ecommerce` |
| B6 | Fees and taxes are recomputed from the final basket | Fee and tax follow the lines they apply to | (a) add and remove items around a fee threshold; (b) apply a percentage on a tiny amount; (c) stack two percentage benefits | the recorded fee or tax disagrees with the recorded lines | documented minimum-fee rules; check the pricing page | `fintech`, `payment-ecommerce` |

## C. Economic and Entitlement Assumptions

| # | Assumption the design makes | Invariant it implies | Exact test, cheapest first | Evidence that counts | False-positive trap | Owner |
|---|---|---|---|---|---|---|
| C1 | A benefit is consumed exactly once | Redemption is recorded on first use and checked on every apply path | (a) apply twice sequentially; (b) apply, cancel and re-apply; (c) apply at two scopes that sum; (d) apply from a second account | redemption rows and credited value exceed one application | a benefit re-granted by a documented cancellation policy | `coupon-abuse` |
| C2 | A refund cannot exceed what was captured | Sum of refunds and credits is bounded by capture | (a) refund at the cap; (b) request one more minor unit; (c) refund through a second surface; (d) refund before capture | the refund record sum exceeds the payment record, or a refund references no capture | a late capture visible in the payment record; check platform state first | `payment-ecommerce` |
| C3 | Entitlement is revoked when its cause ends | Gated actions require an active entitlement at the moment of action | (a) buy, downgrade, then call a gated endpoint; (b) refund, keep using; (c) use an old session after the plan changed | the action succeeds on a server read after the entitlement ended | cached UI only; prove with a server-authoritative gated endpoint | `subscription-bypass` |
| C4 | A trial is keyed to the identity the policy names | One trial per durable identity | (a) email case change; (b) plus-alias; (c) tenant re-creation; (d) second payment instrument; (e) re-register after deletion | a second trial for the same durable identity, with the counter read server-side | the policy allows a new trial per new tenant; read the terms | this skill, `subscription-bypass` |
| C5 | Approval is a state, not a field | The approving actor sets the approval; nobody else can | (a) set the approval field in your own update; (b) execute before approval; (c) self-approve as the requester; (d) mutate after submit then execute; (e) split a value under the threshold | the privileged action completes while the approval reads pending or rejected, or binds a version that was never approved | an execution that re-reads approval and refuses; the control works | `authority-graph` |
| C6 | A quota or counter is shared as the design intends | The counter decrements atomically and cannot be driven negative | (a) exhaust the quota; (b) go one over; (c) use two identities that the design counts together | the counter read below zero, or excess usage recorded | a quota that resets per billing period by design | `race-conditions`, this skill |

## D. Actor and Boundary Assumptions

| # | Assumption the design makes | Invariant it implies | Exact test, cheapest first | Evidence that counts | False-positive trap | Owner |
|---|---|---|---|---|---|---|
| D1 | Each step re-checks authorization | The role required by a transition is checked at that transition | (a) replay one later transition under a lower role with the captured body; (b) replay under a different tenant; (c) replay anonymously | the lower role completes the transition or its side effect | a 2xx shell with no state change; read the protected postcondition | `auth-matrix-systematic` |
| D2 | An invitation grants only what the inviter holds | The invite role is immutable and bound to the invited identity | (a) edit the role field in the invite; (b) accept as another email; (c) replay acceptance; (d) accept two roles for one email | the accepted membership carries a role the inviter never held | a role field present in the response but not persisted; re-read memberships | `authority-graph` |
| D3 | A workflow token is bound to its tenant and object | The token is valid only for the tenant, object and step it was minted for | (a) present the token in another tenant; (b) complete the flow from another tenant; (c) swap the object id inside the request; (d) replay the token on a sibling step | cross-tenant completion, or a token accepted for a different object | an object id ignored because the server resolves it from the token | `cross-tenant-isolation` |
| D4 | A workflow that starts in a tenant ends in that tenant | Server-side membership decides the tenant at execution | (a) start in A and complete from B; (b) start from an invite in A and accept in B; (c) move the object between tenants mid-flow | the object's tenant and the execution tenant disagree in a server read | a transfer feature that is documented and authorized | `cross-tenant-isolation` |
| D5 | Every surface applies the same guard | The same transition has the same guard on web, mobile, export, admin, support and legacy routes | (a) perform the transition through each surface with one identity; (b) diff the guard and the accepted fields | one surface accepts a transition, field or role another surface refuses | a surface that is documented as read-only | `business-logic-mapper` |

## E. Idempotency and Transport Assumptions

| # | Assumption the design makes | Invariant it implies | Exact test, cheapest first | Evidence that counts | False-positive trap | Owner |
|---|---|---|---|---|---|---|
| E1 | The idempotency key names one logical event | Same key means one effect; different keys mean different events | (a) same key twice sequentially; (b) same key as a pair; (c) same key with a different body; (d) two keys for one action; (e) same key after expiry | two durable effects for one key, or one effect for two intents | a key scoped to the endpoint by documented design | `idempotency` |
| E2 | The retry of a logical event is safe | A lost response cannot cause a duplicate effect | (a) send, drop the connection before the response, retry; (b) retry after a timeout; (c) replay the stored request | two effects counted server-side after one logical event | a gateway retry you cannot observe; check the server's own key | `idempotency` |
| E3 | A queued or webhook message reflects committed state | Durable state equals the committed state, not the message | (a) write, read the derived view immediately and after the worker interval; (b) replay a captured webhook twice; (c) deliver two out of order; (d) deliver before the commit is visible | a duplicate grant, state visible before commit, or permanent divergence between ledger and derived view | eventual consistency that converges by design; read after the stated interval | `race-conditions`, this skill |
| E4 | Every write updates its derived views | Derived views are recomputed from the ledger, not incremented independently | (a) write, then read both the ledger and the derived balance; (b) repeat until they disagree; (c) cancel and check the reversal | ledger and derived view disagree after a settled operation | a display cache with its own refresh; force a fresh read | this skill, `fintech` |

## F. Lifecycle and Identity Assumptions

| # | Assumption the design makes | Invariant it implies | Exact test, cheapest first | Evidence that counts | False-positive trap | Owner |
|---|---|---|---|---|---|---|
| F1 | A deleted identifier is released only as the policy says | Re-registering a deleted identifier creates a new object, not the old one | (a) delete and re-register the same email, username, slug or code; (b) read the new object's relationships; (c) log in with an old token or invite | the new object inherits the old one's data, entitlements or relationships | a policy that explicitly never releases the identifier | this skill, `cross-tenant-isolation` |
| F2 | A restore returns the object without special privilege | Restore keeps the original ownership and grants nothing new | (a) delete, restore, read the object; (b) restore after a dependent was deleted; (c) restore as another user or admin | the restored object has different ownership, entitlements or visibility | a documented retention feature that restores entitlements on purpose | this skill |
| F3 | Editing an object runs the same validation as creating it | The edit path enforces the same invariants as create | (a) create valid, edit into a create-invalid state; (b) edit a field the create path server-sets; (c) edit an already-transitioned object | invalid or server-set state persisted and acted on later | a documented reason edits differ from creates | `negative-testing`, `business-logic-mapper` |
| F4 | Account recovery is bound to the identity | Reset tokens are single-use and bound to the principal | (a) reuse a token; (b) use the token from another session or request; (c) complete a two-step reset with the wrong subject; (d) test the request-versus-principal binding | a second reset from one token, or a reset that lands on another account | a reset that invalidates the first token by design; check the policy | `authentication-jwt`, this skill |
| F5 | A one-time code is checked against one attempt | Single-use codes are consumed on the first verification | (a) replay a valid code; (b) use it for a second operation; (c) create two codes and use the wrong one | two accepted operations from one code | a code that stays valid until expiry by design | `authentication-jwt`, `race-conditions` |

## Procedures the Catalog Does Not Fit

These are the rows where a table cannot carry the method. Each ends with the invariant
and the observation that proves it.

### Partial commit and resume

Find objects built by more than one write: account plus entitlement, order plus lines,
upload plus ACL, invite plus membership, payment plus invoice. Determine the single read
that reveals the object at each write. Then:

1. Abandon after the first write and read every surface that could show the object.
2. Resume with the same resume token after the cleanup interval; read again.
3. Resume with a new token and as a different identity.
4. Cancel after the partial commit and check whether the side effects were reversed.

Invariant: no observer sees the object between its writes, and a resume applies the
remaining writes exactly once. The proof is a server read that returns a half-built object,
or a second set of effects after one resume. A rejected resume is not a finding; an
accepted resume that duplicates the effect is.

### Soft-delete lifecycle

Deleted is a state, not an absence. Build a small matrix: object state after delete, then
each read path, then each write path, then the identifier's reuse, then the restore path,
then the old object's credentials. Include list, export, share link, search and
notification deep link, because a missing guard usually lives on one of those. Re-create
the identifier and inspect the new object's relationships. Invariant: after delete every
read and write path denies, and an identifier the policy calls released is reusable only
under the policy's conditions.

### Trial and reset identity axis

The bug is always which identifier the counter is keyed on. Use one owned identity and
change exactly one axis per attempt: email case, plus-alias, unicode dot, tenant
re-creation, device, payment instrument, phone. For reset tokens, test single use,
request-versus-principal binding, and the two-step reset in which step one discloses and
step two trusts. Stop at the first axis that resets, then repeat that axis on a second owned
account to separate a policy quirk from a repeatable bypass. Never use another person's
identity to make the axis work.

### Precision arithmetic

Work in the minor unit of the ledger. Test one item versus a basket, per-item versus
per-order rounding, installment and proration splits, and currency exponents zero and
three. Accumulate only until the drift is measurable against a control of the same number
of legitimate operations, cap the loop at the first proof, and never extrapolate. Express
the impact as the per-action delta times the repetitions you actually ran.

| Exponent | Currencies to test as the matrix |
|---|---|
| 0 | KRW, JPY, VND |
| 2 | USD, EUR, GBP |
| 3 | BHD, KWD, JOD |
| 8 | BTC denominations |

The test is that a value obtained in one exponent survives conversion and splitting. A
display difference is not the finding; the stored balance difference is.

### Async, webhook and queue ordering

The invariant is that durable state is the committed state, not the message. Run the lag
window: write, read the derived view immediately, read it again after the worker interval,
and compare both with the ledger. Then test delivery: replay a captured webhook, send two
out of order, and deliver one before the commit is visible. If the product lets you register
a callback URL, point it at an `oob_create` token and confirm delivery with `oob_hits`. A
webhook that fires for an operation the UI still shows as failed is a queue-ordering
candidate. The proof is a duplicate durable effect or a settled divergence between the
ledger and the derived view; an in-flight state that converges is not a finding.

### API-versus-UI parity sweep

Enumerate every surface in the machine. For each transition, perform it once per surface
with one identity and capture the request bytes. Diff four things: the guard response, the
accepted fields, the server-set fields, and the state read afterwards. The finding is a
surface that skips a guard or accepts a field the canonical surface refuses. The trap is a
surface that is documented read-only or that delegates to the same API with a different
rendering; compare request bytes, not pages.

### Cross-tenant workflow token matrix

Build four cells for each token-accepting step: tenant A token on an A object (control), A
token on a B object, B token on an A object, and B token on a B object (control). Repeat
for every step that accepts a token or an object id. The finding is any cell that completes
a transition across the boundary. The trap is a token that carries no object reference
because the server resolves it from a separate field; swap that field instead and record
which field is authoritative.

## Reading Rules From Evidence

Rows come from the target, not from imagination. The cheapest sources, in order: the
program policy and terms (hard invariants), the pricing page and UI copy (claims), the
observed happy path (shape), the client bundle (the developers' intended rule, never proof
of enforcement), server error strings (often the invariant named outright), and a domain
equation such as ledger conservation. When a row's assumption is not visible in any of
those, mark it untested rather than assuming it holds.

Record every verdict with `record_fact`, including the held ones; the held rows are what
make a coverage claim honest. The evidence standard, the claim ledger and the settlement
read procedure are in `references/invariant-and-evidence.md`.
