---
name: assumption-ledger
category: methodology
description: Turn every security-relevant assumption into a testable record with an owner, enforcer, gap, minimum disproof, and inversion checks
depends_on: [threat-modeling, invariant-extraction]
---

# Assumption Ledger

An assumption is a security property the target needs but has not proved. Most "no finding" results are really untested assumptions: the code appears to check ownership, the gateway appears to validate the token, the queue appears to preserve order. The ledger makes each one explicit, assigns it an enforcer, and defines the cheapest observation that would disprove it.

Use this after the threat model and before surface mapping is declared complete. It is the difference between "we saw an auth check" and "we tested the auth check from the other tenant."

## When to Use

- Phase 1/2, after assets, principals, and boundaries are named.
- Any time a sentence starts with "the server should...", "the gateway validates...", or "only admins can...".
- Before closing a surface as tested: every assumption attached to that surface needs a verdict, not a vibe.
- When a finding is killed: record which assumption survived and what observation killed the hypothesis.

## Record Shape

One row per assumption. Keep it short enough to test.

| Field | Meaning |
| --- | --- |
| `id` | Stable `A-001`; reference it from surface profiles and attempts |
| `promise` | One sentence in product language: "A user can read only their own invoices" |
| `invariant` | Testable form: `invoice.owner_id == session.user_id` for every read path |
| `owner` | Code/service/team that must enforce it |
| `source` | Where the promise comes from: spec, UI, code, policy, interview |
| `evidence` | `observed`, `declared`, `inferred`, or `untested` |
| `enforcer` | Exact function, middleware, policy, database constraint, or gateway rule |
| `gaps` | Paths that bypass the enforcer: alternate routes, jobs, exports, admin tools, websockets |
| `composition` | Other assumptions this one depends on, or that depend on it |
| `minimum_disproof` | The cheapest request/state change that would show the promise is false |
| `inversions` | Which of the checks below were run and what they returned |
| `verdict` | `holds`, `probe`, `violated`, or `killed` |

`observed` means you saw the enforcer execute or its effect. `declared` means a document or developer says so. `inferred` means you derived it from code you did not execute. `untested` means none of the above. Never upgrade `declared` to `observed` without a test.

## Extraction Seams

Walk these seams and write an assumption for each place the target could silently fail:

1. **Identity** — session creation, token validation, impersonation, support/admin "view as", account recovery.
2. **Tenancy** — every query that accepts an object ID, tenant ID, org ID, or slug; joins that cross tenants.
3. **Object ownership** — read, update, delete, export, share, comment, attach, duplicate.
4. **Role and permission** — role changes, inherited roles, delegated admin, API keys, service accounts.
5. **State** — draft/published, active/suspended, deleted/restored, pending/approved, locked/unlocked.
6. **Value and quantity** — totals, discounts, quotas, credits, balances, counters, refunds, reversals.
7. **Time** — expiry, grace periods, retries, idempotency windows, scheduled jobs, timezone boundaries.
8. **Concurrency** — two requests racing the same row, double-submit, queue redelivery, stale cache.
9. **Caching** — per-user data behind a shared cache key, CDN vary headers, ISR/SSG revalidation.
10. **Delegation** — OAuth scopes, webhooks, third-party callbacks, SSO assertions, "share" links.
11. **Configuration** — feature flags, environment defaults, admin toggles, migration backfills.
12. **Client/server split** — UI hiding vs server enforcement; client-side route guards; mobile/desktop clients.
13. **Operations** — backups, exports, logs, metrics, debug endpoints, support tooling.
14. **Lifecycle** — deletion actually removes access; suspension revokes tokens; transfer changes ownership everywhere.

For each seam, ask: *what must be true for this to be safe, who enforces it, and what is the cheapest way to prove it false?*

## Minimum Disproof

The minimum disproof is not a full exploit. It is the smallest observation that separates "holds" from "violated":

- **Cross-identity read**: same object ID, identity B, compare body with identity A.
- **Cross-tenant write**: identity B attempts one field change on A's object; check A's state.
- **Role downgrade**: repeat the action with the lowest role that should still be allowed; then one role below.
- **State shortcut**: call the step-2 endpoint without completing step 1; compare state.
- **Replay**: send the same signed/one-time request twice; check the second effect.
- **Boundary bypass**: reach the internal service directly, or through the alternate route, without the gateway.
- **Negative control**: same request as the owner (must succeed) and as an unrelated principal (must fail).

Record the exact request, identity, response, and timestamp. "Should be vulnerable" is not a verdict.

## Twenty Inversion Checks

Run the checks that apply; do not turn this into a 20-request checklist on every surface.

**Identity**
1. Can I act as another user by changing an ID, header, claim, or path?
2. Does a support/admin "view as" leave an audit trail and revoke on exit?
3. Does account recovery bind the token to the account and invalidate old sessions?
4. Does logout/role change actually revoke existing tokens and refresh tokens?

**Object and tenant**
5. Does every read/update/delete path filter by the caller's tenant, not just the UI?
6. Can I reach the object through an export, report, search, GraphQL node, or batch endpoint?
7. Does a shared link grant only the intended object and expire?
8. Does a move/transfer/copy operation leave the old owner with access?

**Role and delegation**
9. Can a lower role perform the action through a different route or method?
10. Does a delegated token/API key inherit only the delegator's current permissions?
11. Does revoking a role remove access from caches, websockets, and background jobs?
12. Can a service account be used interactively or from an untrusted network?

**State and value**
13. Can I skip a required step and reach the postcondition directly?
14. Can I replay a one-time action, or race two requests to double-apply it?
15. Can I make a total/quantity negative, zero, or exceed its bound through a sequence?
16. Does a rollback/refund/reversal restore every affected balance and permission?

**Time and boundary**
17. Does an expired token/link/invite still work after the expiry boundary?
18. Does a retry after a timeout duplicate the effect?
19. Does a cache key omit the user/tenant/role, or serve a stale authorization decision?
20. Does deleting/suspending/transferring an entity remove access everywhere, including exports and jobs?

## Composition

Assumptions compose. If `A-003` (tenant filter) depends on `A-007` (role claim verified), a failure in either can break the promise. Build a small matrix:

| | A-003 tenant filter | A-007 role claim | A-011 cache key |
| --- | --- | --- | --- |
| A-003 tenant filter | — | claim forgery crosses tenant | shared cache leaks rows |
| A-007 role claim | role bypass reads other tenant | — | cached role stale after revoke |
| A-011 cache key | cache serves other tenant | cached admin response | — |

Only test pairs that are both reachable. Record the composition in the assumption's `composition` field.

## Output

```json
{
  "assumptions": [
    {
      "id": "A-014",
      "promise": "A user can read only their own invoices",
      "invariant": "invoice.owner_id == session.user_id on every read path",
      "owner": "billing-api",
      "source": "product spec + code",
      "evidence": "observed",
      "enforcer": "require_owner() in invoices/router.py",
      "gaps": ["/export.csv", "GraphQL invoice node", "admin support view"],
      "composition": ["A-007 role claim", "A-011 cache key"],
      "minimum_disproof": "GET /api/invoices/<other-id> as user B",
      "inversions": ["#5", "#6", "#9"],
      "verdict": "probe"
    }
  ]
}
```

## Exit Criteria

- Every mapped surface has at least one assumption, or an explicit "no security-relevant assumption" note.
- Every `observed` assumption names the enforcer and the observation.
- Every open assumption has a minimum disproof small enough to run in one request or one short sequence.
- Every `violated` assumption is linked to a finding or a killed hypothesis with evidence.
- No assumption is closed because "the code looks right"; close it with an observation or mark it `untested`.
