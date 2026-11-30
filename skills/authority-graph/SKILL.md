---
name: authority-graph
category: methodology
description: Model who can act on what, through which path, and where second-order authority crosses a trust boundary
depends_on: [threat-modeling, trust-boundary-mapping]
---

# Authority Graph

An authorization bug is rarely a missing `if`. It is a path the designer did not draw: a delegated token that outlives its delegator, a support tool that reads across tenants, a job that runs with ambient admin rights, or a share link that grants more than the sharer intended. The authority graph makes those paths explicit before they become findings.

Use it in Phase 2, after principals and assets are named, and again in Phase 4 when a finding needs an impact path.

## When to Use

- The target has more than one principal, tenant, role, or delegation mechanism.
- A feature involves sharing, invitations, support access, API keys, OAuth, webhooks, or background jobs.
- You need to explain *why* a missing check matters, not just that it exists.
- A surface has an object ID but no obvious owner check; draw the path before fuzzing.

## Nodes

Draw only what changes an authorization decision:

| Node | Examples | Why it matters |
| --- | --- | --- |
| Principal | anonymous, user, tenant admin, support, service account, partner | The identity whose authority is exercised |
| Credential | session cookie, JWT, API key, OAuth token, signed URL, webhook secret | How the principal is recognized |
| Resource | object, tenant, file, queue, report, export, admin panel | What is being acted on |
| Action | read, update, delete, share, export, impersonate, approve | The operation that crosses a boundary |
| Enforcer | middleware, policy engine, DB constraint, gateway, job guard | Where authority is supposed to be checked |
| Trust domain | public internet, app, admin plane, internal service, third-party | The boundary the action crosses |

## Edges

Label every edge with the mechanism, not just an arrow:

- **Direct** — principal → action on own resource. Baseline.
- **Inherited** — role/permission granted by group, tenant, or parent object.
- **Delegated** — token/key/share link acts for another principal; record scope and expiry.
- **Ambient** — service account or job has broad rights not tied to the requesting user.
- **Second-order** — an action changes authority for a later request (role grant, ownership transfer, invite acceptance, cache invalidation).
- **Implicit** — "everyone in the org can view" or "public by default"; often missing from code.

## Build the Graph

1. **List principals** from the threat model. Add the ones the product forgets: support, billing ops, CI, webhook sender, partner, deleted-but-cached user.
2. **List resources and actions** from the surface map. Group by ownership model (per-user, per-tenant, global).
3. **Find the enforcer** for each action. If there is no single enforcer, that is a gap, not a detail.
4. **Draw delegated/ambient edges.** For every token/key/job, ask: whose authority does it carry, what scope, when does it expire, and who can revoke it?
5. **Mark trust-domain crossings.** Public → app, app → admin, app → internal, internal → third-party.
6. **Find paths, not just edges.** A path is `principal -> credential -> action -> resource -> second-order effect`.

```mermaid
flowchart LR
  A[anonymous] -->|share link| S[share service]
  U[user] -->|session| API[app API]
  API -->|owner check| R[(resource)]
  API -->|ambient job key| J[export job]
  J -->|reads all tenants| R
  ADM[support] -->|view-as token| API
```

The interesting paths are the ones that skip the `owner check` edge or use a credential with broader scope than the principal.

## Five Questions

For every path:

1. **Whose authority is this?** If the answer is "the service", the user's intent may not be represented.
2. **What is the scope?** Object, tenant, action, time. A token that says "read" but not "which object" is a boundary to test.
3. **Who can change the authority?** Role grant, ownership transfer, invite, share, admin toggle, deletion.
4. **What revokes it?** Logout, role removal, tenant removal, key rotation, link expiry. Test the revocation, not just the grant.
5. **What is the negative control?** The same action by an unrelated principal must fail; the owner must succeed.

## Second-Order Paths

These are the highest-value findings because they survive the first request:

- **View-as/support mode** — does the support token carry the user's authority or the support agent's? Does it expire and audit?
- **Share/invite** — does accepting an invite merge authority (email match, domain match, existing account) in a way the inviter did not intend?
- **Ownership transfer** — does the old owner lose access to exports, caches, and background jobs?
- **Role change** — do existing sessions/tokens reflect the new role immediately, or only after re-login?
- **API keys** — are they scoped to the creating user's current permissions or to a fixed role? What happens when the user is demoted?
- **Webhook/callback** — does the receiver trust a body field for identity instead of the signed credential?
- **Cache** — is an authorization decision cached under a key that omits user/tenant/role?

## Output

```json
{
  "paths": [
    {
      "id": "P-006",
      "principal": "support-agent",
      "credential": "view-as JWT",
      "action": "read invoice",
      "resource": "tenant B invoice",
      "enforcer": "support gateway",
      "trust_crossing": "admin plane -> tenant data",
      "scope": "read, 15 min, audited",
      "revocation": "token expiry; no explicit revoke",
      "negative_control": "support agent without view-as must get 403",
      "status": "probe"
    }
  ]
}
```

## Exit Criteria

- Every principal has at least one path to every resource class it is meant to reach.
- Every delegated/ambient edge records scope, expiry, and revocation.
- Every second-order path has a negative control and a revocation test.
- Paths that skip an enforcer are either proved benign or promoted to a hypothesis with a minimum disproof.
- The graph is small enough to explain in one screen; if it is not, split by trust domain.
