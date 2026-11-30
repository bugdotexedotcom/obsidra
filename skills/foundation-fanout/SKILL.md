---
name: foundation-fanout
category: methodology
description: Run recon, threat model, surface map, and trust-boundary work as four parallel foundation subagents, audit them at the root, then fan out surface specialists
depends_on: [threat-modeling, surface-mapping]
---

# Foundation Fan-Out

The root should not spend its context doing four deep jobs sequentially. Run the
foundation as four parallel workstreams with disjoint outputs, audit the union at
the root, then hand each attack surface to its own specialist.

This is the phase between "target known" and "test each surface." It prevents the
classic failure where the root does a shallow recon, writes a generic threat model,
and starts testing the first endpoint it saw.

## Stage 0: Root Seeds the Engagement

The root does only the minimum needed to brief the four workers:

1. the task itself — target, kind, scope class, policy.
2. `add_task_scope` — exact hosts/domains, even though scope is opt-in.
3. one root evidence session — one root evidence session.
4. Collect **unit sources** before mapping: OpenAPI/Swagger, GraphQL introspection,
   browser/proxy HAR, JS route manifests, and observed traffic. Ingest each with
   endpoint/asset ingestion (`insert_assets`), then
   run `action="reconcile"` to see surfaces that still have only a path-level
   inventory. A spec alone is stale until reconciled with real traffic.
5. Declare the expected coverage inventory **before** mapping:
   `add_task_scope` + `list_untested_assets`. The counts are the bar;
   names let the gate prove which function/endpoint is missing.
6. A **seed recon** bounded to 10–15 minutes: root domain, DNS, certificate
   names, obvious hosts, one homepage/bundle sample.
7. Write the seed facts into the run; do not write the final threat model yet.

Then spawn four foundation workers in parallel. Each gets only its own brief,
skills, and output contract — not the root transcript.

## The Four Workstreams

| Worker | Owns | Must not do |
| --- | --- | --- |
| **Recon** | Hosts, DNS/cert names, endpoints, params, JS bundles, technologies, auth entry points, third-party dependencies | Declare exploitability, write threat-model prose, test payloads |
| **Threat model** | Frame + eight sections: assets, principals, boundaries (names), assumptions (names), states, hypotheses, unknowns, fingerprint | Enumerate every endpoint, run payloads, claim a vulnerability |
| **Surface map** | One `record_fact` + complete a surface inventory kept in intent notes per interface/operation | Test exploitability, write final impact, leave a surface unprofiled |
| **Trust boundary** | Boundary crossings, authority graph, per-assumption enforcer/gap/minimum disproof, second-order paths | Duplicate the surface inventory, run payloads, accept "the code checks it" |

### Shared-state ownership

Concurrent workers must not overwrite each other:

- **Recon** writes observations/notes and a recon ledger. It does **not** call
  `record_fact`; that is the surface mapper's job.
- **Threat model** writes the frame plus `assets`, `principals`, `states`,
  `hypotheses`, `unknowns` and `fingerprint` as facts (`record_fact`).
- **Trust boundary** writes `boundaries` and assumption entries (`record_fact`).
  It may merge `boundaries` into the threat model; it does not clear other
  sections.
- **Surface map** owns surface facts (`record_fact`) and the inventory kept in
  intent notes.
- The root owns dispositions, specialist review, and the final close gate.

If two workers must update the same field, the root serializes that write.

## Brief Template

Give each worker:

```text
TARGET: <target>            SCOPE: <hosts/CIDRs>
ROLE: <recon | threat-model | surface-map | trust-boundary>
OWN: <the exact artifact list above>
SKILLS: <role skills + foundation_fanout>
EVIDENCE: <root session ID, seed facts>
OUTPUT: <the worker's JSON contract>
DO NOT: test exploitability, write another worker's artifact, or use generic filler.
AUDIT: every claim needs an evidence ID or an explicit "unknown".
```

## Root Audit (Do Not Skip)

When the four return, the root runs both checks:

### Structural

```text
a foundation goal checked via `prove_goal`
```

It checks the frame, all eight threat-model sections, depth (thin sections),
at least one mapped surface, a complete/non-thin profile per surface, a boundary
record, an assumption with an enforcer, an assumption ledger with
invariant/enforcer/disproof, and the **declared coverage inventory** (all
functions and endpoints mapped, every endpoint profiled). `ready=false` returns
`respawn` packets.

### Semantic

The structural gate cannot tell whether the work is exhaustive. The root checks:

- **Recon**: every host from DNS/certs/JS has a row; every endpoint from traffic
  and bundles is known; parameters are named with location/type; auth mechanisms
  and third-party dependencies are listed; evidence IDs exist.
- **Threat model**: every asset has a loss mode; every principal has legitimate
  and forbidden actions; every boundary has an enforcer name (not "the app");
  hypotheses are falsifiable; unknowns have an evidence plan.
- **Unit inventory**: each surface profile has its real parameters or GraphQL
  operations, not just a path. Reconcile OpenAPI/GraphQL/HAR sources; a surface
  with only a path is a path-level rescan, not a parameter-level one.
- **Surface map**: every declared function is bound to surfaces; all 10
  functions and 100 endpoints are mapped, not just the first page; every entry
  point/operation has a profile; no profile says "standard validation" without
  naming the validator; every input is traced to a sink or marked unknown; every
  state effect is listed.
- **Coverage**: `add_task_scope` + `list_untested_assets` reports
  `mapped_endpoints == expected_endpoints`, `mapped_functions ==
  expected_functions`, and no missing/unmapped rows. A count shortfall is a
  surface-map respawn, not an acceptable "best effort".
- **Trust boundary**: every assumption has an enforcer, gap, and minimum
  disproof; second-order paths (role change, transfer, share, cache) are covered;
  at least one negative control is defined per boundary.

Reject generic filler. "Validate input", "auth required", "standard framework"
without a named function/config/response is a failed audit.

### Respawn loop (mandatory)

For each `respawn` packet:

1. Spawn a **replacement** worker for that phase only, with `packet["gaps"]`,
   `packet["skills"]`, and `packet["acceptance"]`.
2. Record it:
   a goal check (`prove_goal`/`goal_met`).
3. Re-run a goal check (`prove_goal`/`goal_met`).
4. Repeat at most **3 rounds**.

If the gate is still not ready after three rounds, stop and report the blocker.
Do not lower the bar, and do not start surface specialists with a missing or thin
artifact. Only the phase that failed is respawned; the other foundation workers
are not re-run.

Optionally spawn a fifth **foundation auditor** (verifier role) to independently
audit the four outputs; the root still owns the accept/respawn decision.

## Then Fan Out Surface Specialists

Only after the foundation gate and semantic audit pass:

The planner fans the specialists out as one intent per surface:

```text
for surface in audited_surfaces:
    add_intent(
        summary=f"Test {surface}: classes {scheduled_classes}",
        detail=brief + cells + required skills,
    )
```

- One worker per attack surface; every scheduled class for that surface is
  named in the intent so nothing is silently dropped.
- Auth surfaces use A/B test accounts; do not share one identity across workers.
- Every worker already gets its own `workDir/tasks/<task id>` directory; do not
  widen its scope.
- The planner merges results in its next round (`get_worker_output`).

If a surface has more classes than one worker can finish, run a second intent
for that surface rather than mixing it into another worker.

## Example: example.com

```text
root: engagement/scope/session + seed DNS/homepage
spawn:
  recon        -> hosts, certs, endpoints, params, JS, tech
  threat-model -> frame + 8 sections (assets, principals, boundaries, ...)
  surface-map  -> record_surface + profile per endpoint
  trust-boundary -> boundaries + assumptions + enforcers + disproofs
root: a foundation goal checked via `prove_goal` + semantic audit
then:  one intent per mapped surface, one specialist worker each
```

`example.com` is a documentation target; do not treat its public page as an
authorized engagement. Replace it with an in-scope host.

## Failure Modes

| Symptom | Cause | Fix |
| --- | --- | --- |
| Four workers all enumerate endpoints | no shared-state ownership | recon observes; surface-map records |
| Threat model has eight headings but no evidence | generic filler | require evidence IDs and named enforcers |
| Surface profiles are one line each | worker optimized for count | reject at audit; respawn with profile fields |
| Trust boundary repeats the surface map | no authority graph | require enforcer/gap/disproof and second-order paths |
| Foundation gate passes but testing starts wrong | structural gate is not semantic | root audit checklist before fan-out |
| Surface specialists collide | no claims/leases | claim surface cells, lease A/B accounts |
| Root becomes the bottleneck | root re-does worker jobs | root only audits, merges, and dispatches |

## Exit Criteria

- Four workers returned artifacts with evidence IDs and explicit unknowns.
- a goal check (`prove_goal`/`goal_met`) is `ready=true` after at most three
  respawn rounds; every respawn is recorded.
- No phase was accepted with a missing/thin profile or unnamed enforcer.
- Root semantic audit passes: no unnamed enforcer, no untraced input, no generic
  validation claim, no missing boundary.
- Every declared function and endpoint is mapped and profiled; no count shortfall.
- Every surface has a complete profile and at least one test hypothesis.
- Surface specialists are planned with `group_by="surface"`, claimed cells, and
  leased identities.
- The root has not tested a surface itself unless it is also the assigned
  specialist for that surface.
