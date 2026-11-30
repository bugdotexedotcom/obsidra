---
name: shared-context
category: methodology
description: Cross-agent coordination through the live channels — sibling finding notifications, the coverage registry, tracer report dedup, and leased test accounts
depends_on: []
---

# Shared Context Between Agents

Multi-agent assessments create redundant traffic and missed coverage when workers
cannot see each other's state. Obsidra does NOT use a general-purpose blackboard
object; coordination rides three live channels, each with one job:

1. **Sibling finding notifications** (`_notify_siblings`,
   `obsidra/tools/agents_graph/agents_graph_actions.py`) — when a worker finishes,
   its findings are forwarded to every running sibling under the same parent as a
   `<sibling_findings>` block: severity, title, endpoint, and the instruction to
   avoid retesting and pivot to variants and new surfaces. In MCP mode the same
   duty is served by the planner (`add_intent`/`spawn_task`) (its reply carries
   class + surface followups), the handoff's `discovered` rows (visible in
   `action="handoff_review"` as non-blocking followups), and shape-compatible
   hypotheses queued to the owning surface worker.
2. **The coverage registry** (`obsidra/agents/coverage_registry.py`:
   `claim` / `complete` / `active_under` / `render_aggregate`) — who is working on
   what, right now, under a given parent. The durable MCP-mode equivalents are the
   `add_task_scope` + `list_untested_assets` ledger (`declare` / `bind` / `status`), lane leases
   (a worker intent), and cell claims (claiming an intent, renewable with
   `renew_all=true`).
3. **The tracer's reports** (`obsidra/telemetry/tracer.py`) — finding-level dedup
   and promotion. Reports carry a stable signature over endpoint, method,
   affected parameter, and root cause, so two agents filing the same bug collapse
   into one candidate; a lead becomes triager-queued only when it carries a
   replayable test/control pair (`lead_backlog`, `probe_pairs_for_lead`).

Everything else — hypotheses, WAF/rate-limit state, discovered credentials — has
its own recorded channel below. Do not invent a side channel: state that is not
recorded through these paths does not exist for the other agents or the close gate.

## When to Use

- Multiple agents working the same target simultaneously
- Coordinating recon, testing, and exploitation phases without duplicate traffic
- Deciding whether an endpoint × class combination is already decided
- Handing a finishing worker's findings to the workers still running
- Provisioning or leasing identities for multi-principal testing

## Methodology

### Step 1: Read the shared state before any test

Before a worker sends a probe:

1. Read your intent's expected cells and the surface's recorded attempts (the
   run notes' probe matrix and prior recorded facts). An endpoint × class
   combination with a recorded verdict is decided work; only untested
   combinations are yours to run.
2. Check the coverage board (`list_untested_assets`) for who owns adjacent
   cells. A claimed cell is another worker's job — never a reason to duplicate
   it.
3. Read the run's rate-limit and evasion state (a rate budget in the intent notes)
   before any burst-shaped test; one worker's 429 lesson is recorded for all.

| Endpoint | XSS | SQLi | IDOR | Auth | Race | SSRF |
|----------|-----|------|------|------|------|------|
| /api/users | decided | decided | — | decided | — | — |
| /api/upload | — | — | — | — | — | decided |

The matrix is the probe matrix + attempt ledger, not a private table: a cell is
"decided" only when a verdict with evidence (or a fact-backed `not_applicable`)
is recorded through the run-notes matrix and `record_fact`.

### Step 2: Deduplicate through the registry, not through memory

1. Work only the cells your intent names; that claim is the lease. A worker
   that cannot finish releases its intent so the planner can re-queue it.
2. Record the verdict immediately after the probe, not at the end of the session
   — a recorded negative is coverage; an unrecorded one is duplicate traffic
   waiting to happen.
3. When you finish, record the verdicts before the run ends
   (the planner (`add_intent`/`spawn_task`) or
   `submit_handoff` + a worker intent). Completion is what fires
   the sibling notification path: your findings reach running siblings, and the
   engine's dedup metric keys on the header-aware request identity so a repeat
   probe by another principal is not counted against you.

### Step 3: Identities are leased, never aggregated

Authentication material does not travel through shared context. The live rules:

1. **Test accounts live in the vault, not in briefs.** `obsidra_test_account`
   provisions up to eight authorized accounts, one role each
   (`roles=[...]`), stores them at `~/.obsidra/test_accounts.json` (0600), and
   returns no passwords. Workers receive an account **lease**
   (`lease` / `renew_lease` / `release_lease` / `lease_status`); a second owner
   asking for the same pool gets `INSUFFICIENT_ACCOUNTS`, not another worker's
   session. `role_coverage` tells the lead which requested principals actually
   have an account.
2. **Leaked secrets become evidence, not inventory.** A token, key, or password
   found in a response, JS bundle, or repository is recorded as an observation
   with `record_fact` and proposed as a hypothesis (the leaked-credential
   question path in a hypothesis recorded via `record_fact`); triage decides liveness
   (`credential_liveness` / `credential_evidence` in `list_findings` plus the report gate) and the
   escalation path. The secret is referenced by observation/artifact id —
   never copied into a shared blob, a brief, or another worker's prompt.
3. **Per-principal lanes carry their own identity.** A principal lane works with
   its own leased account; cross-principal comparison happens through recorded
   per-principal observations (a principal-diff via Bash diffing captured responses), not by passing one
   worker's session to another.

### Step 4: Hypotheses have a ledger, not a board in prose

A hypothesis is a suspected vulnerability that is not yet decided:

1. Propose it durably: a hypothesis recorded via `record_fact`. The returned `hyp-NNNN` row
   is the unit every other agent sees — in the orchestrator snapshot's backlog
   counts, in `next`'s spawn proposals, and in the close gate.
2. The owning surface worker decides it with a hypothesis recorded via `record_fact`. `verified`/`rejected` are triager-only.
3. Do not "assign" hypotheses by message. A proposed row with no testing child
   is proposed as a `spawn` by the engine's ranked dispatch; a row the run cannot
   decide stays a named blind spot, never silent.

### Step 5: WAF and rate-limit state propagates through recorded probes

When any worker observes defensive behavior:

1. Record it where the organs read it: the 429 differential matrix
   (a rate budget in the intent notes), the blocked-response
   adaptation packet the engine attaches to 403/406/429/503 responses, and the
   attempt ledger for the exact request.
2. Read a rate budget in the intent notes before burst-shaped work; a
   recorded bypass (with evidence) or `no_bypass` (with reason) is the whole
   run's answer — do not re-derive it.
3. A rate limit is worked through the bounded differential (one variable at a
   time), never through volume: the recorded plan is the coordination artifact.

### Step 6: Coverage closure is the aggregate read

- **Horizontal**: which surfaces/functions/endpoints are mapped and profiled
  (`add_task_scope` + `list_untested_assets` → `complete_map`).
- **Vertical**: which classes are attested per surface (`class_coverage`; the
  probe matrix per class cell).
- **Depth**: decided `(surface, axis, unit)` cells and per-lane handoffs.
- **Gaps**: `blind_spots`, open obligations, and the lead backlog — each is a
  named, ownable row, and the close gate refuses while any stays undecided.

The engine's aggregate view (`coverage_registry.render_aggregate` on the engine
side; `add_task_scope` + `list_untested_assets` + orchestrator `snapshot` in MCP mode) is what the lead
reads between waves. Workers keep it true by recording as they go.

## Coordination Rules

1. **Read before write**: check the ledger/registry before starting a cell.
2. **Write after test**: record the verdict immediately, not at session end.
3. **No silent failures**: blocked or inconclusive work is recorded as blocked
   with a failure class — that is how siblings and the gate see it.
4. **One owner per cell**: claim/lease before working; never race a sibling on a
   claimed cell.
5. **Identities stay leased**: account material is referenced by lease and
   observation id, never copied between agents.
6. **Gaps get priority**: untested combinations outrank re-testing decided ones;
   a repeat of a decided cell needs a new payload family or a new principal, and
   the dedup metric will say so.

## Anti-Patterns

- Two workers probing the same endpoint × class simultaneously because neither
  read the ledger first.
- Finishing a lane without completing through the control plane — siblings never
  get the finding notification and the slot stays consumed.
- Passing a live session token to another worker instead of leasing it an
  account of its own principal.
- Keeping a private coverage table in context while the recorded matrix stays
  empty (the close gate reads the record, not your notes).
- Proposing hypotheses in prose and never through a hypothesis recorded via `record_fact`, so the
  backlog counts and spawn ranking never see them.
- Re-filing a finding the tracer already signature-deduped, instead of adding the
  new variant's own pair.

---

## Corpus-Derived Shared Context Patterns

Intelligence-sharing patterns from high-bounty reports that reveal how
cross-agent coordination catches bugs that single-agent scanning misses. Each
pattern names the recorded channel that carries the intelligence.

### Internal Service Name Propagation

1. Error messages, verbose responses, and debug endpoints leak internal service
   names, hostnames, and RPC paths.
2. Record every discovered internal name as an observation and (when it enables a
   test) a hypothesis — another worker's SSRF or redirect finding may need
   exactly that name to escalate, and the frontier's chain seeding reads what was
   recorded, not what was said.
3. Internal-service-name + RPC-bridge-auth-gap is a recurring high-value chain:
   one worker finds the name, another finds the access path; the hypothesis row
   is where they meet.

### Cross-Sandbox Shared State Intelligence

When the target runs multi-sandbox architectures (API gateway policies,
serverless functions, plugin systems):

1. If any worker identifies shared state between sandboxes (class prototypes,
   globals, caches, connection pools), record it as an observation and propose
   the cross-sandbox hypothesis naming both surfaces.
2. One worker sets the condition on sandbox A; the sibling working sandbox B
   checks for the effect — coordinate through the hypothesis row and the lane
   handoff's `discovered` entries, which the review surfaces as followups.
3. The recorded pair (set-request on A, observe-request on B) is the evidence;
   neither half is a finding alone.

### Extension and Shared-Component Vulnerability Map

1. Record the component and version where it was observed (surface profile
   fingerprints / observations).
2. When the component has known advisories, look them up (WebSearch) and
   record the component-to-surface mapping as facts — each owning worker tests
   its own surface with the same root cause.
3. A single component vulnerability exploitable through multiple surfaces
   produces one root cause and N variant cells; the tracer's signature dedup
   keeps them from collapsing into one report or exploding into N duplicates.

### GraphQL Schema Intelligence Sharing

1. Run introspection/schema recovery once and land it durably:
   endpoint/asset ingestion (`insert_assets`) (GraphQL introspection input) merges operations and
   parameters into the matching surface profiles; `schema_seed` derives the
   authorization/mass-assignment checks from the document.
2. Every later worker reads the merged units instead of re-introspecting.
3. Focus the derived checks on: fields present in the schema but hidden from the
   UI, unions leaking data through inline fragments, mutations accepting extra
   undocumented fields.

### Privilege-Tier Request Capture and Replay

1. A higher-privilege lane records its request/control pairs per cell (probe
   matrix rows carry path, method, payload, control, auth_state).
2. A lower-privilege lane replays the *shape* with its own leased account and
   records its own pair under its own `auth_state` — the differential lives in
   a principal-diff via Bash diffing captured responses and the two matrix rows, not in a copied session.
3. The highest-value pattern: a legitimate privileged request whose object id is
   swapped to the lower principal's own-then-foreign sequence — proving the
   server checks session validity but not object privilege.

### Cross-Platform Path and Token Divergence

1. Record per-platform paths and API versions on the surfaces themselves
   (`record_fact` kinds merge by canonical path; the profile carries the
   platform markers).
2. Different platforms may enforce different authorization for the same
   resource; each platform's lane records its own matrix rows.
3. Cross-platform replay of a *leased* identity (mobile account used against the
   web API) is a systematic authorization test — file it as a hypothesis naming
   both surfaces, and let the owning workers run their halves.

### Parser-Differential Shared Discovery

1. Record the parser identity and version as a surface fingerprint or
   observation (for example "HTML sanitizer: DOMPurify 3.0.6").
2. Workers handling content that flows through that parser target its
   version-specific edge cases; the fingerprint routes the class skills.
3. When two workers discover that two different parsers process the same content
   in sequence, the differential is a hypothesis any owning worker can validate —
   propose it naming both surfaces.

### Insecure Default Configuration Sharing

1. Record the default and its implication as an observation with the surface it
   was seen on.
2. Test whether the default persists across new installations, upgrades,
   configuration resets, and deployment modes — each is its own cell.
3. Workers on other parts of the same stack check their surfaces for the
   inherited default; the recorded observation is what makes the check possible
   without a meeting.

### Cross-Trust-Boundary Serializer Intelligence

1. Record the serializer identity and what crosses the boundary (observation +
   surface profile dependency).
2. Test the failure paths: does a serialization error expose raw data, skip
   validation, or fall back to a weaker parser? The success path is usually
   safe; skipped checks live in the error routes.
3. A serializer shared by several surfaces is one root cause with N cells —
   record the pair once per surface and let the tracer dedup by root cause.
