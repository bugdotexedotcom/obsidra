---
name: threat-modeling
category: methodology
description: Build the pre-test threat model - assets by value, actor capabilities, trust boundaries, data flows and state transitions - then turn it into ranked intents with a payout basis you can defend
depends_on: [program-intelligence]
---

# Threat Modeling

A threat model is a decision about where the next hours go. It is not a document about the target; it is the reasoning that ranks the target's assets by what breaking them pays, the actors by the capability the boundary assumes they lack, and the flows by how directly they reach the valuable state. The output is one model fact plus a small set of intents the planner can dispatch, not a matrix to admire.

Keep it to 30-60 minutes, then test. Re-model when the target changes, not on a schedule.

## When to Use

- A new target, a new feature, a new client surface, or a new principal appears.
- Before the first coverage-driven plan, so the plan has a value ordering.
- A finding was rejected as out of scope or low impact: the value model was wrong.
- A large application with limited time makes "test everything" impossible.

Not for whitebox line-by-line review (`source-aware-sast`) or the systematic boundary audit (`trust-boundary-mapping`); this skill decides what those skills should look at first.

## 1. Assets by Value

An asset is valuable when breaking its protection changes something the program pays for: money moves, privilege changes, data crosses a tenant, or a service stops. Value is per asset and per action, not per category.

For each asset, record four things:

| Field | Question | Evidence source |
|---|---|---|
| Asset | What object or state is protected? | Data model, database schema, API schema, UI |
| Value | What does the attacker gain? | Business model, program scope, payout table |
| Reach | Which endpoints, roles, and flows touch it? | surface map, route table, permissions |
| Proof | What would demonstrate the gain? | The state change or data read a PoC must show |

Use these value classes, highest first:

| Value class | Examples | Why it ranks high |
|---|---|---|
| Money movement | Payments, balances, transfers, refunds, coupons, invoices | Direct, quantified loss; programs usually pay |
| Identity and privilege | Sessions, tokens, MFA state, role assignment, admin consoles | Converts one bug into many |
| Regulated data | PII, PHI, financial records, government ids | Disclosure and compliance impact |
| Tenant data | Other organizations' objects, exports, search results | Cross-tenant read is a headline finding |
| Integrity of record | Audit logs, approvals, signed documents, prices, inventory | Silent corruption is often unpriced but severe |
| Availability | The product's core operation, queues, storage | Pays only where the program says it does |

Rules that change the ranking:

- **Volume and distribution beat labels.** One asset type reachable from six endpoints is six chances to test; a "PII" field behind an admin-only, print-once flow may be nearly unreachable. Rank by reach x value.
- **The program's own table is the only payout source.** Read it with `program-intelligence`. A row with no amount is unknown, not zero; omit `expected_payout_usd` rather than writing 0. Never take a payout number from a skill or a blog.
- **Excluded classes are negative value.** A class the program excludes is not worth an intent no matter how valuable the asset; record the exclusion in the model fact so the plan does not keep rediscovering it.
- **The model is not complete until it names what is NOT valuable.** Public content, anonymous analytics, and marketing pages get a low rank and an explicit "no intent" line.

## 2. Actors and Capability Delta

The bug is rarely "an actor exists". It is the gap between what an actor can already do and what a boundary assumes they cannot. Build a capability row per actor, not a trust label.

| Actor | Credential | Already can | Assumed limit | Escalation target |
|---|---|---|---|---|
| Anonymous | none | public read, register, reset request | cannot read or change data | any authenticated object |
| Self-registered user | session | own objects, own profile | cannot act cross-tenant | other tenant's objects |
| Invited / unverified | session | join paths, invites, onboarding | cannot reach full features | verified-only actions |
| Organization member | tenant session | tenant objects per role | cannot administer tenant | tenant admin actions |
| Organization admin | tenant admin | manage members, billing, settings | cannot cross tenant | platform admin |
| Support / staff | internal session | read and sometimes act for users | cannot cross authorization | user impersonation |
| API client | token / key | scoped API access | cannot exceed scope | full account access |
| Partner / integration | issued credential | a defined data exchange | cannot act beyond the contract | another tenant's data |
| Internal service | network position | service-to-service calls | trusts callers from inside | any identity via confused deputy |

For each actor, answer the exploitation-budget questions that decide likelihood:

- How many accounts or principals does the attack need?
- Does it require victim interaction, a timing window, a specific plan, or a specific config?
- What can the actor influence that other actors or services consume? Their own display name, filenames, URLs, email content, invite text, tenant ids, and uploaded content are the usual footholds into a higher-trust boundary.
- Which state can they create for free (accounts, invites, objects, exports) so the expensive part is only the final step?

A direction that needs one account and one request beats one that needs an admin to click a link; rank it accordingly.

## 3. Trust Boundaries and Invariants

Draw the deployment as components and label every crossing. Each crossing gets a one-sentence invariant: what the receiving side must verify.

```
[Browser] --(1)-- [Gateway/CDN] --(2)-- [App] --(3)-- [Database]
                        |                  |
                       (4)                (5)
                  [Auth/IdP]        [Object storage]

(1) Browser -> gateway:     authenticate the request, do not trust client state
(2) Gateway -> app:         only forward identity in the agreed header/path, re-check scope
(3) App -> database:        scope every query to the authenticated tenant
(4) App -> IdP:             validate the assertion, not just its presence
(5) App -> storage:         enforce object ownership on write and read
```

Boundary invariants that decide whether the model is worth anything:

- **Who asserts identity at this boundary, and can the caller forge it?** A header is only an identity if the gateway strips client copies.
- **What is the parser on each side?** Two parsers of the same input (URL, path, JSON, HTML, XML) create a differential; note where parsing happens twice.
- **What state is shared across the boundary?** Caches, queues, webhooks, cookies, SSO assertions, and object storage are where one actor's write becomes another actor's read.
- **Which side enforces authorization?** A UI-only or client-side control is a hint, not a boundary. Marketing terms ("private", "no download", "DRM", "secure view") are claims about an enforcement layer; verify the layer.

The full boundary catalogue and test techniques belong to `trust-boundary-mapping`; this model only needs the crossing, its invariant, and which invariant looks weakest.

## 4. Data Flows and State Transitions

A data-flow trace locates attack points; a state machine locates the transitions that skip them. Do both for each high-value feature.

**Flow trace** - input -> processing -> storage -> output -> other principals and surfaces. For each step record: what controls it, what it assumes about the previous step, and what an attacker controls.

```
Example (upload, one flow among many):
Input (client name + bytes) -> validate (type, size) -> process (decode, transcode)
  -> store (path/key, ACL) -> serve (content-type, disposition, origin) -> consume (preview, parser)
Attack points: name traversal, type confusion, parser CVE, key/ACL misconfig, inline serving, downstream re-parse.
```

**State transitions** - list states and the transitions that move value. Privilege changes, payment state, approval state, publication, transfer, deletion, and revocation are the transitions worth modeling. For each: who may trigger it, what must be true before it, and what the change unlocks.

- Look for transitions reachable out of order (approve before review, publish before moderation, refund twice).
- Look for state that survives account or tenant deletion: sessions, caches, exported links, orphaned objects.
- Look for the transition that changes what other actors can see, not just what the actor can do.

The deep workflow attack belongs to `state-machine-traversal`; the model contributes the transition list and the value each transition moves.

## 5. Prioritization Signals

Order candidate directions by what a hit would pay times how likely a hit is, divided by what it costs to try. The platform orders the frontier this way when the intent carries the inputs; omitting them makes every direction look equal.

| Signal | Effect on rank | What to record |
|---|---|---|
| Unauthenticated reach to a high-value asset | raises likelihood sharply | the exact route and the missing credential |
| Cross-tenant object identifier in a request | raises value and likelihood | (tenant, object, actor) tuple and two principals to test |
| New or recently changed feature | raises likelihood | commit or release that introduced it |
| Many parameters, or a parser on user input | raises likelihood | parameter list and parser/library version |
| Direct-to-data surface (API, mobile, GraphQL) vs UI | raises likelihood | surface and auth model |
| Program's payout row for the class | sets value | the row, and the severity the evidence can actually prove |
| Strong defense evidence (server-side validation, authz tests observed) | lowers likelihood | the control and the request that demonstrated it |
| Requires admin interaction, race window, or special config | lowers likelihood | precondition and its cost |
| Class excluded by the program, or duplicate-prone | removes the direction | the exclusion text or the dedup concern |
| Asset out of scope | removes the direction | scope line; do not test it |

Two rules keep the ranking honest:

- **Likelihood is a range, not a percentage.** If two directions are within a small margin, test the cheaper one first; do not invent precision to break the tie.
- **Cost units are relative.** 0.5 is a single cheap request, 1 is one probe round, 2 is a multi-step chain. A chain that needs four preconditions is not a 1.

A good model produces 3-7 ranked directions. A list of 40 "areas to look at" is not prioritized and will not be dispatched.

## 6. Output Contract: Facts, Then Intents

The model must land in the platform or it will not affect what gets tested.

**Step 1 - record the model as facts.** Use `record_fact`; a worker has this tool. One fact can hold the model summary and detail (assets, actors, boundaries, top directions); split off a separate fact when a boundary gap is a standalone conclusion. Always include `evidence` (the source of the value basis: program table row, schema, config line) and `confidence` (`inferred` is normal for a model). Attach `asset_ids` for every asset the model ranks; an asset that is not registered cannot be anchored by an intent.

**Step 2 - the planner submits intents.** `add_intent` is a planner tool. Each direction carries:

| Field | Content |
|---|---|
| `summary` | One sentence: what to test and why it pays |
| `asset_ids` | The endpoint/service/asset ids the direction hits |
| `parent_ids` | The fact id(s) this direction was derived from; must be fact or finding ids, never another intent |
| `vuln_class` | The class the evidence would prove, named so the frontier can score it |
| `expected_payout_usd` | The program's row for the severity the evidence can actually prove; omit when the table gives no amount |
| `likelihood` | Honest 0..1 estimate; raise for a grounded direction, not for enthusiasm |
| `cost_units` | Relative effort |
| `grounded` | True when anchored on a confirmed fact, not a guess from the goal |

**Step 3 - hand the plan forward.** `coverage-and-stops` turns the untested assets into the next intents; `surface-mapping` registers any surface the model discovered but the inventory lacks.

What does not feed intents: a private model file, a diagram in the report, or a ranked list in chat. If it is not a fact with asset ids, it does not exist for the plan.

## Hand Off by Shape

The model finds the shape; the class skill tests it. Do not re-derive technique here:

| Model observation | Skill |
|---|---|
| Boundary assumption or header-trust gap | `trust-boundary-mapping` |
| Workflow states and illegal transitions | `state-machine-traversal` |
| Tenant or org isolation gap | `cross-tenant-isolation` |
| Internal RPC, proxy, or confused-deputy path | `confused-deputy`, `internal-network-playbook` |
| CI/CD workflow or build credential path | `cicd-security` |
| Extension, plugin, or sandbox boundary | `browser-extension-security`, `mcp-plugin-injection` |
| Parser differential between two components | `url-parser-confusion` |
| Password reset or recovery flow | `password-reset-flow-attacks` |
| Buffered or amplified resource exhaustion | `resource-exhaustion-dos` |
| Marketed control that may be client-side only | `defense-aware-validation` |
| Asset inventory or surface gaps | `surface-mapping` |
| Value and payout basis | `program-intelligence` |

## Anti-Patterns

- A model with no asset ids: nothing downstream can anchor to it.
- An actor list with trust labels but no capability delta; the list cannot predict a bug.
- A boundary diagram without invariants; it is decoration.
- A payout or severity number that did not come from the program's table.
- A prioritized list with no likelihood or cost; it is alphabetical, not prioritized.
- Modeling classes the program excludes or assets outside scope.
- Finishing the model and starting to test without writing the fact and the intents.
- Rebuilding the model every planning round instead of when the target changes.

## Exit Criteria

- Every high-value asset has value, reach, and proof defined, and is registered with `asset_ids`.
- Every actor has a capability row and an exploitation budget.
- Every boundary has an invariant and one named weakest invariant.
- High-value flows have attack points; value-moving transitions have trigger, precondition, and effect.
- 3-7 directions are ranked with class, likelihood, cost, and a payout basis or explicit unknown.
- The model is a fact (or facts), the directions are intents anchored to it, and the handoffs are named.
