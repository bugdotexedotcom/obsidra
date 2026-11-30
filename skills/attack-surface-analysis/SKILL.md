---
name: attack-surface-analysis
category: methodology
description: "Use before testing, once discovery has landed assets, to turn an attack surface into a closable mapping: canonical API endpoint identity, an input inventory of every place external data enters, the contract and authorization boundary behind each route, a technology-to-class map, a coverage ledger, and the ranked intents a planner can dispatch."
aliases: [attack surface mapping, api input inventory, api authorization boundary, authorization boundary mapping, endpoint contract inventory, surface coverage ledger]
depends_on: [surface-mapping, api-recon, js-analysis, authority-graph, trust-boundary-mapping]
---

# Attack Surface Analysis

A discovered URL is a claim about a target, not a model of it. A surface is a set
of contracts, each with inputs, an authority decision and an evidence trail.
Discovery produces assets; this skill produces the closable model: every entry
point traced to a disposition, every contract linked to a source artifact and a
line or hash, every authority decision attached to a principal and an object.

The deliverable is smaller than a URL list, because it merges spellings, and it
has what a URL list never has: an end state.

## When to Use

- Discovery landed assets and nothing reconciled them into operations with
  inputs and owners.
- You must answer per route: what can be sent, where does it enter, as whom, and
  what decides.
- A new deploy, API version, client build, tenant or acquisition appeared.
- You are about to spend budget and unranked crawler output must not set the
  order.
- A finding needs its siblings: the same parser, envelope or authority pattern
  elsewhere.

Not this skill when:

- Nothing is discovered yet. Use `recon-asset-discovery` or the lanes in
  `surface-mapping`; analysis of an empty graph invents.
- One endpoint and one class are known and only execution remains. Go to the
  class skill.
- Principals are named and the only question is who reaches what. That is
  `authority-graph`.
- The task is registration and dedup with no model attached. That is
  `surface-mapping`.

## Inputs

| Input | Read it with | What it settles |
|---|---|---|
| Asset graph | `list_assets` DSL, `list_untested_assets` | What is canonical, scoped, never touched |
| Traffic | `traffic_search` by host, `traffic_get` by id, `traffic_blob` for big bodies | The only proof of method, params, headers, response shape |
| JS records | `js_pipeline` promoted endpoints and non-promotions | Routes whose verb the body evidences |
| Docs, specs, history | `recon_run` (wayback, commoncrawl, urlscan), `browser_session` | Published and retired contracts |
| Scope, policy | `program_intel` scope action, `add_company_scope` | Which hosts and classes are legitimate |
| Prior work | `list_facts`, `node_detail`, `get_task_node_detail`, `list_task_findings`, `hunt_memory`, `search_task_worker_traces` | Conclusions made, directions exhausted |
| Lineage | `list_task_worker_traces`, `get_task_worker_trace` | Which run saw what, where the artifact went |

Preconditions decide how much is executable. No recording means static inventory
only. No browser engine means doc portals are hand-fetched or the reason is
recorded. No test identity means one principal and a blocked authority lane, not
a pass.

## The deliverable: five artifacts that close

| Artifact | Unit | Closed means |
|---|---|---|
| Contract list | one operation | Every row has a source artifact and a line or hash |
| Input inventory | one input location | Every row has a disposition; none is blank |
| Auth matrix | route x action x principal | Every expected cell has a control and a verdict or blocker |
| Flow map | one business flow | Every transition names its side effect and guard |
| Coverage ledger | one ledger state | A verdict counts only because the ledger says so |

A model that cannot be closed is a bigger URL list. Closure is the point.

## Step 1 - Canonical model: identity, dedup, record shape

Operation identity, the semantic dedup key:
`host + protocol + API version + method + normalized path + role`. Not URL text,
which leaves dozens of rows for one operation. Normalize before inserting or
counting:

- Lowercase host and scheme, drop the default port, collapse duplicate slashes.
- Strip the query into parameters; it is not path identity.
- Template segments become `{id}`: numeric, UUID, slug-with-id, base64 ids. Keep
  one concrete exemplar as evidence.
- One trailing-slash form per path family. Percent-decode for comparison, keep
  the raw spelling as the sample.
- Method uppercase. `POST /graphql` is one endpoint; operation names are inputs.
- Two different handlers are two contracts even when the route is one shape.

Finding identity: `object + property + sink + source build`. One missing owner
check on one object class is one root cause however many routes reach it.

The asset store keys endpoints on normalized url plus upper-case method, merges
params per (location, name), and appends `auth` and `technologies`. It has no
field for auth requirement, tenant scope, data class, provenance or disposition;
those are contract-row fields written into `record_fact` with the asset ids.

| Contract field | Lives where | Example |
|---|---|---|
| route, method | endpoint asset | `https://api.example.com/api/v2/orders`, GET |
| params: location, name, type, value | endpoint asset, merged | query `status` enum, path `id` uuid |
| auth material seen | `auth` appended | bearer, cookie |
| auth requirement | fact | anonymous, user, admin |
| tenant scope | fact | token claim, path prefix, header |
| data class | fact | order PII, billing |
| source artifact plus line or hash | fact | bundle `4c9a.js:1`, traffic row id |
| evidence kind | fact | runtime, bundle call-site, archive, spec, lead |
| disposition | ledger | untested |

Registration per type: `root_domain` takes `domain`; `subdomain` takes `domain`;
`ip` takes a literal address, never a host name; `app` takes `app_name` plus an
explicit `company_id`; `service` takes `url`, or `service_name` plus `port` for
non-HTTP; `endpoint` takes `url` and `method`. One batch may mix types and returns
`{results:[{index,id,type}], errors:[{index,error}]}`: use the ids, fix a
rejected item, never re-send a batch that partly succeeded. Endpoint and service
inserts materialize host rows and auto-add the exact host to task scope, so an
out-of-scope host belongs in a fact, not in the store.

## Step 2 - Route and contract harvesting

Harvest least invasively first, and tag every row with provenance. No source
yields an asset by itself.

| Source | Yields | How |
|---|---|---|
| Recorded traffic | proven routes, methods, params, auth, tenant signals | `traffic_search`, `traffic_get`, `traffic_blob` |
| Crawl with a session | UI-reachable routes, forms, lazy chunks | `browser_session` navigate and HAR, then traffic |
| JS chunk graph | lazy chunk URLs and routes inside them | `js_pipeline`; reconstruct chunk URLs only where filename function and public path co-occur |
| Source maps | module paths, request builders, route tables | declared map first, recovered source re-analyzed via `js_pipeline source=run` |
| Framework blobs | base URLs, roles, flags, serialized schema | Next.js data and flight, Nuxt, Vite manifest, SvelteKit, Remix, Apollo, RTK Query baseUrl |
| Docs and specs | documented and retired contracts | `recon_run` archives, doc portals, OpenAPI and GraphQL schema files |
| GraphQL | one endpoint, many operations | introspection when allowed; persisted hashes and operation names when not |
| gRPC, WebSocket, SSE | services, methods, message fields, frame schemas | reflection when enabled; proto descriptors in clients; recorded handshakes |
| Postman | collections, environments, resolved variables | public network search, workspace dependencies, populate |
| Supabase, PostgREST | every table, column, RPC | `/rest/v1/` self-describing OpenAPI plus role differential |
| Mobile builds | base URLs, deep links, headers, keys | extract, then treat hosts as leads until a request proves them |
| Error pages, headers | framework, allowed methods, alternate hosts | 404 and 500 bodies, `Allow`, `Link`, CSP report targets, server timing |

Canonicalization and dedup run after the merge, never per source. Exact
extraction commands and the merge algorithm are in
`references/route-and-contract-harvesting.md`.

## Step 3 - The input inventory (the completeness guarantee)

The unit of completeness is an input, not a URL. A URL list always grows; an
inventory closes because every row has a disposition.

1. Every entry point gets at least one row. An endpoint that takes no input gets
   a synthetic row: source type `no-input endpoint`, variable `N/A`, trust level
   equal to the auth it requires. A sensitive no-input endpoint is a
   missing-authentication candidate on its own.
2. A parser that yields N inputs is inventoried as N rows, not the dangerous
   looking ones.
3. The same name at a different route is a separate input. Grep every name across
   every entry point before calling it covered.
4. Sibling inputs travel together: `items[].price`, `items[].sku` and
   `items[].quantity` are three rows.
5. Inputs promoted from infrastructure are inputs: a trusted proxy header makes
   `remote_addr` and `server_name` attacker-controlled for allowlists and limits.

Row shape:

```json
{"location": "body-json", "source_type": "runtime exchange", "variable": "items[].price",
 "entry_point": "POST /api/v2/orders", "trust": "attacker-controlled",
 "disposition": "untested", "source": "traffic row 8f21 plus bundle 4c9a.js:1"}
```

Locations per entry point: query, path segment, body-form, body-json key,
multipart field, file part (name, content type, content), header, cookie, method
and route override, content-type selector, GraphQL operation name, argument,
variable and persisted hash, gRPC message field, gRPC metadata, WebSocket frame,
SSE parameter, webhook body, queue message, serverless event, CLI flag of an
installed client, deep link, postMessage payload, browser storage re-entry,
OAuth and OIDC parameter, SAML assertion and RelayState, JWT claim, import file
content, redirect target.

Trust levels: attacker-controlled, attacker-influenced, authenticated-semantic
(settable but expected to be re-derived), server-derived, config-derived,
unproven. Dispositions: untested, tested-clean, tested-positive, blocked,
out-of-scope, false-input. The per-class procedure and disposition ladder are in
`references/input-inventory.md`.

## Step 4 - Authority and trust model

Name principals before filling a cell. A matrix without principal definitions
measures nothing.

| Principal | Source | Purpose |
|---|---|---|
| anonymous | no credential | baseline every route is checked against |
| own low-privilege | program test identity | the user-side authority model |
| own second account or tenant | second registration | cross-user and cross-tenant controls |
| admin, if provided | a provided role, never guessed | high side of the matrix |
| service or API key | issued or found in scope | machine identity, different auth path |
| delegated or support | only when evidence shows it | second-order paths |

Record per principal: token type, storage, transport, lifetime, revocation, and
the tenant or object set it reaches. Token types worth naming: session cookie,
bearer JWT, opaque API key, OAuth access and refresh token, signed URL, mTLS
identity, webhook signature, relay or view-as token.

The matrix has one row per contract and one column per action and principal pair,
actions being read, create, update, delete, share, export, impersonate. Every
expected cell carries its negative control: owner succeeds, unrelated principal
fails, and it fails the right way.

Tenancy model as one paragraph: how the tenant is selected (path prefix,
subdomain, header, token claim, body field, referrer) and the ownership field per
object class. Two selectors that disagree are a boundary.

Second-order paths go to `authority-graph`, not solved here: invite or share
acceptance, ownership transfer, role change versus live sessions, keys that
outlive a demotion, webhooks trusting a body field, authorization cached without
tenant in the key.

## Step 5 - Flows and state machines

Reconstruct flows from recorded traffic and the UI that produced them. One flow
per business process, ordered, with the transitions where money, data or
authority move marked.

| Flow | States to mark | Record | Classes exposed |
|---|---|---|---|
| Checkout, payment | cart, priced, authorized, captured, refunded | which transition reprices | price and currency logic, race, replay |
| Registration, verification | created, unverified, verified, linked | what proves the address later | verification bypass, account linking |
| Invitation, sharing | invited, accepted, revoked | identity match on acceptance | authority merge, takeover |
| Approval, workflow | draft, submitted, approved, rejected | who may transition, from where | workflow bypass, state traversal |
| Export, deletion | requested, generating, ready, expired | whether download re-authorizes | second-order authority, cache |
| Onboarding, KYC | submitted, pending, approved | whether a document can be replaced | logic, race |

Per transition record guard, side effect, idempotency key if any, and whether a
retry is meant to be a no-op. Mark the transition where a value is trusted rather
than re-derived; that seam is what the class skills test. Hand off to
`race-conditions-methodology`, `business-logic-mapper`, `idempotency`.

## Step 6 - Technology and class mapping

A fingerprint is a lead. It decides the first tests, never the report.

| Signal | Technology | Classes to test first |
|---|---|---|
| `/_next/static/`, action IDs, flight payloads | Next.js | server action auth parity, cache deception and poisoning, image optimizer SSRF, source map exposure |
| `__NUXT__`, `_nuxt/` chunks | Nuxt | server route auth, SSRF in server API proxies, runtime config leaks |
| one POST endpoint, operation names | GraphQL | introspection and schema exposure, per-field BOLA, depth and alias abuse, batch brute force |
| `/rest/v1/`, `apikey` plus bearer | Supabase, PostgREST | row-level security gaps, table and view listing, storage policies, RPC grants |
| `x-hasura-*` headers | Hasura | header-supplied role trust, per-role permission gaps, unauth introspection |
| `/actuator`, Spring error shape | Spring Boot | exposed actuator, expression injection, deserialization, path normalization |
| debug pages, framework cookies | Django, Rails, Laravel | debug disclosure, mass assignment, signed data and URL handling |
| `__VIEWSTATE`, ASP.NET cookies | ASP.NET | viewstate handling, model binding overposting, request validation gaps |
| Vite or webpack manifest, `.map` present | any SPA | source map exposure, hidden routes, secrets in build config |
| Google APIs, Firebase project ids | Firebase | security rules per path, storage rules, function auth |

Version mapping: match observed versions to advisories concretely, then ask
whether the vulnerable code path is reachable through a contract in the
inventory. A version match with no reachable contract is a fact, not a finding.
Record `technologies` on the service asset and the class map in a fact.

## Step 7 - Prioritization

Score contracts, not endpoints. Inputs, all evidence-derived:

- **Asset value**: tier from `asset-value-and-duplicate-risk`, decided by what
  the contract protects.
- **Reachability**: runtime exchange on an authenticated route beats a bundle
  call-site, which beats an archive row, which beats a wordlist guess.
- **Evidence quality**: artifact plus line or hash, plus a response shape. Status,
  header, size, timing and scanner tags de-rank.
- **Class yield**: what this shape yields on this technology and input class. The
  second half is inference; say so.
- **Duplicate risk**: from `asset-value-and-duplicate-risk`; high risk lowers the
  order, it does not delete the row.

Rank by value times reachability times evidence, divided by duplicate risk, then
cut a "do first" list sized to the budget. The cut is what the planner sees; the
rest is the backlog that keeps coverage honest. Before dispatching, run
`hunt_memory` for the host and `search_task_worker_traces` for the shape: an
exhausted direction is budget spent twice.

## Step 8 - Coverage ledger

Exactly one state per row, and a row without a state does not exist.

| State | Meaning | Evidence needed |
|---|---|---|
| untested | no probe exists | none; the honest default |
| tested-clean | probes ran, no issue, probes named | fact anchored to the asset |
| tested-positive | a finding exists | `report_finding` with traffic bound |
| blocked | untestable now, with the reopen condition | fact naming the blocker |
| out-of-scope | host, class or method outside scope | policy citation |

The mechanical rule: a verdict counts only if it already exists in the ledger,
and an anchored fact is the only thing that moves a row. Skip means untested,
never clean. An attempt is not a decision.

The planner receives counts plus gaps, not narrative:

```json
{"entry_points": 6, "contracts": 6, "inputs": 19, "untested": 16,
 "tested_clean": 0, "tested_positive": 0, "blocked": 0,
 "out_of_scope": 2, "false_input": 1, "matrix_cells": 15, "cells_decided": 4,
 "top_gaps": ["cross-tenant read on GET /api/v2/orders/{id}"]}
```

`coverage-and-stops` owns the planner-side number; this ledger is the worker's
honest input. Never quote a coverage percentage from a scanner.

## Step 9 - Diff and re-map

Diff on artifacts you can hash, not on memory:

- New chunk hashes or manifest version means new routes; re-run `js_pipeline` and
  merge newly promoted ids.
- New hosts or services since the last pass (traffic, `recon_run` urlscan
  freshness, certificate and DNS deltas) mean new contracts.
- A new request or response field is a new input or a new output class.
- A new auth mechanism or tenant selector makes the whole matrix stale.
- Removed routes are not deleted: mark retired and hand to
  `retired-endpoint-drift` and `legacy-surface-hunt`. Retired is not dead.

Re-entry rule: a changed contract goes back to untested, and the diff becomes a
fact carrying the artifact hashes. Changed surface is a new round, not a
correction of an old one.

## Step 10 - Handoff

The planner receives, in one write: the ranked contract list, inventory counts by
disposition, the matrix with decided and blocked cells, the open gaps, and
blockers with reopen conditions. The mapping worker does not create intents; it
writes the facts and one `add_hint` pinning the ranked list for the next planning
round, then stops.

Every derived intent names five things: surface, assumption, control, evidence
bar, class.

```json
{"surface": "GET /api/v2/orders/{id} as tenant B",
 "assumption": "the handler loads by id before it filters by tenant",
 "control": "same id requested by A (owner) and B (other tenant), own tokens",
 "evidence_bar": "B gets A's order body with a distinct value; 403 or 404 is a negative; both 200 identical is a cache lead, not IDOR",
 "class": "BOLA", "assets": [412, 419], "source": "traffic row plus 4c9a.js:1", "cost": 1}
```

`attack_chain_guide` supplies the chain skeleton and proof bar once the intent is
claimed. An intent without an evidence bar is a wish; without a surface, a topic.

Registration recap, one batch per merge, ids used, facts after:

```json
{"assets": [
  {"type": "service", "url": "https://api.example.com", "technologies": ["nginx", "express"]},
  {"type": "endpoint", "url": "https://api.example.com/api/v2/orders", "method": "GET",
   "params": [{"location": "query", "name": "status", "type": "enum", "value": "open"}],
   "auth": [{"type": "bearer"}]}
]}
```

## Worked example

Forty discovered URLs, mostly crawl and archive, three from traffic. After
normalization: 6 contracts, 19 inputs, 3 principals, 4 ranked intents.

| Contract | Inputs | Auth expected | Notable input | First class |
|---|---|---|---|---|
| GET /api/v2/orders | 4 | user | status, page, sort, tenant header | BOLA via filter |
| POST /api/v2/orders | 5 | user | items[].price, items[].sku, coupon, total | mass assignment, price logic |
| GET /api/v2/orders/{id} | 2 | user | id, include[] | BOLA |
| PATCH /api/v2/me | 4 | user | role, tenant, email, avatar url | mass assignment, SSRF |
| POST /graphql | 3 | user | operation, persisted hash, variable id | persisted-query auth, BOLA |
| POST /internal/reindex | 1 synthetic | none observed | none | missing authentication |

Math: 4 + 5 + 2 + 4 + 3 + 1 synthetic = 19. Principals: anonymous, user A
(tenant one), user B (tenant two). Ledger: 16 untested, 2 out-of-scope (test-only
headers), 1 false-input (a UI-only flag), 0 claimed clean. Matrix: 6 rows, 15
expected cells, 4 decided from traffic evidence.

Ranked intents after value and duplicate risk: (1) cross-tenant read of order
detail with B's token against A's id, as worked above; (2) role and tenant fields
on PATCH /me; (3) persisted query routed to an admin-only operation; (4)
unauthenticated /internal/reindex as a missing-auth candidate. Each names
surface, assumption, control, evidence bar, and anchors to an asset id and a
source artifact.

## Anti-Patterns

- A URL dump as a surface: no inputs, no owners, no end state.
- A giant endpoint list with no auth column. It can be read, not tested.
- Inventory rows without dispositions. A row without a state is a note.
- Counting scanner hits or route discoveries as coverage. Coverage is decided
  rows.
- Treating a spec, health or metrics page as a finding. They are extract-only
  leads; the finding is on a path they name.
- Mapping without principal definitions, then "testing authorization" by
  clicking once.
- Registering a guessed method or an unconfirmed host.
- GraphQL operations as endpoints, frontend routes as API routes.
- Skipping synthetic no-input rows, hiding the missing-auth class.
- Calling a version match a vulnerability before a contract proves reachability.

## Exit Criteria

- [ ] Every contract has route, method, params, source artifact with line or
      hash, evidence kind, disposition.
- [ ] Every entry point has an input row, synthetic when it takes none.
- [ ] The count reconciles: rows equal the sum over entry points.
- [ ] Three or more principals defined, or the gap blocked with a reopen
      condition.
- [ ] Every matrix cell that matters has a negative control; decided cells have
      facts.
- [ ] Every flow has states, transitions and side effects marked.
- [ ] Technology map names reachable classes, not CVE numbers.
- [ ] Ledger reconciles with contracts and inventory.
- [ ] Ranked list has a budget-sized cut and one hint pinned.
- [ ] Diff baseline hashes recorded for the next pass.

Deep procedure for the two load-bearing artifacts:
`references/input-inventory.md` and `references/route-and-contract-harvesting.md`.
