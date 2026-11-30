---
name: surface-mapping
category: methodology
description: Turn specs, fuzzing, crawl, historical URLs and captured traffic into a registered, deduplicated, testable surface; every confirmed host and endpoint becomes an asset through insert_assets and every lane ends in a fact the planner can anchor to
depends_on: [recon-content-discovery, recon-subdomains]
---

# Surface Mapping

Discovery is worth only what the platform can see. An endpoint that was never
registered cannot be dispatched, counted, or re-used; a lane whose conclusion
never became a fact leaves its assets in the coverage denominator with no
decision attached. This skill is the discovery half of that contract, written for
the worker that executes one mapping intent. `coverage-and-stops` is the planning
half, and only the planner reads the coverage number.

Registering rows is not the same as modelling the surface. Before a mapping intent
is considered finished, the model layer is **attack-surface-analysis**: contracts
with identity keys, the input inventory with dispositions, the auth matrix and the
ranked intent list. Run it after registration, not instead of it.

## When to Use

- First work on a target, before any class-specific testing.
- A new host, app, API version, client surface, acquisition, or tenant appears.
- A lane returned less than expected and the gap may be undiscovered surface.
- Captured traffic exists but has never been normalized into endpoints.

## Where discovery has to land

Three writes and one read turn observation into targetable surface. A map kept in
a note or a private file feeds nothing: the asset store is the inventory.

| Call | Use it for | Why it matters |
|---|---|---|
| `insert_assets` | root_domain, ip, subdomain, app, service, endpoint | The only worker route into the asset store, and therefore into coverage |
| `record_fact` | the conclusion of each lane, with `asset_ids` | Intents anchor on fact or finding ids; a lone asset is not a decision |
| `list_assets` | what is already registered in this task and its direct sources | Prevents duplicate rows and duplicate work |
| `report_finding` | a vulnerability you triggered and reproduced in this run | Findings are proof, not discovery; never file a suspicion |

### insert_assets: the per-type requirements

| Type | Required fields | Use for |
|---|---|---|
| root_domain | `domain` | the registrable domain as a unit |
| subdomain | `domain` (optional `record_type`, `record_value`) | one DNS name, resolved |
| ip | `ip` as a literal address, never a hostname | an address hosting confirmed services |
| app | `app_name`, plus explicit `company_id` | mobile, desktop, or packaged client |
| service | `url` (HTTP) or `service_name` + `port` (non-HTTP) | a live listener, one URL per scheme/host/port |
| endpoint | `url` (scheme + host + path) and `method` | one routable operation |

- Endpoint `url` plus `method` is the identity; `params` carry each parameter's
  `location` (query, body, header, path), `name`, `value`, and `type`.
- Re-inserting an existing asset merges rather than duplicates: params merge per
  location and name, `auth` and `technologies` are appended. The asset is not a
  version history: register the representative value and put observed variants in
  the lane fact's detail.
- An ip field accepts only an address. A hostname there is rejected, because the
  column is cast to a network type and the asset would silently never match an
  ip/cidr scope rule; use a subdomain asset for names.
- Endpoint and service inserts materialize their host rows as side effects: the
  root domain and subdomain are created too, and the exact host is added to the
  task scope automatically. Every insert therefore changes what a later coverage
  reading counts. Register what you confirmed, not every string you saw.
- One bad item does not fail the batch: the result is
  `{results:[{index,id,type}], errors:[{index,error}]}`. Use the returned ids. Fix
  a rejected item by correcting it, never by re-sending the whole batch, which
  duplicates the items that already succeeded.
- A rejection by the platform's asset gate (a block rule, or a host outside the
  task's allowlist) is a scope or policy answer. Record it as a fact with the
  reason and stop. Re-spelling the host to slip past the gate is scope evasion,
  not discovery.

### record_fact: one fact closes one lane

- Summary is one sentence stating what the lane established; detail holds the
  concrete items the summary compresses; evidence is one line of output that
  proves it; confidence is `observed` or `inferred` and must be honest.
- `asset_ids` names every asset the conclusion is about. Anchor only assets whose
  state the fact actually establishes: a fact marks every anchored asset as
  touched, so decorating a discovery fact with all twelve endpoints it listed
  claims more than was tested.
- Negative results are facts too: "no spec found", "fuzzing returned only 404s",
  "historical source unreachable", "gate rejected the host". Without them, absence
  and never-tried look identical.
- A lane that produces only a finding is not closed for the metric: findings
  anchor assets but do not mark anything tested. Record the conclusion as a fact
  as well.

## Lane 0: Resolve tools before probing

Inventory what is installed and what probe data is mounted, then let each lane
pick the best available option:

```bash
for tool in curl ffuf feroxbuster gobuster katana hakrawler gospider \
            gau waymore; do
  command -v "$tool" >/dev/null 2>&1 && echo "TOOL_OK: $tool" || echo "TOOL_MISSING: $tool"
done
```

A missing tool is a recorded gap, not a failure: fall through the chain and keep
the zero-dependency curl fallback, because the target's own behavior is the one
tool that never goes missing. Record which option was used and which was missing
in the lane fact.

## Lane 1: Specification extraction

1. If the sandbox mounts a probe list, probe every path in it.
2. Otherwise check the cheap universal sources: links in the root document,
   `Link` and content-type headers, `robots.txt`, and the conventional spec paths
   the framework in use exposes.
3. Accept a hit as a spec only when the body parses as a structured document.
   A path that returns 200 with a soft-404 page is not a spec; a path that returns
   YAML or JSON with paths and operations is.
4. Extract every path, method, parameter, request and response schema. Enums,
   required fields, and declared limits become testing constraints, not just rows.
5. Extract the declared authentication scheme: the spec's security requirements
   say what the author intended, not what the deployment enforces. Note the
   difference between declared and observed.

A spec is a claim: operations exist that it omits, and spec operations 404. Diff
it against traffic before treating it as the surface.

No spec is a normal result: continue and record the absence.

## Lane 2: Content discovery

1. Resolve a fuzzer in preference order: ffuf, feroxbuster, gobuster; the last
   fallback is a curl loop over a short candidate list.
2. Resolve a wordlist: an index mounted by the sandbox first, then
   technology-appropriate wordlists on disk (API, directory, common). Record
   which one was used, because a zero-result run with the wrong list is not
   evidence that nothing exists.
3. Record 200, 201, 204, 301, 302, 401, 403, 405, and any status the target uses
   to mean "exists". A 401 or 403 is an access-controlled endpoint, which is
   surface, not absence; a 405 proves the path routes but the verb is rejected.
4. Calibrate 404 before trusting fuzzing: fetch random nonexistent paths and
   record the soft-404 signature (status, length band, title, body marker). Filter
   only against that calibrated signature, and recheck anything differing by
   content type, length band, or title rather than by status alone.
5. Follow redirects far enough to find the real resource, and record both ends: a
   302 to a login page is an authentication surface, and the redirect target is
   often a different asset.

If no fuzzer exists, record the gap and move to crawl: crawl-only discovery is
weaker but still real surface.

## Lane 3: Crawl

Resolve a crawler (katana, hakrawler, gospider) and crawl unauthenticated first,
then once per credential when sessions exist. Keep depth bounded and scope
enforced by the program, not by the crawler's defaults.

Zero-dependency fallback, always runnable:

1. fetch the root document and extract links, form actions, and script sources;
2. fetch `robots.txt` and collect Allow, Disallow, and Sitemap lines - Disallow
   entries are paths the owner considers interesting;
3. fetch `sitemap.xml` and extract URLs; follow one level from the best pages.

Crawl output is raw URLs, not endpoints. Normalize and deduplicate them (next
sections) before registering. Client-side routes matter only after a request was
observed for them: a path that exists only in a JavaScript router is a lead for
`js-analysis`, not a server endpoint. Fragments are never sent to the server, so
a `#/route` is not a URL to register.

## Lane 4: Historical URLs

Deleted-but-reachable endpoints are surface that current crawling cannot see.
Resolve one historical source (gau or waymore) and record the URLs it returns.
These tools query external indexes, so no result and no tool are both clean
skips; say which happened.

- Probe historical URLs for current reachability before registering. Keep the
  ones that answer with something other than a calibrated not-found, and record
  the ones that do not as dead leads in the fact detail; a dead URL is not an
  asset.
- Old API versions, staging hostnames, removed admin routes, and renamed
  parameters that still respond are among the highest-value finds in this lane.
- Historical hosts can be out of scope even when the URL is in scope: hosting
  moved. Resolve the host, check it against the program scope, and record an
  out-of-scope host as a fact instead of probing it.
- Recurring historical paths signal naming conventions; reuse them as fuzzing
  seeds in Lane 2, not only as rows.

## Lane 5: Captured traffic to surface

Proxy history is not a surface map; it is a pile of concrete requests with
duplicates, noise, and credentials. `traffic_search` (host is required) and
`traffic_get` (by row id) read the recorded exchanges. Inputs: proxy exports,
browser network logs, crawler output, `js-analysis` output, and direct requests
you sent.

For every request capture: method, scheme, host, port (state default ports
explicitly), path template with numeric ids, UUIDs, slugs, base64 tokens, and
hashes replaced by `{id}`, `{uuid}`, `{slug}`, `{token}`, `{hash}` while keeping
one concrete exemplar; query keys and value types, preserving duplicate keys,
order, and encoded separators exactly as sent; body shape (JSON nesting, form
fields, multipart names, GraphQL operation); auth state (anonymous, user A, user
B, admin, API key), never merged; response signature (status, content type, length
band, body hash), which reveals role-dependent behavior; class hints
(state-changing verb, URL or file parameter, admin path, upload, GraphQL,
WebSocket).

Deduplication rules:

1. Same method, same path template, same parameter-name set is one row: one
   exemplar plus an occurrence count.
2. Different auth state is a separate row even for the same path.
3. Different body shape (JSON vs form vs multipart) is a separate row; parsers
   differ and the same field name can mean different things.
4. Static assets go to a separate list; only JavaScript goes to `js-analysis`.
5. Several methods on one path are several endpoint assets; the platform keys an
   endpoint by URL plus method, so a verb matrix is a real row explosion and each
   verb needs its own fact.
6. WebSocket rows record handshake path, subprotocol, and the shape of the first
   message in each direction; never store message bodies that carry sessions,
   tokens, or personal data.
7. GraphQL rows are keyed by operation name plus variable keys in the detail.
   The platform has one endpoint asset per URL plus method, so a GraphQL POST is
   one asset no matter how many operations it serves.

Tag each row `page`, `api`, `auth`, `admin`, `upload`, `graphql`, `websocket`, or
`static`. Test order: `auth`, `admin`, state-changing `api`, `upload`,
`graphql`, `websocket`, `page`, `static`.

For every parameter record: name, location, type (int, uuid, enum, string, URL,
file, bool), reflection and its encoding, sink hint (HTML, attribute, JS string,
SQL error, redirect, file path, URL fetch), whether behavior changes by
principal, and the payload families sent. Reflected parameters feed `xss`; URL
and file parameters feed `ssrf` and `path-traversal-lfi-rfi`; object identifiers
feed `idor`.

Principal matrix: rows are endpoints, columns are principals (anonymous, user A,
user B, admin, expired token). Never collapse 401 and 403 into "blocked": 401 is
an authentication-layer answer, 403 an authorization-layer answer, and the
difference identifies which control does the work.

## Normalization and dedup traps

Normalize the display form, keep the raw exemplar, probe the variants. These are
the cases where merging destroys the security question:

| Trap | Why merging is wrong | What to do |
|---|---|---|
| Trailing slash | A framework can route `/a` and `/a/` to different handlers, or redirect one to the other | One row per observed form; record the redirect chain |
| Path template depth | `/orders/{id}` and `/orders/{id}/items` are different operations with different controls | Keep templates by segment count; never collapse a sub-resource into its parent |
| Encoded separators | `%2F`, `%2e%2e`, `%5c`, `;param`, `//` decode differently at proxy, framework, and file layer | Register the canonical path once; keep variants as probes, not as duplicate endpoint rows |
| Case | Path case is significant on case-sensitive servers and file systems, and meaningless on others | Do not lowercase paths; probe the case variant where routing is uncertain |
| Host routing | The same IP serves different virtual hosts; the CDN hostname and the origin answer differently | Never merge across host, scheme, or port; test Host-header vhosts on the same address and register confirmed ones |
| Query order and duplicates | Servers and caches differ on first-vs-last parameter wins and on ordering of the cache key | Preserve the exact query string in the exemplar; register each name once and note duplicate-key behavior in the fact |
| GraphQL operations | One path serves every operation, so rows collapse and coverage looks tiny | One endpoint asset; operations and their required variables in detail; each operation is a separate authorization cell |
| WebSocket | A handshake is an HTTP GET with an upgrade, and messages are an application protocol of their own | Register the handshake endpoint; message shapes belong in the fact, not in more endpoint rows |

## Surface parity across clients

The same action is usually implemented per surface, and only some surfaces
enforce the same controls. Enumerate every client that reaches the target: web
app, mobile apps, browser extension, desktop client, CLI or SDK, REST, GraphQL,
gRPC, WebSocket, webhook receiver, admin and partner portals.

- Build a parity matrix: feature x surface x implementation x auth mechanism.
- A feature present on web but missing from mobile suggests the mobile backend
  may lack the authorization check, not that it is safe.
- Test cross-surface token acceptance in both directions: a token minted by one
  client used against another client's API, a session cookie accepted by an API
  that expects a bearer token, an old API version reachable after a new one added
  checks. Shared auth infrastructure means a weakness in any surface is a
  weakness in all.
- Trace data entering on one surface and rendered on another; sanitization is
  often per-surface, and cross-surface flows are a classic XSS and injection path.
- Register each surface as what it is: app assets need an explicit company id,
  each client host is a service, each operation is an endpoint. A client whose
  backend you cannot see is itself a registered asset with a fact saying so.

## Authorization surfaces to map

- A tenant or account selector in the UI is a convenience, not an authorization
  boundary: register every tenant-selecting parameter as an object identifier and
  test it with another tenant's id.
- For each state-changing request in a collaborative product, name the (object,
  target principal, actor) tuple and swap each element while holding the others
  constant; the tuple is the surface, not the endpoint alone. Enumerate the
  fields that set the tuple: owner, org, team, assignee, parent, recipient.
- Distinguish object identifiers (this record) from tenant identifiers (this
  customer) from role/flag fields (this privilege). Each has its own swap test
  and its own expected failure.
- Map an OAuth client's capabilities by the APIs a token from it can call, not by
  the consent screen. Scopes describe intent; the API enforces, or fails to
  enforce, the boundary. Enumerate every scope the client can request and every
  endpoint the resulting token reaches.
- Map where identity is set, not only where it is read: creation endpoints that
  accept an owner-shaped field, invite flows, and import paths often write the
  tuple while the read path is well guarded.

## Verbs and action space

Authorization is often enforced per method. For each endpoint build the verb
matrix: GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS. Then widen the action space:

- method override headers and body parameters (`X-HTTP-Method-Override`,
  `X-Method-Override`, `_method`);
- destructive primitives: delete, archive, unpublish, revoke, transfer, ban,
  merge, rotate;
- multi-step approvals: probe every verb against an object's intermediate state;
  a PATCH that changes a pending object's status bypasses the intended workflow;
- non-CRUD actions: export, import, clone, fork, share, invite, restore, split,
  approve, impersonate;
- the same action in more than one place: bulk, admin, and internal endpoints
  that perform the same state change with a different or missing check.

Register each confirmed verb as its own endpoint asset. "The UI only offers GET"
is not evidence that the API only accepts GET.

## Account state space

Anonymous, user, and admin is not the whole ladder. Enumerate and, when
credentials exist, exercise the intermediate states: registered-unverified,
verified, suspended, banned, deactivated, pending approval, invited-not-accepted,
trial-expired, payment-failed, MFA-pending, password-reset-pending, and any
tenant or organization state that changes entitlements.

- Which endpoints can a suspended or deactivated account still call, and for how
  long does its existing token or session keep working?
- What permissions change between states, and can the transition be raced?
- What happens to sessions and resources after deletion: cached tokens, orphaned
  resources, and reassigned identifiers are frequently claimable.
- Organization and team states deserve the same rigor as user states.
- Register the credential sets you obtained as `auth` entries on the service
  asset, appended; register the states themselves as facts, because a state is a
  conclusion, not an asset.

## CDN versus origin

Prefer the least protected path to the same application when it is in scope:

| Indicator | Behind a CDN | Direct origin |
|---|---|---|
| IP ownership | CDN provider ranges | target's own ASN |
| DNS | CNAME to the provider | A/AAAA record to target infrastructure |
| Headers | provider cache and request ids | framework headers only |
| Addresses | anycast or many | single or few |

Also map shared hosting and co-tenancy: reverse-IP lookups, virtual-host
discovery with different Host headers, and certificate SANs. Direct, shared,
staging, admin, and origin-adjacent assets are often the weakest entry.

Two guards: an origin address is a hypothesis until it answers as the same
application, and it is out of scope unless the program lists it. Map it into a
fact first; probing it is a scope decision for the planner, not a discovery
shortcut.

## Loop until convergence

Surface discovery is not a single pass; each lane feeds the next.

1. Broad discovery: passive sources, certificate transparency, DNS brute force,
   permutations; merge and deduplicate into a seed list.
2. Depth expansion: recurse into live hosts, enrich wordlists from JavaScript,
   HTML comments, robots and sitemap output, add framework-specific paths.
3. Historical correlation: archive URLs, repository history, DNS history, cached
   pages.
4. Feed back: new hosts from JavaScript or history return to step 1; new
   technology retargets step 2; old endpoints are probed for current reachability.

| Source A | Source B | Correlation |
|---|---|---|
| Archived URLs | current 200s | forgotten endpoints still live |
| repository history | live endpoints | removed features still accessible |
| DNS history | port and service data | old infrastructure still hosting |
| JavaScript bundles | API surface | internal routes exposed in client code |

Breadth first for discovery, depth first for intelligence, then target only where
new signal appeared. Stop a family when two consecutive loops add no new asset
and no new fact on that family; stop the family, not the lane's whole task.

## Failure handling before closing a lane

Review the recorded gaps after the lanes run. Every failed or missing stage is
surface that was not discovered: fix the tool and rerun the lane, or record the
gap as a fact with the reason and what was tried. Silently dropping a failed
stage is the most common way surface is lost.

| Failure | Wrong response | Correct response |
|---|---|---|
| Tool not installed | claim the lane found nothing | run the zero-dependency fallback, record the missing tool |
| Tool errors or returns partial output | retry forever | one alternate tool or fallback, then record the gap with the error line |
| 429, WAF block, captcha, connection reset | read it as "no endpoint" | record a blocked fact with evidence; hand the bypass to `block-bypass-strategies` |
| Platform governance block (explicitly framed as a platform decision, not target defense) | re-encode the request to evade | stop: it is policy, not a target control; record it as policy-blocked |
| Host discovered outside the program scope | probe it "just to check" | record a fact, no request; scope is the planner's and the operator's decision |
| Traffic store empty or lacks the host | assert no traffic exists | record that the store had no rows for the host, name the source you expected |
| Host resolves but no HTTP service | register the host as a dead end | insert the subdomain, record no listener found; the host row is real surface |

## Non-HTTP surface rows

The surface is not only HTTP endpoints. Program scope can include mobile apps,
smart contracts, source code, executables, IP ranges and protocols
(`program_intel detail` -> scope_summary). Register what the asset model can hold
(`insert_assets` types: root_domain, ip, subdomain, app, service, endpoint; a
mobile app maps to type `app` with `app_name`), and record the rest as facts with
the scope identifier and the lane that covered it. The coverage denominator only
counts registered assets, so a non-HTTP surface that is never recorded is
invisible to coverage and to the planner.

For each non-HTTP row state: identifier, asset type, which skill tested it, what
was found, or why it was not tested (missing tooling counts as not tested).

## Exit criteria

A mapping lane is closed when all of these are true:

- Every confirmed host is registered with the type that matches what you
  confirmed, and every reachable operation is an endpoint asset with url and
  method.
- Every parameter discovered sits on its endpoint asset with a location.
- Each lane's conclusion is one fact with the involved asset ids, honest
  confidence, and evidence; every negative or blocked result is a fact rather
  than an omission.
- Credentials and account states you obtained are recorded (auth entries and
  facts), not left in shell history.
- Surface owned by another skill is handed over by name: JS extraction to
  `js-analysis`, client reconstruction to `traffic-to-client`, cross-account
  matrices to `auth-matrix-systematic`, seams to `trust-boundary-mapping`.
- Remaining gaps are stated in the fact so the planner can dispatch them.

## Anti-patterns

- Stopping when one stage fails: a broken fuzzer says nothing about crawl.
- Using a raw proxy export as the test list, so duplicates hide what was tested.
- Registering hosts but not endpoints, then wondering why nothing is dispatched.
- Registering per observed string instead of per route, so one operation appears
  five times with four exemplars.
- Recording only positives, so absence looks the same as not tried.
- Anchoring a discovery fact to every asset it mentions, which marks untested
  assets as touched.
- Trying to fix a rejected insert by re-sending the batch, or by re-spelling a
  blocked host.
- Chasing the coverage number instead of finishing the lane and writing the fact.
