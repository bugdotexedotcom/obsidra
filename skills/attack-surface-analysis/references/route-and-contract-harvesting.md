# Route and Contract Harvesting

The harvesting procedure behind Step 2 of `SKILL.md`. A route is a claim until it has a
method, a path, a provenance pointer and, for anything registerable, a verb the body or a
recorded exchange evidences. This file gives, per source: the exact call where one
exists, the artifact it produces, its characteristic false positive, and the provenance
string to store. It ends with the canonicalization rules and the merge procedure that
turns four disagreeing source lists into one contract list plus explicit hypotheses.

Order is the point. Harvest least invasively first: local artifacts, already-loaded HTML
and JavaScript, researcher-owned runtime traffic, referenced chunks and manifests,
passive archives, and only then a declared source map. Do not begin with subdomain brute
force, route fuzzing, generic spec paths or source-disclosure probes; a fuzzer's 404 is
not a contract.

## The harvest row

| Field | Meaning |
|---|---|
| canonical key | `host + proto + version + method + normalized path + role` (Section 13) |
| params | location, name, type, exemplar value, duplicate and ordering notes |
| auth expectation | anonymous, session, key, admin, unknown; from traffic, not from a guess |
| verb evidence | `runtime exchange`, `OPTIONS/Allow`, bundle call-site with a method, or none |
| provenance | source kind plus locator (table below) |
| confidence | confirmed, likely, lead (the same three grades the sibling skills use) |

Provenance strings, one per row minimum, several when sources agree:

| Source kind | Provenance format |
|---|---|
| runtime traffic | `traffic <exchange id>`, `blob sha256:<hash>` when a body was paged |
| crawl | `crawl <url> <status>` |
| JS | `bundle <sha256 or sha8>` plus `:line` or the promoted asset id |
| source map | `map <sha8>` or `recovered <path>:<line>` |
| framework blob | `blob <url> <build id>` |
| spec | `spec <url> sha256:<hash> path=<path>` |
| doc portal | `portal <url>` plus the spec URL it renders |
| Postman | `postman workspace <id>`, `postman collection <id>` |
| GraphQL | `graphql <url> introspection` or `bundle <sha8> operation <name>` |
| gRPC | `bundle <sha8>` or `proto <file>` or `traffic <id>` |
| mobile | `apk <sha8> <path>:<line>`, `ipa <sha8> <path>:<line>` |
| headers, errors | `traffic <id>` or `header <name> on <url>` |
| archives | `archive <url> <timestamp>` |

A row with a key and no provenance is a memory. Store the provenance in the fact that
carries the row, because the asset store has no field for it.

## 1. Recorded traffic

The only source that proves method, wire spelling, parameter values and response shape
together.

Call: `traffic_search` with `host` (required; bare host, host:port or URL), narrowed by
`contains` (URL substring) or `body_contains` (at least three characters, full-text over
request and response); it returns an index only (`id`, `method`, `url`, `status`,
`resp_len`), three rows by default and ten per page, newest first, paged with `page`.
Then `traffic_get` per id, which clips the request at 2500 bytes and the response at 4000
and prints `[truncated @blob sha256:<hash>]` when oversized; page the rest with
`traffic_blob` (`hash`, `offset`, `length` up to 8192).

Artifact: endpoint rows with parameters, auth material and a response shape; the sample
that fills parameters after static extraction.

False positive: traffic is one client's path through the surface, so absence from traffic
is not absence from the target. Imported captures carry a caveat in `traffic_get`; treat
a HAR imported by an operator as runtime evidence only for what it actually shows.

Provenance: `traffic <id>`; keep the exchange id in the fact, and bind the finding to it
later with `bind_finding_traffic`.

## 2. Crawl with a session

Renders the SPA so lazy chunks and XHR-only routes are captured, and imports an operator
capture as traffic.

Call: `browser_session` `action=open` for a lease on a registered engine, then `navigate`
with the URL; the asset gate runs before any request leaves, so an out-of-scope target is
refused rather than fetched. `action=har` imports an externally captured HAR into
recorded traffic with deterministic ids, and `action=screenshot` gives an artifact hash.
The tool has no click, type or submit: `fill` is approval-gated and does not submit, so a
crawl covers route renders, not multi-step workflows.

CLI alternative for the anonymous crawlable set: `katana -u https://target -d 3 -jc -jsl
-xhr -kf all -fx -jsonl` (`-jc` parse JavaScript, `-jsl` jsluice extraction, `-xhr`
XHR/fetch routes, `-kf all` robots and sitemap, `-fx` form and input extraction), or
`katana -cwu ws://127.0.0.1:9222/devtools/browser/<id>` to attach to an existing browser
session. A CLI crawl is not traffic: only exchanges that pass through the recording proxy
become `traffic_*` rows.

Artifact: route rows with parameters and forms, plus captured JavaScript for the pipeline.

False positive: a rendered shell route is not an API operation; hash-routed SPAs return
the same document for every path. WAF and challenge pages look like 200s.

Provenance: `traffic <id>` for captured exchanges, `crawl <url> <status>` for the rest.

## 3. JS chunk graph

Routes live in chunks that crawl and archives both miss, because chunk URLs are built at
runtime from a chunk-filename function.

Call: `js_pipeline` with `source=traffic` (default, `limit` 1 to 1000, default 100,
newest-first window not a cursor), `source=manifest` with `files` ids from a previous run,
or `source=run` with `paths` to analyze `.js`, `.mjs` and `.cjs` files downloaded into the
intent working directory (at most 200). The analyzer reconstructs chunk references only,
it never fetches a chunk, and it promotes an endpoint only when the body evidences an
HTTP verb; the rest come back as `unpromoted` with a typed reason
(`unproven_method`, `hostless_url`, `ineligible_url`).

Lazy and dynamic chunk reconstruction is manual and bounded: use a reconstructed URL only
when the chunk-filename function and the public path co-occur in the same build (webpack
`__webpack_require__.u` plus `publicPath`, Vite `import.meta.glob` plus
`modulepreload`), never by guessing chunk ids. Budget: three rounds of chunk expansion is
the ceiling, and a repeated artifact hash ends that branch.

Artifact: the chunk graph, the routes and API paths inside runtime-only chunks, and the
promoted endpoint ids with their provenance.

False positive: a chunk id that was guessed, a stale build's chunk, and a frontend route
that never calls an API. A promoted id means the asset already exists; do not insert it
again.

Provenance: `bundle <sha8>` plus `:line` when the locator is available, otherwise the
`js_pipeline` file id and record id from the run output.

## 4. Source maps

A map turns minified evidence into named modules, request builders and route tables.

Call: declared first, and only when declared. Look for the `sourceMappingURL` directive in
the delivered body and the `SourceMap` response header; `js_pipeline` decodes an inline
data-URI map and recovers maps already in its trusted workspace, and records a remote map
as a candidate without ever downloading it. Remote recovery is a local step:
`js-analysis` Phase 2 owns the mechanics and the `bundles/*.js` plus `.map` fetch against
in-scope URLs. Recovered source re-enters the pipeline with `js_pipeline source=run`.

Artifact: the recovered file tree, route tables, DTO shapes and named request builders.

False positive: do not sweep `.map` suffixes and do not exercise source-disclosure as a
class here. Vendor-only maps, empty maps, maps from another build, CDN error pages and
login pages are all kills. A map is structural evidence worth zero on its own.

Provenance: `map <sha8>` and `recovered <path>:<line>`. The map never carries an impact
claim; the finding needs a boundary or secret that the recovered source names.

## 5. Framework data blobs

Serialized state names base URLs, roles, flags and sometimes the whole schema.

Call: blobs inside HTML are not JavaScript, so `js_pipeline` does not read them: fetch the
document through the recording path and read the response body with `traffic_get`, paging
with `traffic_blob`, then parse locally. Blobs inside chunks are covered by the pipeline.

| Framework | Artifact | What it yields |
|---|---|---|
| Next.js | `__NEXT_DATA__`, `__next_f` flight payloads, `_next/data/<buildId>/<route>.json`, `Next-Action` action ids, `_buildManifest.js` | build id, routes, server-action RPC ids, environment config |
| Nuxt | `__NUXT__` payload, `_nuxt/` chunks, `__NUXT__.config.public` | public runtime config, route table, API base |
| SvelteKit | `__data.json` route responses, `_app/immutable/` assets | route data endpoints, API bases |
| Remix | `?_data=` route data requests, the entry module manifest | loader and action endpoints per route |
| Vite | `manifest.json` (often `/.vite/manifest.json`), `modulepreload` links, `import.meta.env.VITE_*` | the real chunk graph, public config |
| webpack MF | `remoteEntry.js`, `__webpack_share_scopes__` | cross-app module graph, remote API bases |
| Apollo, RTK Query | client construction with `uri` or `baseUrl` | the API base a single-page client actually calls |

Artifact: base URLs, build ids, role and feature flags, and routes the UI never linked.

False positive: serialized state for a page that has no API behind it; public-by-design
`NEXT_PUBLIC_*` and `VITE_*` values that were always meant to ship; an action id is a
candidate until a POST proves the endpoint accepts it.

Provenance: `blob <url> <build id>`, plus the chunk hash when the value came from a chunk.

## 6. API docs and specs

Published and retired contracts in one file, when they exist.

Call: probe the spec paths once, cheaply, and accept only a body that parses (JSON
OpenAPI, YAML parsed locally, SDL for GraphQL). `httpx -path
/openapi.json,/swagger.json,/api-docs,/v3/api-docs -mc 200 -silent -json` screens hosts in
bulk; the per-host loop is in `api-recon` Phase 0b and owns the retry and soft-404 rules.
Check `/.well-known/openid-configuration` for the identity endpoints of the same host.

External portals, each a different index:

- apis.guru: `curl -s https://api.apis.guru/v2/list.json | jq -r 'keys[]'`, then fetch the
  named spec for the provider.
- SwaggerHub: a portal, not a documented search API here. Query it with
  `browser_session action=navigate` and read the collection pages; treat every hit as a
  leaked candidate.
- ReDoc-hosted pages: `/redoc` renders a spec whose URL is in the page source; read it and
  fetch the spec itself.
- Postman public network: the search index is keyless. `POST
  https://www.postman.com/_api/ws/proxy` with body
  `{"service":"search","method":"POST","path":"/search-all","body":
  {"queryIndices":["runtime.collection","runtime.request","runtime.workspace"],
  "queryText":"<target>","size":25}}`. Then expand a workspace:
  `GET https://www.postman.com/_api/workspace/<id>` exposes `data.dependencies.collections[]`
  that search never returns, and `GET https://www.postman.com/_api/collection/<id>?populate=true`
  returns the populated collection (without the flag it is a shallow skeleton). Resolve
  `{{variables}}` from the environment before rendering a request; a variable whose key
  matches password, secret, token or key and whose value is not a placeholder is a
  credential finding candidate, not a route.
- Supabase and PostgREST: `curl <base>/rest/v1/` returns a self-describing OpenAPI document
  listing every exposed table and view; then differential the roles with the project
  `apikey` header against `Authorization: Bearer <user token>`.

Artifact: method plus path rows with parameter schemas, plus the raw spec and its hash.

False positive: a spec is an extract-only lead, never a finding; a soft-404 HTML page that
looks like a spec; a spec version that the live host no longer serves; a Postman
collection that is a copy of someone else's integration.

Provenance: `spec <url> sha256:<hash>`, `postman workspace <id>`, `postgrest <base>`; the
retired and shadow statuses live in the fact, not in the row.

## 7. GraphQL

One endpoint, many operations; the operations are the contracts.

Call: introspection is one calibrated POST when policy allows it:
`{"query":"{__schema{types{name kind fields{name args{name type{name kind ofType{name}}}}}}}"}`.
When it is disabled that is an answer, not an error: enumerate operation names and
variable keys from bundles and traffic (`js_pipeline` finds `query X`, `mutation X`,
fragment and `__typename` strings), and treat every `extensions.persistedQuery.sha256Hash`
found in a chunk as a callable query even when the schema is hidden.

Artifact: per-operation rows with argument and variable shapes, plus the persisted-hash
map.

False positive: names without a call (a dead operation), a hash that no longer resolves,
and introspection-enabled clients mistaken for an open schema.

Provenance: `graphql <url> introspection` or `bundle <sha8> operation <name>` plus the
hash. Schema history: keep an SDL snapshot hash with each pass and diff the snapshots;
new fields and arguments are new inputs, which is a Step 9 diff, not a fresh harvest.

## 8. gRPC

Service and method paths are URLs, and grpc-web makes them ordinary HTTP exchanges.

Call: method paths from bundles and from recorded grpc-web traffic
(`application/grpc-web+proto`, five-byte frame prefix). Reflection is one command,
`grpcurl -plaintext host:port list` then `describe <service>`, but `grpcurl` is not in the
base image: when it is absent, record the reflection probe as `blocked` with that reason
and fall back to descriptors shipped in a client build or a leaked `.proto`. The
`grpc-vulnerabilities` skill owns message-level testing.

Artifact: service and method rows, message fields once a descriptor exists.

False positive: a field number read as a field name; a binary body treated as a contract
before any descriptor; a gRPC-web gateway path serving a different service than the
bundle suggested.

Provenance: `bundle <sha8>`, `proto <file>`, `traffic <id>`.

## 9. WebSocket inventory

Real-time endpoints often authorize at connect time only, so the message contract matters
more than the handshake.

Call: find endpoints in bundles (`new WebSocket(`, `io(`, `socket.emit`, `EventSource(`)
and in traffic upgrades; socket.io paths follow `/socket.io/?EIO=<n>&transport=<t>` and a
SockJS path is a prefix with its own transport URLs. Record the handshake as an HTTP GET
with its query, subprotocol, cookies and `Origin`.

Artifact: one handshake row plus the first-message shape per direction, with frame capture
deferred to `js-runtime-audit` or an operator HAR.

False positive: event names without a frame capture; a reconnect endpoint carrying no
application data. Frame capture unavailable is `blocked`, not clean.

Provenance: `bundle <sha8>:<line>` or `traffic <id>`; message shapes belong in the fact.

## 10. Mobile base URLs and deep links

The client build names hosts the web app never calls.

Call: `apktool d app.apk -o out`, `aapt dump xmltree app.apk AndroidManifest.xml`,
`jadx -d out app.apk`, then grep for hosts, schemes, `intent-filter`, API base
constants and headers. `recon-mobile-apps` owns acquisition and the split-APK handling.

Artifact: hosts, deep-link schemes, custom headers and keys, plus the API base per build.

False positive: dead and legacy endpoints inside an old build; a host string that is a
CDN or marketing domain; a deep link the app never routes.

Provenance: `apk <sha8> <path>:<line>`. A host from a build is a lead until a request
proves it, which is why the fact records the evidence kind.

## 11. Error pages and response headers that name routes

Framework and proxy output leaks the route table and the method surface for free.

Call: `traffic_get` on the response block, and one `OPTIONS` probe per path when allowed.
Read: `Allow` and `Access-Control-Allow-Methods` for the method set; `WWW-Authenticate`
for the auth scheme; `Link` for alternate versions and pagination; CSP `report-uri` and
`connect-src` for sibling hosts; `Location` chains for alternate routes; `Server-Timing`
and `X-Powered-By` for the stack; 404 and 500 bodies for framework route lists and source
paths.

Artifact: rows for methods and alternate hosts, and a fingerprint for the technology map.

False positive: a framework default error page names generic routes that no deployment
serves; a CDN-generated 404 names nothing. A route named in an error body is a lead.

Provenance: `traffic <id>` or `header <name> on <url>`.

## 12. robots, sitemap, security.txt

Cheap, and it names routes and retired sections a crawl will not.

Call: `curl -sk https://host/robots.txt`, `/sitemap.xml`,
`/.well-known/security.txt`; `katana -kf all` collects all three during a crawl, and
`recon_run` shows archived copies when the live one is gone.

Artifact: path rows and, from `security.txt`, the program's contact and policy pointers.

False positive: robots disallow lines are hints, not routes; a sitemap is often stale or
CDN-generated; `security.txt` may belong to the parent company and not to this host.

Provenance: `robots <url> sha256:<hash>` and the same for the sitemap and security.txt.

## 13. Canonicalization and dedup

Raw URL dumps are not a contract list. Normalize before counting, and keep one exemplar.

- Lowercase scheme and host, drop the default port, collapse duplicate slashes.
- Query is parameter data, not path identity: strip it into rows on the key.
- Template numeric, uuid, slug-with-id and base64 identifiers to `{id}`, keeping one
  concrete exemplar as evidence.
- One trailing-slash form per path family; percent-decode for comparison but keep the raw
  spelling as the sample. Do not lowercase the path.
- Method uppercase. Version is part of the key: `/v2` and `/v3` are two contracts.
- Never merge across host, scheme or port: the CDN, the origin and the alternate port are
  different trust boundaries.
- Two handlers with the same shape are two contracts; one handler reachable by two
  spellings is one.

Canonical key: `host + proto + version + method + normalized path + role`, where role is
the surface role the route serves (public, user, admin, partner), not the caller's
identity; identity multiplies matrix cells, not routes. Semantic dedup key: the canonical
key plus `object class + property or sink + source build`, which is what makes one
missing owner check count once however many routes reach it. Report both numbers, URLs
seen and operations kept.

What the asset store actually does, so the caller normalizes first: an endpoint is unique
on `(url, method)` after lowercasing scheme and host and trimming a trailing slash from a
bare root. It does not strip the query, does not template segments and does not lowercase
the path, so those spellings become separate assets unless the caller cleans them first.
On re-insert, `params` merge per `(location, name)` with one element kept, while `auth`
and `technologies` union; a re-insert is an update, not a new row.

## 14. The merge procedure

One contract list from four source families: documented (spec, portal), leaked (Postman,
forge, archive), static (bundle, map, framework blob, client build) and runtime
(traffic). Each row enters with its canonical key, provenance and evidence kind.

1. Parse every source into the same row shape before comparing anything. A source that
   cannot produce a method and a normalized path produces leads, not rows.
2. Group by canonical key. Within a group, rank evidence: runtime, then static call-site,
   then spec, then leak or archive.
3. Classify the group: `agreed` (two independent sources), `runtime-proven`,
   `documented-only`, `static-only`, `conflict`.
4. Resolve conflicts by question, not by preference. Method: runtime wins. Required
   fields, enums and types: the spec wins until a sample contradicts it. Frontend route
   order: the static route table wins. Existence: only the live answer decides.
5. Every disagreement becomes a hypothesis with both artifacts named. The classes that
   matter: method mismatch (a documented GET that the UI calls as POST), auth mismatch (a
   spec with no security requirement on a route the UI gates), version mismatch (the spec
   serves `/v2` beside a live `/v3`), parameter-set mismatch (documented fields no client
   sends, client fields absent from the spec), shape mismatch (documented JSON against a
   form-encoded call).
6. Register `agreed` and `runtime-proven` rows with `insert_assets`, one batch per merge,
   using the returned ids. Keep `documented-only`, `static-only` and `conflict` rows as
   leads with their provenance until a probe answers.
7. Hand the live probe to `api-recon` Phase 1, which owns the calibrated single request
   and the confirmed, shadow, spec-skew, retired, blocked and unverified statuses. Do not
   reimplement its status table here; this file decides what a row is, that skill decides
   whether it answers.
8. Publish the disagreement list as hypotheses, not as findings: "spec says GET, bundle
   calls POST" is a question about which handler is live, not a vulnerability.

The merge is done when every canonical key has one row, every row has provenance, every
disagreement is named, and no registerable row got its method from a guess.

## Anti-patterns

- A URL dump with no method, no provenance and no end state.
- A spec path filed as a finding; a health page, metrics endpoint or debug console filed
  as a finding instead of as an extract-only lead.
- A guessed method or a guessed chunk id registered as an asset.
- One row per URL spelling, so the same operation is counted dozens of times and the
  auth matrix looks covered.
- A backend operatio`n` invented from a frontend route.
- A `.map` suffix sweep counted as source-map discovery.
- Registering a host recovered from a bundle as if the operator had scoped it: promotion
  from `js_pipeline` does not widen task scope, and plain `insert_assets` does.
