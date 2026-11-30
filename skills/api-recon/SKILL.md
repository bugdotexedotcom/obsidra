---
name: api-recon
category: reconnaissance
description: "Frontend API reconnaissance for SPAs, MPAs, GraphQL and gRPC-web: classify the app, reconcile documented specs against leaked, static and runtime endpoints, stub the client-side auth gates, reverse-engineer parameters, merge recorded traffic, dedupe, and record every method-evidenced endpoint"
depends_on: [recon-content-discovery, js-analysis]
---

# API Recon (frontend endpoint reconnaissance)

Under authorization, this skill produces two things: an **API inventory** in which every endpoint carries a method, its parameters, its auth state and its provenance, and an **auth-gate map** that says how the client decides it is logged in. Both are registered on the platform, not written to a private file. Vulnerability testing belongs to the class skills.

## When to Use

- A web application ships JavaScript and the APIs behind it are the target (SPA, hybrid MPA, GraphQL, gRPC-web).
- An API spec is published, leaked, or archived and must be reconciled against what the app actually calls.
- Captured traffic exists but has not been turned into endpoint assets with methods and parameters.
- Endpoint paths are known but parameters, required fields, or auth state are not.
- A documented endpoint is missing at runtime, or a runtime endpoint is missing from the docs: either gap is a decision.
- Not this skill: bundle-less API hosts with no client (use `recon-content-discovery` and the parameter grid), pure vulnerability testing (class skills), or source-code review.

## Inputs and preconditions

| Input | Needed for | How to confirm |
|---|---|---|
| Task with asset scope and a target base URL | everything; scope is the allowlist | the task brief; `insert_assets` auto-scopes the exact host it is given, so scope must be settled first |
| Traffic recording on | runtime merge, gate verification, fingerprinting | `traffic_search` returns rows for the target; capture is a platform setting and off by default |
| `browser_session` engine registered | agent-driven route navigation and HAR import | `open` answers a typed error when no engine is registered; never assume one |
| `js_pipeline` reachable from the current agent | authoritative bundle analysis and promotion | deferred host tool, worker-bound by default; it fails outside a task run |
| Work directory (`recon/`) | scripts, captures, merged artifacts | writable under the task workspace, never under `skills/` |
| Declared budget | stop rules | wall-clock, probe cap, endpoint ceiling; declare before Phase 0 |
| Auth policy | gate stubbing scope | credential-free by default; a platform-provided test identity is recorded as an auth state, never guessed |

Three preconditions decide how much of this skill is executable. Check them in Phase 0 and write the answer down: no recording means no runtime merge (static inventory only); no engine means no agent-driven navigation (recorded traffic or HAR still work); no adapted scripts means no Gate A (do not run the reference templates unmodified).

## The recording contract

Recon that is not registered did not happen. Three writes carry it, and exactly one rule governs writes into scope.

| Write | What goes in it | What must not go in it |
|---|---|---|
| `insert_assets` | one batch per merge: `service` rows for every API host (`url`), `endpoint` rows for every proven API (`url` + `method`, `params` with location/name/type, `auth` appended) | a host outside the task scope; an endpoint without a method; guessed methods; duplicate rows |
| `record_fact` | classification, fingerprint, gate conclusions, reconciliation statuses, negative results; `asset_ids` naming every asset involved; one-line `evidence`; `confidence: observed` or `inferred` | credential values; raw bodies; a conclusion nobody can re-check |
| `add_intent` | a direction the budget did not reach, with `asset_ids` targets and `parent_ids` naming only existing fact or finding ids | an intent parented to another intent, a goal, or a hint |

**The scope rule.** `insert_assets` auto-adds the exact host of every item to the task scope. That is convenient for authorized hosts and an authorization bug for anything else: an internal hostname found in a bundle or a leaked spec must stay a fact, not an asset. Confirm the host is in scope before inserting, or leave it in a fact detail marked out of scope.

**The identity rule.** The asset store keys endpoint rows on `(normalized url, upper-case method)` and merges parameters per `(location, name)`. A query string is part of the URL identity, so strip it before inserting or `?page=1` and `?page=2` become two assets. Pick one trailing-slash form per path family, uppercase the method, and let the merge append parameters instead of inserting the same endpoint twice.

## Run shape and gates

```
Phase 0 classify + specs + fingerprint + leaks -> create OUTDIR
  -> Phase 1 reconcile documented vs leaked vs static vs runtime
  -> Phase 2 static harvest (Gate A)
  -> Phase 3 auth gates + stubbing (Gate B)
  -> Phase 4 runtime traffic merge
  -> Phase 5 parameter reverse-engineering
  -> Phase 6 dedupe, record, close
```

A phase does not start before its predecessor's gate passed or its blocker is recorded. The two script gates are non-negotiable: Gate A before the first harvest, Gate B before the first runtime run. Reference templates live in `scripts/`; run copies in `recon/` and record the changes in `CHANGES.md`. The `config.json` template, gate grep recipes and troubleshooting walkthrough live in [reference.md](reference.md).

## Phase 0 - Classify the application, collect docs and leaks

**Goal.** Decide the app class in one pass, because it selects the entire phase order, and collect the free maps (published spec, leaked collections) before spending active probes.

### 0a - Classification

```bash
mkdir -p recon
curl -sk -D recon/entry.headers "$TARGET/" -o recon/entry.html
grep -oE '<script[^>]+src="[^"]+"' recon/entry.html | head -20   # module/chunk entry
grep -oE '<div id="(app|root|__next)"' recon/entry.html          # SPA mount
grep -cE '<form[ >]' recon/entry.html                             # forms = MPA signal
grep -oE '__NEXT_DATA__|__NUXT__|__sveltekit_|__remixContext|window\.__PRELOADED_STATE__' recon/entry.html
curl -sk -o /dev/null -w "%{http_code} %{content_type}\n" "$TARGET/graphql" -X POST \
  -H 'Content-Type: application/json' --data '{"query":"{__typename}"}'
```

| Class | Evidence | Next phase order |
|---|---|---|
| SPA (history or hash routing) | mount div + chunk entry + few forms | Phase 1 spec, Phase 2 harvest, Phase 3 gates, Phase 4 runtime |
| MPA / SSR | server-rendered body, many `<form>`, no endpoint bundle | Phase 2 spider (`spider_mpa.py`), Phase 1 spec, skip Phase 3 |
| GraphQL | POST `/graphql` returns a JSON `data`/`errors` envelope, or bundle contains `gql\`` / `ApolloClient` | Phase 1 introspection first, then Phase 2 for operations |
| gRPC-web / Connect | traffic or bundle shows `application/grpc-web`, `application/connect+`, `grpc-status` trailers, paths like `/<pkg>.<Service>/<Method>` | Phase 1 bundle scan for service and method names, Phase 4 traffic for real methods; binary bodies stay undecoded without the proto |
| Hybrid / micro-frontend | several entry bundles with different public paths | run Phase 2 once per runtime, then merge |

Write the classification and its evidence as one fact before probing further. A wrong class is the most expensive error in this skill: it sends every later phase at the wrong artifact.

**Decision gate.** Class chosen and recorded; if the entry document is a challenge page (403/interstitial), the class is `unknown` and the fallback is recorded traffic or archived bundles, not repeated curls.

### 0b - Published and leaked maps

Probe the spec URLs once, cheaply, and stop at the first that parses as a structured document:

```bash
for doc in /swagger.json /openapi.json /v1/api-docs /v2/api-docs /v3/api-docs \
           /swagger/v1/swagger.json /openapi.yaml /.well-known/openapi \
           /swagger-ui.html /redoc /api/docs /graphiql; do
  curl -sk -o /dev/null -w "%{http_code} %{content_type} $doc\n" "$TARGET$doc"
done | awk '$1=="200"{print $2, $3}'
```

A soft-404 HTML page is not a spec: accept only a body that parses (JSON for OpenAPI, YAML handled with `python3`, an SDL document for GraphQL). Parse hits into `METHOD /path` rows plus schemas into `spec_rows.jsonl`; keep the raw spec and its SHA as evidence.

Then collect the leaked maps the same way: Postman public collections and indexed `documenter.getpostman.com` pages for the target name and domain, forge snippets, paste dumps, and archived spec URLs. For each collection record method, path, parameter shape, auth header names, and environment base URLs. Leaked material is a candidate list, not truth: every row must answer on the live host in Phase 1. Archive sweeps reach spec and bundle URLs through `gau`/`waybackurls` or direct CDX/Common Crawl queries; `recon_run` runs the sweep but returns run metadata only, so its observations are not readable URL rows and confirmed rows must be registered yourself.

### 0c - Fingerprint from evidence already held

Grade fingerprints before spending probes. `traffic_search`/`traffic_get` already carry headers, cookies and error bodies for anything captured.

| Indicator class | Examples | Confidence |
|---|---|---|
| Framework headers | `x-powered-by`, `x-aspnet-version`, `x-nextjs-cache` | high when present |
| Server / router / CDN | `server:`, `via:`, `cf-ray` plus origin shape | medium-high (tokens lie) |
| Cookie names | `laravel_session`, `XSRF-TOKEN`, `csrftoken`, `connect.sid` | high |
| Error bodies | framework debug pages, JSON error grammar | high |
| Path conventions | `/wp-json/`, `/_next/`, `/api/v2/`, `/graphql` | high |
| API grammar | envelope shape, pagination naming, error codes | medium |

Grade each host **confirmed** (convention hit plus two independent indicators), **likely** (one strong indicator plus grammar; one confirm probe allowed), or **suspected** (grammar only; passive hypothesis, no test built on it). Pin versions (build ids, hashes) before any version-gated test.

**Failure modes and fallbacks.** WAF or JS challenge on the entry document: use captured traffic, `browser_session` navigation if an engine is registered, or an archived copy; never retry the same blocked request. Hash-routing SPA: routes are after `#`, so a plain fetch returns the shell; the route table comes from the bundle, not from `curl`. MPA misread as SPA: if the bundle is tiny and forms dominate, switch to the spider path.

**Artifact.** `recon/00_class.json` (class, evidence, confidence, auth model guess), `spec_rows.jsonl`, `leak_candidates.jsonl`, `fingerprint.json`.

## Phase 1 - Reconcile documented, leaked, static and runtime surface

**Goal.** One row per candidate endpoint, with provenance and a status that says whether it is live, shadow, retired, blocked or unverified. This is where "documented vs leaked" stops being a pile of lists and becomes a decision.

Parse each source into the same canonical row shape: method, path template, parameter names + locations, auth expectation, provenance, evidence pointer.

```bash
# OpenAPI 3 / Swagger 2 into path+method rows
curl -sk "$TARGET/openapi.json" -o spec.json
jq -r '.paths | to_entries[] as $p | $p.value | keys[] | select(. != "parameters") | "\(. | ascii_upcase) \($p.key)"' spec.json | sort -u

# GraphQL introspection (one calibrated request); disable is an answer, not an error
curl -sk "$TARGET/graphql" -H 'Content-Type: application/json' \
  --data '{"query":"{__schema{types{name kind fields{name args{name type{name kind ofType{name}}}}}}}"}' -o schema.json
jq -r '.data.__schema.types[] | select(.kind=="OBJECT" and (.name|startswith("__")|not)) | .name' schema.json | head -50

# YAML specs without yq. PyYAML may be absent: check with `python3 -c "import yaml"`,
# and prefer the JSON form of the spec when it is not installed.
python3 - <<'PY'
import yaml, json, sys
spec = yaml.safe_load(open("spec.yaml"))
for path, item in (spec.get("paths") or {}).items():
    for method in item:
        if method.lower() in ("get","post","put","patch","delete","head","options"):
            print(method.upper(), path)
PY
```

**Four-way reconciliation.** Compare every candidate across documented (spec), leaked (Postman/forge/archive), static (bundle/route table) and runtime (recorded traffic). One status per row:

| Status | Evidence | What it means | Action |
|---|---|---|---|
| confirmed | answered live with the expected shape | known endpoint | register; parameter work stays |
| shadow | runtime or leak only, absent from spec | undocumented API, often internal or admin | highest test priority; record as finding-adjacent fact |
| spec-skew | spec path/version differs from runtime evidence | spec is stale or v1/v2 coexist | test both forms; record both rows |
| retired | documented or leaked, but every tried form answers 404/410 at a correct method and auth state | removed surface | fact, not asset |
| blocked | 401/403 at the correct path, no usable identity | access-controlled but real | register; auth state blocked |
| unverified | no live evidence yet | candidate | run the calibrated probe |

**The probe rule.** One calibrated request per candidate: correct method, no payload families, no state changes. Status reading: 200/204 live; 401 authentication layer; 403 authorization layer (real, not absent); 405 method mismatch (try the other verbs once); 400/422 parameter shape (valuable, record the error); 404/410 absent at this path; 5xx server error worth a fact. A 404 does not close a candidate until at least one alternate method, one version prefix, and one auth state have been tried and recorded.

**Decision gate (reconciliation).** Precedence when sources disagree: runtime wins for method, headers and live existence; the spec wins for required fields and enums until a sample contradicts it; the static route table wins for frontend route order; a leak wins only once the live host confirms it. Version skew is normal: a spec served at `/api/v2` next to a live `/api/v3` is two surfaces.

**Failure modes and fallbacks.** Spec behind login: check archived spec, leaked collection, or a `401` on the spec path; if the spec remains unreachable, record `spec unreachable` and continue with static and runtime. GraphQL introspection disabled: operations still leak in the bundle and in traffic; enumerate operation names and variable keys instead of the schema. YAML or huge spec: never read it into context; parse on disk with `jq`/`python3` and print counts. gRPC-web: service and method paths come from the class row; binary bodies are not parameters until a proto descriptor or a JSON-transcoded gateway is found.

**Artifact.** `recon/reconciliation.json` (one row per candidate: status, provenance list, evidence pointer), plus the raw spec and its SHA.

## Phase 2 - Static harvest (Gate A)

**Goal.** Every JavaScript chunk the app can load, downloaded once, plus the endpoint and route extracts that are cheaper than runtime.

If traffic is already captured, run `js_pipeline` first: it is the authoritative analyzer, it promotes only body-evidenced endpoints, and its `promoted` ids and `unpromoted` reasons tell you exactly which rows still need manual work. Do not re-extract by hand what the pipeline already registered.

The shipped harvester is a reference template, not a build. Copy it out of the skill directory into the work directory and adapt the copy:

```bash
mkdir -p recon && cp "$SKILL_DIR/scripts/harvest_static.py" recon/   # SKILL_DIR = this skill's directory; copy, never edit the original
python3 recon/harvest_static.py "$TARGET" recon/
wc -l recon/api_static.txt recon/routes.txt; ls recon/js | wc -l
```

Gate A: adapt the copy before running (endpoint dialect regex, webpack/Vite manifest parsing, micro-frontend `publicPath`, retry policy), run it immediately, and compare `js/` count against the manifest. Never curl chunks by hand and never open a bundle larger than 100KB in context: the deliverable is the path summary. If `api_static.txt` is thin, loosen the endpoint regex in the copy and rerun; if it is still thin, the app builds URLs at runtime and Phase 4 is the answer.

When docs and bundle are both thin, add one API-shaped list pass over discovered bases (`recon-content-discovery` owns the method), test version prefixes (`/v1` to `/v4`, `/beta`, `/internal`), and probe the technology's known API roots. The status table from Phase 1 decides the next probe.

**Decision gate.** `js/`, `api_static.txt`, `routes.txt`, `chunkmap.txt` exist and the chunk count matches the manifest; or the harvest failure is recorded and the fallback chosen (js_pipeline, MPA spider, runtime-only).

**Failure modes and fallbacks.** Chunk 404s: fix `publicPath` in the copy, rerun, do not fetch guesses. Manifest absent: walk `import()` and script tags from the entry HTML. Bundle over the analyzer limit: hand the URL to `js-analysis`. No JavaScript at all: MPA spider path.

**Artifact.** `recon/js/`, `api_static.txt`, `routes.txt`, `chunkmap.txt`, `CHANGES.md`.

## Phase 3 - The three auth gates and stubbing (Gate B)

**Goal.** Understand how the client decides it is logged in, then use stubs to keep the SPA rendering module pages so it emits more requests. Credential-free by design.

The three gates are separate questions with separate answers; record each one.

| Gate | Question | Grep signal in `recon/js/` | Config field |
|---|---|---|---|
| Render | How is "logged in" decided? | `isLogin`, `getToken`, cookie/localStorage reads, base64/JSON decode | `cookies`, `localStorage`, `neutralize` |
| Interceptor | What triggers a jump to `/login`? | axios response interceptor, `response_code`/`errno` comparisons, `location.href=.*login` | `neutralize.fields`, `neutralize.success` |
| Content | Where do menu and permissions come from? | `menu`, `permission`, `role`, `acl`, `routeAuth`, `routeMap` | `stubs` |

```bash
grep -rhoaE '.{0,40}(isLogin|isAuthenticated|loggedIn|getToken)[^;]{0,80}' recon/js | head -20
grep -rhoaE '.{0,60}(response_code|errcode|errno|code)\s*[=!]==?\s*-?[0-9]{1,4}' recon/js | head -20
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl)[^"]*"' recon/js | sort -u | head -30
```

Stub quality rules: return the exact envelope the interceptor expects (outer success code, `data` wrapper or flat body), a successful business code, and empty but correctly shaped data; keep outbound requests real so their bodies and headers stay evidence; a blank table after a stub is success, not failure. A stub proves a route and its feature triggers; it never proves business behavior, and it is not an authentication bypass to report.

Verify the gate, then record it: `window.__API_RECON_PRELOAD__` exists (coverage script), business routes no longer land on `/login`, and module pages emit non-bootstrap API calls.

**Decision gate (Gate B).** `recon/config.json` holds the three gate conclusions and the runtime configuration; the runtime scripts are copied and adapted (`runtime_harvest.js`, `preload.js`); `CHANGES.md` lists what changed.

**Failure modes and fallbacks.** A server-signed session token cannot be forged from the bundle: stop stubbing, record the gate as `blocked: signed session`, and use recorded traffic from an operator-provided identity (record `auth_state`). Permission tree missing entirely: run the recovery pass in Phase 3b. No local Chromium for the scripted mode: runtime through the script is unavailable; recorded traffic and HAR remain.

### Phase 3b - Permission tree recovery (only when module pages stay blank)

`grep` the auth module, then use the shipped extractors on the copies:

```bash
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|menuList' recon/js | head -20
cp "$SKILL_DIR/scripts/extract_route_map.py" "$SKILL_DIR/scripts/build_perm_tree.py" recon/
python3 recon/extract_route_map.py recon/js recon/ && python3 recon/build_perm_tree.py recon/js recon/
```

Outputs `route_map.json`, `userRouteAuth.json`, `permissions_tree.json`, `*_stub.json`, `perm_codes_all.txt`. Stub checks: outer code matches the interceptor gate, flat codes align with the tree, `routes` covers every link in `route_map`; then rerun Phase 4. If code-to-menu mapping cannot be recovered, record the module as blocked and keep the recovered route list as facts.

**Artifact.** `recon/config.json`, `recon/gates.json` (three conclusions plus evidence), recovery intermediates when run.

## Phase 4 - Runtime traffic merge

**Goal.** Turn what the application actually sends into endpoint rows with real methods, real parameter names and real ordering. Runtime is the only source of method, body shape and dynamic URLs.

**Capture modes, in order of cost.**

| Mode | How | Precondition | Coverage |
|---|---|---|---|
| Recorded traffic (default) | `traffic_search` by host, page through; `traffic_get` each promising row | recording on; anything already captured counts | whatever was driven so far |
| Agent navigation | `browser_session` `open`, then `navigate` to in-scope route URLs; `har` to import an externally captured HAR; `screenshot`/`checkpoint` for evidence | engine registered; route URLs are addressable; `fill` (approval-gated) sets field values but does not submit, so click-driven login needs an operator session or a HAR | route-load requests, no in-page interaction |
| Scripted depth/coverage | copy `runtime_harvest.js`/`preload.js`, write `config.json`, install its declared `puppeteer-core` dependency, then `node runtime_harvest.js config.json` | node plus `puppeteer-core` plus a Chromium binary; this is a local scripts path, not the platform browser | full click-driven flows with stubs |
| HAR-only | operator exports devtools HAR, `browser_session` action `har` imports it with deterministic `har-<sha8>` ids | HAR includes response bodies and the session was in scope | authenticated flows the agent cannot drive |

`traffic_search` requires a host and returns a light index (id, method, url, status, length); `body_contains` searches bodies for a keyword of at least three characters. Page with `page`, then `traffic_get(id)` for the raw exchange. Do not re-curl URLs the store already holds.

```
traffic_search host=api.example.com contains=/api page=0
traffic_search host=api.example.com body_contains=tenant
traffic_get id=<exchange id from the index>
```

**Enumeration loop.** For each in-scope API host: search with `contains=/api` (then `/v`, `/graphql`, `/rest`), page to exhaustion, and for each row record method, normalized path, query keys, body keys, headers of interest (authorization scheme, tenant, version, CSRF), status, content type and capture order. A route's first request often names the next: follow links in response bodies only as far as the budget allows.

**Merge algorithm, in order.**

1. Normalize every runtime row: lowercase host, path template with numeric/UUID/template segments replaced, query parsed into parameter rows.
2. Match to a static row by normalized path. On a match, upgrade the row with the runtime method and append runtime parameters.
3. Runtime-only rows are new surface: register them; dynamic URL assembly is the normal explanation.
4. Static-only rows are unproven: they may be dead code, feature-flagged, or auth-gated. Keep them as observations until a method is evidenced; do not insert an endpoint with a guessed method.
5. Reconcile with the `js_pipeline` run: its `promoted` ids already exist as assets, its `unpromoted` entries name the reason (`unproven_method`, `hostless_url`, `ineligible_url`). Only the manual rows need `insert_assets`.
6. Auth state is part of the row, not a new asset: anonymous, user, admin, or "provided identity"; merge role-dependent behavior into a fact, never into duplicate endpoint rows.

**Decision gate.** Every captured request either matched an existing row or became a new candidate; every static row has a runtime method or a recorded `method-evidence` gap; the merged table carries auth state per row; no duplicate rows.

**Failure modes and fallbacks.** Recording off: the agent cannot merge traffic it does not have; either enable capture with the operator or import a HAR, otherwise record the runtime phase as blocked and ship the static inventory. WebSocket/SSE frames are not captured by the platform: the handshake may be a row; frame auditing belongs to `js-runtime-audit`. Third-party hosts in traffic are observations, never endpoints. HAR import that yields zero new rows is a successful re-import, not a failure.

**Artifact.** `recon/runtime_api.json` (raw rows with exchange ids) and the merged table that feeds Phase 5.

## Phase 5 - Parameter reverse-engineering

**Goal.** For every important endpoint, answer: field names, transport location, type, required or conditional, sample value, and confidence.

### 5a - Transport shape

| Shape | Where parameters live | Static clue |
|---|---|---|
| REST JSON | body + query | `(params|data|body|payload)\s*:\s*\{` near the path anchor |
| GraphQL | `variables` | gql templates, `$page: Int`, operation names |
| Form / multipart | form-encoded or multipart body | `FormData.append`, form field names |
| Path parameters | `/user/:id`, `/user/{id}` | route tables, `useParams`, `$route.params` |
| Header-borne | tenant, locale, version, idempotency key | axios instance defaults, interceptor code |
| Encrypted or signed | wrapped in `sign`/`data`/`payload` | crypto calls before the request |

Annotate every endpoint with `transport: query|json|form|graphql|multipart|path|encrypted`.

### 5b - Static anchor extraction

```bash
grep -n '"/api/user/list"' recon/js/*.js | head -20
grep -rhoaE '.{0,120}("/api[^"]+").{0,200}' recon/js/*.js | head -20
grep -rhoaE '(params|data|body|payload)\s*:\s*\{[^}]{0,300}' recon/js/*.js | head -40
grep -rhoaE '(useParams|useSearchParams|route\.params|searchParams\.get)\(' recon/js/*.js | head -20
```

Candidate fields live in call sites, type remnants (`yup`/`zod` rules, `Form.Item name=`), enums, and generated clients. Emit `recon/param_candidates.json` rows `{path, field, location, type, source: "static-callsite", confidence}`.

### 5c - Binding layer

Follow `form field -> submit handler -> transform -> API payload` for every state-changing form. Table search maps `getFieldsValue()`/filter state to query parameters; route parameters come from `:id`, `?tab=`, hash state; interceptors inject globals (tenant, timezone, app version); selects encode enums. In an interactive session (`js-runtime-audit` mode B), walk up from the `fetch`/XHR call stack to the assembly function; the agent path uses the stack trace in captured traffic plus static anchors.

### 5d - Multi-sample diff (the required step)

One sample cannot decide required versus optional. Capture the same route under different operations and diff:

| Operation | Parameters usually added |
|---|---|
| First list screen | pagination + default filters |
| Search / advanced filter | keyword, filter fields, more optionals |
| Create / edit | the full entity plus hidden ids |
| Bulk / export / sort | `ids[]`, `exportType`, `sortField` |
| State transition | status field, reason, version/etag |

Classify every field: **required** (present in every sample or proven by a 400), **conditional** (appears under a state), **optional** (sometimes absent), **hidden** (accepted by the server, never sent by the UI: a fuzz candidate, not a bug yet). Emit `param_samples.json` with the sample ids that prove each class.

### 5e - Error reverse-engineering

Still parameter recon, not vulnerability testing: send the smallest incomplete or wrongly typed request that produces a validation error, read the error, and stop there.

```bash
curl -sk -X POST "$TARGET/api/v1/orders" -H 'Content-Type: application/json' \
  -H "Authorization: Bearer $CAPTURED_TOKEN" --data '{}' | jq '{code, message, errors}'
```

Validation errors name fields, required markers, enums, ranges and type mismatches. One probe per field, no payload families, no fragile state changes. A GraphQL type error does the same job through the `errors` array.

### 5f - Confidence grading

| Grade | Evidence |
|---|---|
| high | runtime sample plus a validation error, or two samples with a controlled difference |
| medium | static call site plus one runtime sample, or one error response |
| low | static only, no runtime use seen |
| pending | requires a state the budget could not create (role, feature flag, empty account) |

**Decision gate.** Every important endpoint has a parameter set with location, type, required/optional, confidence and the sample or error that proves it; encrypted bodies are recorded as pending with the hook needed, never guessed.

**Failure modes and fallbacks.** `data` wrapper hides the real body: unwrap before parsing. Encrypted signed body: capture the pre-encryption arguments in the console (operator mode) or mark pending. GraphQL variables: key by operation name, not path. Multipart: field names from `FormData.append` plus the runtime content type. Pagination loops: stop after two consecutive empty pages.

**Artifact.** `recon/param_candidates.json`, `param_samples.json`, `params_merged.json`.

## Phase 6 - Dedup, record and close

**Goal.** One canonical row per real endpoint, registered once, with the unresolved items turned into facts and intents.

**Dedup rules.**

- Endpoint identity is `(url, METHOD)` in the asset store, host included, query stripped. Two spellings of the same route are one asset after normalization; query variants are parameters.
- Template segments become `{id}` for comparison; keep one concrete exemplar for evidence.
- Path case, trailing slash, percent-encoded separators and duplicate slashes may route differently: probe the variants, then register the canonical form only.
- Auth states do not multiply endpoint rows; role-dependent responses live in facts.
- GraphQL is one endpoint asset plus operation names in parameters/facts; operations are not endpoints.
- Frontend routes are not API endpoints: keep them in the route table and register an endpoint only when a method it actually accepts is evidenced.
- Run the merge against the `js_pipeline` promoted ids and the store's own dedupe before inserting; `insert_assets` merges repeats, but a dirty pre-normalized list pollutes parameters.

**Recording contract, concretely.**

```json
{"assets": [
  {"type": "service", "url": "https://api.example.com", "technologies": ["nginx", "express"]},
  {"type": "endpoint", "url": "https://api.example.com/api/v3/orders", "method": "GET",
   "params": [{"location": "query", "name": "page", "type": "integer", "value": "1"},
              {"location": "query", "name": "status", "type": "enum", "value": "open"},
              {"location": "header", "name": "X-Tenant-Id", "type": "string"}],
   "auth": [{"type": "bearer"}]}
]}
```

Then write facts, one per phase conclusion, each with the asset ids it concerns: classification and fingerprint; each gate conclusion with its source citation; each reconciliation status group including the retired and blocked lists; the parameter confidence summary; and the honest negatives ("no spec found", "no engine, runtime merge blocked", "module X emits only bootstrap calls"). Evidence is one line: the command or tool call plus the proving output. `confidence` is `observed` only for what was seen directly.

Open intents for what the budget did not reach, with the target `asset_ids` and `parent_ids` naming the facts that justify them, for example "enumerate the shadow admin API at /api/v3/admin, assets: the service and the shadow rows, parent: the reconciliation fact".

**Decision gate.** Every row is normalized and recorded once, every unproven row is a fact, and every direction the budget did not reach is an intent.

**Failure modes and fallbacks.** A batch rejected because a host failed the scope check keeps that row as a fact and is not retried; duplicate ids returned by the merge mean the row already existed, which is success; a parameter set that contradicts an earlier insert is an update to the same endpoint, not a second asset.

**Definition of Done.**

- [ ] App class, specs, leaks and fingerprint are facts with evidence.
- [ ] Every candidate has a reconciliation status; shadow and retired lists are explicit.
- [ ] Static harvest artifacts exist and match the manifest, or the harvest blocker is recorded.
- [ ] Three auth gates are mapped or blocked with a reason; `config.json` is complete when a runtime mode ran.
- [ ] Runtime traffic was merged, or the missing capture mode is recorded as a blocker with the exact tool that was unavailable.
- [ ] Every inserted endpoint has a method evidence chain (runtime exchange id or source file:line); no invented methods.
- [ ] Parameters carry location, type, required class and confidence; encrypted/pending sets are named.
- [ ] Dedup ran against normalized keys and pipeline-promoted ids; no out-of-scope host was inserted.
- [ ] Closing fact records counts (endpoints, parameters, gates, sources), budget spent, and the not-run list.

## Budgeted stop rules

Declare before Phase 0 and record: wall-clock minutes, spec/leak candidates probed, runtime flows driven, `traffic_search` pages per host, parameter probes per endpoint (default one minimal probe per field).

Stop a lane when any of these holds, and say which one:

- two consecutive merge passes add no new endpoint, parameter or reconciliation status;
- the phase budget is spent, even if requests are still returning;
- a hard blocker: no recording, no engine, no adapted script runtime, scope denied, spec unreachable and runtime closed;
- the Definition of Done is met.

Priority when the budget shrinks: runtime merge over new spec probing; shadow endpoints over documented ones; parameters on state-changing endpoints over read-only; gRPC-web service/method mapping over body decoding. Never claim completeness: close with "the remainder is X" rather than "the API is mapped".

## Evidence bar

| Claim | Minimum evidence |
|---|---|
| endpoint exists, with method | captured exchange id with that method, or a source file:line where the method is explicitly passed |
| spec row | parsed spec plus its SHA, plus the URL it was fetched from and the status |
| endpoint live | one calibrated request: status, content type, and the body hash or length |
| shadow endpoint | runtime/leak provenance plus a live answer |
| retired endpoint | the tried method/version/auth forms, all absent, recorded |
| auth gate | source file:line plus the stub config that made the SPA render |
| parameter required | two samples or a validation error naming the field |
| secret | fingerprint and file:line only, never the value |

## Pitfalls and recoveries

| Pitfall | Symptom | Recovery |
|---|---|---|
| Reading the entry bundle into context | huge token spend, stale fragment | never Read/grep a bundle over 100KB; use the harvester and `js_pipeline` |
| Hand extraction before Gate A | missed chunks, lost provenance | copy the script, run it, then extend it |
| Repeat a failing request | same 403/404 three times | change source (traffic, archive, browser session) or record the blocker |
| Soft spec | 200 HTML accepted as OpenAPI | parse first; a non-parsing body is not a spec |
| Spec version skew | documented path 404s while traffic shows v3 | register both, test both, record skew |
| Hash routing | every attempt returns the shell | take routes from the bundle; drive navigation in a real session |
| Blank module pages | only locale/bootstrap calls | permission tree recovery, then rerun runtime |
| Query string in endpoint inserts | one asset per page/filter variant | strip query, record parameters separately |
| Guessed method | endpoint asset that no probe ever sent | do not insert it; record an observation and let runtime prove the verb |
| Out-of-scope host inserted | scope silently widened | out-of-scope hosts stay facts; check scope before every insert |
| Traffic capture off | runtime "complete" claim with no capture | state blocker; static-only deliverable |
| Duplicated pipeline work | manual rows duplicating promoted assets | use `promoted` ids; insert only manual rows |

## Composes With

| Skill | Direction |
|---|---|
| `recon-content-discovery` | Owns the path wordlist and parameter fuzz grid; consumes this skill's endpoint and reconciliation output. |
| `js-analysis` | Supplies the deep bundle mining, source maps and relative-route extraction this skill merges. |
| `js-runtime-audit` | Owns in-page instrumentation, storage, postMessage and WebSocket framing that recon only observes. |
| `graphql` | Tests the schema and operations this skill enumerates. |
| `api-security` | Consumes the method/parameter/auth matrix for OWASP API testing. |
| `frontend-backend-parity` | Uses the auth-gate map and hidden-endpoint list to test backend enforcement. |
| `recon-archive-intel` | Supplies archived specs, bundles and historical endpoints; `recon_run` is a metadata-only sweep, so URL rows come from the archive APIs it documents. |
| `recon-information-disclosure` | Interprets exposed specs, maps and Postman collections as findings rather than surface. |
| `traffic-to-client` | Replays the requests this skill captured for fuzzing. |
| `surface-mapping` | The generic asset contract this skill specializes for APIs. |

## Exit Criteria

Recon is complete for this task when the API inventory is registered with methods and parameters, every documented and leaked candidate has a status, the auth gates are mapped or honestly blocked, the runtime merge happened or its blocker is named, parameters are graded with evidence, and the closing fact lists counts, budget and what was not run. A smaller honest inventory beats a large unproven one.
