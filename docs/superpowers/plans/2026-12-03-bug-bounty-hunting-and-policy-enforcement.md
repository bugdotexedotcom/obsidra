# Obsidra Bug-Bounty Hunting & Policy Enforcement Implementation Plan

> **For agentic workers:** Execute milestone by milestone using TDD (failing test first, minimal root-cause fix, full package verification). Keep every behavior target-agnostic and strictly backed by runtime evidence.

**Goal:** Eliminate the 6 proven bottlenecks causing Obsidra to miss High/Critical bugs on real black-box bug-bounty and wildcard/program-wide engagements (Bottlenecks A-F), and replace prompt-only policy guidance with deterministic runtime enforcement for out-of-scope exclusions, mandatory researcher headers, and per-task rate limits.

**Baseline Forensic Evidence (Live PostgreSQL Audit, 2026-12-03):**
Across 9 recent tasks (`2521`, `2519`, `2518`, `1996`, `1980`, `1979`, `1978`, `1977`, `1975`):
- **Policy drift:** `task_scope_exclusion` had **0 rows globally** despite `authenticator.cursor.sh` being explicitly out of scope on Task `2518` (referenced 55 times). On Task `2519`, **42% of Bash HTTP calls** (62/149) omitted the program's mandatory `X-HackerOne` header. Per-task rate limits (`2 req/s`, `60 req/min`) were never wired to `traffic.Traffic.hostRPS` (`0` = unlimited), while 4 bounty tasks ran **437 bulk concurrency loops**.
- **Bottleneck A (Auth collapse):** `test_principals = 0`, `auth_matrix_cells = 0`, `observed_objects = 0` on all 9 tasks; `obsidra_test_account` failed **45/165 calls (27%)**; Task `2518` (`X/xAI`) hit Turnstile/Castle blocks and ended with **0 confirmed findings** across 48 intents.
- **Bottleneck B (Class monoculture):** `idor (45)`, `auth-bypass (33)`, `sqli (32)` consumed **53%** of bounty intents, while `cache-poisoning`, `race-condition`, `cors`, `graphql`, `prototype-pollution`, `websocket`, `open-redirect`, and `mass-assignment` had **0 intents**.
- **Bottleneck C (Unused offensive skill library):** Obsidra ships **409 skills** in `skills/`, yet workers called `Skill` only **6 times across 10,275 Bash calls (0.06%)** and `rsi_lessons = 0`.
- **Bottleneck D (Wildcard surface explosion & blind planner):** Only **21.2%** of canonical inputs were tested on Task `2518` (83/391 across 451 subdomains) and **30.9%** on Task `1979` (1,169/3,781). `canonical_surface_matrix` errored **33/53 calls (62.3%)** due to `context deadline exceeded` caused by an N+1 SQL check inside an open cursor (`db/canonical_hunting.go:705-725`).
- **Bottleneck E (Weak cross-worker chaining):** `record_capability` was called only **4 times** across 4 bounty tasks; workers scavenged sibling tokens manually via `traffic_search`.
- **Bottleneck F (Underused client-side/JS automation):** `js_pipeline` and `browser_session` did not appear in the top 30 tools used on bounty tasks while workers wrote ad-hoc `curl | grep` scripts.

---

## Milestone 0: Deterministic Policy, Exclusion, Header & Rate-Limit Enforcement

**Problem:** Program policies live only as prompt prose in `task_constraints`. Workers forget mandatory headers (`42%` miss rate on Task `2519`), burst past per-endpoint RPS limits (`hostRPS = 0`), and hit explicitly excluded hosts (`task_scope_exclusion = 0 rows`).

**Files:**
- Modify: `db/program_scope_import.go` (lines 172-184)
- Modify: `db/task_scope.go` (add `AddScopeExclusion`, `TaskExcludesHost`)
- Modify: `guard/guard.go` (add `exclusionCheck`, `SetExclusionCheck`, hard-block in `enforceScope`)
- Modify: `traffic/traffic.go` (add `HostTrafficPolicy`, `SetHostPolicy`, `hostPolicyFor`, `applyHostPolicyHeaders`, per-host RPS override in `waitHost`)
- Modify: `server/task_policy.go` (add `parseOutOfScopeHosts`, `parsePolicyRateLimitRPS`, `parseRequiredPolicyHeaders`, `applyTaskPolicyRuntime`)
- Modify: `server/manager.go` (wire `g.SetExclusionCheck` in `taskFromPG` and `applyTaskPolicyRuntime` on reload)
- Tests: `guard/guard_scope_test.go`, `traffic/proxy_test.go`, `server/task_policy_test.go`

*(Note: Core edits for Milestone 0 are already drafted in the working tree; complete with unit tests and live verification before committing.)*

### Tasks
1. **Always persist program exclusions:** In `db/program_scope_import.go`, remove the `if openScope` gate around `!a.eligible` so wildcard programs (`*.cursor.sh` + excluded `authenticator.cursor.sh`) populate `task_scope_exclusion`.
2. **Parse description exclusions & backfill on launch/reload:** In `server/task_policy.go`, `parseOutOfScopeHosts` extracts hosts under `Out-of-scope assets` and `applyTaskPolicyRuntime` also syncs `company_program_scope` rows where `eligible_for_submission = false`.
3. **Hard-block explicit exclusions even in warn mode:** In `guard/guard.go`, `enforceScope` checks `exclusionCheck(taskID, host)` first and returns `Decision: "block"` when excluded, keeping `ScopeModeWarn` permissive for unknown recon/OSINT hosts while making explicit out-of-scope assets impossible to probe.
4. **Enforce per-host headers & RPS on the wire:** In `traffic/traffic.go`, `sink.Requestheaders` calls `waitHost(host)` (honoring `HostTrafficPolicy.MaxRPS` even when `OBSIDRA_HOST_RATE_RPS=0`) and `applyHostPolicyHeaders(host, req)` (injecting missing `X-HackerOne` / `X-HackerOne-Research` / `User-Agent: HackerOne/<handle>`).

### Verification Gate (Milestone 0)
- `go test ./guard -run TestGuardHardBlocksExplicitExclusionInWarnMode -count=1` PASS
- `go test ./traffic -run TestHostPolicyHeadersAndRateLimit -count=1` PASS
- `go test ./server -run 'TestParseOutOfScopeHosts|TestParsePolicyRateLimitRPS|TestParseRequiredPolicyHeaders' -count=1` PASS
- Live DB check after restart: `SELECT count(*) FROM task_scope_exclusion WHERE task_id = 2518 AND domain = 'authenticator.cursor.sh'` returns `1`.

---

## Milestone 1: Fix `canonical_surface_matrix` Timeouts & Add Wildcard Host Value Triage (Bottleneck D)

**Problem:** `ListTaskCanonicalSurface` calls `as.TaskAllowsHostAuthorized(taskID, h)` inside an open `rRows` PostgreSQL cursor (`db/canonical_hunting.go:705-725`), creating an N+1 query storm across 451 subdomains that fails 62.3% of calls with `context deadline exceeded`. Additionally, the planner has no host-value ranking on wildcard tasks, causing it to spend intents on hardened flagship/CDN hosts instead of forgotten/staging/custom API subdomains.

**Files:**
- Modify: `db/canonical_hunting.go`
- Modify: `agent/tools.go` (`graphOverviewData`)
- Modify: `agent/planner.go` (prompt guidance referencing `wildcard_host_triage`)
- Test: `db/canonical_ledger_test.go`

### Tasks
1. **Fix N+1 open-cursor timeout in `ListTaskCanonicalSurface`:**
   - Scan all candidate `CanonicalRoute` rows from `rRows` into memory and call `rRows.Close()` **before** running any authorization lookups.
   - Pre-load the task's scope/exclusion matcher once per call (or batch distinct authorities) instead of running `N` DB queries per route row.
   - Use `ANY($2)` (`route_id = ANY(...)`) to fetch `canonical_inputs` only for the selected `allowedRouteIDs` rather than scanning unrelated rows and discarding them in Go.
2. **Add `WildcardHostScore` & `ListWildcardHostTriage(ctx, taskID, limit)` in `db/canonical_hunting.go`:**
   - Single SQL aggregation over `canonical_routes` + `canonical_inputs` grouped by `authority`:
     - `total_routes`, `auth_routes` (`auth_scheme <> ''`), `total_inputs`, `untested_inputs` (`coalesce(array_length(tested_classes,1),0) = 0`), `object_id_inputs` (`is_object_id = true`).
     - Compute deterministic priority score:
       `score = untested_inputs*3 + object_id_inputs*5 + auth_routes*4 + total_routes + novelty_bonus`
       where `novelty_bonus (+25)` triggers when authority contains high-EV bug-bounty labels (`staging`, `dev`, `sandbox`, `preprod`, `internal`, `admin`, `api`, `graphql`, `auth`, `console`, `portal`, `beta`, `uat`, `test`).
3. **Expose `wildcard_host_triage` in `graphOverviewData()` (`agent/tools.go`):**
   - When a task has `>= 3` distinct canonical authorities, emit top 15 hosts sorted by `score DESC` with their untested input counts, auth route counts, and novelty flags, instructing the planner to prioritize high-score untested non-flagship hosts over already-saturated flagship hosts.

### Verification Gate (Milestone 1)
- Unit test `TestListWildcardHostTriageRanksUntestedStagingAndAuthHosts` PASS.
- Live benchmark inside container against Task `2518` (1,440 routes) and Task `1979` (1,750 routes, 3,781 inputs): `ListTaskCanonicalSurface` completes in `< 50ms` with `0` timeouts.

---

## Milestone 2: Traffic-to-Auth-Matrix, Observed Objects & Cross-Worker Capability Ledger (Bottlenecks A & E)

**Problem:** `test_principals = 0`, `observed_objects = 0`, `auth_matrix_cells = 0` across all 9 tasks, and `record_capability` was called only 4 times across 4 bounty tasks. Workers mint accounts/tokens and discover foreign IDs in Bash, then lose that structured state across worker boundaries.

**Files:**
- Create: `traffic/auth_artifacts.go` & `traffic/auth_artifacts_test.go`
- Create: `db/auth_matrix_auto.go` & `db/auth_matrix_auto_test.go`
- Modify: `server/traffic_discovery.go` (hook passive extraction into `startTrafficDiscoveryLoop` and shorten interval from 10m to 2m for active tasks)
- Modify: `agent/tools.go` (surface `auth_principals`, `observed_objects`, and `untested_auth_cells` counts + top cells in `graphOverviewData`)

### Tasks
1. **Passive Principal & Object Extraction from Captured Traffic (`traffic/auth_artifacts.go`):**
   - Scan recent exchanges (`status 200/201`) for:
     - **Principals:** distinct authenticated credential fingerprints (SHA-256 prefix of `Authorization: Bearer ...` or session cookie names + associated user/email/role claims decoded from JWT payload or `/me` / `/profile` / `/account` JSON responses). Raw secret values are hashed/fingerprinted in metadata or linked to `target_identities`, never leaked into prompts.
     - **Observed Objects:** structured IDs returned in JSON responses (`id`, `*_id`, `uuid`, `uid`, `order_id`, `account_id`, `agreement`, `reference`, `external_reference`, `round`, `settlement`) tied to the route and the principal fingerprint that observed/created them.
2. **Automatic `test_principals`, `observed_objects`, and `auth_matrix_cells` Persistence (`db/auth_matrix_auto.go`):**
   - Idempotently upsert `test_principals` and `observed_objects` for the matching task.
   - When `>= 2` active principals (or 1 principal + unauthenticated baseline) exist for a task, automatically call `PlanAuthMatrixCells` for routes that carry object IDs (`is_object_id = true`) or `capability_gates`!
   - When captured traffic already shows principal B calling principal A's object on route R, automatically update `auth_matrix_cells.verdict` (`enforced` on 401/403/404, `anomaly_candidate` on 200/201 with matching canary keys via `EvaluateDifferentialVerdict`) and emit a high-priority hint to wake the planner.
3. **Structured Cross-Worker Handoff in `graph_overview` (`agent/tools.go`):**
   - Surface compact `auth_matrix_summary` (`principals`, `observed_objects`, `untested_cross_tenant_cells`, `anomaly_cells`) and `held_capabilities` so every new worker immediately inherits known principals, object IDs, and capabilities without manually grepping sibling traffic.

### Verification Gate (Milestone 2)
- `go test ./traffic -run TestExtractAuthPrincipalsAndObservedObjects -count=1` PASS.
- `go test ./db -run TestAutoPopulateAuthMatrixFromCapturedTraffic -count=1` PASS.
- Replay captured traffic from Task `2521` or `1979` through extractor: populates `test_principals > 0`, `observed_objects > 0`, and `auth_matrix_cells > 0`.

---

## Milestone 3: Operator Auth-Handoff ("Bring Your Own Session") for Captcha/Turnstile-Blocked Portals (Bottleneck A)

**Problem:** On real bounty programs (`accounts.x.ai`, `console.x.ai`, `cursor.com`, `vercel.com`), Turnstile/Castle/SMS/SSO blocks headless signup, stranding all 8 workers on unauthenticated public surfaces (Task `2518`: `0` confirmed findings).

**Files:**
- Modify: `agent/tools_accounts.go` (or add `request_operator_session` tool in `agent/tools.go` / `server/side_question.go`)
- Modify: `server/side_question.go` & `db/task_credentials.go`
- Modify: `web/src/components/side-question-workspace.tsx` (optional clean input preset for pasting Cookie / Bearer token / cURL once; subject to `antislop` Delivery Gate if UI is touched)

### Tasks
1. **Add `request_operator_session(host, login_url, blocker_reason, role_label)` tool:**
   - When a worker proves signup/login is blocked by Turnstile/Cloudflare/SMS/SSO (not a simple form bug), it calls `request_operator_session` instead of burning 5 intents trying to bypass Turnstile headlessly.
   - Creates a structured `side_question` entry notifying the operator ("Paste session cookie or Bearer header for `console.x.ai` (role: member) to unlock authenticated testing") and marks the auth surface `awaiting_operator_session` (preventing duplicate auth-bypass churn while other unauthenticated/client-side lanes continue).
2. **Persist supplied session into `task_credentials` & `test_principals`:**
   - When the operator replies with a Cookie header, Bearer token, or copied cURL, parse and store it encrypted in `task_credentials` + register a `test_principals` row (`session_status='active'`), then automatically wake the planner with a high-priority hint so workers immediately test the authenticated surface.

### Verification Gate (Milestone 3)
- Unit test `TestRequestOperatorSessionStoresCredentialAndWakesPlanner` PASS.
- Duplicate session requests for the same `(task_id, host, role_label)` dedupe cleanly.

---

## Milestone 4: Automatic Skill Routing & Modern Bug-Bounty Playbook Injection (Bottlenecks B & C)

**Problem:** Obsidra ships **409 offensive skills** in `skills/`, yet workers loaded `Skill` only **6 times in 10,275 Bash calls (0.06%)**, and modern bounty classes (`cache-poisoning`, `race-condition`, `cors`, `graphql`, `prototype-pollution`, `websocket`, `mass-assignment`, `request-smuggling`) received `0-1` intents.

**Files:**
- Create: `agent/skill_router.go` & `agent/skill_router_test.go`
- Modify: `agent/worker.go` (inject concise auto-matched skill excerpts + modern bug-bounty trick checklist right after `renderIntentTask(intent)`)
- Modify: `agent/planner.go` & `agent/tools.go` (highlight high-EV untested modern bounty classes matched to observed target signals in `class_coverage`)

### Tasks
1. **Deterministic Intent-to-Skill Router (`agent/skill_router.go`):**
   - Map normalized `vuln_class` + target URL/header/tech signals to the top 1-2 matching skills already on disk in `skills/`:
     - `idor` / `bfla` -> `bola-systematic-enumeration`, `inconsistent-authentication`
     - `race-condition` -> `race-conditions-methodology`, `toctou-attacks`
     - `oauth-oidc` / `auth-bypass` -> `account-linking-flows`, `account-takeover`, `broken-authentication`
     - `saml` -> `saml-security`
     - `mass-assignment` -> `mass-assignment`
     - `prototype-pollution` -> `prototype-pollution`, `dom-clobbering`
     - `cache-poisoning` / CloudFront / Vercel -> `aws-cloudfront`, `vercel`
     - `graphql` / `grpc` / `sse` -> `grpc`, `sse`, `api-security`
     - `desktop` / `.AppImage` / Electron -> `electron-desktop-security`
     - `android` / `ios` -> `android-pentesting`, `ios-testing`, `recon-mobile-apps`
     - `waf` / 403 -> `waf-bypass-hunter`
     - Chaining / escalation intents -> `hunting-decision-logic/references/chain-synthesis.md`
   - Extract a bounded, high-signal tactical digest (max ~1,800 chars, no boilerplate) from the matched `SKILL.md` file(s) and inject it automatically into the worker prompt, logging the route in `skill_usage` (`args_len` + `auto_routed`).
2. **Target-Signal-Driven Class Suggestions in Planner `graph_overview`:**
   - Inspect observed routes, headers (`cf-cache-status`, `x-cache`, `via`, `x-vercel-cache`), content-types (`application/graphql`, `application/xml`), and methods (`POST`/`PUT`/`PATCH` on billing/transfer/coupon/invite/enrol endpoints) to populate `recommended_untested_classes` in `graph_overview` (e.g., flag `race-condition` on state-mutating endpoints, `cache-poisoning` on CDN-cached hosts, `oauth-oidc` on `/authorize`/`/oauth`/`/callback`, `mass-assignment` on JSON `PUT`/`PATCH` profile/org routes).

### Verification Gate (Milestone 4)
- Unit test `TestSkillRouterMatchesBountyClassesAndTechSignals` PASS (verifying real files under `skills/` resolve with bounded char budget and zero missing-file errors).
- Unit test `TestPlannerRecommendsModernClassesFromObservedSignals` PASS.

---

## Milestone 5: Automatic JS/SPA Reverse-Engineering Pipeline in Traffic Discovery (Bottleneck F)

**Problem:** Workers manually `curl` and `grep` JS chunks in Bash while `js_pipeline` (`server/js_tools.go`) sits idle (0 calls in the top-30 tool table). Hidden SPA routes, internal microservice hostnames, GraphQL operations, feature flags, and postMessage handlers never reach `canonical_routes`.

**Files:**
- Modify: `server/traffic_discovery.go`
- Modify: `server/js_tools.go` (extract reusable `runTaskJSPipelineFromTraffic(ctx, taskID, limit)` helper)
- Test: `server/js_tools_test.go`

### Tasks
1. **Auto-run `js_pipeline` on newly captured in-scope JS bundles:**
   - Inside `startTrafficDiscoveryLoop` (`server/traffic_discovery.go`), whenever a task has newly captured `.js` / `application/javascript` responses since the last cycle, automatically invoke `runTaskJSPipelineFromTraffic(ctx, taskID, 50)` (bounded, deduplicated by SHA-256 so each bundle is analyzed at most once!).
2. **Promote extracted routes, params, and internal hosts directly into `canonical_routes` & `hints`:**
   - Feed verb-evidenced endpoints into `IngestCanonicalEndpoint(ctx, taskID, ...)` and emit a compact deduped hint summarizing newly extracted GraphQL ops, admin/internal routes, and postMessage/OAuth handlers so the planner dispatches targeted workers immediately.

### Verification Gate (Milestone 5)
- `go test ./server -run TestAutoJSPipelinePromotesCanonicalRoutesOncePerSHA -count=1` PASS.
- Verify no duplicate analysis runs when the same JS SHA-256 is seen across multiple cycles.

---

## Execution Order & Checkpoints

| Order | Milestone | Solves | Risk |
|---|---|---|---|
| **1** | Milestone 0 (Policy/OOS/Headers/RPS) | Real RoE & compliance violations (42% missing headers, 0 OOS exclusions, unlimited RPS) | Low (mostly drafted, isolated to guard/traffic/task_policy) |
| **2** | Milestone 1 (Canonical timeout + Wildcard Triage) | 62% `canonical_surface_matrix` failures + 451-subdomain shallow coverage | Low (pure DB query fix + read-only ranking) |
| **3** | Milestone 4 (Auto Skill Router + Modern Classes) | 0.06% skill usage + 0 intents on race/cache/OAuth/GraphQL/mass-assignment | Low (prompt enrichment from existing 409 skills) |
| **4** | Milestone 2 (Auto Auth Matrix + Observed Objects) | `0` principals/objects/auth cells + weak cross-worker chaining | Medium (traffic parser + DB upserts) |
| **5** | Milestone 5 (Auto JS Pipeline) | Idle `js_pipeline` + missed SPA/webpack/GraphQL routes | Medium (CPU/IO budget guard required) |
| **6** | Milestone 3 (Operator Auth Handoff) | Turnstile/Castle/SSO lockout on high-value portals | Medium (touches side_question + credentials + optional UI) |

Every milestone ships with red-green unit tests, full `go test ./... -count=1` verification, local deploy + health check, and clean atomic git commits.
