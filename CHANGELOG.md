# Changelog

## 2026-12-03: Autonomous Bug-Bounty Engine, Deterministic Policy Enforcement & Structured UI

- **Deterministic Policy, Exclusion & Rate-Limit Enforcement (`guard`, `traffic`, `server/task_policy.go`):**
  - Persists all non-submission-eligible program assets and description `Out-of-scope assets` into `task_scope_exclusion` (including wildcard programs) and hard-blocks explicit exclusions even in default `ScopeModeWarn`.
  - Enforces mandatory per-task researcher headers (`X-HackerOne`, `X-HackerOne-Research`, `User-Agent: HackerOne/<handle>`) and per-host RPS limits directly in the `:8788` recording proxy.
- **Canonical Surface Speed, Prefixed-ID Collapsing & Wildcard Host Triage (`db/nkey.go`, `db/canonical_hunting.go`):**
  - Eliminated N+1 open-cursor timeouts in `ListTaskCanonicalSurface`.
  - Added prefixed SaaS/API resource ID collapsing (`WO_...`, `AGR-...`, `cus_...`, `acct_...`, `round_...`, `user_01J...` -> `{id}`) in `TemplatePath` and `DeriveCanonicalRouteAndInputs`.
  - Added `ListWildcardHostTriage` ranking multi-host targets by untested inputs, object-ID density, auth routes, and staging/dev/admin/api novelty.
- **Auto Skill Router & Modern Class Recommendations (`agent/skill_router.go`, `agent/worker.go`):**
  - Automatically routes 1-2 relevant playbooks from the 409 local `skills/*/SKILL.md` catalog into worker prompts by class and tech cues.
  - Surfaces signal-driven `recommended_untested_classes` (`oauth-oidc`, `race-condition`, `graphql`, `mass-assignment`, `cache-poisoning`, `cors`, `request-smuggling`) in `graph_overview`.
- **Passive Auth Matrix & Deep JS/Chunk/Sourcemap Mining (`traffic/auth_artifacts.go`, `db/auth_matrix_auto.go`, `jsanalysis`, `server/js_tools.go`):**
  - Passively extracts credential fingerprints and domain object IDs from 200/201 exchanges into `test_principals`, `observed_objects`, and `auth_matrix_cells`.
  - Runs SHA-deduped `js_pipeline` automatically every 2 minutes, mines secrets and high-signal sinks inside both bundles and recovered `.js.map` source maps (`postMessage`, GraphQL ops, gRPC services, cloud buckets, client auth gates), fetches authorized lazy chunks and `.js.map` files, and emits deduped planner hints.
- **Worker Capability Ledger & Primitive x Consumer Chain Synthesis (`agent/capability.go`, `agent/chain_synthesizer.go`, `db/escalation.go`):**
  - Exposed `record_capability` to workers, waking the planner and reopening up to 3 stale non-critical `not_escalatable` findings when a new verified capability lands.
  - Added deterministic top-8 EV `chain_opportunities` synthesis in `graph_overview`.
- **Resilience & Console UI (`traffic`, `agent/compaction.go`, `web/src/components/`):**
  - Added health-checked upstream proxy fail-open and auto-recovery on `:8788`, immediate SSE flush for Firefox, compaction empty-body token-budget retries (`1500 -> 4000`), interactive animated brand/telemetry visuals, and the typed Structured Evidence/Probe/JSON renderer.

## 2026-11-30 — initial public release

- Autonomous black-box hunting with a planner and parallel workers sharing asset
  and exploration graphs.
- Embedded Next.js console with tasks, findings, assets, traffic, approvals,
  skills, agents and LLM configuration.
- Full traffic recording with capture proxy, replay, full-text search and
  artifacts, plus scope and egress enforcement.
- Lease-backed browser engine and mobile/Android testing lane.
- Finding integrity pipeline: verification gates, host-derived proof levels,
  finding events and duplicate handling.
