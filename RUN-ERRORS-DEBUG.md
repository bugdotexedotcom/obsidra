# Run error debugging — task 458 evidence to fixes

Source run: task 458 (HackerOne), 3h24m, 6 workers, 23,834 activity rows, 5,506 LLM calls.
Method: raw transcripts (tool_use↔tool_result pairs), activity, `llm_usage`, worker logs, vault, code.

## Fixed in this branch (red-green tests)

| # | Observed error | Root cause | Fix |
|---|---|---|---|
| 1 | `invalid tool input: id: expected integer` (7) | The SDK validator only understood a single JSON-Schema `type`; tool schemas declared ids as `integer`, while handlers already parsed numeric strings (`pid`). Validation rejected the input before the handler ran. | `obsidra-sdk/tool/schema.go` supports union types; `idp()` and `get_worker_trace.step_ids` accept `["integer","string"]`. Tests: `schema_union_test.go`, `tool_id_schema_test.go`. |
| 2 | `steer_work: intent … has no running work right now` (3) | Engine returned a wrapped error; the tool surfaced it as a tool failure even though a finished intent is a normal race. | `agent.ErrWorkNotRunning` sentinel (engine wraps it); `steerWorkOutcome` returns guidance text instead of an error. Tests: `steer_work_test.go`. |
| 3 | 48 exhausted intents with an **empty** blocked reason | Engine set a reason only for `probed_without_writing` and LLM quota; `ReasonTimeout` / `ReasonMaxTurns` persisted nothing. | New reasons `run_time_exhausted`, `step_cap_reached`, `run_error`; engine persists them via `terminalBlockedReason`. Tests: `engine_blocked_reason_test.go`. |
| 4 | Verify/email_check failures invisible (vault stuck `pending_verification`, `verification_error` empty, events only register/import) | Only register/import wrote durable events; verify/email_check/get/lease results are redacted from transcripts, so failures vanished. | `recordOutcome` persists every non-register/import account action (OK + sanitized error text ≤300 chars). Test: `tools_accounts_outcome_events_test.go`. |

## Verified pre-existing (not our regression)
`TestUpdateFindingReportSchemaRefreshIncludesPOE` fails on `main` too (pgtest DB schema/flag state), so the failing server suite is environmental.

## Fixed in the follow-up commit (accounting only, no budget stop)

- **Cost unknown** (5,502/5,506 calls `cost_source=unknown`): the default route (Opencode Go) publishes **no pricing** in its `/models` catalogue, so nothing could price it. Fixed by a **daily external price feed**: `OBSIDRA_LLM_PRICE_FEED` (URL or local file, default LiteLLM's public price map) is fetched at startup and every 24h, installed as a separate table from the provider catalogue (catalogue stays authoritative for its route), and unknown rows are repriced. Sources are tagged per call (`catalogue` / `feed`); an unpriced call stays `unknown` rather than $0. **No hardcoded model prices and no budget enforcement** (per operator decision). Evidence the feed prices this deployment: the live feed contains `opencode_go/deepseek-v4.1-flash` at $0.30/$1.20/$0.006 per M, and single-prefix aliasing maps the profile's bare `deepseek-v4.1-flash` to it.

## Root causes found, fixes deferred (need a decision or a bigger change)
- **Bash negative probes marked as errors** (64 nonzero-exit + 9 × 403 in one run): the tool layer marks any nonzero exit as `is_error`; in pentesting 403/404 negatives are evidence. Decision needed: explicit `allow_failure`/structured exit code vs current semantics (changes model behaviour).
- **Triage backlog (fixed in the next commit)**: 150 findings were pending in the 3h–30d bucket (none fresh) because the one-shot finding trigger plus the 15m–3h recovery window structurally never reaches older findings. `recoverTriage` now runs two lanes: **fresh** (15m–3h, 3/round, 1m throttle, unchanged) and **stale** (3h–30d cold backlog, 2/round, 10m throttle, 2 attempts max, separate persisted state). Drain rate ≈ 12 findings/hour, bounded so it cannot turn into a triage storm.
- **Vault reconciliation (fixed in the next commit)**: `verify` always marks verified on success, but in the run its mailbox polls failed (provider rate limits) while workers completed the target's confirmation link themselves; there was no way to persist that, so 8 accounts stayed `pending_verification` and later intents re-registered duplicates. The account tool now has a **`confirm` action**: pass the host-checked confirmation link or the value you completed, and the account becomes verified (single-use token never echoed, sensitive authorization + auto-approve cover it, durable event logged).
- **Task lifecycle**: `timeout_seconds=0`, `no_result_seconds=0`; a task can run unbounded (458 ran 4h+ with 0 goals met). Needs a product decision on default stop conditions.
- **Recon gaps**: `js_files=0` for a React SPA **partly fixed**: js_pipeline was only reachable through the recording proxy (`source=traffic`) or re-analysis (`manifest`), but the run's workers download bundles with curl, so a worker discovered the tool and explicitly skipped it ("traffic for vendor JS was captured via curl, not the recording proxy"). New **`source=run`** accepts contained `.js/.mjs/.cjs` files from the intent working directory (path/extension/size/symlink checks, content-addressed copy under the protected root, 0600) and reuses the same analysis/promotion path; one guidance sentence tells workers to use it instead of grepping manually. `recon_observations=0` for that run is now explained and partly fixed: the ledger is fed only by JS promotions and `recon_run` archive results — the JS feeder was closed by the curl workflow (source=run above) and the archive feeder by transient upstream failures (wayback 429 twice, commoncrawl 504) with no retry. The archive runner now retries transient 429/5xx twice with backoff and honours a bounded Retry-After, and the source=run integration test asserts recon observations are written. Fixed next: ffuf/httpx/katana were **installed but invisible and unusable**: the worker prompt named none of them (4,489 hand-rolled Bash calls, zero tool invocations) and the image shipped **no wordlists**, so ffuf had nothing to run with. The worker prompt now has a short code-owned recon-toolchain block (exact httpx/katana/ffuf/subfinder commands, background pattern for long scans, feed results into `insert_assets`/`record_fact`, no nuclei), and the image bundles a target-agnostic, **LLM-generated** wordlists at `/opt/wordlists/` (`common-paths.txt` 11,161 paths, `common-subdomains.txt` 300 labels), reproducible with `scripts/generate_wordlist.py` instead of a hardcoded/vendored list. Still open: `program_intel`/`service_intel` unused.

## Planner methodology routing (identity-level, fixed in the next commit)

Raw-transcript audit of 35 planner rounds (task 488): the situation named **none of the
planner's 30 skills**, the model's reasoning (502 assistant messages) contained **zero**
mentions of "skill"/"methodology", and it made **0 Skill calls**. The only trigger it ever
had (attack_chain_guide returning out-of-scope vuln-skill pointers) was removed with the
skeleton fix, and the remaining prompt sentence has no data path.

Fixed without prose: the prefetched graph overview now carries a state-derived
`methodology` block — fresh round → `recon-plan` + `fast-recon`; confirmed findings →
`disclosure-to-variant` + `asset-value-and-duplicate-risk`; frontier stalled → `coverage-and-stops` —
with the rule "load at most one with Skill before add_intent". It rides the situation the
planner reads every round (no extra tool call), stays silent for ordinary rounds, and the
server test asserts every routed name is inside the planner's seeded 30-skill scope.
