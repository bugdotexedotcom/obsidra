# Gap closure plan and evidence (2026-11-24)

Derived from three independent slices: program scope across 1,841 synced programs,
our own hunt telemetry (22 tasks, 1,284 intents, 200 findings, tool traces), and
the image tooling. This file records the evidence and what P0 changes address it.

## Evidence

| Signal | Value | Implication |
|---|---|---|
| Tasks linked to a program/company | 0 / 22 | payout tables (1,834 programs have one) and scope data are unused by hunts |
| Findings pending / duplicate / confirmed | 150 / 35 / 3 | duplicate rate 17.5%: duplicate-risk and portfolio triage are missing |
| Severity mix | medium 82, high 71, low 36, critical 11 | output skews low/medium: asset value ranking is missing |
| Class concentration | idor 136, auth 114, info-disclosure 81 completed intents; everything else <=19 | class breadth and class-value ordering are missing |
| Host-tool adoption | recon_run 0, service_intel 0, js_pipeline 40, traffic_search 7,900 | archive/provider/JS capability exists but is not adopted |
| Scope types across programs | mobile 494, wildcard 480, API 227, source 138, smart contracts 101, executables 70 | non-web surfaces are large and largely uncovered |
| Image tooling | no apktool/jadx/aapt/frida; no chromium/gowitness | mobile and bulk visual triage are unexecutable today |

## P0 changes

1. **Program intel access** — new read-only `program_intel` host tool (deferred,
   planner + worker): `list` (filters/sort/limit), `detail` (payout rows, stats,
   HuntScore, per-asset-type scope summary, recent events), `scope` (rows with
   eligibility/max severity). This is the record the skills already assumed.
2. **Task -> program link** — `spawn_task` now accepts `company_ids` (the HTTP
   create-task path already did), so a subtask can be created against the
   program's company and inherit its scope snapshot.
3. **`program-portfolio-triage` skill** — rank programs by payout table, scope
   freshness, capability fit and duplicate risk; link the task to the program.
4. **`asset-value-and-duplicate-risk` skill** — business-value tiers and
   duplicate-risk signals that set `expected_payout_usd`/`likelihood` honestly.
5. **Adoption** — `recon-plan` now makes `recon_run`, `service_intel`,
   `js_pipeline` and traffic lookups default steps, and
   `scripts/recon_adoption.py` measures calls per task. Baseline: recon_run 0,
   service_intel 0, js_pipeline 40; 18 of 22 tasks show no recon-tool trace.
6. **Scope routing** — `recon-plan` routes scope asset types to capabilities
   (web/API/mobile/smart-contract/source/executables/network/hardware) and
   `surface-mapping` records non-HTTP rows (mobile apps as `app` assets, the rest
   as facts) instead of pretending coverage.

## Verification (executed)

- `go test ./server -run ProgramIntel` (PG-backed, 6 tests) and
  `go test ./skillcheck ./chainskel ./agent` all pass; index regenerated to 380
  skills.
- Live: `program_intel` row `enabled=t, deferred=t, agents=["planner","worker"]`;
  `spawn_task` schema row refreshed and contains `company_ids`; both new skills
  enabled for every agent (`worker 361`, `planner 356`); `/api/skills` = 380.
- Adoption baseline measured: `recon_run=0`, `service_intel=7`, `js_pipeline=40`,
  `browser_session=136`, `traffic_search=7958`; **18 of 22 tasks untraced** (no
  recon_run/service_intel/js_pipeline call) - the metric the change must move.
- `scripts/skill_platform_audit.py` on the changed skills: hard=0 warn=0.
- `python3 scripts/skill_platform_audit.py program-portfolio-triage
  asset-value-and-duplicate-risk program-intelligence recon-plan surface-mapping`
  -> hard=0 warn=0.
- Live: `program_intel` row in `tools` (enabled, deferred, planner+worker);
  `spawn_task` schema contains `company_ids`; both new skills enabled for agents.
- Adoption after the change is measured with `scripts/recon_adoption.py`; the
  metric to move is untraced tasks and recon_run/service_intel calls per task.

## Mobile phase (executed)

- Image now ships `apktool`, `jadx` (pinned 1.5.1), `aapt`, `binutils` and the
  `androguard` Python library, so APK static recon is executable. IPA decryption,
  adb and frida remain unavailable and are recorded as not-tested limits.
- New `recon-mobile-apps` skill: scope -> store/APK acquisition (split APKs
  included) -> apktool/jadx/aapt/androguard extraction (manifest, exported
  components, deep links, endpoints, keys, Firebase, WebView) -> register app as
  an `app` asset and endpoints as endpoint assets -> handoff to the mobile class
  skills.
- `recon-plan` routes mobile scope types to it instead of recording an
  unimplemented gap.
- Verified live after deploy: `apktool 2.7.0`, `jadx 1.5.1`, `aapt`, `androguard
  4.1.4`, Playwright Chromium and `httpx` present in the container; live skill
  count 381 and `recon-mobile-apps` enabled for every agent.

## Still open (P1/P2)

Web3/source/executable execution routes (routing text exists, no on-chain or
binary tooling beyond the skills), change monitoring, origin/domain-portfolio,
API schema (GraphQL/gRPC), bulk visual triage (Chromium exists for httpx -ss, no
screenshot triage skill), email/DNS surface, cloud ranges.

## Planner chain guide restored (2026-11-24)

Root cause of "planner has skills but never uses methodology": the compact
chainskel guide (`attack_chain_guide`) was deliberately removed from the planner in
`584142ae` (skills-routing refactor) and its DB row was bound to `worker` only, so
the planner had neither the tool nor a prompt mention. The planner made 0 calls
after the removal (408 before it).

- `attack_chain_guide` is back in `PlannerTools`, and for the planner it returns
  the **compact** chainskel form (`chainskel.Render`: skill pointer, or
  Chain/Verify/Pivot for a class without a skill) instead of a full skill body.
  The worker keeps the full-body form.
- The code-owned chain guidance again tells the planner the guide exists and is
  guidance, not a required step.
- `seedPlannerChainGuide` binds the tool row to planner (idempotent flag
  `planner_chain_guide_binding_v1`) and refreshes its description/schema, so old
  DBs match the code; verified live: row agents `["worker","planner"]`.
- Tests updated/added: planner binding, compact-output boundary (planner gets the
  pointer, worker gets the body), prompt mentions the guide.
- Metric: planner `attack_chain_guide` calls (baseline 0 since removal; 408 before).

## Planner access to the methodology skills (2026-11-24)

The chain is now explicit end to end:

1. `attack_chain_guide` is bound to the planner (DB row agents ["worker","planner"])
   and returns the compact chainskel form, including "Use skill: X" pointers.
2. The planner prompt (code-owned chain guidance) now says: when the guide returns
   a skill pointer, load X with the Skill tool; the Skill tool holds the recon,
   program-intel and surface/coverage methodology skills; at most two loads per
   round; skills shape intents and never execute worker steps.
3. The Skill tool itself already carries the visible skill index (357 skills for the
   planner) and its description tells the model the host guide names the skill.

Baselines measured before this change: planner Skill loads 0 across 73,682 planner
steps; planner attack_chain_guide calls 0 since the guide was removed (408 before).
The metric to watch is planner `Skill` loads and `attack_chain_guide` calls per
planner round after the next planning rounds.

## Planner skill scope narrowed to the 30 (2026-11-24)

The planner had 357 skills enabled, so the Skill index advertised the whole
vulnerability/tooling library to a decider. It now sees exactly the recon,
program-intel and surface/coverage set (30 skills): 16 reconnaissance, 6
program-intel/prioritization, 8 surface/coverage.

- `seedPlannerSkillScope` (flag `planner_skill_scope_v1`) replaces the planner's
  visibility with that list once; rows stay user-editable afterwards.
- Live verification: planner visible = 30; worker skills (`idor`, `xss`,
  `api-security`) = 0 for planner; worker unchanged at 362; both planner flags
  true. `attack_chain_guide` binding and the chainskel guidance are untouched.
- Effect: the Skill tool index drops from 357 to 30 entries, and the guidance's
  "load the recon/program-intel/surface-coverage skill" now matches what is
  actually loadable.
