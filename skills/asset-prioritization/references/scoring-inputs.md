# Scoring Inputs: Every Number, Its Field, and Its Fail-Closed Default

This file is the input layer under `SKILL.md`. For every term in the four-layer model it names the
platform surface, the exact field, how to read or compute it, how fast it goes stale, and what the
plan does when it is missing. The rule is uniform: a missing input never becomes a default number.
It becomes a named token (`PAYOUT_UNKNOWN`, `DUP_UNKNOWN`, and so on) that blocks the decision it
feeds or downgrades the ordering and says so in the plan row.

## Doctrine

A scoring input has exactly one of three outcomes:

| Outcome | Meaning | What the plan does |
|---|---|---|
| PASS | the input is present, dated and within its staleness window | compute the term normally |
| REFUSE | the input is absent or unreadable and the term is load-bearing | emit the fail-closed token, do not estimate |
| DEFER | the input could be acquired inside this round for a stated cost | dispatch the acquisition intent, price it as cost |

Three habits make the model auditable, and every one of them is a rule rather than a preference:

1. Carry `n` with every rate. A number without its sample size is not an input, it is an assertion.
   With n below 5 the plan writes a range or refuses the term.
2. Carry `as_of` with every dated input, and re-read the input when its window has expired. A number
   that silently ages is the most common way an honest plan becomes dishonest.
3. Never average across denominators or platforms. A duplicate rate among reports that passed a
   dedup gate and a paid rate among all submissions measure different populations even when both are
   correct.

## The Input Map

Symbols match `SKILL.md`. The "surface and field" column is the literal platform surface; where a
field does not exist, the row says so instead of inventing one.

| Symbol | Definition | Surface and field | Read or compute | Staleness | Missing default |
|---|---|---|---|---|---|
| `B_med(sev)` | median realised payout at one severity for this program | `program_intel` `action=detail`; `payout_table` rows (`severity`, `range`, `min`, `max`, `amount`, `label`), `bounty_currency`, plus dated disclosed paid reports | lower bound of a range; cap by scope `max_severity`; require n >= 3 dated paid samples | 90 days | `PAYOUT_UNKNOWN`, program gated out |
| `B_rel` | program payout relative to the portfolio | derived: `B_med(high)` divided by the median High row of the tracked portfolio | requires at least 3 programs with a known `B_med` | 90 days | if the portfolio median is unknown, use `0.5` flagged as a prior |
| `ScopeFit` | share of your top-3 classes whose surfaces the policy allows | `program_intel` `action=detail` (`scope_summary` by asset type), `action=scope` rows (`asset_type`, `identifier`, `eligible_for_bounty`, `eligible_for_submission`, `max_severity`), plus the policy text read through `program-intelligence` | intersect the top-3 classes' surface needs with the in-scope asset types and the policy's class allow/deny list | every round start | `SCOPE_UNKNOWN`: defer the program |
| saturation state | report and duplicate counts against the thresholds | `disclosure-research` corpus counts, `program_intel` `stats.reports_received_90d`, plus your own outcomes from `list_findings` | count reports and duplicates in one denominator, convert to a per-30-day rate | 30 days | `SATURATION_UNKNOWN`: CAUTION-like for cheap classes, fail closed for expensive ones |
| `T` | program trust multiplier | `program_intel` `stats.first_response_days`, `stats.bounty_time_days`, `stats.response_efficiency_pct`, `stats.competitiveness`, `recent_events`; your own payment history | 1.00 trusted, 0.60 unknown, 0.25 hostile; drop on evidence of below-table payment, N/A on a valid report, or hostile triage | 90 days | `TRUST_UNKNOWN` at 0.60 (passes G4 weakly) |
| `Y_p` | own win rate on the program | `list_findings` (state and program) plus `hunt_memory` rows | `(wins + 1) / (wins + kills + 2)`, kills including duplicates and refutations | append-only; never decays silently | 0.5 by smoothing at zero data, and say it is prior-shaped |
| `BV` | business-value tier | program policy text, product marketing, disclosed report titles, `program_intel` scope `max_severity` and the program's own bounty tiering, the asset graph | crown-jewel questions A to D (`SKILL.md`); map tier to 3 / 2 / 1 | 180 days or on scope change | `BV_UNKNOWN`: no asset score, not a guess |
| `Re` | reachability | asset graph edges between `root_domain`, `subdomain`, `service`, `endpoint` and `app` rows in `list_assets`, plus captured traffic and disclosed URLs | maximum over paths of the product of edge confidences; two hops from an internet-facing service to an authenticated API is a typical 0.5 to 0.9 band | 30 days | score on tier alone and mark confidence low |
| `X` | precondition prior | asset `technologies` and `auth` fields, `list_assets` DSL filters, archetype table in `references/class-priors.md`, `hunt_memory` clusters | 0 to 1 band by archetype and class; adjusted by a measured stack prior | 90 days | `CLASS_PRIOR_ABSENT`: order by cost only |
| `Fr` | freshness decay | `program_intel` scope rows `added_at`, `recent_events` kinds, list row `scope_fresh_7d`, `last_change_at`; asset `last_seen` | program-level window when per-asset age is unknown; decline curve per `SKILL.md` | continuous | `FRESHNESS_UNKNOWN`: use the program window and say so |
| `D` | duplicate-risk grade | `disclosure-research` corpus, `hunt_memory` clusters and rows, `list_findings` states, program `recent_events` of kind `bounty_changed` or `scope_changed` | ordinal grade A to E by anchors; identity per `duplicate-convergence` | 14 days | `DUP_UNKNOWN`: treat as C and say so |
| `C` | cost to test | `cost_units` on `add_intent`; `hunt_memory` rows for measured effort per class on the host | ramp plus test plus report, in `cost_units` | 90 days | `COST_UNKNOWN`: the cost is a guess, confidence drops |
| `Ev` | evidence held | `list_facts` (`summary`, `detail`, `evidence`, `confidence`), `node_detail` or `get_task_node_detail`, `traffic_search` refs, task scope | 0 none, 0.5 endpoints or roles mapped, 1.0 sessions plus object ids plus schema | per task | `EVIDENCE_ABSENT`: dispatch the acquisition intent |
| `P(proof)` | probability the hypothesis can be proven with what is held | derived from `Ev`, `preconditions`, and whether the proof path is server-observable | 0 to 1 with a one-line basis | per round | 0: not dispatchable |
| coverage state | tested, blocked or unexplored per asset | coverage block in the situation (`denominator`, `tested`, `by_type`, `pct`, `status`), `list_untested_assets` (`assets`, `total`, `page`, `page_size`), `list_facts` anchors | a fact anchored to the asset is the only evidence of tested | append-only | `COVERAGE_UNKNOWN`: no stop claim, no "clean" claim |

## Program Inputs

`program_intel` has three actions and one rule: it never returns policy text, per-asset instruction
text or the raw stats blob, so a plan that needs the policy reads it through `program-intelligence`.

**`action=list`** rows carry `id`, `platform`, `handle`, `name`, `offers_bounties`, `submission_state`,
`started_accepting_at`, `scope_total`, `scope_fresh_7d`, `last_change_at`, `hunt_score`,
`has_payout_table`. Use it to shortlist; `sort` accepts `recent_change`, `name`, `score`, `newest`,
`fresh`, and `fresh_only` filters to programs with scope really added in the last 7 days.

**`action=detail`** is the layer-1 record:

- `payout_table` rows plus `bounty_currency`. `notes` may carry `no payout table` or `payout table
  could not be parsed`; both are gate failures under G2, not data quirks.
- `stats`: `reports_received_90d`, `resolved_reports`, `average_bounty_lower`, `average_bounty_upper`,
  `first_response_days`, `bounty_time_days`, `response_efficiency_pct`, `competitiveness`,
  `last_report_resolved_at`. Unknown fields are omitted, never zero-filled; an absent average is
  unknown value, not a cheap program.
- `hunt_score` and `hunt_score_factors`: 0 to 100 over five weighted factors (fresh scope 35, payout
  20, competition 20, responsiveness 15, access shape 10), banded prime, good, thin, cold at 70, 45
  and 20. It is a freshness-weighted ordering aid, not an EV, and it is never multiplied into
  `EV_round`.
- `scope_summary`: map of asset type to `{count, bounty_eligible, samples}` with at most five clipped
  sample identifiers per type. It is enough to compute `ScopeFit`; it is not an asset inventory.
- `recent_events`: `kind`, `summary`, `created_at`, at most ten. Kinds include `first_seen`,
  `scope_baselined`, `launched`, `paused`, `reopened`, `scope_changed`, `policy_changed`,
  `bounty_changed`, `invited`. `scope_baselined` anchors history and is never news; `scope_added` and
  `scope_removed` arrive inside `scope_changed` summaries and payloads.
- `started_accepting_at` gives `Fresh_p`; `submission_state` other than open means the program cannot
  accept a result; `scopes_synced_at` tells you how stale the scope itself is.

**`action=scope`** is the asset list, paged to 200 by default 50, with `asset_type` as a substring
filter (`url`, `api`, `smart`, `apple`). Rows carry `asset_type`, `identifier` (clipped to 120
characters), `eligible_for_bounty`, `eligible_for_submission`, `max_severity`, `added_at`. This is the
only per-asset `added_at` in the platform: it is the freshness source of record.

## Asset Inputs

`insert_assets` accepts six types with required fields: `root_domain` (`domain`), `subdomain`
(`domain`), `ip` (`ip`, an address and not a host name), `app` (`app_name`), `service` (`url` for
HTTP, or `service_name` plus `port` plus at least one of `ip` and domain) and `endpoint` (`url` plus
`method`). Optional fields that become scoring inputs: `status_code`, `content_length`, `page_title`,
`technologies`, `auth`, `params`, `open_ports`, `bundle_id`, `company_id`, `record_type`,
`record_value`.

`list_assets` queries the scoped store by DSL over `domain`, `root_domain`, `ip`, `url`,
`page_title`, `icp`, `service_name`, `app_name`, `method`, `service_type`, `record_type`,
`technology` (fuzzy or exact), `port`, `status_code`, `company_id`, and by `type`
(`root_domain|ip|subdomain|app|service|endpoint`). Use it for slices the untested view cannot express,
for example every endpoint with a `GET` method on one host.

`list_untested_assets` returns `{assets:[{id,type,label}], total, page, page_size}` for assets in this
task and its directly linked tasks that no fact anchors yet. `total` is the honest backlog size; the
labels are display strings, so always take `id` from this list, never the label.

The freshness gap is real and must be written around. Asset rows carry `last_seen`, not a created or
first-seen date, so "this asset is 3 days old" is usually not knowable. Read freshness from the
program instead: scope `added_at` on the matching scope row, `program_intel` `recent_events`, and the
list row's `scope_fresh_7d`. When the asset has no matching scope row, its age is
`FRESHNESS_UNKNOWN`, and using the program window is a stated approximation, not a measurement.

## Evidence Held

- `list_facts` returns this task's facts: `summary`, `detail`, `evidence` (one line of key evidence),
  `confidence` (`observed` or `inferred`). "Held" means a fact exists with the artefact named, not
  that a worker once mentioned it.
- `get_task_node_detail` and `node_detail` read one node in full, including confidence and evidence.
- `list_findings` lists this task's and directly linked tasks' findings, compact: id, task, intent,
  vuln class, severity, summary, state. `list_task_findings` is the per-task view when several tasks
  run in parallel. Linked-task rows are read-only and inherited.
- `hunt_memory` recalls cross-task memory by `host` or `root_domain` (optionally `vuln_class`,
  `only_dead_ends`, `only_worked`, `clusters_only`, `limit`). Rows carry attempts, successes,
  failures and the last note; `clusters` aggregate the same evidence by technique family, and the
  cluster totals are the honest read of whether a direction is dead. The tool states its own limit:
  memory is guidance, not proof, so it lowers a prior and never closes a hypothesis.
- `traffic_search`, `traffic_get` and `traffic_blob` supply the concrete requests behind a claim: a
  session proof, an object-id list, a refusal that shows a control firing.
- `list_task_worker_traces`, `search_task_worker_traces` and `get_task_worker_trace` are the last
  resort when a fact looks inconsistent with what a worker reported.

`Ev` is graded from artefacts: 0.5 for a mapped endpoint inventory or a role map, 1.0 only when a
session, an object id and a schema are all held. Claiming 1.0 without naming them in `evidence_held`
is a discount on a guess.

## Coverage and Stops Ledger

Read the coverage block from the situation, not from intuition. `denominator` counts scoped assets
plus assets anchored by this task or a directly linked source; `tested` counts those anchored by a
fact; `by_type` gives `{type, total, tested}` for root_domain, subdomain, service, app, endpoint and
ip; `pct` is `tested / denominator` and is a floor; `status` is `scope not anchored` exactly when the
denominator is zero. With the coverage feature off, none of these keys exist and
`list_untested_assets` is unavailable: decide from assets and facts and say the metric is absent.

Three states, one rule: tested-clean and tested-blocked both require a fact anchored to the asset;
unexplored is the absence of one. Unknown is not clean. The ledger cannot give per-class or
per-principal coverage, cannot see unregistered surface, and cannot distinguish "probed clean" from
"noted but not tested". `coverage-and-stops` owns the semantics; the scoring consequence is that a
REFUTED cell zeroes the cell's EV, a BLOCKED cell keeps the asset and defers the class, and neither
of them is a claim about the asset as a whole.

## Duplicate Identity and the Pre-Spend Estimate

Identity is the work of `duplicate-convergence` and is consumed here in one line: two reports are
duplicates when the same control failed and one fix covers both. The identity tuple is failed
control, component, endpoint and operation, enabling authorization failure, primitive, prerequisites,
impact and fix shape; URL, title, severity and class are never identity.

The pre-spend estimate is this skill's input, and it is graded, never measured: the A to E anchors in
`SKILL.md`. Feed it from disclosed corpus volume on the host family, `hunt_memory` clusters that
already show the same technique on the host or its siblings, your own duplicate outcomes on the
program, and whether the class is one the industry files routinely. Root-cause grading matters most
exactly where the corpus is loudest: "same class, different root cause" is a distinct report, and a
grader that keys on class alone discards real findings.

## Saturation Inputs

Three counts are needed and they rarely arrive together:

1. reports filed against the program in the window, from `program_intel` `stats.reports_received_90d`
   or a disclosure corpus count;
2. duplicates among them, which is usually not published, so it is inferred from researcher comments,
   your own filed outcomes and the program's `recent_events`;
3. your own participation, from `list_findings` states and `hunt_memory`.

`disclosure-research` supplies the corpus that makes counts 1 and 2 comparable, and its documented
biases travel with the number: class frequency is not prevalence, corpus size is not coverage, origin
concentration is not diversity, and disclosed is not submitted, and submitted is not paid. When only
one of the three counts exists the verdict is `SATURATION_UNKNOWN`; do not compute a ratio from one
number.

## Program Trust Inputs

Trust is read from responsiveness and from payment behaviour, not from brand:

| Signal | Source | Effect on `T` |
|---|---|---|
| first response time | `stats.first_response_days` | fast and stable supports 1.00 |
| time to bounty | `stats.bounty_time_days` | long latency discounts every row it pays |
| response efficiency | `stats.response_efficiency_pct` | low efficiency with old resolved reports reads as hostile |
| competitiveness band | `stats.competitiveness` | a percentile band, not a researcher count; use it as pressure, not as a rate |
| your own payouts | `list_findings` plus recorded amounts | paid below table, or N/A on a valid report, forces a drop |
| change history | `recent_events` kinds `policy_changed`, `bounty_changed`, `paused`, `reopened` | a reopened or re-tiered program is re-read, not remembered |

## Derived Quantities and Units

`cost_units` is the platform's intent unit and the only cost unit the plan may use: 0.5 for one cheap
request, 1 for one probe round, 2 for a multi-step chain, more for bespoke infrastructure. Hours are
derived from `hunt_memory` measurements and mapped, never asserted.

`h_cost` is an operator input: the price of one `cost_units` as a fraction of the program's High row.
It is a policy, not a measurement, and it is written beside the EV. Unset, EV is reported gross and
cost separately.

`B_rel` is a ratio and keeps the log dimensionless. Row multiples keep EV currency-free: an EV of
0.049 High-row units means 4.9 percent of one High payout, which orders correctly and claims nothing
about money.

## Missing-Data Matrix

| Token | Blocks | Allowed fallback |
|---|---|---|
| `PAYOUT_UNKNOWN` | G2 and every currency claim | order by cost and evidence quality only |
| `SCOPE_UNKNOWN` | G1 and any dispatch | defer the program until the policy is read |
| `SATURATION_UNKNOWN` | G3 | CAUTION-like for cheap classes, fail closed for expensive ones |
| `TRUST_UNKNOWN` | nothing by itself | `T` 0.60 and low confidence |
| `BV_UNKNOWN` | the asset score | no score; a tier guess is an invented input |
| `FRESHNESS_UNKNOWN` | `Fr` | program-level window, stated |
| `DUP_UNKNOWN` | `D` | grade C and say so |
| `COST_UNKNOWN` | `cost_units` | order by value and evidence, confidence low |
| `EVIDENCE_ABSENT` | `P(proof)` | dispatch the acquisition intent |
| `COVERAGE_UNKNOWN` | stop claims and clean claims | report the gap as unexplored |
| `CLASS_PRIOR_ABSENT` | `Cl` and the class ordering | order by cost and evidence, name the absence |

## Reading Order for One Planning Round

1. `program_intel` `action=list` with `bounties_only=true`, sorted by `score` or `fresh`, narrowed by
   `query`. Keep at most ten.
2. `program_intel` `action=detail` for each candidate: gates G1 to G4, `hunt_score` as a sanity check,
   `recent_events` for freshness.
3. `program_intel` `action=scope` for the chosen program, filtered by the asset type that matters.
4. `list_assets` for the slice that matches the top classes; `list_untested_assets` for the backlog
   the round will actually spend on.
5. `list_findings` for this task and linked tasks, then `hunt_memory` per host with
   `clusters_only=true` first. A repeated dead end is budget spent for nothing.
6. `disclosure-research` for the class mix and recency, producing the saturation counts and their
   denominators.
7. Compute the scores, write the plan rows, append at most four the round can afford, and record the
   refusals with their tokens.

Budget the reads: list and detail are cheap and bounded, scope is one page unless the filter is
narrow, and disclosure mining is the expensive step. Do not mine a corpus to score a program that
already failed G2.

## Platform Gaps No Input Closes

- No public duplicate count per program. Saturation is inferred, and named as inferred.
- No per-asset creation date. Freshness is program-level unless a scope row carries `added_at`.
- No per-class or per-principal coverage. The ledger counts assets, not cells.
- No payout elasticity. `BV` is an ordering device and never converts to currency.
- No calibrated accept rate per class on this install until 20 or more outcomes per class exist.
- No competitor arrival rate and no cost-of-review field. Both are named assumptions.
- No realised-median payout unless a dated disclosed-paid sample exists; a table row is a cap.
