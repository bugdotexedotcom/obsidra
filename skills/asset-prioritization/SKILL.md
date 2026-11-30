---
name: asset-prioritization
category: methodology
description: This skill prioritizes the program, asset, class and intent worth the next budget by scoring payout band, saturation, duplicate risk, freshness and cost into an expected value band that orders a hunt plan without pretending to forecast it.
aliases: [hunt-economics, asset-ranking, prioritization-model, ranked-plan, ev-model]
depends_on: [program-portfolio-triage, asset-value-and-duplicate-risk, program-intelligence, duplicate-convergence, coverage-and-stops, hunting-decision-logic]
---

# Asset Prioritization and Hunt Economics

Prioritization is a gate-then-score pipeline, not a gut ranking. Each layer gates before it scores
and gates fail closed: a program with no dated payout sample is dropped before any number is
computed, so a headline bounty cannot buy past missing data. Four decisions follow, mapped to layers 1
to 4 in order: report selection (which program could pay), asset selection (which surface), class
selection (which class survives triage and pays), and intent selection (which test to dispatch).

A report's submittability is a fifth decision, owned by `triage-validity` and `kill-signals`. Inputs
and defaults: `references/scoring-inputs.md`; priors: `references/class-priors.md`. When inputs
disagree, `hunting-decision-logic` rules.

## When to Use

- Start of a round: turn a discovered asset graph into a ranked dispatchable plan.
- Programs, assets or classes compete for one budget and the order must be written down.
- A spend returned only duplicates or nothing: re-derive the order, do not respend.

## When Not to Use

- One obvious target with one obvious class: score it in a line and hunt.
- Reporting, triage or dedup of a finished finding: `triage-validity`, `kill-signals` and
  `duplicate-convergence` own those gates.

## Layer 1 - Program Gate

| Gate | Pass condition | Fail-closed outcome |
|---|---|---|
| G1 scope fit | at least 0.60 of your top-3 classes have in-scope surfaces | `SCOPE_UNKNOWN` or excluded: defer, do not hunt |
| G2 payout band | the program's own table has the provable row, and 3 or more dated disclosed paid reports (or a platform median) set the band | `PAYOUT_UNKNOWN`: gate out, whatever the headline says |
| G3 saturation | GO or CAUTION under the thresholds | STOP or ABORT: no asset there scores above zero |
| G4 trust | trust multiplier T at least 0.60 | `TRUST_UNKNOWN` sits at 0.60; hostile evidence fails |

- Read the band with `program_intel` `action=detail`: `payout_table` rows carry `severity`, `range`,
  `min`, `max`, `amount`, `label` plus `bounty_currency`; a range gives its lower bound, and
  `max_severity` caps it first. Parsing: `program-intelligence`.
- Sample size is a gate: n below 3 is `PAYOUT_UNKNOWN`, and another program's median is no
  substitute. The notes `no payout table` and `payout table could not be parsed` are failures.
- `TABLE_ONLY` is an explicit reduced-confidence basis, not a silent fail: a program whose own
  table exists but has no dated paid sample passes G2 only for ordering and for cheap single-unit
  checks, and its plan records basis `TABLE_ONLY` with no currency median claimed. When a paid
  sample or a platform median is acquired, recompute the band and the gate.
- Saturation counts disclosed volume plus your own filed and duplicate outcomes, with the
  denominator beside the verdict: a 43 percent duplicate rate among dedup-gated reports and a 4
  percent paid rate in one program's funnel are different populations.

Ordering inside the passing set only:

```
P_score = ln(1 + B_rel) * Y_p * Sat * Fresh_p * T
B_rel   = B_med(high) / median High row across the tracked portfolio
Y_p     = (wins + 1) / (wins + kills + 2)     Laplace-smoothed own history
Sat     = 1.00 GO | 0.55 CAUTION
Fresh_p = 1.00 / 0.80 / 0.55 / 0.35 for program age <=30d / <=180d / <=2y / older
T       = 1.00 trusted | 0.60 unknown | 0.25 hostile
```

`B_rel` is a ratio on purpose: a log over currency would score one program differently in two
currencies. `P_score` orders programs, never enters `EV_round`; its constants are stated priors.

## Layer 2 - Asset Score

Score the cell (asset, class), not the asset:

```
A       = (BV * Re * X * Fr) / C_eff
C_eff   = C * (1 - 0.40 * Ev)      evidence held cuts cost, never raises value
A_final = A * (1 - D)              duplicate grade multiplies in
```

| Term | Definition | Values |
|---|---|---|
| `BV` | business-value tier | 3 / 2 / 1 for Tier 0 / 1 / 2 |
| `Re` | reachability: max over paths of the product of edge confidences | 0 to 1 |
| `X` | does the class's precondition exist on this stack | 0 to 1 |
| `Fr` | freshness decay | 1.00 <=7d, 0.75 <=30d, 0.50 <=90d, 0.30 older, 0.90 if scope changed <=14d |
| `C` | cost to test in `cost_units` | 0.5 one request, 1 one probe round, 2 a chain |
| `Ev` | evidence held | 0 none, 0.5 endpoints or roles mapped, 1.0 sessions plus ids and schema |
| `D` | duplicate-risk discount | A 0.05, B 0.15, C 0.35, D 0.60, E 0.85 |

`X` is not the class acceptance rate: that is triage survival (Layer 3), while `X` asks whether
the class is testable here. One number in both places double-counts a prior.

### Crown-jewel tiers, and why reachability may not inflate them

`BV` comes from the crown-jewel questions, answered from the policy text, the product's
marketing, disclosed titles and the asset graph. The defender form asks eight; the hunter form
keeps four:

```
A sensitive data (PII / payment / health / IP)?   B revenue-critical process?
C regulatory exposure?                            D secrets or high privilege?
any Yes to A-D -> Tier 0 (BV 3); else 2-4 Yes -> Tier 1 (BV 2); else Tier 2 (BV 1)
```

E to H are demoted out of `BV` into `Re` and a tie-breaker: folding them in promotes every CDN-fronted
marketing site to Tier 1. A Tier 2 asset at `Re` 1.0 does not outrank a Tier 0 asset at `Re` 0.4; if
it does, `C_eff` or `D` is the recorded reason. `asset-value-and-duplicate-risk` owns the tier table;
disagreement with the program's tiering is logged as mispricing or a trap.

### Freshness

Decay is qualitative, so the `Fr` multipliers are a calibration. In 0-48 h sweep auth flows,
primary object ids and obvious injection; day 7, roles and permissions; day 30, logic and chains; day
90, enter only with a domain moat. Read the window from `program_intel` scope
rows (`added_at`), `recent_events` and `scope_fresh_7d`. Assets carry `last_seen`, not a first-seen
date, so per-asset age is often `FRESHNESS_UNKNOWN`: use the program window and say which.
`scope_added` resets freshness; `scope_readded` does not.

### Evidence-held discount, cost, duplicate grade

Held sessions, ids, roles and schema cut `C` by up to 40 percent and never raise
`A`: a provable hypothesis is cheaper, not more valuable. An unsupported `Ev` discounts a guess. Cost
is `cost_units` from `add_intent`, never minutes, split into ramp, test and report; report cost is
real and is the line most plans omit, at 1 to 2 units per filed finding. `hunt_memory` effort per
class maps to `cost_units` where measured.

`D` is an ordinal grade, not a probability, and it is root-cause based (anchors and identity:
`references/scoring-inputs.md`, `duplicate-convergence`):

| Grade | Anchors, any two | `D` |
|---|---|---|
| A cold | program <=30d; <=5 disclosed; no prior host-family findings; non-obvious class | 0.05 |
| B cool | 30-180d; 6-15 reports; modest class prior; no sibling wins | 0.15 |
| C warm | 15-30 reports; 1-2 host-family findings; obvious class on a primary host | 0.35 |
| D hot | over 30 reports or 15 duplicates; near-identical root cause filed or disclosed | 0.60 |
| E burned | your own self-duplicate under the pivot test; zero-payout class | 0.85 |

## Layer 3 - Class Ranking

```
Cl = Accept(class) * RevShare(class) * Fit(class, archetype) * (1 - SatClass)
```

`Accept` is triage survival: the share of reports in that class not rejected, duplicated or
downgraded to informational. `RevShare` is relative payoff: what the class paid when it paid, as an
index against the highest-paying class, never currency. They disagree usefully, so pick a horizon:
cash-flow orders by `Accept`; expected-value by `Accept * RevShare`, which pushes authorization
classes up and RCE to a moonshot.

| Archetype | First | Second | Third |
|---|---|---|---|
| SaaS / multi-tenant | idor (BOLA) | bac-bfla (role and tenant) | secrets in bundles |
| API-first / GraphQL | mass-assignment (BOPLA) | idor on query arguments | bfla on mutations |
| Ecommerce | business-logic (price, qty, coupon) | idor on orders | race on redemption |
| Fintech / payments | auth-bypass (step-up, MFA) | idor on statements | race on transfers |
| Cloud / infra | ssrf to metadata and credentials | storage misconfig with data | ci-cd secret exposure |
| Mobile | idor on the mobile API | webview bridge | secrets in the artifact |
| AI / LLM | prompt and context injection | agent authorization beyond grant | model output handling |

Bands, sample sizes, the stack veto table and calibration are in `references/class-priors.md`. Two
rules override it: a low stack win rate means obvious attacks are exhausted, so it redirects to
logic and race, not to "secure"; and a zero-payout class is not tested.

### The saturation pivot rule

A saturated class on an asset means variants or sibling surface, never abandonment of the asset.
A pivot must change at least two dimensions of the cycle key or add a new evidence source:

```
cycle key = (deployment, host family, protocol, API version,
             identity/role pair, tenant/object type,
             function/verb, property/sink)
```

A new payload encoding or a re-phrased hypothesis is not a pivot.

## Layer 4 - Intent Selection and the Ranked Plan

```
I = A_final * Cl * P(proof | evidence) - ReportCost
```

`P(proof | evidence)` is whether the hypothesis can be proven with artefacts already held: BOLA with
two sessions and an object-id list scores high, and without a session near zero. When `P(proof)` is
below what one round of acquisition could reach, dispatch the acquisition intent and price it as
cost. Every dispatched row is a record; a missing field blocks dispatch:

| Field | Why it exists | When missing |
|---|---|---|
| `plan_id`, `program`, `program_gate` | provenance and the Layer-1 basis | no gate object, no dispatch |
| `asset`, `asset_type`, `asset_id` | a real store row, not prose | drop the row |
| `asset_tier`, `reachability` | the `BV` claim and the path | `BV_UNKNOWN`: no score |
| `class` | joins the row to its prior and `vuln_class` | `CLASS_PRIOR_ABSENT`: cost only |
| `hypothesis` | one falsifiable sentence naming the boundary | not dispatchable |
| `payout_band` | claim, basis (`DISCLOSED_PAID`, `PLATFORM_MEDIAN`, `TABLE_ONLY`, `PAYOUT_UNKNOWN`), n, as_of | cost and evidence ordering |
| `duplicate_risk` | grade, basis, checked_at | `DUP_UNKNOWN`: treat as C |
| `cost_units` | ramp, test, report | `COST_UNKNOWN`: a guess |
| `p_proof`, `evidence_held` | provable versus aspirational | `EVIDENCE_ABSENT`: dispatch acquisition |
| `preconditions` | `held`, `acquirable`, `not held` | not held is BLOCKED, never refuted |
| `stop_rule`, `success_action`, `failure_action` | set before dispatch | no stop rule, no dispatch |
| `pivot_if_saturated` | at least two cycle-key dimensions | one dimension is a non-event |
| `confidence`, `review_trigger`, `dispatch_verdict` | why believed, when to revisit, why refused | an unexplained refusal surprises later |

## Saturation Arithmetic and Its Provenance

| Verdict | max reports | max duplicates | Action |
|---|---|---|---|
| GO | 5 | 2 | hunt |
| CAUTION | 15 | 8 | hunt cheap classes only, front-loaded |
| STOP | 30 | 15 | do not start a new angle |
| ABORT | 999 | 999 | leave |

They came from one recorded failure: a run of 565 filed reports returned 241 duplicates (43
percent), 32 accepted (6 percent) and 253 rejected (45 percent), fixed by "pick fresh programs, not
heavily hunted ones". One operator, one strategy, one period: every constant here is a prior to
recalibrate on this install's data. State the denominator beside the verdict and use a per-30-day rate;
with only one of the two counts the verdict is `SATURATION_UNKNOWN`, which behaves like CAUTION for
cheap classes and fails closed for expensive ones. Recalibrate from `list_findings` and
`hunt_memory` outcomes by class (clusters carry attempts, successes, failures), at 20 or more per
bucket.

## Expected Value, Presented Honestly

```
EV_round = sum_i [ P_i * B_med(sev_i) * (1 - D_i) ] - H_round * h_cost
P_i      = Accept(class_i) * X_i * P(proof|evidence)_i * (1 - P_report_reject_i)

`P_report_reject` defaults to 0.10, so the multiplier is 0.90, until this install has its own
report outcomes; it is a stated prior, never a measured rate.
```

`B_med(sev)` is the program's own median realised payout at that severity, never a headline and
never another program's number. `h_cost` is the operator's price of one `cost_units` as a fraction
of the program's High row, an explicit input, not a constant; unset, it means report gross EV and
cost separately and invent no conversion.

Report p25 / p50 / p75 with the assumptions named, labelled an ordering device: never calibrated here,
its constants rest on samples as small as one, and its downside clusters because dry stretches are
serial. The currency rule is absolute: the program's payout row is the only currency source, so
everything here is a symbol (`B_med`, `B_rel`), a band or a fraction of a row.

## Budget, Stopping and Comeback Triggers

A round is a fixed spend of `cost_units` across phases, with reporting a real line: near 15 percent
ramp, 25 percent cheap-class sweep, 45 percent ranked intents, 15 percent reporting.

| Trigger | Reading | Action |
|---|---|---|
| one dry cycle on a direction | an angle ended, not the asset | next angle, same asset |
| two rounds with EV under cost, no grade gain | negative for now | park, unblocker named |
| program reaches STOP | 30 reports or 15 duplicates | no new angle there |
| coverage observed, eligible queues empty | exhausted | close the asset, record the matrix |
| trust collapse (paid below table, N/A on a bug) | rows discounted | drop to CAUTION or out |

BLOCKED (missing precondition), REFUTED (disproved) and UNTESTED are three states, and only the middle
one is evidence a surface is clean. Comeback triggers: scope added or edited; a new sibling host in a
family that already won; a launch window; a payout row raised; a new session or tenant; a class
repriced by drift; a coverage gap closed that raises `P(proof)`. Not triggers: a new payload, a new
template, a disclosed report on a different program, and a hunch.

## Worked Example

An invented plan for the arithmetic only; no record is quoted. The payout row is carried as
`B_med(high) = 1.0` High-row unit, so EV below is a fraction of one High payout. Program A passes all
four gates: scope fit 0.75, a High row sample above n=3, GO, trust unknown at 0.60.

| Cell | BV | Re | X | Fr | C | Ev | C_eff | D | A_final |
|---|---|---|---|---|---|---|---|---|---|
| api.example.com / idor | 3 | 0.90 | 0.35 | 0.75 | 2.0 | 0.5 | 1.60 | 0.15 B | 0.377 |
| admin.example.com / idor | 3 | 0.50 | 0.35 | 1.00 | 4.0 | 0.0 | 4.00 | 0.05 A | 0.125 |
| legacy.example.com / idor | 1 | 0.80 | 0.35 | 0.50 | 1.0 | 1.0 | 0.60 | 0.35 C | 0.152 |

```
api:    A = (3 * 0.90 * 0.35 * 0.75) / 1.60 = 0.443;  A_final = 0.443 * 0.85 = 0.377
legacy: A = (1 * 0.80 * 0.35 * 0.50) / 0.60 = 0.233;  A_final = 0.233 * 0.65 = 0.152
admin:  A = (3 * 0.50 * 0.35 * 1.00) / 4.00 = 0.131;  A_final = 0.131 * 0.95 = 0.125
```

Ranked with the two-axis rule: api beats legacy by 2.5x, a confident order; legacy and admin differ by
1.21x, which is noise, so declare a tie and break it on `C_eff`. The cheap, slightly stale Tier 2
asset beats the expensive fresh Tier 0 asset on cost and evidence.

| Intent | P(proof) | P_i | D | EV (High-row) | cost_units |
|---|---|---|---|---|---|
| 1 api / idor | 0.70 | 0.19 * 0.35 * 0.70 * 0.90 = 0.0419 | 0.15 | 0.0356 | 4.5 |
| 2 legacy / idor | 0.55 | 0.19 * 0.35 * 0.55 * 0.90 = 0.0329 | 0.35 | 0.0214 | 3.0 |
| 3 admin / acquire principal | n/a | not priced as a bug | n/a | not claimed | 1.0 |

Intent 3 is the fourth layer in action: admin has no session, so the provable step is acquiring a
principal, with no EV claim.

One parked row: payments.other-example.net on Program B, parked at Layer 1, cost 0. It has a large
headline row but no dated disclosed-paid sample (n=0), so it is `PAYOUT_UNKNOWN` and fails G2; at 34
filed reports and 17 duplicates it is also STOP under G3. Two gate failures, both recorded.

Round EV with `H_round` = 8.5 `cost_units` and `h_cost` = 0.001 of the High row:

```
p50 = (0.0356 + 0.0214) - (8.5 * 0.001) = 0.0485
p25 = p scaled 0.6, each grade one worse  -> 0.016
p75 = p scaled 1.3, each grade one better -> 0.080
```

Recorded falsifier: api loses first place if its grade reaches E (`A_final` 0.066, under legacy's
0.152) or if `X` falls below 0.14. Both are checkable in one round.

## Prediction Honesty

| Trap | What it does | What changes in the plan |
|---|---|---|
| One-operator corpora | priors confounded with one skill and industry | carry operator and program counts |
| Survivorship | disclosed means published and paid, so bands skew up | treat bands as upper estimates |
| Table vs realised median | headline and "up to" rows are caps | use disclosed amounts, else mark a cap |
| Stale scope | edits and caps invalidate an older plan | re-read scope each round |
| Diffuse denominators | paid, duplicate and acceptance rates differ | write the denominator always |
| Base-rate drift | rates move, AI volume pushed them hard | decay rates older than 12 months |
| Class is not duplicate | same class, different root cause is distinct | grade `D` on root cause |
| Payout elasticity | `BV` assumes a Tier 0 hit pays more, unproven | keep `BV` an ordering device |

When a number cannot be defended the row says `PAYOUT_UNKNOWN`, `DUP_UNKNOWN`,
`FRESHNESS_UNKNOWN`, `COVERAGE_UNKNOWN` or `CLASS_PRIOR_ABSENT`, orders on what is left and declares
the weaker basis. Refusing to estimate is valid; silent estimation is not.

## Anti-Patterns

- Ranking by headline bounty before the payout gate, so an unpublished program outranks a payer.
- Multiplying the class acceptance rate into both `X` and `Cl`.
- Scoring a saturated class as zero instead of pivoting the cycle key.
- Grading duplicate risk by class, which discards findings, or by nothing, which files duplicates.
- Reporting a point EV, or an EV in currency not taken from this program's row.
- Dispatching a hypothesis whose precondition is not held, or dropping a row silently.
- Pricing a scanner hit or an undiffed 200 as a finding: a false positive that raises the tier.

## Handoff

`hunting-decision-logic` arbitrates conflicts and owns pursue, pivot, park and stop.
`program-portfolio-triage` owns the program gate and shortlist. `asset-value-and-duplicate-risk` owns
value tiers and the intent-field contract. `program-intelligence` owns payout parsing, `max_severity`,
HuntScore and rejection-to-next-intent. `coverage-and-stops` owns coverage and checkable stops.
`duplicate-convergence` owns identity; `disclosure-research` saturation mining; `research-provenance`
claim grades; `prerequisite-validation` the held and blocked vocabulary. Inputs:
`references/scoring-inputs.md`, priors `references/class-priors.md`.

## Calibration and Inference Marks

Inference here: freshness constants, trust values, the 0.40 evidence discount, the `D` values, the
archetype priors, the round-phase percentages and `h_cost`. One-operator measurements with n attached:
acceptance rates, the payoff index, stack win rates and saturation thresholds, in
`references/class-priors.md`. Install data overrides a prior, and the contradiction is recorded.
