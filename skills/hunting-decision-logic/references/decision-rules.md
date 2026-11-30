# Decision Rules: The Arbitration Register

This file is the one place where two skills that disagree are reconciled. It does not restate their
tables; it names the ruling and the skill that owns the mechanics behind it. A skill or a worker that
finds a conflict cites the ruling here instead of picking locally.

## How Rulings Work

Precedence, highest first:

1. Safety, scope and program policy. Nothing below can authorise load, forbidden classes, real users, or
   out-of-scope assets.
2. Proven capability and observed target state. A claim about the target loses to an observation of it.
3. The owner-skill gate for the artefact it owns: `prerequisite-validation` for prerequisites,
   `duplicate-convergence` for identity, `research-provenance` for source grade,
   `independent-triage-gate` for the submit verdict.
4. The budget and ordering rules in this file.
5. Local heuristics inside other skills. Where a local rule conflicts with 1 to 4, the higher rule wins
   and the local rule is superseded on that point only.

Rulings are not preferences. A ruling changes only by evidence that the ruling itself is unsafe or
unworkable, recorded with `record_fact` and named in the review; a route that simply dislikes a ruling
does not reopen it.

## Decision Table

| Situation | Signals | Decision | Why |
|---|---|---|---|
| A mechanism is stated and a new prediction from it came true | causal grade, an observation you did not have before | pursue, and open a child hypothesis | causal is the only grade that licenses "and then" |
| The control denies where the hypothesis predicted allow | negative control passes, crossing fails | pivot the axis, not the payload | the assumption is dead; payloads retest the same assumption |
| The control is missing, unclear, or run after the crossing | no benchmark, no random-path control, a 200 undiffed | stop the line until the control exists | an uncontrolled crossing is a coincidence waiting to be deduped |
| Two rounds pass with no new artefact | no new fact, shape, mechanism or evidence | pivot or park | information gain is the budget unit, not elapsed time |
| A path is blocked by identity, scope or policy | no second tenant, no admin, forbidden action | park with the exact unblocker | blocked is not disproved; a real user or employee is never a substitute |
| A defense covers the class and no bypass is held | a defence record with a mechanism | record it, then skip that class or test a named bypass | one failed probe is not proof, and a defence gap is not a severity upgrade |
| A duplicate signal appears | same control already paid, published, fixed, or reported by you | stop the line, attach as evidence, split only if the control differs | identity is the control failure plus the fix |
| The round's cost units are spent | the round budget is exhausted | stop the round with the frontier written | the next round reads the frontier, not your memory |
| The asked-for impact is observed and evidenced | final postcondition is the paid impact class | stop hunting and go to the report gate | more requests add risk to evidence you already hold |
| A 429 appears | any rate-limit response | stop the whole host window, record blocked | policy outranks the hypothesis; no retry, rotation or tool swap |
| The only proof left is destructive or load-dependent | degradation, availability, resource exhaustion | park as tested-blocked | non-destructive proof wins; availability is out of bounds by default |
| The last hop needs a capability the engagement will never hold | blocked prerequisite on the final edge | report the proven prefix, park the hop | a conditional chain is not a finding |
| The client is the only source of the intended rule | bundle predicates, price maths, feature flags, state names | treat it as a hypothesis generator, never as proof | a client-derived rule is proven only when the server enforces or fails to |
| A public report suggests a test | a mechanism and a precondition set | run the transferability test first, then derive one axis | a restatement teaches nothing and a mechanism without the target property is not yours |
| The payout row for the class is unknown | no matching program row | order by cost and evidence quality, and say so | an invented payout corrupts the ordering it feeds |
| A variant shares the precondition and expected failure of one already tested | same control, same fix, same expected failure | stop the variant battery | the sixth test adds surface, not information |
| A new asset appears in scope | scope change, new host, sibling backend | re-read scope and `max_severity`, price it fresh | scope rows are permissions, not conclusions carried over |
| The task's goal is met earlier than expected | the goal's acceptance condition is satisfied | stop and hand off | finishing early is a budget win, not a reason to keep probing |

## Evidence Grading for Your Own Experiments

`research-provenance` grades a claim's source, A to D. The grades below describe what your experiment
licenses on this target, and neither rubric substitutes for the other. A grade-A source describing an
untested bug is still `inferred` here.

| Grade | Definition | Supports | Does not support |
|---|---|---|---|
| observed | seen directly in tool output and reproducible from the same request and state | a fact; a report sentence; a chain hop | a mechanism you have not stated |
| inferred | read from symptoms; the confirming prediction has not been run | the next experiment; a lead; an intent | a report sentence; a chain hop |
| causal | you can state the server-side mechanism and a new prediction derived from it came true | the next hop, "and then ..." | impact you did not observe |

Recording: the first two map to `record_fact`'s confidence values (`observed`, `inferred`). A causal
result is recorded as `observed` at the moment its confirming prediction is seen, with the mechanism in
the detail so the derivation survives the context reset.

Two durability requirements sit under the grades:

- The proof reads state from a server-authoritative surface. A rendered value, an optimistic UI update,
  or a response that echoes the request is not a state read.
- The delta survives a fresh session with a fresh token, read through a different surface than the one
  that produced it. A value that exists only in the session that created it is a session artefact.

Never submit below a causal final hop. The most common failure is promoting a status code, an echo, or a
one-off race win into a state change; the gate is the evidence, not the narrative.

## Pivot Rules

A pivot changes one axis and keeps the evidence:

| Axis | Pivot when |
|---|---|
| surface | the same object is reachable through another endpoint, client or protocol |
| actor | the same action should be tested from another role, tenant, or identity state |
| key | the operation may be keyed differently than assumed (user, session, object, tenant) |
| storage | the state may live somewhere else (DB, cache, session, client token) |
| ordering | the sequence may admit re-entry, replay, skip or interleave |
| transport | the same semantic request exists over another method, version or encoding |
| class | the invariant that failed implies a different class skill owns the test |

Pivot, park and stop are different. A pivot keeps spending on the same object. A park keeps the
hypothesis and names the unblocker. A stop ends the route or surface and writes the decision fact.

Granularity matters, because the research corpus uses one number for two scopes:

- One killed hypothesis ends that exact angle: a lost concurrent pair with no deviation ends that
  fingerprint, and re-opening it requires a mechanism change or a new evidence source.
- A surface is dry only when distinct mechanisms are exhausted, not when attempts are. The studied floor
  is six distinct killed hypotheses; below it, "nothing here" is a feeling. `coverage-and-stops` turns
  the claim into coverage.
- A route earns its next round only by returning a new artefact. Two consecutive rounds without one is
  the pivot trigger, regardless of the clock.

Reopening a parked or blocked path requires new evidence that changes its mechanism or its assumptions.
A different payload string is not new evidence.

## Stop Rules

One budget authority: the round budget, recorded as facts and cost units. Time is not an authority. The
absolute clocks in `exploit-maturity`, `research-pivots` and `black-box-dynamic-orchestration` are
superseded as stop rules; they survive only as gentle reminders, never as the reason a route ends.

The adopted set:

| Rule | Statement |
|---|---|
| Information gain | a route with no new artefact for two rounds pivots or parks |
| Angle exhaustion | a dry angle ends that fingerprint; reopening needs a mechanism change |
| Surface dryness | distinct killed mechanisms, with six as the studied floor, not a count of attempts |
| Safety circuit | any 429 stops the host window; no retry, rotation, re-timing or tool swap |
| Policy block | a forbidden action parks the hypothesis; the bar is never weakened to fill a quota |
| Non-destructive | load, degradation and availability pressure are out of bounds unless the program explicitly allows them and the plan is reviewed |
| Unprovable hop | a blocked final hop parks the chain and reports only the proven prefix |
| Goal met | the goal's acceptance condition ends the hunt for that goal |
| Budget | the round's cost units, then stop and leave the frontier written |

`coverage-and-stops` owns the checkable form of a stop claim: a stop names its fact, and completeness is
never claimed. The rules above decide when to invoke it.

## Duplicate Rules

- Identity is the control failure plus the fix, never the URL, title, class name or severity.
  `duplicate-convergence` owns the comparison order and the `duplicate`, `variant`, `distinct` verdicts.
- Duplicate checks run on the candidate, before the write-up. A duplicate found after writing is a round
  lost.
- `NO-DISCLOSED-DUP` means unknown risk, not novel. Undisclosed reports are invisible, so the receipt is
  mechanically admissible and semantically unproven; do a same-program root-cause sweep before filing.
- A systemic root cause that has paid absorbs new hosts and tenants as evidence on that report. A new
  asset with its own backend and its own fix is a new report.
- A variant that fails the same control with the same fix is evidence in the original report. A variant
  whose control or fix differs is a report.
- Never re-submit the same control with a better impact story. Update the open report or report the
  different control; `proof-of-impact`'s old "re-submit escalated" advice is dupe-bait and is superseded.

## Economics Rules

- Payout comes from the program's own row, capped by that row's `max_severity`. A skill, a memory, another
  program's median, or a class average is never a price. `program-intelligence` owns the mapping.
- Expected value orders routes; it does not forecast. `likelihood` must be defensible from an artefact,
  `cost_units` is in rounds, and when the payout row is unknown the order is by cost and evidence quality
  with that stated as the method.
- Class yield has two axes. New surface and patch-adjacent surface are different bets: a saturated class
  means variants and sibling surface, not abandonment; patch-adjacent work requires the disclosed
  mechanism it bypasses, gated by `disclosure-to-variant`.
- A chain is worth building when the leg alone scores below the program's bar and the final postcondition
  is a paid impact class. It is not worth building to launder a weak signal into a severity.
- Honest uncertainty is part of the decision: name the assumption that would flip the order rather than
  manufacturing confidence.

## Contradiction Register

The live contradictions recorded by the methodology audit and the later logic audit, with the adopted
rule. "Sides" names the files that hold each rule; the ruling is this file's.

| # | Contradiction | Sides | Adopted rule |
|---|---|---|---|
| 1 | Partial chains: report vs park | `chain-building` Pro Tips parks an unproven prerequisite; `prerequisite-validation` defines `held`/`blocked` | Report the proven prefix at its proven ceiling; park the hop with its unblocker. A conditional chain is never reported. The prerequisite verdicts belong to `prerequisite-validation` |
| 2 | One report vs many | `chain-building` Reporting Chains says one finding; `exploit-maturity` Variant Hunting says each variant is a separate finding and inflates one hit into several; `duplicate-convergence` says one control failing one way is a duplicate | One root cause plus one fix is one report, however many hops or variants it takes. Variants are evidence in it. Split only when a different control fails or another asset's fix does not cover the finding. `exploit-maturity`'s separate-finding advice and the variant half of `chain-building` are superseded on this point; `duplicate-convergence` decides identity |
| 3 | Stop rules and clocks | `coverage-and-stops` (decided, not felt; never claim completeness) against `exploit-maturity` (5-10 min, 30 min, 2 h), `research-pivots` (2 h and a 1-2 h box), `black-box-dynamic-orchestration` (90 min, 4 h) | One budget authority: the round budget in facts and cost units. No clock ends a route. The timers survive as reminders only, and `coverage-and-stops` owns the checkable form of a stop |
| 4 | Variant caps | `disclosure-research` caps 3 per source report; `disclosure-to-variant` caps 5 per source finding; `variant-hunting` caps at three times the original finding's time; `exploit-maturity` promises three to ten findings | One cap: five variants per source finding, owned by `disclosure-to-variant`. The three-variant mining step is the first tranche of that same budget, not a second cap. Time and finding counts are not caps |
| 5 | Severity rules | `triage-validity` says submit one tier below gut; `independent-triage-gate` says downgrade-only from proven capability; `defense-aware-validation` says a defence gap justifies an upgrade; `program-intelligence` applies a program `max_severity` cap | Order: the program's cap and impact class first, then proven capability, never the class name, never gut. A defence gap is a context fact and never an upgrade. `proof-of-impact` owns the quantified language and `independent-triage-gate` owns the verdict; the gut rule and the defence-upgrade sentence are superseded |
| 6 | Retries and reproduction | `kill-signals` says two retries in one place and three reproductions in its own decision flow; `triage-validity` and `invariant-fuzzing` say twice; `exploit-maturity` says a second time | Two successful fires total: the maker's original and an independent checker's run on freshly restored state. A one-off stays a candidate. Never re-fire a losing race hoping for luck; a dry race ends that angle |
| 7 | Race sample size | `race-conditions` starts at two then scales to twenty or thirty; `race-conditions-methodology` calls two or three useless and demands ten or more | The claim is that the invariant is breakable, so measure with the minimum pair after a sequential benchmark. Escalate only after a deviation appears, and only within the load the program allows. The ten-to-twenty starting floor is superseded; any 429 stops the host window |
| 8 | Degrade the target vs non-destructive proof | `race-conditions` recommends degrading the target and triggering pauses to widen windows; `invariant-fuzzing` forbids DoS and high concurrency; `coverage-and-stops` says a forbidden-load surface is tested-blocked | Non-destructive proof wins. Load-based window widening is not permitted by default, even when it would work. A window that only opens on a degraded target is parked, and program policy outranks every technique |
| 9 | Defended surface: skip vs not proof | `defense-aware-validation` says skip when a defence covers the class, then says a record without a mechanism is needs-evidence, not a skip; `variant-hunting` says one failed probe is not proof and asks for variants | A defence is recorded as a fact with its mechanism. A class is dismissed only with that mechanism plus variants along the failing dimension. Skip is allowed only when the defence covers the exact class and no bypass hypothesis is held. One failed probe never dismisses |
| 10 | PoC credentials | `poc-simplicity` says a hardcoded URL and credentials are the right shape; other guidance asks for redaction | Operator ruling: redaction is not a requirement for this project. A PoC may carry the researcher's own test-account credentials. A real third party's live secret is never used as a prop, and a program's stricter rule wins. This is an operator decision, not a judgement call |
| 11 | Class yield | `program-portfolio-triage` calls some classes saturated and low-paying; `variant-hunting` and the bypass material call patch-adjacent work the highest return | Two axes, not one: new surface and patch-adjacent surface are different bets. Saturated classes mean variants and sibling surface, not abandonment; patch-adjacent work needs the disclosed mechanism it bypasses |
| 12 | The chain and impact tables | `chain-building` (map plus a chain table with illustrative ranges), `proof-of-impact` (a chain table and escalation rows), `exploit-maturity` (chain-to-critical), `black-box-dynamic-orchestration`, `variant-hunting`, `payment-ecommerce`, `race-conditions`, `business-logic` (class-conditional chain rows), `exploitability-validation` (payout tiers) | One finding-type map, `chain-building`'s. One impact owner, `proof-of-impact`. Other chain rows are class-conditional and cite the map; they do not define severity. `exploitability-validation`'s payout tiers have no authority, and payout comes only from the program's table |
| 13 | The evidence bar | `triage-validity`, `independent-triage-gate`, `negative-testing`, `disclosure-to-variant`, `card-funding-logic`, `proof-of-impact` and `kill-signals` each state a bar | `research-provenance` grades sources; the observed/inferred/causal grades here describe experiments; `proof-of-impact` owns what proves harm; `independent-triage-gate` owns the submit verdict. The other lists cite these and stop restating |
| 14 | Kill criteria and gates | `kill-signals` (thirteen criteria), `triage-validity` (seven questions), `independent-triage-gate` (six stages), `defense-aware-validation` | One ordering: `kill-signals` is the dismissal test that stops spending, `triage-validity` is the pre-write self-check, `independent-triage-gate` is the submit verdict, `finding-report-writing` is the report shape. No two of them are the same gate |
| 15 | `NO-DISCLOSED-DUP` | The gate accepts it as a passing dedup receipt; the same corpus explains it means unknown risk | Mechanically admissible, semantically unknown. Run a manual same-program root-cause sweep on the candidate before filing |
| 16 | Self-XSS and login CSRF | `kill-signals` kills them; `chain-building` keeps self-XSS as a chain component waiting for login CSRF | A standalone self-XSS or login CSRF is a dismissal. As a chain component it revives the finding, inside the chained report, never as its own report |
| 17 | Metrics portability | Cross-platform medians versus within-program only | Settled by `program-intelligence`: compare only within the program's own platform, never substitute another program's median. Do not reopen |

## Superseded on These Points

For clarity, so no worker follows the superseded side by accident: `exploit-maturity` (variant counts,
study clocks), `chain-building` (variant and severity advice), `variant-hunting` (time-based cap),
`triage-validity` (gut severity), `defense-aware-validation` (severity upgrade sentence),
`race-conditions` (degrade and start-at-two-then-thirty), `race-conditions-methodology` (ten-or-more
starting floor), `black-box-dynamic-orchestration` (its two absolute clocks),
`exploitability-validation` (payout tiers), and `proof-of-impact` (re-submit with a better story).

None of that removes those skills: each still owns the mechanics a ruling points at.

## Handoff

- The checkable form of a stop and the coverage claim: `coverage-and-stops`.
- The prerequisite verdicts: `prerequisite-validation`.
- Duplicate identity: `duplicate-convergence`.
- Source grading: `research-provenance`.
- Payout, scope rows and `max_severity`: `program-intelligence`.
- The submit verdict and report shape: `independent-triage-gate`, `triage-validity`,
  `finding-report-writing`.
- The chain construction and its evidence DAG: `chain-synthesis.md` in this directory.
