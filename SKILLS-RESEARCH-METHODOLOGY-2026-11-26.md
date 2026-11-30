# Skill research pass: methodology, logic and workflow depth (2026-11-26)

The recon pass answered where the surface is. This pass answered the other two
questions: how to test a workflow for the invariant it breaks, and how to decide
what to do next while hunting. It also found and fixed a class of defect the tests
could not see: eleven skills that mandated tools that do not exist.

## Sources

| Source | What it gave |
|---|---|
| Synack "Exploits Explained" corpus: all 70 posts enumerated from the sitemap, 26 read in full plus 3 external | mechanisms grouped by broken invariant, discovery paths, evidence and impact, and the hunter decision behind each; the sitemap is the only reliable index because the site's index pages are client-side paginated |
| MIND knowledge base: 25 documents read whole or by section (HACKBOT harness law, confidential agent material, CKE 2.0) | 31 techniques, 30 decision rules, 9 stop conditions, race shapes, chain patterns, 10 contradictions with resolutions, and a stated absence: there is no business-logic playbook, logic is an appendix |
| External primary sources: PortSwigger business-logic and race-condition material, "Smashing the state machine", OWASP WSTG BUSL, idempotency documentation, bug-bounty methodology writing | limit overrun, partial construction, session-handler races, 2FA identity swap, idempotency-key matrix, blind-state order oracle, decision rules (benchmark sequentially before believing concurrency, status change not status code, disproof first) |
| Existing-library audit (`/tmp/research/obsidra-logic-coverage.md`) | 50 scored items: 31 DEEP, 16 PARTIAL, 3 MISSING; 10 gaps; 9 live contradictions; a composition contract; and 11 stale or fabricated claims |

The audit's central finding is worth stating plainly: the corpus had a lot of
technique and no authority. Nine live contradictions, four variant caps, four
severity rules, four stop clocks and two retry counts, all in force at once, with
nothing to arbitrate them. A new skill could not fix that by adding a sixth
opinion, so the decision skill is written as the single arbitration point.

## Deliverables

| Path | Category | Lines | Bytes |
|---|---|---|---|
| `skills/workflow-invariant-testing/SKILL.md` | methodology | 285 | 18969 |
| `skills/workflow-invariant-testing/references/workflow-patterns.md` | - | 220 | 24022 |
| `skills/workflow-invariant-testing/references/invariant-and-evidence.md` | - | 242 | 15409 |
| `skills/hunting-decision-logic/SKILL.md` | methodology | 282 | 18997 |
| `skills/hunting-decision-logic/references/chain-synthesis.md` | - | 254 | 19090 |
| `skills/hunting-decision-logic/references/decision-rules.md` | - | 202 | 20680 |
| `skills/disclosure-to-technique/SKILL.md` | methodology | 257 | 16269 |

- **workflow-invariant-testing** owns the business model as the unit of analysis: the
  state machine with its guards and side effects, ten invariant classes, fourteen
  experiment families, the cheapest falsifying probe per invariant, the server-state
  assertion requirement, partial commit and resume, soft delete, the trial axis,
  precision arithmetic, API-versus-UI parity and cross-tenant workflow tokens. It
  cites the state-machine, invariant, race, authority and idempotency owners instead
  of restating them.
- **hunting-decision-logic** owns what the corpus could not arbitrate: the hypothesis
  register, the route portfolio and budget in cost units, the falsification-cost
  ordering, the evidence grades, the chain evidence DAG as an artefact, the full
  chain-failure taxonomy, the single variant cap, and a seventeen-row contradiction
  register with the adopted rule for each. Its precedence line is explicit: safety,
  scope and policy first; then proven capability and observed state; then the owner
  skill for its own artefact; then this skill's budget and ordering; then local
  heuristics.
- **disclosure-to-technique** is the router: one ordering and gate from a public
  write-up to one owned test, a twelve-row mechanism-to-class-to-owner-table where
  every owner resolves to a real skill, the deconstruction-tuple reconciliation, and
  the single variant cap.

## Repairs, not just additions

The audit found eleven skills that tell a worker to call tools that do not exist:

- `generate_workflow_probes`, `terminal_execute`, `obsidra/tools/workflow_probe/probe.py`
  in business-logic, state-machine-traversal and invariant-extraction, one of which
  said "Do NOT skip step 5" about a fabricated handoff. All three now carry the probe
  battery as a procedure with real tools.
- The invented `disclosed-report` CLI in report-deconstruction, contradicted by its own
  dependency; the `passive_subdomains.py` path in black-box-dynamic-orchestration; the
  `notes` tool in defense-aware-validation; five dead follow-up skill names in
  business-logic-mapper; `race-condition-hunter` in payment-ecommerce; a private
  `discoveries.jsonl` in race-conditions-methodology; `h2cSmuggler` mislabelled as a
  last-byte race client; a two-versus-three retry self-contradiction in kill-signals;
  DoS-shaped "degrade the target" advice in race-conditions; and a severity-upgrade
  claim in defense-aware-validation that contradicted the triage gate.

The pass fixed all eleven sites in place (11 files, +64/-78 lines), removed the
payout figures from chain-building's introduction, and added cross-links so the
older skills point at the arbitration instead of duplicating a table: business-logic,
business-logic-mapper and state-machine-traversal to the invariant method,
chain-building, proof-of-impact and exploit-maturity to the decision logic, and
disclosure-research, report-deconstruction, disclosure-to-variant and variant-hunting
to the router and the single cap.

## Wiring

- `chainskel/chainskel.go`: `business-logic` now escalates to
  `workflow-invariant-testing`; six aliases added (workflow abuse, workflow bypass,
  state machine abuse, step skipping, invariant testing, logic flaw). Guides unchanged
  at 113, library regenerated to 391 entries.
- `server/planner_skill_scope.go`: `hunting-decision-logic` and
  `disclosure-to-technique` added to the planner's visible set for fresh installs.
- `skillcheck`: `MinSkills` 388 to 391; three routing probes added (checkout workflow
  step skipping and replay, pivot or park or stop a dead-end hunt, a disclosed
  write-up into a test).

## Verification (executed)

```
$ go build ./...                                     # exit 0
$ go test ./skillcheck ./chainskel ./agent           # all pass
$ python3 chainskel/gen/gen_library.py               # regenerated 391 entries
$ python3 scripts/skill_platform_audit.py workflow-invariant-testing \
      hunting-decision-logic disclosure-to-technique
hard=0 warn=0
```

Library metrics after the pass:

- 391 skills, all categorized; category index 1461 characters.
- Search recall at top 3: 31 of 31 probes (100 percent).
- Aliases: 435 declared, 96 percent at rank 1, 100 percent within top 3.
- 240 dependency references and 37 `.md` references, all resolving.
- Typographic-dash backlog unchanged at 200 of 391 files; the seven new files and
  every added line contain zero en dash, em dash, minus or non-ASCII character.

Application check (same scenario, baseline versus skills loaded):

| | Baseline without the skills | With the skills |
|---|---|---|
| Model | a correct list of replay, tenant, coupon, quantity and approval tests | the same mechanics derived from an extracted machine with guards and side effects |
| Invariants | stated as test ideas | falsifiable sentences with identities, control and a violated condition |
| Evidence | state delta described | server-side assertion requirement, settlement states, E0-E4 grades, fresh-session durability, checker on restored state |
| Decisions | implicit | hypothesis register, decision triggers, one axis per pivot, park with a named unblocker, stop on cost units not clocks |
| Chain | not present | primitive layers, postcondition handoff, five failure shapes, DAG record |

## Limits

- Commands and experiments are design-time: no live target was used in this pass, and
  the platform's MCP surface is not running in the test environment, so tool calls
  were planned, not executed.
- Two invariants in the worked scenario (refund approval and account-manager approval)
  are staff transitions and were parked as blocked rather than tested, which is the
  skill's own rule.
- HackerOne hacktivity and report pages were not accessible to the research token, so
  the disclosed-report half of the evidence base is thinner than the vendor write-up
  half.
- The five-card variant cap and the "two rounds with no new artefact" floor are cost
  defaults from the research corpus, marked as defaults rather than measurements.
- The supersession rulings live in hunting-decision-logic; the older files now cite
  the arbitration, but a future pass could reduce the duplicate tables further.

## Next

The two structural next steps are adoption measurement (enable the new skills per
agent, then watch `skill_usage` and the worker traces for the routing) and a
reconciliation pass that deletes the tables the arbitration now supersedes instead of
citing them.
