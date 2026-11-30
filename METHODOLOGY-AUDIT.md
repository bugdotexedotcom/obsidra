# Methodology skills audit (2026-11-23)

Location note: `docs/` is gitignored in this repository, which is why the earlier
`docs/skills-corpus-audit.md` never reached the repo. This audit therefore lives
at the root next to `SKILLS-COMPARISON.md`.

Scope: the 67 skills tagged `category: methodology`, with a deep read of the 31
that matter to the planner (chain/impact, triage/validation, planning/prioritization)
and a mechanical pass (tf-idf similarity, shared table rows, stale markers,
absolute claims, cross-references) over all 67. Evidence for the "skills are inert"
premise: 0 `Skill` calls across 23,524 planner activity rows; `SKILLS-COMPARISON.md`
records ~0.03% skill loads over 9,676 tool calls. Correction to one earlier
assumption: the planner **does** have the `Skill` meta-tool
(`agent/planner.go:435` calls `AugmentTools(ctx, "planner", …)`) — it simply never
uses it.

## Verdict

The methodology corpus is rich but **not planner-ready**: hard errors, invented
corpus/payout numbers, heavy copy-paste, and direct contradictions land exactly on
the decisions a planner makes (what to test, how to chain, when to stop).
Mechanically the biggest offenders are:
- the report gate written 4x,
- the chain-pattern table copied 4x,
- the evidence spec 2x,
- variant rules 3-4x,
- CI/CD `pull_request_target` advice 4x.

## Cluster: chain / impact

| Skill | Quality | Main problem | Planner fit |
|---|---|---|---|
| prerequisite-validation | 5 | none found; clean decision procedure (`held/blocked/not_applicable`) | intent admission gate |
| chain-building | 4 | unsourced payouts/provenance; TRACE and single-packet errors; severity absolutes | postcondition map is intent-generation fuel |
| proof-of-impact | 4 | chain table duplicates chain-building; "re-submit escalated" is dupe-bait | scoring rubric for payout/likelihood |
| exploit-maturity | 3 | self-contradictory budgets and an undefined gate; half off-topic | extract stage/stop rules only |
| research-pivots | 3 | staging/dev pivots ignore scope; dupe-bait CVE advice | pivot tables are stall-breaking intents |
| exploit-development | 3 | tcache-key/safe-linking error; wrong glibc version; broken skill refs | extract discovery-signal table only |
| exploitability-validation | 2 | source-audit pipeline (semgrep/Z3/Docker) mistaken for bounty validation; lab-permission line | no |
| exploitation-raptor | 1 | report schema, misnames skills, contradicts itself | no |

## Cluster: triage / validation / reporting

| Skill | Quality | Main problem | Planner fit |
|---|---|---|---|
| independent-triage-gate | 5 | clean, tool-accurate, but duplicates triage-validity/kill-signals | gate, not planner |
| finding-report-writing | 5 | unsourced score table; invented H1 field | reporting |
| report-deconstruction | 4 | good falsifiability rules; doesn't mark writeup code untrusted | extraction worker |
| kill-signals | 4 | best decision density; unsourced stats; Bearer+CORS and DoS overreach | yes, trimmed to the 13 criteria |
| defense-aware-validation | 4 | severity-upgrade claim contradicts capability-only rule | yes (defended-surface memory) |
| duplicate-convergence | 4 | precise identity tuple; one planner line inside | partial |
| triage-validity | 3 | 80/160 lines are hunting technique; duplicates kill-signals and evidence spec | gate |
| evidence-templates | 3 | "every finding needs a standalone curl" false for DOM/UI | reporting |
| poc-simplicity | 3 | Turbo Intruder wording is wrong; credential wording is intentional (operator: no redaction requirement) | reporting |
| variant-hunting | 3 | unsourced report IDs and price tags; useful 5 dimensions + stop rule | yes, trimmed |
| disclosure-to-variant | 4 | solid precondition-transfer table; no variant cap | partial |

## Cluster: planning / prioritization

| Skill | Quality | Main problem | Planner fit |
|---|---|---|---|
| bug-bounty-corpus-statistics | 4 | best epistemics in the library; fabricated worked example; non-planner tool refs | yes |
| research-provenance | 5 | no factual error found | yes (evidence weighting) |
| reward-prioritization | 3 | invented cross-platform tiers, contradicted by corpus-statistics | yes after deleting the tier table |
| program-intelligence | 3 | solid scope workflow; unsourced "corpus-derived" tail; duplicated profile | partial |
| threat-modeling | 3 | good 80-line prioritization; imprecise CI/CD claim | yes, first 80 lines |
| coverage-matrix | 2 | invented "1,117 paid reports" and dollar labels; CI/CD defaults wrong | first 99 lines only |
| trust-boundary-mapping | 4 | concrete; 271 lines too heavy for a prompt | partial |
| micro-task-decomposition | 3 | good stop rules; guessed task-count math | stop-rule extract |
| immunefi-hunting | 2 | 391 lines; misattributes Wormhole/Ronin; pseudo-formula | first 80 lines |
| public-disclosure-mining | 3 | invents a `disclosed-report` tool that does not exist | research worker |
| bounty-feedback-loop | 2 | invented acceptance/duplicate targets | rejection taxonomy only |
| surface-discovery-pipeline | 2 | duplicated `ffuf`, dead case, `js_count` always 0 | worker |

## Hard errors found (fixed in this pass unless noted)

- `chain-building`: "exfiltrate HttpOnly cookies via TRACE" (dead technique);
  single-packet framed as rate-limit bypass (it synchronizes races); corpus
  numbers 10,837 vs 232 with no artifact; "severity is NEVER lower" as a rule;
  unsourced payout ranges and "$500K/$313K pattern" headings.
- `exploit-development`: tcache key described as "correct XOR of chunk address"
  (that is safe-linking); "glibc-2.42 tcache key" (2.29); skill cross-references
  use underscore names that do not resolve (`crash_analysis`, …).
- `exploitation-raptor`: misnamed skill references; "glibc 2.42 tcache key";
  Write-tool vs `report.write()` contradiction.
- `exploit-maturity`: "reproducible twice" then "reproduce 3x"; a "7-question
  gate" reference that never names the skill defining it (`triage-validity`);
  10-minute vs 30-minute budgets.
- `kill-signals`: "Bearer + CORS = automatic N/A" overbroad; rate-limit kill
  list vs DoS encouragement; unsourced "63 paid reports"/"$2,940".
- `coverage-matrix`: invented corpus count; `pull_request_target` write-all
  default claim; $ labels in headings.
- `immunefi-hunting`: Wormhole/Ronin attributed to message replay; pseudo-score.
- `research-pivots`: staging/dev pivots without scope check; per-CVE separate
  findings advice.
- `reward-prioritization`: cross-platform tiers presented as "historical data".
- `evidence-templates`: standalone-curl requirement applied to every finding.

Deferred (documented only): `public-disclosure-mining` fictional CLI rewrite;
consolidating the four report gates and four chain tables; repo-wide
skill-name-reference lint (`block-bypass-strategies:349` references
`methodology/triage_validity.md`, a path that does not exist and that
`skillcheck` does not currently catch).

Also out of scope but recorded: the same unsourced `$313K/\$500K pattern` labels
used by this cluster appear in non-methodology skills (`nmap:109-132`,
`subfinder:131-145`) and should be stripped in the same way.

## Contradictions

- Partial chains: report (`chain-building`) vs park (`prerequisite-validation`).
- One report vs many: one chain report (`chain-building`) vs separate variants
  (`exploit-maturity`).
- Stop rules: coverage "NO gaps" vs 3h pivot vs 4h pivot.
- Class yield: "low-hanging fruit picked" vs "class still pays, prefer variants".
- Metrics portability: cross-platform medians vs within-program only.
- Retries: "at least twice" vs "3 retries".
- Severity: "one tier lower than gut" vs "+1/+2 per yes".
- PoC credentials: hardcode vs never live secrets.
- Defended surface: skip vs "a single failed probe is not proof".

## Recommended planner surface (after repair)

`prerequisite-validation`; `chain-building` (postcondition map + pivots, no payout
quotes); `proof-of-impact` 93-101 (scoring rubric, chain table removed);
`kill-signals` 10-53 (likelihood-zero criteria); `variant-hunting` 18-66 + stop
rule; `defense-aware-validation`; `research-provenance`;
`bug-bounty-corpus-statistics`; `threat-modeling` 10-78; `coverage-matrix` 18-99;
`micro-task-decomposition` stop rules.

Never take payout numbers from skills: the planner's `expected_payout_usd` must
come from the program's own table.

Operator decision (2026-11-23): redaction is not a requirement for this project. The
two `poc-simplicity` edits from the first repair pass were reverted (the original
hardcoded-credentials guidance and the Turbo-Intruder wording are back); this audit
no longer treats either as a defect. The same applies to redaction wording elsewhere:
it stays only where a program requires it, not as a general library rule.

## Follow-up pass: cross-references across the whole library (2026-11-23)

The audit scoped to the 67 methodology skills, but the same migration damage exists
library-wide. A scanner over all 421 SKILL.md files found:

- **422 `snake_case` skill references** left over from the flat `category/name.md`
  layout (e.g. `js_analysis`, `chain_building`, `spa_client_side`). A reference like
  that sends an agent to a name that does not resolve. All now use the real skill
  directory name; the two host-tool names that are legitimately snake_case
  (`browser_session`, `obsidra_test_account`) were left alone.
- **24 dead `category/skill.md` paths** (`methodology/chain_building.md`,
  `reconnaissance/js_analysis.md`, `tooling/nmap.md`, ...). Now the skill name.
- **6 manual repairs**: four playbook provenance lines pointed at a removed
  `obsidra/skills/playbooks/SOURCE.md` (now the upstream repo), and `woocommerce`
  referenced a `wordpress-plugin-security` skill that never existed (now `wordpress`).

Why they survived: `TestSkillCrossReferencesResolve` skipped any `.md` reference
preceded by `/`, intended to ignore URL hosts ending in `.md`. That also skipped
every `category/` path. The test now skips only tokens containing a URL scheme, and
it also fails on backticked snake_case names that resolve to a real skill. Tests:
`go test ./skillcheck ./chainskel ./agent` all pass; a full scan reports zero
remaining real reference defects.

## Restructure executed (2026-11-24)

The recon, program-intel and surface/coverage clusters were consolidated after a
third deep-audit pass: 51 skills retired, 8 merged skills written (three of them
new canonical names), three proof skills retagged to `vulnerabilities`, and every
`depends_on`, backticked reference and `chainskel` class-map entry repaired. The
library is now 378 skills; `MinSkills` was lowered to 375 and
`chainskel/library_gen.go` regenerated. See `RESTRUCTURE-PLAN.md` for the mapping
and verification.

## Deepened (2026-11-24)

The surviving 27 skills of the recon, program-intel and surface/coverage sets were
deepened to decision-grade level (7,698 -> 10,440 lines). Platform fit is checked by
`scripts/skill_platform_audit.py` (host tools parsed from the Go source, shipped
paths, report ids, payout figures): 0 hard / 0 warn across the deepened set.
