---
name: program-portfolio-triage
category: methodology
description: Choose which bounty program to hunt before creating a task - rank programs by payout table, scope freshness, saturation and duplicate risk, then link the task to the program's company so its scope and payout data drive the hunt.
depends_on: [program-intelligence, disclosure-research, asset-value-and-duplicate-risk]
---

# Program Portfolio Triage

Choosing the wrong program wastes the whole task: an unranked hunt spends a
budget on a saturated class, a stale scope, or a program whose payout table does
not reward the surface you can reach. Triage first, then create the task with the
program's company linked. The quantitative program and asset scoring that sits under this triage is
owned by **asset-prioritization**.

## When to Use

- Before creating a new hunt task, or when deciding between two programs.
- When a program's scope changed and it may now be worth (or no longer worth) a run.
- When a task produced only duplicates or low-severity findings: re-triage before
  spending the next budget on the same program.

## Inputs

1. `program_intel` `action=list` with `bounties_only=true` and a `sort` of
   `score`, `fresh`, or `recent_change`; narrow with `query` when you already
   have a target in mind.
2. `program_intel` `action=detail` for the shortlist: payout table rows, stats,
   HuntScore + factors, `scope_summary` by asset type, `recent_events`.
3. `disclosure-research` for the class mix and recency of public reports on the
   program (saturation and duplicate risk), and `program-intelligence` for scope
   and policy interpretation.

## Decision Model

Score each candidate on four axes and write the numbers down:

| Axis | What to read | Weak signal | Strong signal |
|---|---|---|---|
| Payout | payout table rows | no table, or rows far below effort | top row high and reachable by a class you can prove |
| Scope freshness | `scope_summary`, `scope_fresh_7d`, `recent_events` | nothing added in months | new URLs/APIs/apps added recently |
| Capability fit | `scope_summary` asset types vs available tooling | mobile-only scope with no mobile tooling, smart contracts without on-chain skills | asset types the library covers (web/API/source) |
| Duplicate risk | program age, scope breadth, disclosed-report recency | large old scope plus saturated class | fresh scope or an underexplored class |

Expected value ordering:

    EV = expected payout (program table row) x P(valid finding) / effort units

Use the program's own payout table (lower bound of a range when it is a range;
unknown = omit, never zero). P(valid) starts from the class prior and is adjusted
down by duplicate risk and up by scope freshness and evidence you already hold.
Effort is the number of capability lanes the scope needs (see `recon-plan`).

A class prior is the install-calibrated exploitation prior for a bug class: a stated
band, never a measured rate, owned and tabulated by the `asset-prioritization` skill
in the class-priors reference in the `asset-prioritization` skill, and this file does not restate
it. With no prior for a class, fail closed: tag it `CLASS_PRIOR_ABSENT`, order by cost
only, and never invent a P(valid).

## Procedure

1. List candidates with `program_intel list` (`bounties_only=true`, sort by score
   or fresh). Keep at most 10.
2. Pull `detail` for those 10. Drop any program whose payout table is empty, whose
   submission state is closed, or whose scope is entirely asset types you cannot
   test today (be honest about mobile, hardware, and on-chain gaps).
3. For the remaining 3-5, read public disclosures with `disclosure-research` and
   estimate saturation per class. Drop programs where the only reachable class is
   heavily saturated and low-paying.
4. Rank by EV, pick one primary and one backup. Write the shortlist with the
   numbers and the reason each program was dropped.
5. Create the hunt task **with the program's company linked** (`company_ids` on
   task creation; `spawn_task` accepts `company_ids` too). This snapshots the
   scope and keeps payout/scope data attached to the task; a task created without
   it cannot use the program record.
6. Hand the chosen program to `recon-plan`: scope asset types decide the lanes and
   therefore the budget.

## Output Contract

A shortlist table (`handle`, platform, top payout row, scope types, fresh assets,
saturation, EV estimate, verdict) plus:

- chosen program + why, backup + why;
- the scope asset types and which capability each needs;
- the duplicate-risk assumptions you will test first;
- what would make you abandon the program (e.g. no fresh scope, all classes
  saturated, payout table removed).

## Anti-Patterns

- Picking the program with the highest headline bounty while its reachable class
  is saturated or its scope needs capabilities you do not have.
- Ignoring scope freshness: a large stale scope is mostly already reported.
- Creating the task without linking the company, then planning from memory.
- Re-triaging after every finding; triage once per task, then execute.
- Inventing a payout number: the table is the only source.

## Composes With

`program-intelligence` (single-program interpretation), `disclosure-research`
(saturation), `asset-value-and-duplicate-risk` (per-asset ranking),
`recon-plan` (scope-to-lane routing), `coverage-and-stops` (what "done" means).
