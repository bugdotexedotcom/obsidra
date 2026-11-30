---
name: asset-value-and-duplicate-risk
category: methodology
description: Rank surfaces by business value and estimate duplicate risk so intents carry honest expected payout and likelihood - business-critical assets first, saturated or commonly-reported surfaces deprioritized.
depends_on: [program-intelligence, disclosure-research, duplicate-convergence]
---

# Asset Value and Duplicate Risk

Discovery breadth does not pay; ranking does. Two surfaces with the same bug
class differ by an order of magnitude in payout because one is a marketing page
and the other is the payment flow, and the payment flow is also the one most
likely to be a duplicate. Rank both axes explicitly before dispatching an intent. The full scoring model that consumes these
tiers is **asset-prioritization**; this skill remains the tier definitions.

## When to Use

- After surface mapping, before writing intents: which surfaces deserve the budget.
- When two intents compete for the same frontier slot and both look plausible.
- When a finding is ready to report: is this a new root cause or a known one.

## Asset Value

Classify every surface by what it protects, using observable evidence only:

| Tier | Surfaces | Evidence |
|---|---|---|
| Critical | authentication, session/token issuance, payments, admin, tenant boundaries, secrets/config | login/SSO hosts, checkout/payment paths, `/admin`, tenant selectors, key material in responses |
| High | account lifecycle, PII records, data export, privileged APIs, file access | profile/export/import endpoints, object ids, role fields, signed URLs |
| Medium | business logic, notifications, integrations, search over private data | workflow endpoints, webhooks, OAuth apps, message content |
| Low | marketing, static content, public docs, health/status pages | no authenticated state, no user data, cacheable assets |

Map the tier to money through the program's payout table
(`program_intel detail`), never through an invented figure: a critical surface
hit maps to the table's critical row; a medium surface maps to the matching row.
When the table has no row, omit `expected_payout_usd` and let the class prior
apply. Exposure (unauthenticated > authenticated > admin-only) and exploitability
(proven primitive > guess) multiply the tier; state the tier and the multiplier
in the intent summary so the planner can audit the number.

A **class prior** is the install-calibrated exploitation prior for a bug class: a
stated band, never a measured rate, owned and tabulated by the `asset-prioritization`
skill in the class-priors reference in the `asset-prioritization` skill; this file never restates
the table. When the class has no prior, fail closed: tag it `CLASS_PRIOR_ABSENT`,
order by cost only, and never substitute a guessed 0.5.

## Duplicate Risk

Estimate before spending, not after being marked duplicate. Signals:

- **High**: program older than a year, large scope, the class is the program's
  most-disclosed class, the surface is the login/profile/search page, or a public
  writeup already describes this exact primitive on this product.
- **Medium**: scope added in the last weeks but a common class, or a well-known
  framework with a standard misconfiguration.
- **Low**: freshly added asset, unusual integration, or a chain that depends on
  something the program is unlikely to have tested (new feature, new tenant path).

Check the program's disclosed reports through `disclosure-research`, and check
existing findings/candidates with the platform's finding tools before reporting.
A high duplicate risk does not forbid the test; it lowers likelihood and demands a
distinct root cause or a stronger impact (chain, cross-tenant, write).

## Setting Intent Fields

- `expected_payout_usd`: program table row for the severity you can prove; omit if
  unknown. Never write 0 as a stand-in for unknown.
- `likelihood`: class prior, adjusted for value tier (+), duplicate risk (-), and
  evidence already held (+); keep it a range you can defend in one sentence.
- `cost_units`: 1 for a probe lane, 2 for a chain, 0.5 for a single cheap request.
- `grounded`: true only when anchored on a confirmed fact or finding.
- Summary: name the value tier and the duplicate-risk class, so a later reviewer
  can see why the number is what it is.

## Reporting Gate

Before `report_finding`: check that the root cause is new for this program (not
just a new URL), that the evidence proves the value tier you claimed, and that a
chain variant is not a duplicate of an already-reported primitive. When two
candidates share a root cause, report once and list the variants
(`duplicate-convergence`).

## Anti-Patterns

- Ranking by count of endpoints instead of value tier.
- Copying a payout figure from another program or from memory.
- Treating "the program pays for X" as "this instance of X pays": duplicates are
  decided per root cause.
- Dispatching a high-duplicate, low-value surface because it is easy to reach.
- Inflating likelihood without evidence; the frontier order is only as honest as
  the numbers you feed it.

## Composes With

`program-intelligence` (payout table), `program-portfolio-triage` (program-level
EV), `disclosure-research` (saturation), `duplicate-convergence` (root-cause
dedupe), `surface-mapping` (surface inventory), `coverage-and-stops` (budget).
