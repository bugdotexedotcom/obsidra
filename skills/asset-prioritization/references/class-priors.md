# Class Priors: What They Are, Where They Come From, and How They Move

"Class prior" is used across this library and was, until this file, defined nowhere. Every expected
value number in a plan multiplies by it, so an undefined prior is an unfounded number. This file
defines the term, publishes the tables, labels their confidence, gives the fail-closed default when a
class has no prior, and says exactly how a prior moves when this install records an outcome.

## Definition

A class prior is a three-part claim about one vulnerability class, and each part has its own
provenance:

| Part | Question it answers | Unit | How it is used |
|---|---|---|---|
| `Accept` | if this class is reported, does it survive triage | probability from tallies | probability role in `EV_round`, ordering role in cash-flow mode |
| `RevShare` | if it survives, what does it pay relative to the best-paying class | index, not currency | payoff role in `EV_round`, ordering role in EV mode |
| precondition band (`X`) | does this target even have what the class needs | 0 to 1, by archetype | multiplied into the asset score |

A prior also carries `n`, `scope_of_validity` (operator count, program count, industry weight, date
range), a confidence label, and the date it was last re-derived. A prior without those is a vibe.

## Provenance and Confidence

Every rate in this file comes from one of four corpora, and each carries its bias:

| Corpus | Size | Bias that travels with it |
|---|---|---|
| paid-wins set | 32 verified paid reports across 8 programs, 21 of them one program | one skill, one industry; class mix is a personal fingerprint |
| win and kill ledger | 51 wins, 218 kills on one operator's history | small per-class samples; some converge-times rest on n of 1 |
| class rate table | 1,261 reports, one operator's strategy | a strategy's failure rate, not a property of the programs |
| disclosed aggregate | 15,244 disclosed reports, 428 programs | disclosed means published and paid: survivorship on top of selection |

Confidence labels, and what each one licenses:

| Label | Meaning | Licensed use |
|---|---|---|
| measured-here | 20 or more outcomes for this class on this install | may enter `EV_round` as a number |
| measured-elsewhere | the corpora above, n stated | may order, may not be called a forecast |
| judgement | an archetype or stack band reasoned from the corpora | may order inside an archetype, never a probability |
| absent | no sample at all | `CLASS_PRIOR_ABSENT`: order by cost and evidence only |

## Accept: Triage Survival

Where the table gives tallies, the tally is the honest object; the rate is a convenience.

| Class | Accept | Tally | Confidence | Note |
|---|---|---|---|---|
| race-condition | 0.41 | 22 of 54 | measured-elsewhere | highest triage survival in the corpus |
| xss | 0.27 | 22 of 83 | measured-elsewhere | many cheap reports, low payoff |
| idor (BOLA) | 0.19 | 5 of 26 | measured-elsewhere | small n, and the highest-value lane |
| bac-bfla | 0.10 | 5 of 49 | measured-elsewhere | role and tenant boundaries |
| secrets | 0.08 | not stated | measured-elsewhere | triage survives only with a live value |
| unauth-access | 0.06 | not stated | measured-elsewhere | treat as a lane, not a class |
| ssrf | 0.06 | 3 of 50 | measured-elsewhere | survives only with an internal read or credential use |
| rce | 0.03 | 1 of 31 | measured-elsewhere | n of 1 above; keep it a moonshot |
| info-disclosure | 0.03 | not stated | measured-elsewhere | nearly always informational alone |
| cors | 0.00 | not stated | measured-elsewhere | no historical payout; not tested |

Read the tallies before the rates. With n below 5 the plan writes a range or refuses the term, and a
class that is absent from the table is `CLASS_PRIOR_ABSENT`, never 0.5 by default.

## RevShare: Relative Payoff

The corpus publishes averages per class in its own currency. Those figures never enter this skill:
the program's payout row is the only currency source in a plan. What transfers is the ordering, so
the table below is an index against the best-paying class in the corpus, computed once and stated as
a transformation:

| Class | RevShare index | Derivation | Confidence |
|---|---|---|---|
| rce | 1.00 | reference class | measured-elsewhere, n of 1 above |
| idor (BOLA) | 0.67 | two thirds of the reference average | measured-elsewhere |
| secrets | 0.30 | about a third | measured-elsewhere |
| ssrf | 0.20 | about a fifth | measured-elsewhere |
| xss | 0.19 | about a fifth | measured-elsewhere |
| bac-bfla | 0.14 | about a seventh | measured-elsewhere |
| race-condition | unknown | the paid table does not price it | absent: cash-flow lane only |
| info-disclosure | 0.00 | zero historical payout | measured-elsewhere |
| cors | 0.00 | zero historical payout | measured-elsewhere |

An index is a ratio of averages from a small corpus. It orders classes correctly at the top and
badly at the bottom, which is why the design forces the horizon to be stated.

## Accept Times RevShare: The Two Horizons

The two tables disagree, and the disagreement is the decision:

- Cash-flow horizon: order by `Accept`. Race conditions and XSS clear triage most reliably, which
  pays the bills but caps the ceiling. Choose it when runway is short, and say that is why.
- Expected-value horizon: order by `Accept * RevShare`. IDOR forges ahead of XSS despite the lower
  acceptance rate because the payoff index is three and a half times larger; race conditions drop out
  of the priced ordering because their payoff is unknown, not because they are worthless.

Worked comparison on one asset with `Fit` 1.0 and no class saturation, expressed in index units:

| Class | Accept | RevShare | Product | Rank in EV mode | Rank in cash-flow mode |
|---|---|---|---|---|---|
| idor | 0.19 | 0.67 | 0.127 | 1 | 2 |
| xss | 0.27 | 0.19 | 0.051 | 2 | 1 |
| race-condition | 0.41 | unknown | unpriced | not ranked | 1 |
| info-disclosure | 0.03 | 0.00 | 0.000 | last | last |

The row that looks like a winner in one mode and an unpriced lane in the other is the whole point of
splitting the prior into two parts.

## Archetype Bands: The Precondition Prior `X`

These bands answer one question: does this target have what the class requires. They are judgement,
not measurement, and they may only order within an archetype.

| Archetype | Class | `X` band | Why | Typical failure here |
|---|---|---|---|---|
| SaaS / multi-tenant | idor (BOLA) | 0.30 to 0.40 | tenants are a real object boundary, object ids are in URLs and bodies | ids are unguessable UUIDs and fully scoped |
| SaaS / multi-tenant | bac-bfla | 0.25 to 0.35 | roles exist and are coarse | the role check is server-side and consistent |
| SaaS / multi-tenant | secrets | 0.15 to 0.25 | client bundles carry keys | the key is a public client identifier, not a secret |
| API-first / GraphQL | mass-assignment (BOPLA) | 0.25 to 0.35 | schema-driven binding accepts extra fields | the server allowlists fields per mutation |
| API-first / GraphQL | idor on arguments | 0.25 to 0.35 | graph edges expose object ids | global ids are opaque and scoped |
| API-first / GraphQL | bfla on mutations | 0.20 to 0.30 | mutations rarely re-check the role | operations re-authorize per mutation |
| Ecommerce | business-logic | 0.30 to 0.40 | price, quantity and coupon state cross steps | totals are recomputed server-side |
| Ecommerce | idor on orders | 0.25 to 0.35 | order ids are enumerable | order access is scoped and re-checked |
| Ecommerce | race-condition | 0.25 to 0.35 | redemption and quota operations | idempotency keys and serialized updates |
| Fintech / payments | auth-bypass (step-up, MFA) | 0.35 to 0.45 | multiple auth gates on money movement | step-up is enforced on every path |
| Fintech / payments | idor on statements | 0.25 to 0.35 | statement and receipt ids | signed, scoped document delivery |
| Fintech / payments | race-condition | 0.20 to 0.30 | transfer and withdrawal limits | ledger-level locking |
| Cloud / infra | ssrf | 0.20 to 0.30 | fetch and import features reach internal hosts | egress filtering plus metadata hardening |
| Cloud / infra | storage misconfiguration with data | 0.10 to 0.20 | buckets exist and are often public | public buckets hold only static assets |
| Cloud / infra | ci-cd secret exposure | 0.15 to 0.25 | pipelines and build logs are exposed | secrets are scoped and rotated |
| Mobile | idor on the mobile API | 0.25 to 0.35 | the app shares the backend and the ids | the API re-checks the same controls as web |
| Mobile | webview bridge | 0.15 to 0.25 | bridges are common in hybrids | bridges are narrowed and origin-checked |
| Mobile | secrets in the artifact | 0.20 to 0.30 | keys ship with the client | only public identifiers ship |
| AI / LLM | prompt and context injection | 0.20 to 0.30 | untrusted text reaches a model with tools | input filtering plus tool allowlists |
| AI / LLM | agent authorization beyond grant | 0.20 to 0.30 | agents act with delegated credentials | per-action authorization is enforced |
| AI / LLM | model output handling | 0.15 to 0.25 | output flows into sinks | output is treated as untrusted |

The AI bands carry an extra warning: platform annual-report figures summarised in this corpus record
steep growth in AI-related submissions (increases of 222 percent for AI vulnerability reports and 557
percent for system-prompt leakage over two years), which raises duplicate pressure faster than it
raises payoff. Treat the AI lane as warm by
default and grade `D` accordingly.

## Stack Veto: Redirect, Do Not Cancel

Detected-technology win rates from the corpus, read as anti-obviousness rather than as a security
verdict:

| Stack | Win rate | Record | Read as |
|---|---|---|---|
| Laravel / PHP | 0.50 | 1 win, 1 kill | high: debug endpoints, stack traces, mass assignment |
| IdP (Auth0, Okta, Keycloak) | 0.44 | 4 wins, 5 kills | high: tenant isolation, JWKS, cross-organization BOLA |
| SSO / SAML | 0.33 | 3 wins, 6 kills | medium: SP-initiated bypass, assertion wrapping |
| JWT | 0.18 | 5 wins, 22 kills | skip: the obvious attacks are picked clean |
| Keycloak / OIDC | 0.17 | 5 wins, 24 kills | skip as a class, keep as a surface |
| API docs exposed | 0.16 | 1 win, 5 kills | use as a tool, never as a finding |
| Webhooks | 0.11 | 1 win, 8 kills | skip unless signing-key rotation is in scope |
| Cloud storage | 0.10 | 1 win, 9 kills | skip unless anonymous data read |
| GraphQL | 0.05 | 1 win, 16 kills | a tool for other bugs, not a target class |
| Spring Boot | 0.00 | 0 wins, 2 kills | actuator paths are exhausted: redirect to logic and race |
| Containers (Docker, Kubernetes) | 0.00 | 0 wins, 1 kill | redirect, do not declare secure |

A low rate means previous attempts at the obvious classes failed, so the residual classes are the
deep ones. Reading it as "this stack is safe" is the mistake the table invites.

## Saturation: Thresholds, Arithmetic, Provenance

| Verdict | Max reports | Max duplicates | Action |
|---|---|---|---|
| GO | 5 | 2 | hunt |
| CAUTION | 15 | 8 | hunt cheap classes only, front-loaded |
| STOP | 30 | 15 | do not start a new angle |
| ABORT | 999 | 999 | leave |

Provenance: one run of 565 filed reports returned 241 duplicates (43 percent), 32 accepted (6
percent) and 253 rejected (45 percent), and the recorded fix was to pick fresh programs rather than
heavily hunted ones. One operator, one strategy, one period. The thresholds are a fitted-once prior;
the plan states them as priors and recalibrates them from this install's outcomes.

Arithmetic that keeps the verdict honest:

1. Fix the denominator before computing anything. Reports you filed that came back duplicate,
   reports disclosed publicly, and reports the program received are three populations. Write which
   one the counts come from.
2. Normalize to a rate over a stated window, usually per 30 days, because programs differ in age and
   volume.
3. Count duplicates with the identity rule, not the class label. Two reports of one class on
   different controls are two reports.
4. With only one of the two counts available, the verdict is `SATURATION_UNKNOWN`, which behaves like
   CAUTION for cheap classes and fails closed for expensive ones. Cheap means cost `C` at or below
   1.0 cost unit with no new capability or chain required; expensive means anything above that or
   anything that needs an unheld capability. State which side the class falls on in the plan.
5. Discount published report counts: program-side writeups document hunters padding reports and
   splitting payloads, so volume overstates distinct attempts.

The pivot rule is the escape valve under CAUTION and SATURATION_UNKNOWN only; it never overrides a
STOP or ABORT verdict. It is defined, not felt:

```
cycle key = (deployment, host family, protocol, API version,
             identity/role pair, tenant/object type,
             function/verb, property/sink)
A pivot changes two or more dimensions, or adds a genuinely new evidence source.
Encoding, payload spelling, a new template or a re-phrased hypothesis are not pivots.
```

A saturated class therefore means variants or sibling surface, never abandonment of the asset: keep
the asset, drop or pivot the class, and record which dimensions changed.

## Recalibration From This Install's Data

The only thing that moves a prior is a recorded outcome, and the procedure is mechanical:

1. Count outcomes per class from `list_findings` (state, severity, vuln class) and `hunt_memory`
   (attempts, successes, failures, clusters when three phrasings of one approach exist).
2. Refit only at 20 or more outcomes for a class; below that, keep the corpus prior and say so.
3. Write a new prior record with class, accept estimate, n, revshare index (if this install records
   amounts), saturation state, `scope_of_validity`, date and confidence label.
4. Overwrite the confident claim, not the history: the old record stays as the provenance of the
   change, because a prior that jumps with no trace is indistinguishable from a fudge.
5. Re-derive at least every 90 days even without 20 new outcomes, because base rates drift: acceptance
   and duplicate rates have moved year over year, and steep growth in AI-generated submissions has
   moved them faster.

## Class-Level Failure Modes

| Failure mode | What it does to the plan | Correction |
|---|---|---|
| CORS-only programs and classes | zero historical payout, and the corpus records a permanent exclusion, chains included | never test or cite as a component |
| Missing headers, sourcemap exposure alone, rate limiting alone | zero historical payout; killed repeatedly in the ledger | exclude unless chained to data impact |
| Reading a stack rate as a security verdict | cancels real surface | redirect to the residual classes |
| GraphQL treated as a target class | 5 percent win rate across 16 attempts | use it as a discovery tool |
| SSRF reported without an internal read | triage failure even at 6 percent acceptance | require internal service read, credential use or account takeover |
| Info-disclosure as a class | pays nothing alone | attach to a data-impact chain |
| Race conditions ranked by payoff | payoff is unknown, never priced | use them in cash-flow mode only |
| Acceptance mistaken for payout | an XSS farm looks optimal | state the horizon, then use the product |
| Class mistaken for duplicate identity | discards real reports | grade on control failure plus fix |
| Saturation read from inflated volume | STOP too early, or GO too late | discount padded report counts |
| AI-generated report noise | acceptance base rates fall, triage tightens | grade warm by default, expect duplicates |
| Macro drift ignored | payouts and priorities move against a stale prior | apply a band to priors older than 12 months |

## Macro Drift

Directional, not precise, and taken from annually reported platform and vendor figures summarised in
this corpus: IDOR rewards and valid IDOR volume have both risen (reported +23 percent and +29
percent), broken access control has become a leading category (+36 percent), sensitive data exposure
has risen (+42 percent), while payouts for common findings such as XSS have declined. The
correction is a stated band, not a new number: priors older than 12 months shift by about a fifth in
the reported direction, and every shift is written on the row with its source age.

## Writing a Prior Into a Plan Row

A plan row cites its prior in one line, and the line must survive an audit:

```
class=idor  accept=0.19 (n=26, measured-elsewhere, one operator, health-tech weighted)
revshare=0.67 (index, corpus average, uncalibrated here)
X=0.35 (judgement: multi-tenant SaaS band)  saturation=GO (4 filed, 1 duplicate, 30d)
D=B  horizon=expected-value
```

When a term is absent the row says `CLASS_PRIOR_ABSENT` or `REVSHARE_UNKNOWN` and orders on what is
left. The honest output of a class ranking is an order with its inputs exposed, never a score with
its inputs hidden.
