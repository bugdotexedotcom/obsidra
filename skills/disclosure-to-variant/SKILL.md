---
name: disclosure-to-variant
category: methodology
aliases: ["report-to-variant", "public-report-mapping", "fix-bypass-hunting"]
description: Transfer a public report's preconditions and primitive onto your target's surfaces to produce independently testable variants - never assume the same URL means the same bug, or a different URL means a different one
depends_on: [disclosure-research, report-deconstruction]
---

# Disclosure to Variant

A public report is a *hypothesis generator*, not a PoC: it tells you which control
failed where, once, on someone else's target. This skill turns one disclosure into a
battery of variant tests on your target: the same precondition plus primitive, tested on
every surface your target exposes that satisfies the precondition. It does not ask where
the same URL exists.

The report's endpoint, host, account, and payout are not transferable facts. The failed
control, the enabling precondition, the primitive, and the payload grammar are.

## When to Use

- A deconstructed report matches your target's stack, workflow, or auth model.
- A fix bypass or parser discrepancy was published and the same component is present.
- A program discloses a class repeatedly but your target has a different surface shape.
- A confirmed local finding suggests the same failed control exists elsewhere, and the
  public corpus has a matching mechanism.

## The Precondition-Transfer Method

### 0. Gate on deconstruction

Do not generate variants until `report-deconstruction` has produced all five facts: the
failed control, the enabling precondition, the primitive, the exploit grammar, and the
boundary the report never proved. A report missing the enabling precondition yields
guesses, not variants; go back and deconstruct it first.

### 1. Separate necessary preconditions from incidental details

The report's evidence shows what made the bug work. Everything else the author mentions
is incidental and must not be transferred.

| Necessary precondition | Incidental detail |
| --- | --- |
| the component version range where the parser disagrees | the author's hostname, region, or test tenant |
| the feature flag that enables the import path | the author's account email or API key |
| the role that reaches the vulnerable handler | the exact URL, query order, or parameter name |
| the deployment mode or config default | the browser used to send the request |
| the trust boundary the attacker sits outside of | the author's screenshot tooling |

The test: remove the detail and the mechanism still works; remove the precondition and
it stops. If the report never states the precondition, treat that as the unproven
boundary and make discovering it the first variant.

### 2. Inventory every surface that satisfies each precondition

For each precondition, name the observable signal that proves it on your target, the
surfaces that satisfy it, and the state of the gate:

| Precondition | Signal on target | Surfaces satisfying | State |
| --- | --- | --- | --- |
| version range | header, error page, JS bundle, changelog, source manifest | each instance running it | held, acquirable, or not held |
| feature flag | the feature exists in the UI or API response | every tenant or account with the flag | held, acquirable, or not held |
| role | an account with the role | every role at or above the required authority | held or acquirable |
| input path | the import, webhook, avatar, or upload endpoint | every input class reaching the same sink | held |
| config default | the config-revealing endpoint or behavioral probe | every instance on defaults | held or unknown |
| protocol topology | the edge, origin, and gateway pair in the response path | every pair the target exposes | held |

Version evidence comes from fingerprinting (`api-recon` and the class skill), never from
the report's version claim and never from a scanner banner alone. Preconditions that are
not held go to `prerequisite-validation`; they are parked, not tested around.

Record the inventory as a fact before generating tests. It is the map the next round
uses, and a variant with no inventory row is a guess.

### 3. Transfer the primitive, parameterized by this target

Write each variant as precondition + primitive + *this target's* parameterization. The
original URL almost never appears; the grammar usually does.

| Family | Parameterize on your target |
| --- | --- |
| parser discrepancy | the same disagreement grammar against every edge/origin pair |
| fix bypass | the value one step past the patch's boundary, under the target's encoding |
| missing ownership check | the foreign identifier on every endpoint sharing the handler |
| role or tenant boundary | the same operation replayed with the lower role or tenant token |
| injection sink | every input class that reaches the same sink, with the sink's own grammar |
| chain continuation | the report's terminal primitive as the entry to the next step |

### 4. Verify every variant independently

Every variant runs the full proof standard: a control request, a marker or boundary
difference, and evidence tied to the exact request. A published report's credibility is
not evidence on your target.

### 5. Put each variant on one test card

A variant that cannot fill this card is not ready to dispatch:

| Card field | Content | Reject when |
| --- | --- | --- |
| surface | the asset id and the exact endpoint or input | it says "the API" or names no registered asset |
| precondition | the class of precondition and its state (`held` or `acquirable`) | the state is `not held` |
| primitive | the object, action, or value the attacker gains | it says "access" without naming what is reached |
| grammar | the exact request shape and the value that differs from the control | it is the report's payload pasted unchanged |
| control | the normal request that proves the difference is the bug | the control is omitted |
| kill | the observation that ends the variant | no kill condition is stated |

Six filled fields per variant is the whole budget; the cap counts cards, not ideas.

## Cross-Program Transfer Discipline

The transfer test is owned by disclosure-to-technique; this section is its local
application, not a second copy of the rule.

- **The source program is not your target.** Its assets are not in your task scope, and a
  writeup is not authorization to test them.
- **Mechanism transfers; conclusions do not.** Severity, impact, payout, endpoint, and
  "it worked once" stay behind.
- **Check the destination program's record.** A class the destination excludes, an asset
  it does not list, or a known issue it already names kills the variant before testing.
- **Never price the variant from the source report.** Payout comes only from the
  destination program's table.
- **Fingerprint the deployment, not the patch note.** Deployments lag fixes, and a
  backport can change the boundary without changing the version string.
- **Treat the source URL as lineage, not evidence.** In a report it may explain where
  the idea came from only if the program asks; it never proves your finding.
- **A fork or acquisition is not the same program.** The same code under a new operator
  is a new target with its own scope, exclusions, and duplicate history.

What may transfer depends on how the destination relates to the source:

| Destination relation | Transfer | Why |
| --- | --- | --- |
| same component and version line, different operator | the full method | the code is the precondition; fingerprint the instance |
| same vendor, different product | the mechanism, not the endpoint | shared libraries are hypotheses, not facts |
| same pattern, unrelated stack | the class-level hypothesis only | no grammar transfer without a matching parser or control |
| the source program's own assets | nothing | not your target, not your scope, not your authorization |
| destination excludes the class or names it as known | nothing | the program record already decided it |

Check the destination's record and exclusions before the first request, not after the
first rejection.

## Variant Families With Concrete Test Plans

**Parser discrepancy (framing grammar).** Inventory every edge/origin and gateway/origin
pair the target exposes. Send the same disagreement grammar to each pair and compare
responses. Evidence: two responses where the front end and the origin parse the same
bytes differently, with the ambiguous bytes highlighted. Kill: every pair normalizes
identically, or the edge rejects the grammar before the origin sees it.

**Fix bypass (the patch is the precondition).** Read the patch or the changelog, name the
boundary it chose (length cap, allowlist, normalization order, encoding), and test one
step past it: one more byte, a different encoding of the same character, the normalized
form the allowlist forgot. Evidence: the patched build still accepts the value, with the
version fingerprint recorded next to the request. Kill: the boundary holds for every
encoding you can send, or the target is not on the patched line.

**Missing ownership check (logic).** Inventory every endpoint that shares the handler or
helper the report's control failed in. As a second identity, attempt a foreign-object
read or mutation on each. Evidence: two accounts, one object, and the boundary violation
in the pair of responses. Kill: each endpoint enforces its own check, which makes the
surfaces distinct rather than variants.

**Role or tenant boundary.** Replay the authorized request at the lowest role or from the
other tenant, then mutate the header, path, or parameter the server may trust. Evidence:
the lower-privilege identity obtains the higher-privilege result. Kill: the gateway
denies before the handler, for every request shape you can produce.

**Injection at a shared sink.** Enumerate every input class that reaches the same sink,
then send the sink's own grammar through each: stored field, import file, webhook body,
metadata. Evidence: the marker executes or the data crosses the intended boundary. Kill:
the sink encodes or parameterizes all input classes identically.

**Chain continuation.** Take the report's terminal primitive as your entry and continue
per `chain-building` on your target's egress, storage, or identity. Evidence: the chain
reaches a proven impact, not just a probe response. Kill: the entry primitive is not
reachable, or the next step needs a capability you do not hold.

## Variant Cap and Re-Rank Rule

Stop generating after **5 variants per source finding**, then re-rank instead of
expanding. A larger battery spends rounds on surfaces that share the same precondition
and the same expected failure, so the sixth test rarely adds information.

At the cap, rank and keep:

1. variants whose precondition is already `held` and whose primitive is cheapest to
   prove (one request beats a chain);
2. the surface whose check is most likely to differ from the others (different team,
   gateway, language, or deployment);
3. the variant with the highest impact ceiling among those that remain.

Then kill the rest with a reason, and record the kill list as a fact so a later round
does not re-derive the same list. Re-open a killed variant only on a new target fact or a
newly held precondition.

A second report on the same root cause does not reset the cap: it inherits the same
five-slot budget, because the cap is about surface coverage, not sources. Two reports on
different controls get separate budgets, but the dedup check decides whether they are
really different controls.

## Evidence Bar

Each variant stands alone. A battery that "mostly worked" is a battery of unproven
claims.

| Family | Minimum evidence | Not enough |
| --- | --- | --- |
| parser discrepancy | the identical bytes sent, and two responses that parse them differently | a timeout, a 400, or a different body length alone |
| fix bypass | the patched version's fingerprint, the boundary value, and its acceptance | the patch note saying the issue is fixed |
| missing ownership | two identities, one object, the request and response pair for each | a guessed ID that returned 403 or 404 |
| role or tenant boundary | the lower identity obtaining the higher result | the higher identity succeeding |
| injection sink | the marker executing or the data crossing the boundary | a reflection without execution |
| chain continuation | the end-to-end impact, not an intermediate primitive | a probe response that suggests reachability |

The finding record carries the standard fields: `vulnclass`, `name`, `severity` at the
proven level, `summary`, `evidence`, plus `description`, `impact`, and `remediation` in
deliverable prose. Bind the requests with `traffic_refs` where the environment supports
it: a `baseline` normal control, a `proof` request showing the violation, and optional
`verification` and `supporting` evidence. Omit traffic rather than guess a relationship.
A negative variant is still a result: record it as a fact with `confidence` `inferred`
when the means were not exhausted, and state what was ruled out.

## Dedup Against Existing Findings

Run the dedup check twice: before spending the variant round, and again before reporting.
The public report is not the duplicate; a local finding with the same control is.

1. `list_findings` for this task: any finding with the same failed control or the same
   handler.
2. `node_detail` on the recorded facts for the same surface or control.
3. The disclosed corpus from `disclosure-research`: a public report with the same
   control-level behavior on your target means your report lands as a duplicate unless
   your control or boundary differs.
4. `duplicate-convergence` for the identity tuple when two candidates look alike.

| Result | Report as |
| --- | --- |
| same control fails the same way; one fix covers both | duplicate: one report at the proven impact ceiling |
| same family, different enabling control or boundary | variant: report separately and cross-reference the sibling |
| different control or different attacker path | distinct: both stand |

A variant of a public report is reportable when the local control differs. If the control
is identical and only the endpoint differs, report once, at the highest proven impact.
A second report on the same root cause with a different payload is a duplicate.

## Output and Handoff

Per source report processed: the deconstruction tuple, the precondition-inventory table,
the variant tests generated up to the five-variant cap, and the killed variants with
reasons. The cap is set once by disclosure-to-technique; this file consumes it and does
not set a second cap. Record the inventory, the kills, and any negative result as facts; a confirmed
variant becomes a finding whose lineage note names the source URL and the control-level
reason it is a variant ("variant of public report <source URL>, per-endpoint ownership
check instead of per-object"). The worker writes facts and findings; the planner turns
surviving facts into intents. Do not claim to have created an intent you cannot create.

## False Positives

- Copying the report's URL onto your target and reporting "not vulnerable" - the absence
  of one URL says nothing about the class.
- Assuming the source's severity transfers: impact is re-proven on your target's data
  and primitives.
- Treating a published patch as your target's patch: deployments lag; fingerprint.
- Calling the same class label a variant across unrelated controls; the control, not the
  class, is the unit of transfer.
- Testing the source program's assets because the report described them.
- Generating five variants that are one test repeated on five endpoints with one handler.
- Reporting a variant whose only evidence is that the target behaved "a bit differently".

## Related Skills

- `report-deconstruction` extracts the tuple this method transfers.
- `disclosure-research` builds the graded corpus and its cap.
- `prerequisite-validation` gates preconditions that are not held.
- `duplicate-convergence` decides duplicate, variant, or distinct locally.
- `chain-building` continues a terminal primitive toward the paying impact.
