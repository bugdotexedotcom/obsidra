---
name: disclosure-to-technique
category: methodology
aliases: ["writeup-to-technique", "disclosure-router", "technique-derivation"]
description: The routing and gate skill that turns one public write-up, advisory or disclosure into a single falsifiable test by grading provenance, deconstructing the mechanism, naming its canonical class and owner skill, deciding what transfers, capping variants, and deduping before handoff
depends_on: [disclosure-research, report-deconstruction, research-provenance, disclosure-to-variant, prerequisite-validation, duplicate-convergence]
---

# Disclosure to Technique

A public write-up is one sample of a control failing, not a test. This skill is the router
between corpus and test: it orders the eight steps, owns each gate, maps one mechanism to one
class and one owner skill, decides what transfers, and caps the battery at 5. It does not
collect, grade, extract or test; the corpus is a file `disclosure-research` owns, with no CLI.

## When to Use

Use it when a write-up, advisory, patch note or changelog survived the corpus shortlist and you
must decide what, if anything, to test here; when you have a mechanism sentence and cannot name
its class or owner; when two files would run one write-up differently; or when a variant battery
has no number attached.

Not for: corpus building (`disclosure-research`), grading (`research-provenance`), the probe
itself (the owner skill), class price (`program-intelligence`), duplicate identity
(`duplicate-convergence`).

## The Pipeline

A step starts only when the previous gate passes; a failed gate sends the work back one step.

| # | Step | Enters with | Gate: pass condition | Recorded |
| --- | --- | --- | --- | --- |
| 1 | find | one question: class, stack, precondition, decision | a row naming class, mechanism, stack, precondition and a decision; a reading list fails | shortlist row, grade |
| 2 | grade | the shortlist row | each claim that changes a test has a grade and an origin; D stops, C is lookup only | grade, origin |
| 3 | deconstruct | the graded row | all 7 tuple fields present, `not_proven` non-empty | tuple fact |
| 4 | classify | the tuple | one mechanism sentence maps to one class and one resolving owner directory, or the no-owner fact | class, owner |
| 5 | transfer | the classified tuple | every target property matches; precondition held or acquirable | card, `held`/`acquirable`/`blocked` verdicts |
| 6 | cap | the card set | at most 5 cards for this source finding; over it, re-rank (`disclosure-to-variant`) and kill with reasons | kill list fact |
| 7 | dedupe | the surviving cards | identity checked against task findings and the disclosed corpus; duplicate, variant or distinct | verdict fact |
| 8 | hand off | one surviving card | the owner's entry: six fields filled, precondition held, falsifier named | intent (`add_intent`), test fact |

Steps 4, 5 and 6 are this skill's; 1, 2, 3 and 7 belong to the cited owners. A worker that
starts at step 5 skipped the tuple and tests a story.

## Reading a Write-up Four Times

| Pass | Read for | Pass condition | Never here |
| --- | --- | --- | --- |
| mechanism | the enforcement point and the invariant it fails | one mechanism sentence, no host, vendor, URL or class label | summarize impact |
| preconditions | identity, object, state, version or config, timing | each has the signal that would prove it here | assume the author's setup |
| discovery path | the decision that produced the lead, not the clicks | one repeatable decision ("diff valid against invalid", "find the sibling") | copy endpoint lists |
| evidence | control, observed differential, demonstrated impact, not proven | a control exists, the differential shows, `not_proven` is filled | trust the author's provenance |

## The Mechanism Sentence

`<enforcement point> fails to <enforce what invariant> when <attacker-controlled input or state> reaches <consumer>, so <observable effect>.`

It names a control, not a class label: "the export resolves company by the query parameter and
never compares it to the caller's tenant", not "IDOR in export". No host, endpoint, parameter,
vendor or version, and no "could" or "may", because a hedged mechanism cannot be falsified.

## The Deconstruction Tuple

`report-deconstruction` produces 7 fields; `disclosure-to-variant` consumes 5 facts. They are
the same tuple; this skill owns the mapping.

| Producer field (7) | Consumer fact (5) | Conversion rule |
| --- | --- | --- |
| `root_cause` | failed control | one control-level sentence, class label stripped |
| `preconditions` | enabling precondition | identity, object, state or version, with a target signal and state |
| `payload` | exploit grammar | shape, encoding, location; never the literal URL or token |
| `observed` | primitive | the demonstrated capability, not the status code |
| `impact` | primitive ceiling | the demonstrated effect; upgrades go to `not_proven` |
| `control` | the differential inside the evidence bar | no control, no transfer |
| `not_proven` | boundary never proved | mandatory; empty means the tuple is incomplete |

`report-deconstruction` is authoritative for field content, this skill for the mapping and
completeness. If a consumer fact cannot be derived from the 7 fields, go back a pass. Record the
tuple with `record_fact`; the CLI-shaped store command in `report-deconstruction` names no
registered tool.

## Mechanism to Class to Owner

One class and one directory per mechanism. Every name in the owner column exists under
`skills/`; a name that does not resolve is a bug in this file, not an invitation to improvise.

| Mechanism as extracted | Canonical class | Owner skill |
| --- | --- | --- |
| priced session fixed at creation; finalization reads live cart | price and snapshot integrity | business-logic |
| step verdict returned in the response, never in session | client-maintained state | business-logic |
| time-ordered GUID or sequential ID is a global counter | object-level authorization (IDOR) | idor |
| balance checked and debited in two uncoupled steps | check-then-write race | race-conditions |
| validator reads email structure; renderer reads subaddress as HTML | parser differential to stored XSS | xss |
| edge and origin disagree on chunk or header framing | request smuggling | http-request-smuggling |
| front end and origin parse the same URL differently | URL parser confusion | url-parser-confusion |
| installment count divides the debt; each part rounds to zero | financial precision and value flow | payment-ecommerce |
| one-time benefit or callback accepted repeatedly | replay and idempotency | idempotency |
| callback finalizes an order without reconciling the intent | webhook trust | webhook-callback-security |
| edit checks allowed fields; binder accepts fields from another flow | mass assignment | mass-assignment |
| reset response returns the token, or step 1 discloses it | credential recovery logic | password-reset-flow-attacks |

The mechanism column paraphrases the Synack Exploits Explained set; these are not quoted test
procedures, and the owner runs the test.

**When no owner exists.** Record `record_fact` with summary "mechanism has no owner: <mechanism
sentence>", a detail giving the candidate classes, why each owner's scope misses, the nearest
directory and what a future skill would own, and confidence `inferred`, because an absence in a
library this size is a judgment. Hand the fact to the planner; never name a skill that does not
exist, and never test from this skill as an owner.

## What Transfers and What Never Transfers

This is the only transfer table. `disclosure-to-variant` transfers the primitive; this table
decides what qualifies before that battery starts.

| Write-up property | Transfers | Must match on the target |
| --- | --- | --- |
| the failed control and its enforcement point | yes | the same control exists and is reachable |
| the precondition class | only as a class | same identity, object, state, version or timing class; state from `prerequisite-validation` |
| the input grammar, encoding and parser | only with the parser | the same consumer parses the same shape |
| the discovery decision | yes, as a decision | a surface here where the same decision applies |
| the evidence shape: control, read-back, second identity | yes | a read-back path the owner skill accepts |
| the endpoint, host, parameter names, object ids, accounts | no | never |
| impact, severity, payout, acceptance | no | re-proven here; priced only from the program's table |
| the version or fix claim | no | fingerprint the deployment; a backport moves the boundary |
| the class label | no | class names are not controls |

## The Transferability Test

A card needs four inputs; a missing input ends the derivation.

- **surface** from `list_assets` or `list_untested_assets`: asset id, method, path, input
  location; fails on "the API" or no named asset.
- **assumption**: the target property that must hold and the observation that would disprove
  it; fails when it is the source's assumption, not the target's.
- **control**: the normal request or second identity that makes the difference a bug; fails
  when no control is possible.
- **evidence bar**: the owner's proof minimum and this target's read-back path; fails when no
  read-back path exists.

An unheld precondition goes to `prerequisite-validation`; the card is parked, never tested
around.

## The Derived Test

```text
derived test: <target-specific mechanism sentence>
source: <URL> (<grade from research-provenance>); lead only
surface: <asset id> <METHOD path> <input location>
assumption: <target property> -> disproof: <observation>
precondition: <class> (<held|acquirable|blocked> per prerequisite-validation)
probe: <one request sequence, parameterised for this target>
control: <the normal request or second identity>
falsifier: <the observation that ends the test>
evidence bar: <what the owner skill accepts as proof here>
owner: <skill directory from the mapping table>
```

**Falsifiable on this target**: the falsifier is an observation you could make here, not "the
response looks normal". **Not a restatement**: if the only change from the write-up is the
hostname or the id, it is the source's test with a new URL; a derivation changes at least one
of surface, grammar, identity or control, and states which one.

## The Variant Cap

This skill is the single variant-cap authority. The number is **5**.

- The unit is the six-field card from `disclosure-to-variant`; an unfillable card is a lead,
  not a slot.
- 5 cards per source finding per round. A card costs at least 2 requests (probe and control),
  so the floor is 10; the survivor is re-run once (2 more) before it becomes a finding, so 14
  at the ceiling, before any kill line. The arithmetic is a cost model, marked inference.
- Kills are recorded one line each as a `record_fact`; the budget resets only for a new source
  finding that `duplicate-convergence` rules a different control, never for a second report on
  the same control.

### Conflict ruling: the four caps

This skill's 5 supersedes all four caps the coverage audit found; each conflicting file cites
this section instead of restating a number.

| Cap as written | Where | Ruling |
| --- | --- | --- |
| 3 variants per source report | `disclosure-research` | the first 3 of the same 5 slots, not a separate budget; never both |
| 5 variants per source finding | `disclosure-to-variant` | adopted, but this skill owns it; that file cites this section |
| variants stop at 3x the original finding's time | `variant-hunting` | not a count; a lane budget owned by `coverage-and-stops`; may end a round early, never extend past 5 |
| 3-10 Stage 3 findings per hit | `exploit-maturity` | an outcome estimate, not a cap, contradicted by `duplicate-convergence` (one control, one report); struck |

`variant-hunting`'s "at least 6 variants before dismissing a class" is a minimum before a kill
on one probe point, not a generation cap on a source finding; it does not raise the 5, and the
kill axes used to rank survivors are that skill's.

## Evidence and Provenance

- A write-up claim is a lead at most: it cannot become a finding, cannot make an intent
  `grounded`, cannot price the test, and is never evidence in the report body.
- Grades are the A/B/C/D rubric in `research-provenance`: A and B produce a card; C only when
  the mechanism can be tested without trusting the claim (a readable patch, a reproducible
  grammar); D produces a question.
- The source is cited on the card's `source` line and in the finding's lineage note ("variant
  of <source URL>, because <control-level reason>"); the URL is lineage, never proof.
- The derived test must produce, here, the control, the probe, the difference that is the
  failed control, and the server-side read-back the owner requires. A version match, banner,
  changed-UI screenshot and fix note are not evidence.

## Stop Rules and Handoffs

Stop at 5 cards; on a failed target property record no-transfer; on no owner directory record
the no-owner fact; on an empty `not_proven` go back to deconstruction; let the program record
win when it excludes the class or lists it as known; on a duplicate verdict merge upward and
report once.

Hand off discovery, corpus and its caps to `disclosure-research`; grading and source conflicts
to `research-provenance`; extraction to `report-deconstruction`; the precondition inventory,
six-field cards and per-family kill conditions to `disclosure-to-variant`; the probe to the
owner in the mapping table, never this file; an unheld precondition to
`prerequisite-validation`; identity to `duplicate-convergence`; a chain-shaped terminal
primitive to `chain-building`. The surviving card becomes the planner's intent (`add_intent`);
a worker runs it and does not create intents.

## Worked Derivation

Target, hypothetical: a SaaS billing portal with a cart API, a checkout session and an order
read endpoint. Source: the checkout mechanism from the Synack corpus.

1. **Find**: class business logic; mechanism, stale priced session against live contents;
   stack, payment gateway; precondition, one open session.
2. **Grade**: C-grade claim about someone else's target, so the card tests the mechanism and
   claims no outcome.
3. **Deconstruct**: 7 fields filled; `not_proven` is whether the target re-validates at
   confirmation and whether a second mutation surface exists.
4. **Classify**: price and snapshot integrity, owner `business-logic`.
5. **Transfer**: two representations of one total (session amount, cart contents), a mutation
   surface outside the web cart (the cart API) and a read-back (the order endpoint); all four
   inputs exist.
6. **Derive**: create a session with the cheapest item, mutate the cart through the API, confirm.
   Control: the same flow with no mutation. Falsifier: confirmation rejects the mismatch, or the
   charge equals the mutated total. Evidence bar: charged amount and finalized order contents
   read back from the order endpoint.
7. **Cap**: card 1 of 5; mobile checkout and admin order edit are cards 2 and 3 if their
   preconditions are held; at 5, kill the rest with reasons.
8. **Dedupe**: no task finding shares the control and the disclosed corpus has no report on this
   handler; verdict distinct.
9. **Hand off**: `business-logic` runs the probe; on confirmation, `report_finding` with a
   baseline and proof request bound as `traffic_refs` and a lineage note naming the source URL
   and the control-level reason. On rejection the card dies with the observation as its kill
   line: a negative result, recorded.

## Authority and Related Skills

- This file is the authority for the pipeline order, the class-to-owner mapping, the tuple
  mapping, the transfer table and the variant cap. On a conflict with these it wins; on the
  actual test procedure the owner skill wins.
- `research-provenance` is the grading authority, `coverage-and-stops` the stop and lane
  budget authority, `disclosure-to-variant` the primitive-transfer procedure, and
  `duplicate-convergence` the duplicate identity. The owner index is this table plus
  `ls skills/`; a missing directory means the no-owner fact, never an invented name.
