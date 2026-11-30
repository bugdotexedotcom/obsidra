---
name: report-deconstruction
category: methodology
description: Fixed schema for extracting root cause, preconditions, payload, control, and the unproven boundary from a public writeup
depends_on: [disclosure-research]
---

# Report Deconstruction

Most writeups are stories. A testable hypothesis needs a smaller set of facts:
what had to be true, what request crossed which boundary, what changed, and what
the author never proved. This schema extracts those facts and refuses to fill
gaps with imagination. The reconciliation of this tuple with the downstream gate is
owned by **disclosure-to-technique**; this skill stays the extraction procedure.

## When to Use

- A public report survives the corpus shortlist.
- You are about to translate someone else's bug into a test on your target.
- A report's impact claim is larger than its evidence.
- You need a reproducible test plan for a teammate or a reviewer.

## Required Shape

| Field | Question | Bad answer |
| --- | --- | --- |
| `root_cause` | What code/design mistake makes the behavior possible? | "the app is vulnerable" |
| `preconditions` | Which identity, object, state, or configuration is required? | "logged in" without role/tenant |
| `payload` | Exact request shape, parameter location, encoding | "use an IDOR payload" |
| `control` | What proves the difference is not normal behavior? | no control |
| `observed` | Exact status/body/header/timing difference | "it worked" |
| `impact` | What the reporter actually demonstrated | "could lead to full takeover" |
| `not_proven` | What the report does not establish | omitted because it weakens the story |

Record the source URL, author, publication date, and your source grade. A
writeup is at most grade C until you reproduce its primitive; a vendor advisory
with a patch is stronger.

## Procedure

1. **Read the report once for the story.** Do not take notes yet.
2. **Read again for the request.** Copy the exact method, path, headers, body,
   and encoding. If the author omitted a step, mark it `unknown`.
3. **Separate trigger from impact.** The trigger is the request that changes
   behavior. The impact is what the response exposes or mutates.
4. **Find the control.** The author usually compared against their own object, a
   different role, or the same request after a fix. If there is no control,
   design one before testing.
5. **State the preconditions.** An IDOR that needs an admin session is a
   different test from one that needs two tenants.
6. **Write the unproven boundary.** "Read another user's email" is not "account
   takeover" unless a write or token path was demonstrated.
7. **Queue only after the shape is complete.**

## Deconstruction Template

```yaml
writeup_id: ...
source_url: ...
source_grade: C
root_cause: >
  ...
preconditions: >
  identity: ...
  object: ...
  state: ...
payload: >
  METHOD /path
  header: ...
  body: ...
control: >
  ...
observed: >
  status: ... body: ... length: ... timing: ...
impact: >
  ...
not_proven: >
  ...
test_plan: >
  1. ...
  2. ...
  3. ...
```

Record it with `record_fact`, and write the deconstruction into the research queue
described in `disclosure-research`. There is no corpus CLI in this deployment: no
`disclosed-report` command and no disclosure-corpus module. Extraction is manual.

Do not accept an incomplete shape. That is deliberate: a half-understood report
becomes a half-tested hypothesis and a bad report.

## Translation Rules

- **Keep the primitive, change the target specifics.** Do not paste another
  program's hostname, token, object id, or payload verbatim.
- **Preserve encoding.** A payload that depends on double decoding fails if you
  normalize it.
- **Reproduce the control first.** If the control behaves unexpectedly, the
  report's interpretation may not transfer.
- **Check the version and date.** The target may have fixed the exact path while
  leaving the class.
- **Prefer the smallest proof.** One object read beats a bulk dump; a DNS callback
  beats a speculative shell.
- **Write down what would falsify the hypothesis.** If no observable difference
  would count, the plan is not testable.

## Anti-Patterns

| Pattern | Why it fails |
| --- | --- |
| "Same framework, so same bug" | Framework version, config, and route wiring differ |
| Copying the payload into the report | It is not your evidence |
| Treating a bounty as proof of exploitability on your target | Payout reflects that program, not this one |
| Skipping the control | Normal behavior looks like a finding |
| Calling a DNS hit RCE | OAST proves egress, not code execution |
| Filling `not_proven` with "none" | Every report has a boundary; name it |

## Worked Deconstruction

Source: a public writeup claiming "IDOR in billing export let me download any
company's invoices" (grade C until reproduced).

| Field | Extracted | Notes |
| --- | --- | --- |
| `root_cause` | Export endpoint resolves company by the `company_id` query parameter without comparing it to the caller's tenant | The control failure is tenant binding, not "export is broken" |
| `preconditions` | Authenticated user of any tenant; target company_id (guessable — sequential); export feature enabled | Two-tenant test needs the second account (prerequisite) |
| `payload` | `GET /api/export/invoices?company_id=42&format=pdf` | Nothing exotic: the id IS the payload |
| `control` | Same request with `company_id=<own>`; and same foreign id after fix | Author showed the own-company control only |
| `observed` | 200 + PDF bytes of company 42's invoices vs own-company 200 | The *content* difference is the proof, not the status |
| `impact` | Cross-tenant read of invoice documents (names, amounts, line items) | NOT "full data breach" — that phrase never appeared in evidence |
| `not_proven` | Enumeration at scale; write access; whether ids are guessable across shards; whether other export formats share the flaw | Each is a follow-up hypothesis, not part of this bug |

Test plan derived from this row set: two-tenant differential
(`bola-systematic-enumeration` battery), id predictability probe (arithmetic
on two known ids), and sibling-format checks (`disclosure-to-variant`).

## Deconstruction Quality Rules

- **The payload grammar, not the payload**: extract the *shape* (parameter
  location, encoding, id type) — the literal URL is the author's, the shape
  transfers (see `disclosure-to-variant`).
- **Impact is a quote, not a paraphrase**: copy the demonstrated effect;
  upgrades ("could lead to") go to `not_proven` by definition.
- **`not_proven` is mandatory**: a row set with nothing in this field means
  the deconstruction was not finished, not that the report proved everything.
- **Mark unknowns as unknown**: an omitted step becomes `unknown` in the
  grammar and a designed control in the plan — never an assumption.
- **Source grade discipline**: grade the source before extracting (the
  `disclosure-research` scale); a grade-C writeup's claims do not
  inherit trust from its platform's reputation.

## Output

One row set per report, recorded via `record_fact` with the source
metadata attached, feeding `disclosure-to-variant` (the variant battery) and
`disclosure-research` (the corpus row). The deconstruction itself
is read-only analysis: no target requests happen at this stage.
