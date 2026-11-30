---
name: class-evidence-gate
category: methodology
description: "Per-class evidence gate: what actually proves a finding in each of the ten top classes, from stored XSS and code execution to access control, injection, SSRF, cache, business logic, AI/LLM and disclosure; the evidence grades and what each one supports, the disproof to write before the payload, and the rejection patterns that turn a claim into an informational."
aliases: ["evidence-gate", "class-proof-bar", "falsifiability-gate"]
depends_on: [triage-validity, kill-signals, independent-triage-gate, proof-of-impact, evidence-templates, research-provenance, duplicate-convergence, hunting-decision-logic, finding-report-writing]
---

# Class Evidence Gate

A finding is not the bug you found. It is the sentence your artifact supports. Every gate
downstream of the hunt assumes an artifact was already weighed against a claim, and none of them
can repair a missing one: submission triage cannot decide what is proved, severity cannot price
what is not shown, and a triager cannot read intent into a screenshot. This skill owns that weigh:
the per-class paid proof, the experiment that falsifies the claim before the payload ladder starts,
the grade of what you actually hold, and the fields the record must carry so the proof survives a
retest by someone who was not there.

One rule holds across all ten classes: the artifact must show the target deciding on attacker
input in a way that crosses the boundary the class is about. Everything else is a hypothesis with
a nicer name.

## When to Use

- A candidate produced a differential and you are deciding whether it is a finding or a lead.
- Before `report_finding`: does the artifact support the sentence you are about to write.
- A submission came back informational, N/A or duplicate and you need the missing artifact named.
- A write-up says the class was proved a certain way: check that the same artifact proves yours.
- You are choosing the next experiment and need to know how far the artifact is from the paid proof.
- A retest returned "cannot reproduce" and you need to know which field of evidence was too thin.

Not here: which payload or test to run (the class skills, named in the matrix), whether to submit
(`triage-validity`, `independent-triage-gate`), what to do with a dead route
(`hunting-decision-logic`), severity and payout (`proof-of-impact`), prose and section order
(`finding-report-writing`), capture mechanics (`evidence-templates`), source grading
(`research-provenance`), duplicate identity (`duplicate-convergence`), the drop list
(`kill-signals`).

## Ownership: Cite, Do Not Restate

| Question | Owner | What this skill adds |
|---|---|---|
| Is the claim submittable, and at what severity band | `triage-validity` | the class-specific proof that makes the band arguable |
| What kills a candidate outright | `kill-signals` | the falsifying experiment that feeds it |
| Did a fresh reproduction hold, and is the report ready | `independent-triage-gate` | the grade the reproduction must reach per class |
| How much harm, in business terms | `proof-of-impact` | the observed effect that impact may not exceed |
| How to capture an HTTP pair, browser replay, video | `evidence-templates` | which of those artifacts the class actually needs |
| How much to trust an external claim | `research-provenance` | that a write-up's mechanism story is a claim too |
| Is this the same vulnerability as another candidate | `duplicate-convergence` | the grade comparison that shows the new proof is new |
| Test next, pivot, park or stop | `hunting-decision-logic` | the gap between held grade and paid proof is what a test buys |
| Report prose, titles, hedging, pre-submit checks | `finding-report-writing` | the fields that must be true before prose starts |
| Payloads and procedures for one class | the class skills in the matrix | the proof bar those payloads are graded against |

## The Gate in One Page

1. Write the claim sentence: class, boundary, harm. If you cannot fill all three, it is a lead.
2. Write the disproof sentence: the observation that, if it reproduces with a benign input, means
   this is not the bug. Run it before the payload ladder, not after.
3. Grade the artifact you hold (E0 to E4). Say the grade out loud; do not round it up.
4. Read the class row for the paid proof and compare. The difference is the next experiment, or
   the reason the candidate is dropped.
5. Below the paid proof: `record_fact` with confidence `inferred`, name the missing artifact in the
   detail, and add the experiment with `add_intent`. Do not file a finding and hope triage grades it.
6. At or above the paid proof: bind the traffic, write the fields in Step 6, then run the submission
   gates owned by `independent-triage-gate` and `triage-validity`.
7. After filing: compare against candidates with `duplicate-convergence`, and keep the retest
   artifact in the `verification` traffic role so a downgrade has a reply.

## Step 1 - The Claim Sentence

Three slots. A missing slot is the defect to fix first, not a wording problem.

| Slot | Question | Bad | Good |
|---|---|---|---|
| Class | which mechanism, named honestly | "SQL injection" | "error-oracle boolean injection in the ORDER BY parameter" |
| Boundary | whose data or decision moves | "the API returns users" | "tenant A's session reads tenant B's invoice rows" |
| Harm | the terminal consequence | "could allow takeover" | "a fresh session from the tampered body reads the admin export" |

The class slot is where honest naming pays. A model that produced a schema through a tool call is
excessive agency, not SQL injection, and calling it SQLi invites a triager to test a payload that
does not exist (corpus `synack-059`). A treatment of a filter as a "regex lookbehind assertion"
that the browser treats as inert text is a wrong causal story even when the bug is real, so cite
the observed behaviour, not the author's explanation (`synack-038`).

## Step 2 - The Disproof First

Every class has one observation that kills it. Write that observation before you write the PoC.
The disproof must be specific (a request and an expected result), decidable (you can tell which
way it went), and cheap enough to run first.

Three default negatives, run in this order:

1. Impossible value. Send a value that cannot exist in the mechanism and see whether the response
   is the same. Changing a token inside a payload so the true condition can no longer hold is the
   canonical false-response control; if the response does not change, the oracle is fake
   (`synack-029`).
2. Legal request. Send the ordinary, well-formed request the feature expects. If the "effect"
   appears on the legal request too, the effect is the feature (`synack-052`, and the
   single-request control in `vendor-022` that separates a broken rule from a concurrency bug).
3. Second principal. Re-run with a second account or a second client identity. The result must
   depend on whose session asks, not on which input you supplied (`synack-066` reads another
   tenant with an A/B pair; `given-014` fails the negative because only the opener can receive the
   message).

What the corpus shows about the negative:

- A rejection is not a negative. The request that returns "certificate refused" executed the
  command before it rejected the certificate (`given-004`, `synack-056`), and the article that
  demonstrates it explicitly says a wall of 400s is what a positive result looks like there
  (`given-003`).
- An always-true payload is not a positive. A blind payload that sleeps unconditionally, or a
  shell that is not the guessed platform, makes the refutation meaningless (`given-008`).
- A branching oracle needs both branches to differ. A gadget that returns 400 for the true and
  the false branch is not an oracle, however plausible the payload looks (`synack-051`).
- The differential must be attributable. When several layers can block a payload, a single blocked
  request does not tell you which layer did it (`given-012`), and a marker found on your second
  request may be your own cache entry (`synack-024`).

If the disproof reproduces, the candidate is dead. Record the negative as a fact, with what you
sent; it is what stops the next round repeating it (`hunting-decision-logic` consumes it).

## Step 2b - The Measurement Protocol

A grade is only as good as the measurement behind it. These are the minimum protocols by channel,
and they are what a triager repeats when they do not trust the claim.

| Channel | Minimum protocol | What voids it |
|---|---|---|
| Timing | five repeats per payload, two magnitudes that differ by a known factor, median and jitter reported, and a conditional that only sleeps when the mechanism runs | one sample, one magnitude, an always-sleep payload, a server or WAF timeout shorter than the delay |
| Boolean or error oracle | true branch and false branch each observed, then a static and a dynamic condition, then the false-branch control with the injected token changed | both branches identical, a gadget that errors on both, a single static test |
| Out of band | a unique token per probe, the hit with remote address, headers and timestamp, a per-command prefix when several commands run | reused tokens, no source address, a hit that cannot be attributed to one request |
| Browser execution | a value only script can produce (origin, computed string), the sink named, a second browser context | console-only effect, an alert box alone, a payload that mutates in one engine only |
| Artifact inspection | the served bytes or parsed artifact, its hash or frame, and the transform that preserved the payload | trusting the upload response, a screenshot of a file name |
| Cross-client | two distinct client identities, ordered requests, the key and the non-key inputs | the same session for both requests, a marker found on the second request only |
| Concurrency | N parallel attempts, the count of accepted state changes, post-state in a fresh session, and a single-request control | one duplicate response, a UI value, no accepted write |

Two rules finish the protocol. The control comes from a different input, not a different time:
re-running the same request after a fix is not a control. And when a number is the evidence (length,
delay, count), report the number and its variance, not a conclusion about the number.

## Step 3 - Evidence Grades and What Each Supports

The grade describes how much of the claim the artifact proves. It is not the same as the
`confidence` field: confidence records whether you saw the thing, the grade records whether the
thing you saw reaches the boundary.

| Grade | Artifact | What it supports | Platform action |
|---|---|---|---|
| E0 assertion | no artifact; a sentence, a screenshot of documentation, a version match, an advisory, a model's statement | a hypothesis only | `record_fact` with `inferred`, or nothing |
| E1 indicator | a differential with at least one untested benign explanation: status or length change, one timing sample, reflection without a sink, a 500, a changed page | "the target behaves differently under this input"; buys the next experiment | `record_fact` with `inferred`; the detail names the missing artifact |
| E2 mechanism | the class mechanism observed in-band and deterministic under the disproof: command-produced output, an oracle whose branches differ, a script executing in a browser, a forged session accepted by a protected read | "the mechanism operates"; a finding only when the mechanism is itself the harm | `report_finding` only if the class row says the mechanism completes the harm; otherwise `record_fact` with `observed` |
| E3 effect | the harm itself observed at the claimed boundary: another principal's non-empty data, a durable write read back in a fresh session, a callback whose body carries command output, a poisoned response served to a distinct client, a secret shown live | the impact claim; the default filing grade for access control, disclosure, SSRF, auth, logic and XSS delivery | `report_finding` with `traffic_refs` roles `baseline` and `proof` |
| E4 control | the E3 effect isolated to the target's decision on attacker input across two clients, principals or instances, with the benign control still failing: cross-account write, cross-client cache hit, replay into a privileged session, the same exploit on a second deployment | the chain, critical-severity and generalisation claim; what survives a skeptical retest | `report_finding` plus a `verification` traffic ref; hand the grade to `duplicate-convergence` |

Three habits keep the grades honest:

- Grade the artifact, not the class. An XSS that executes in your own browser is E2 until the
  storage-and-delivery path puts it in a session you do not control; that is the difference between
  self-XSS and the paid finding (`synack-057`, `synack-068`).
- Grade the smallest thing that carries the claim. A callback proves the request was made (E2 for
  SSRF); the internal response body in the artifact is what E3 looks like (`synack-023`).
- Never upgrade on the way to the report. If the sentence needs a step you did not run, the grade
  is the step before it.

The platform floor sits under this gate, not in place of it: a blind class filed without a recorded
callback (blind SSRF, blind XXE, blind command injection, blind template injection, out-of-band SQL
injection) is quarantined with the missing callback named in the reason, and blocked classes
(version or banner disclosure, header advice, enumeration) never reach the deliverable. An E1 filed
as a finding becomes a quarantined record; a time-based or boolean channel is in-band proof and
needs no callback but does need the proportional repeats in the class row.

## Step 4 - The Class Row

Read the row for the class you named. The paid proof column is the bar; the disproof column is the
experiment from Step 2; the class skills own the procedure that gets you from E1 to E2.

| Class - test owner | What reaches what | Paid proof (grade) | The disproof that kills it |
|---|---|---|---|
| XSS / client-side - `xss`, `mutation-xss`, `postmessage-security`, `spa-client-side` | attacker bytes reach a script-capable sink in an origin a victim uses | E3: execution from storage or a delivered link in a session you do not control, and the script reads a token or performs a privileged action | the markup is inert as text, or fires only in your console or your own profile view |
| Code execution / object injection - `rce`, `ssti`, `insecure-deserialization`, `expression-language-injection`, `argument-injection` | attacker input reaches a shell, template, eval, deserializer or object merge as code | E2 with command-produced output or an OOB body carrying it; E3 when the execution reaches a new principal | the same output appears for a payload that cannot run, or the "output" is a reflection |
| Authentication / session - `auth-bypass`, `authentication-jwt`, `session-security`, `oauth`, `two-factor-bypass` | the server accepts an identity or session state it did not authenticate | E3: a protected action succeeds for a principal that never authenticated, on a fresh read | the same success happens for a junk value, or the session dies on the next server read |
| Access control - `idor`, `bola-systematic-enumeration`, `broken-function-level-authorization`, `mass-assignment` | an authenticated principal reads or writes another principal's object | E3: another principal's non-empty data, or a durable write read back through a fresh session | the response is empty or is your own object, or the action returns 200 with no effect |
| Injection - `sql-injection`, `nosql-injection`, `orm-injection`, `ldap-injection`, `xpath-injection` | attacker input changes the query or structure the backend evaluates | E3: data you could not otherwise obtain, or a durable change, through a channel whose branches both differ | both branches return the same response, or the error is the application's own validation |
| SSRF / outbound - `ssrf`, `open-proxy`, `dns-rebinding`, `oast-out-of-band` | the server, not the client, issues a request to a destination the attacker chose | E3: internal response content in the artifact or credential material crossing; a callback alone is E2 | the hit came from your own machine or a proxy, or the same URL is fetched client-side |
| Cache / desync - `http-desync-and-cache`, `cache-poisoning`, `web-cache-deception`, `http-request-smuggling` | one client's response is served to another client, or two parsers disagree about the same bytes | E4: the poisoned or deceptive artifact served to a distinct client identity carrying your marker or the victim's data | the marker is your own cache entry, the origin serves the same body, or your buster is part of the key |
| Business logic - `business-logic`, `workflow-invariant-testing`, `race-conditions`, `invariant-extraction` | a legal sequence of requests produces a state the business rules forbid | E3: post-state read back in a fresh session and consumed by an ordinary follow-up action; E4 for concurrency | the display diverges but confirmation fails, or the legal single request shows the rule works and only the accepted duplicate is new |
| AI/LLM - `llm-ai-security`, `agent-tool-abuse`, `excessive-agency`, `rag-poisoning`, `ai-output-handling` | model input or output crosses a trust boundary the system relies on | E3: the effect appears outside the model text (a tool call, a file or bucket read, a database row, a privileged action) and reproduces from the same prompt | the claim lives only in model text, or the "read" is hallucinated |
| Information disclosure - `information-disclosure`, `source-secret-detection`, `debug-endpoint-exposure`, `git-exposure` | data crosses to a principal not entitled to it | E3: non-public data of another principal, or a secret shown authenticating to something reachable | the data is public or sample, the listing holds no secret, or the key authenticates nowhere |

The convergence is the point. Almost every row ends at the same sentence: an effect at the claimed
boundary. The row's job is to name what the boundary is for that class and which artifact crosses
it. The depth behind each row - the negatives, the proof ladder, the traps - is in
`references/evidence-matrix.md`.

## Step 4b - Chains: The Weakest Hop Rule

A chain is only as strong as its weakest observed hop. The argument form and the postcondition
sentence for each hop are owned by `hunting-decision-logic`; this gate grades every hop like a
finding, because a triager will.

- A hop is graded on its own artifact. "I have a session" is E2 until a privileged read comes back
  with that session; "I can read the export" is E2 until the export contains another principal's
  row.
- A chain claim (takeover, full compromise) is E4 only when every hop is E3 or E4. One E1 hop caps
  the whole chain at that hop's grade, however strong the other hops are.
- State the chain in order with the artifact at each hop, and label the inferred hops as inferred.
  The report sentence stops where observation stops; that is the difference between a chain and a
  story.
- Duplicate risk grows with chain length, because the later hops are the well-tested ones. The novel
  root cause is the hop to emphasise when `duplicate-convergence` compares candidates.

## Step 5 - The Rejection Patterns

These are the shapes that come back as informational. Each one was a real candidate in the corpus.

| Pattern | What it looks like | Why it fails | The artifact that fixes it | Corpus |
|---|---|---|---|---|
| Status code only | "302 vs 200", "400 vs 200", "500 means SSRF" | status is a proxy for many mechanisms; both branches can share one | the branch result, not the code: length classes, data, or the callback | `synack-029`, `synack-052`, `synack-025` |
| UI screenshot | rendered back-office, negative balance, stale checkout amount | the client rendered something; no server decision is shown | a server-side read or write with the accounts named | `synack-049`, `synack-067`, `synack-045` |
| Self-only effect | your own console, your own profile, your own token, a record you own | the boundary never moved; your input acted on your principal | a second principal in the artifact | `synack-057`, `synack-025`, `synack-014` |
| Model assertion | the model says it read a file, the advisory says RCE, the narrative says takeover | text is not an effect; a claim is not a reproduction | the effect outside the model text, or a request/payload pair | `synack-054`, `synack-039`, `synack-011` |
| Non-reproducible | one delay, one crash, one error, one lucky response | coincidence and state are untested explanations | repeats at two magnitudes, or the same result on a second input | `given-007`, `synack-062`, `synack-040` |
| Reflection is not execution | payload echoed in the response body | the echo survives even when the mechanism succeeds | a conditional payload plus its control, or an OOB body | `given-006`, `given-013`, `synack-069` |
| Artifact not inspected | a 200 with a plausible file, a video never played | the bug lives in the artifact the response does not describe | inspect the served bytes, frames, or parsed PDF text | `synack-023`, `synack-006` |
| Patch or version as proof | version in range, diff shows a missing check, advisory published | a map is not a compromise; exploitability is unproven | a reproduction of the exploitable behaviour | `synack-043`, `vendor-016`, `vendor-020` |
| Wrong class name | "SQLi" where no SQL was sent, "RCE" where a crash was observed | triage tests the class you named and finds nothing | rename to the mechanism you can actually prove | `synack-059`, `synack-064`, `vendor-019` |
| Second publication as corroboration | the same research posted twice, or an agent's claim on its own simulator | one root cause is one data point | an independent artifact from a different environment | `synack-031`, `synack-061`, `synack-060` |
| Severity of record as exploitability | vendor rated it low, so it must not work | exploitability and severity-of-record are different axes | the live effect, then argue severity separately | `synack-055`, `synack-063` |

## Step 6 - Fields the Finding Must Carry

A finding is a record, not a paragraph. These are the fields, what each must contain, and the
grade that makes it true. They map onto the recorder's inputs; the prose contract for the report
drawn from them is `finding-report-writing`.

| Field | Must carry | Fails when |
|---|---|---|
| `vulnclass` | the class you proved, named the way the class row names it | it names the class you suspected |
| `name` | a title: class plus endpoint or parameter, one line, at most 96 characters | impact and escalation are crammed in and the recorder truncates it |
| severity | one of critical, high, medium, low, matching the observed effect rather than the class's reputation | it prices a chain hop you did not run |
| summary | the mechanism in one sentence | it restates the payload |
| description | the root cause in deliverable prose: what the feature does and why the flaw exists | it narrates how you found it or names tools |
| impact | verified impact in prose: whose data, how many records, which privilege was reached, all observed | it hedges, or asserts what the artifact does not show |
| remediation | an actionable fix at parameter or code level in one or two steps, plus the partial fix that must not be mistaken for it | it is "validate input" |
| evidence | accounts and prerequisites, the exact requests or commands in order, the output that proves each, and the disproof result | it is a screenshot of a page, or a status code alone |
| `traffic_refs` | real ids only, roles `baseline` (control), `proof` (exploit), `verification` (retest), `supporting` (context) | ids were guessed from host and timestamp |
| `asset_ids` | the asset the finding lives on, inserted with `insert_assets` | empty, so the finding cannot be routed or deduplicated |

For a candidate that did not reach the paid proof, the fact is the record: summary, detail with the
missing artifact named, evidence with the command and what came back, confidence `inferred`. The
corpus is explicit that this is the honest outcome for a blind mechanism with no callback, an
advisory-only claim, or a differential whose benign explanation is still open - and the platform
quarantines the alternative.

## Step 7 - Handoff

- The grade travels with the finding. A triager asking for more evidence is asking for one grade
  higher; answer with the artifact, not with argument.
- Retests attach evidence in the `verification` traffic role with `bind_finding_traffic`, then amend
  the report with `update_finding_report`, passing the `evidence_version` you actually read. A
  finding whose retest grade fell below E2 is reopened, not argued.
- `duplicate-convergence` compares vulnerability identity, not writing: a new grade in an old
  endpoint is a new proof only if the boundary and the crossing moved.
- `proof-of-impact` may not price above the observed grade. If the impact sentence needs an E4 you
  hold at E3, the sentence is a next experiment.

## Corpus Basis

Derived from the 121-record public write-up corpus in the repository root (103 unique source URLs,
110 records graded verified and 11 inferred, dates 2015-10-08 to 2026-11-24, counted in
`WRITEUP-CORPUS-stats.json`). Every record's evidence, traps and reproduction fields were read;
the counts below are corpus counts, not base rates.

Evidence-shape counts across the 121 records: request or payload artifact 75, verbatim quotation
27, out-of-band or DNS channel 15, screenshot 14, source code 12, timing channel 11, video 4,
advisory or CVE claim 19. Of the 19 records that cite an advisory or CVE, several carry no artifact
at all and say so plainly; those are the E0 baseline, and they are as useful as the positive
examples because they show what a claim without evidence reads like.

Representative records behind the rows above (id, URL; the URL is the source of the first id):

| Class | Corpus id | Source |
|---|---|---|
| XSS / client-side | `synack-057`, `synack-038`, `synack-068` | https://www.synack.com/exploits-explained/stored-xss-email-fields/ |
| XSS / client-side | `synack-048`, `vendor-006` | https://www.synack.com/exploits-explained/exploiting-postmessage-handlers-dom-xss/ |
| Code execution | `given-006`, `synack-056` | https://www.synack.com/exploits-explained/blind-rce-dns-exfil-door-control-system/ |
| Code execution | `synack-065`, `synack-040` | https://www.synack.com/exploits-explained/jinja2-sandbox-escape-pydantic-parse-raw/ |
| Authentication | `synack-052`, `vendor-017` | https://www.synack.com/exploits-explained/how-attackers-bypass-2fa-with-response-tampering/ |
| Access control | `synack-066`, `synack-036` | https://www.synack.com/exploits-explained/newsequentialid-predictable-guid-idor/ |
| Injection | `synack-051`, `synack-029` | https://www.synack.com/exploits-explained/blind-sql-injection-postgresql-order-by/ |
| SSRF / outbound | `synack-023`, `synack-025` | https://www.synack.com/exploits-explained/exploits-explained-using-apis-to-execute-a-server-side-request-forgery/ |
| Cache / desync | `vendor-001`, `vendor-009` | https://portswigger.net/research/gotta-cache-em-all |
| Business logic | `synack-067`, `vendor-022` | https://www.synack.com/exploits-explained/race-condition-financial-transfer/ |
| AI/LLM | `synack-054`, `synack-059` | https://www.synack.com/exploits-explained/prompt-injection-cloud-hosted-llm/ |
| Information disclosure | `synack-046`, `vendor-031` | https://www.synack.com/exploits-explained/when-the-boot-files-talk-how-an-open-tftp-directory-handed-attackers-the-keys-to-the-kingdom/ |
| Evidence practice (E0/E1 traps) | `given-004`, `given-007`, `synack-024` | https://www.cyberdefensemagazine.com/the-app-was-deprecated-the-endpoint-wasnt/ |

What the corpus does not establish: it is a mechanism corpus, not a base rate. A class with two
records is not twice as rare as one with four; the per-class counts are 19, 14, 13, 10, 6, 5, 2, 4,
8 and 6 for the ten rows above, which says what the authors wrote about, not what targets contain.
Use it to pick evidence requirements, never to rank assets or estimate payout.

## References

- `references/evidence-matrix.md` - the ten rows in full: claim, disproof ladder, proof ladder,
  what upgrades, what does not prove it, capture requirements, corpus anchors.
- Class skills own the tests named in the matrix; load only the row you are proving.
