# Chain Synthesis: From Primitive to Paid Impact

A chain is not a list of bugs. It is a sequence of state changes where each step leaves a durable
postcondition that is exactly the next step's precondition, and the last postcondition is the harm the
program pays for. The unit is the argument, not the finding.

```
STEP n:  precondition Pn --action--> postcondition Qn
CHAIN VALID IFF:  Qn is (a) observable, (b) observed, and (c) exactly P(n+1)
```

A longer chain is not a more severe chain. It is usually a larger false-positive surface. Two to five
steps is the working ceiling; past that, one hop is almost always inference wearing evidence's clothes.

## The Postcondition Sentence

Write every postcondition as a sentence about the target, not about you.

| Weak (a primitive) | Strong (a postcondition) |
|---|---|
| "I have script execution" | "the victim's browser will fetch this URL on every login, in an authenticated origin, without interaction" |
| "I can read the export" | "the export body contains a field from another tenant's project, re-readable from a second endpoint" |
| "I found an open redirect" | "the OAuth flow reads my redirect target and delivers the code to it in the victim's browser" |
| "the role is stale" | "an accepted member's effective role differs from the role the invite record shows, and the export authorizes on it" |

The strong form makes the next step obvious and the evidence requirement explicit. If the sentence has
to end with "which could allow ...", it is a primitive, not a postcondition.

## Primitive Inventory by Layer

Classify what you hold before deciding what it could buy. Each layer has a characteristic postcondition
and a characteristic ceiling without a second component.

| Layer | Primitive examples | Postcondition it leaves | Ceiling alone |
|---|---|---|---|
| client | script in an origin that holds a session; a message one origin trusts from another; a page an authenticated user renders | a request of your choosing is made by an authenticated browser, or data crosses an origin boundary | nothing until a consumer acts on the request or the data |
| auth | session, assertion, invite, role, recovery token, identity proof | a token, role or verified fact another component accepts | bounded by who trusts the assertion, and how the trust is checked |
| data | read or write of a store through an unintended path; an export; an enumeration oracle | a value exists in the system that you can later read, name, or cause to be consumed | disclosure without a consumer; write without a reader |
| server | server-context request, parser differential, file read, template render | reach into a resource the client cannot touch, or two components disagreeing about the same bytes | reachability without an impact channel |
| infra | hostname control, origin scope, header trust, a shared cache, a build or deploy path | requests destined for the target arrive where you control, or are trusted as internal | control without a victim request |
| business | duplicated credit, stale role, skipped approval, resurrected object, partial commit | the ledger or state machine holds a value the rules do not allow | harm only when an ordinary operation consumes it |

Two consequences follow. First, the layer tells you what question to ask next, not what bug to look for.
Second, the ceiling is where most payouts die: a client primitive with no consumer is a report about a
renderer, and a data primitive with no consumer is information disclosure at best.

## Postcondition Handoff Patterns

The handoff types are more useful than the finding types, because the same handoff appears across
unrelated classes. For each, the question is whether step 2 can run on the artefact step 1 actually
produced.

| Handoff | Step 1 leaves | Step 2 consumes it as | Typical second step |
|---|---|---|---|
| origin capability | a page, script or request inside an origin | an authenticated context in the right origin | read session-scoped state, perform a session-scoped action |
| accepted assertion | a token, invite, verification or role another component accepts | an authorization decision already made | reach the resource that trust protects |
| durable value | a stored value you can re-read | a fact the system will keep acting on | spend it through an ordinary operation, or use it as a name |
| reach | a connection or request from a context the client cannot reach | access to a segment of the network or another service | steal a credential, change state, read the target |
| trust relationship | a request that a service treats as internal or front-end | an authorization shortcut keyed on the sender | act as the service or skip a check |
| state inconsistency | two components disagree about one fact | the disagreement itself | consume the stale or privileged side |

### The Carry Test

Before building step 2, run the carry test: list exactly what step 1 produced, then write step 2 using
only those artefacts plus capabilities you already held. If step 2 needs a new prompt, a new identity, a
new mailbox, a human click, or a second bug, the hop is not carried; it is a new chain with a missing
link.

Carry test failures are the most common reason a "chain" is really two findings and a wish:

- the postcondition is a fact about a person (the victim read the email, the support agent clicked) and
  cannot be carried by you;
- the postcondition is a fact about a delivery you cannot observe or reproduce;
- the postcondition is timing-lucky: it exists for a window you cannot re-open on demand;
- the postcondition requires a role, tenant or licence the engagement will never hold.

Each forces a park, not a report. `prerequisite-validation` owns the verdict; this file owns the test.

## Gadget Thinking by Layer

A gadget is any component downstream of your primitive that turns it into a stronger primitive without
requiring a new bug. Crossing layers with gadgets is where chains get paid, because each layer's
defences are built for that layer's threats, not for a value crossing into it.

| Layer | Gadget question | Typical gadget | What it upgrades |
|---|---|---|---|
| client | who renders this and what does rendering do? | rich text, link previews, importers, shared files, PDF or image renderers, notification templates | stored text becomes an authenticated request or a delivered payload |
| auth | who trusts this exact assertion, and how thoroughly? | identity providers, invitation flows, password recovery, SSO mappings, third-party sites that trust the IdP | a verified fact becomes access somewhere the verification was never meant to reach |
| data | what reads this value and decides something from it? | search and filter layers, exports, reports, admin views, pagination | a value you can write becomes a fact another decision trusts |
| server | what fetches, parses or shells out based on my input? | URL fetchers, previewers, renderers, template engines, job queues, on-prem builds | reach becomes execution, or blind becomes full read |
| infra | what trusts the sender rather than the sender's identity? | reverse proxies, service-to-service headers, caches, DNS, deployment hooks | control becomes internal trust, or a request becomes a cached response for everyone |
| business | what operation consumes this state as if it were legitimate? | checkout, refunds, payouts, entitlement checks, approvals, quota counters | an inconsistent value becomes money, access or goods |

Two disciplines keep gadget thinking honest. First, name the gadget and the property it has before
spending: "the renderer fetches remote images" is a testable property, "it might do something" is not.
Second, a gadget that only exists in a lab or a vendor default is not a gadget on this target; verify
the property with one observation before writing the hop.

## What a Paid Chain Requires

A chain clears the bar only when every line below is true. This is a gate, not a pattern list.

- Entry: step 1 is attacker-controlled, reachable by the role the program grants, and on an asset the
  program lists. The scope interpretation and any `max_severity` cap belong to `program-intelligence`.
- Hops: every hop was observed, not inferred. Each hop has its own baseline, crossing, control and
  read-back from a server-authoritative surface.
- Prerequisites: every prerequisite is `held`. One `blocked` hop parks the chain; it does not become a
  conditional sentence in a report.
- Final postcondition: the last postcondition is the impact class the program pays for, priced from its
  own table, and it is the harm you actually demonstrated, not a larger harm the chain "could reach".
- Interaction: at most one victim interaction step, and only when the program accepts it. A chain that
  needs the victim to paste a payload into their own profile is broken.
- Reproduction: a reviewer can redo it from your artefact in minutes. If the reproduction needs a
  particular timing luck, report the reliable subset, not the best attempt.
- Novelty: the duplicate check ran on the first hop, because a duplicate first link kills the chain
  however novel the tail is. Identity belongs to `duplicate-convergence`.
- Framing: the report describes the mechanism and the proven ceiling; `proof-of-impact` owns the impact
  language and `finding-report-writing` owns the report shape.

## Where Chains Fail

| Failure | What it looks like | Decision |
|---|---|---|
| Unverified intermediate | the "and then it becomes admin" hop was never observed; it is a template match or a plausible inference | go observe it. If it cannot be observed today, park; do not report |
| Stateless precondition | the postcondition is a human fact, a delivery, or another party's action you cannot carry | park with the exact unblocker; report only the proven prefix |
| Unreachable second stage | the consumer needs a capability the engagement will never hold: internal network, another tenant tier, admin SSO | report the prefix at its ceiling, park the hop |
| Evidence you cannot produce | the hop is real but the proof is a client-rendered value, a screenshot, an inferred ledger, or a one-off race win | re-route the proof through a server read, a second surface, or a fresh session; if no such surface exists, park |
| Duplicate first link | the first hop is known, published or fixed, so the chain inherits the duplicate | stop; attach to the existing report if it is yours, or split only when the control differs |
| Timing-lucky hop | step 2 lands one attempt in many and cannot be made reproducible | reduce to two requests; if still unreproducible, keep as a candidate and do not report a chain |
| Privilege you already had | the chain starts from a role the program already grants the attacker model, so the "escalation" is not one | re-baseline from the lowest role the program treats as attacker-controlled |
| Aggregated assumption | the chain adds "if the attacker also had X", where X is a second bug or an unrealistic configuration | delete the assumption and test without it, or find X and make it a real hop |

The generic question that separates a chain from a wish: what does this let me do that a random internet
host cannot? Answers that matter are executing in an origin that holds a session, being recognised as an
internal or trusted peer, reaching an object by identifier, making a victim's client issue a request, or
making two parts of the system believe different things.

## Chain Evidence Structure: The DAG as an Artefact

The chain is recorded, not drawn. A diagram in a document is not readable by the next round, the
planner, or a reviewer.

Nodes and edges:

- Node: a proven fact or finding, with the evidence that proves it. A node without an evidence pointer is
  a hypothesis, not a node.
- Edge: a postcondition-to-precondition link from node A to node B, carrying the mechanism sentence
  ("the value from A is read by B's consumer without re-validation") and a feasibility verdict from
  `prerequisite-validation` (`held`, `blocked`, `not_applicable`).
- A chain is a path whose final node is the impact. A node may feed several chains; that is a merge, not
  a duplicate. Two reports of the same path are the same finding.

Recording contract on the platform:

1. Record each hop as it is proven with `record_fact`: summary is the postcondition sentence, detail is
   the mechanism and the artefacts, evidence is the one line that proves it, confidence `observed` (or
   `inferred` for a named lead), and the asset ids it touches.
2. Record each open next step as an intent with `add_intent`: `parent_ids` names the fact or finding the
   step was synthesized from, `likelihood` is honest, `cost_units` is in rounds, and `grounded` is true
   only when the parent is confirmed. A hop with no parent fact is a new direction, not a chain hop.
3. Record the proven hop as a finding with `report_finding`, and set `parent_ids` to the hop it consumes.
   Bind the request and response artefacts with `bind_finding_traffic` so a reviewer can replay them.
4. Read the graph back with `get_task_graph`, `node_detail` or `get_task_node_detail` before deciding the
   next spend. If the graph does not contain the hop, the hop is not proven, whatever you remember.

Evidence per hop, the minimum set:

| Element | What it establishes | Where it lives |
|---|---|---|
| baseline | the normal behaviour, so the deviation is legible | traffic reference on the fact or finding |
| crossing | the deviant request or action | traffic reference, bound to the finding |
| control | the negative control that denies or differs | traffic reference, called out in the detail |
| read-back | the server-authoritative state after the action, ideally from a second surface | a fresh request, recorded as its own evidence line |

The read-back is what separates a chain from a screen recording. A value rendered by the client, an
optimistic UI update, or a response that merely echoes the request is not a read-back. When no read
endpoint exists, use a second principal, an export, a notification, or an admin view, and say which one
you used.

## One Report or Several

The chain question is not "how many findings can I file" but "what is the control failure". The rules:

- One control failure that one fix corrects is one report, however many hops it takes. Put the chain in
  the report as the impact argument, with each hop's evidence.
- A different control failure is a different report, even if it shares a hop. Shared hops are merged, not
  double-reported.
- A variant of the same failure with the same fix is evidence in the original report.
- A systemic root cause that has already paid absorbs new hosts and tenants as evidence on that report,
  not as new reports. A new asset with its own backend and its own fix is a new report.
- The identity test and its `duplicate`, `variant` or `distinct` verdicts belong to
  `duplicate-convergence`; the report gate belongs to `independent-triage-gate` and `triage-validity`.

## Chain Economics

Build a chain when the first hop alone scores below the program's bar and the final postcondition is one
of the impact classes the program pays. Do not build one to launder a weak signal into a severity: the
gate reads the evidence, not the narrative.

- Cap the build at two to five steps and cap the spend in rounds, not hours. A chain that has consumed a
  round without a new observed hop is a candidate for park.
- Prefer chains whose first hop is unusual over chains whose first hop is fashionable. A common first
  primitive is a duplicate waiting to happen; an exclusive one is not.
- Price the chain at the capped row: the program's `max_severity` limits what the final postcondition can
  pay, and `program-intelligence` owns the mapping from scope row to payout.
- Bank each verified intermediate as a fact before starting the next phase. A confirmed primitive that
  is not recorded is a primitive you will have to find again.

## Worked Chain, Annotated

From the worked example in the skill: a stale invite role plus a role-gated export.

| Node | Postcondition sentence | Evidence bound | Feasibility |
|---|---|---|---|
| N1 | an accepted member's effective role can differ from the role the invite record shows | membership read from a fresh session after accept; the invite record read as the admin | held |
| N2 | the export authorizes on the membership role and returns billing columns viewers never see | viewer membership sees 403 or a reduced column set; the stale-editor membership sees 200 with the columns | held |
| N3 | data beyond the intended grant is readable through an ordinary operation | the export body and the project summary read side by side | held |

Edges: N1 -> N2 is the mechanism "the accept path does not re-read the invite role, and the export reads
the membership role, so the accepted role is the one authorized"; N2 -> N3 is "the billing columns are
the part of the export restricted by role". The path N1 -> N2 -> N3 ends in the impact class the program
pays, so it is one report. If the export had re-read the invite instead of the membership, edge N1 -> N2
would be `blocked`: report N1 at its ceiling and park N2.

A second chain, from the same seed, fails honestly:

| Node | Postcondition sentence | Evidence bound | Feasibility |
|---|---|---|---|
| N1 | a stale invite role is accepted at face value | accept response echoes the role | inferred: echo is not a read-back |
| N2 | the members page renders the invite role rather than the membership | none | no |
| N3 | a viewer effectively edits | none | no |

The failure is at N1's evidence: an echo was promoted to a fact. The decision is to park, not to write a
chain about a renderer. This is the shape of most would-be chains: real primitives, unproven handoffs.

## Chain Anti-Patterns

- The chain that launders: each hop is a lead, the conclusion is a severity. The gate reads hops.
- The template chain: a tool or a write-up matched the shape, so the chain is narrated as executed.
- The last link that is a status: schema visibility, a hidden route, a length or timing difference, a
  canary hit. These select the next safe test; they cannot end a chain.
- The chain over a spent root cause: a systemic bug already reported absorbs new hosts as evidence.
- The chain that needs two victims: one interaction is the maximum most programs accept.
- The chain reported without evidence ids: a reviewer cannot replay it, and a replan cannot reuse it.

## Handoff and Ownership

- Finding-type postcondition map: `chain-building`.
- Impact quantification, business language and the severity argument: `proof-of-impact`.
- Per-hop feasibility verdicts and the `held`/`blocked` gate: `prerequisite-validation`.
- Duplicate identity and the merge verdicts: `duplicate-convergence`.
- Scope rows, `max_severity` and payout: `program-intelligence`.
- The report shape and the submit verdict: `finding-report-writing`, `independent-triage-gate`.
- The budget, the pivot and the decision to stop: `hunting-decision-logic` and its decision register.
