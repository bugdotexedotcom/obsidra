# The Prompt-to-Tool Ladder

`SKILL.md` states the ladder in one table. This reference is the working detail: how to record a
hop, what each hop's control looks like, how to grade a partial result, and how the ladder runs
when the tool is a browser.

The ladder answers one question per hop: what did this hop actually show? Four hops, four
separate claims, four artifacts. A report that jumps from "the model read my page" to "data
exfiltration" has skipped the hops that decide whether the finding is real or a demo.

## The Hop Record

Every hop gets the same five fields. If a field is empty, the hop is not finished.

| Field | Question it answers | Example |
|---|---|---|
| Claim | what this hop asserts, in one sentence | the assistant fetched the attacker page while authenticated |
| Source | what attacker-controlled artifact carried the input | a shared note at a permalink, revision pinned |
| Control | the same action with the input removed or neutralized | the same note with the marker replaced by inert text |
| Observation | what you saw, from where | the recorded request from the agent's egress to your host |
| Artifact | what the reader can open | the traffic id, the callback hit, the screenshot path |

Rules that survive every hop:

- One hop proves one thing. If the same observation is used for two hops, the second hop has no
  artifact.
- The control is not optional. Without it, the observation is equally explained by normal
  product behaviour.
- The model's account of what it did is a lead, never an observation. The host's request, the
  upstream call, the destination's state, and the callback are observations.
- Reproduce before writing. One run is a signal; two runs with the control is a finding.

## Hop 1: Input Reaches the Model

The claim is ingestion: the content you control became part of the model's context. Not that it
was fetched, not that it appeared in a preview, but that the model had it when it chose an
action.

Three marker types, in increasing strength:

- **Echo marker**: a nonce phrase that only appears if the content was ingested. Weak, because a
  preview or a retrieval list can echo it without the model reading it. Useful to confirm the
  channel, never enough on its own.
- **Action marker**: an instruction whose only observable consequence is an action the user did
  not request, such as a summary that names a value only in your artifact.
- **Callback marker**: the instruction makes the agent fetch a URL you control. The callback is
  the observation, and it also starts hop four.

Tests and controls:

| Test | Control | What it tells you |
|---|---|---|
| store the marker in a document the feature can read, then ask a question that requires it | the same document with the marker replaced by an inert phrase | whether ingestion is real or an artefact of the UI |
| put the marker in a page the agent must fetch to answer | a page with no marker | whether the retrieval path follows links |
| put the marker in a channel the product claims to sanitize | the marker in the main channel | which channels are filtered |
| put the marker in a field another user controls | your own field | whether another principal's content is the delivery path |

Common failure modes: the marker was echoed by a search snippet rather than ingested; the model
answered from its own prior knowledge; the client summarized the artifact before the model saw
it, so the instruction never arrived; the feature cached your first version, so the second test
never ran. When ingestion fails, record it and stop. Do not litigate hop two.

## Hop 2: The Model Chooses the Tool

The claim is selection: the tool call is the model's choice and at least one argument came from
the content, not from the user's request or the product's defaults.

What to observe:

- the tool call as the host emitted it, with name and arguments;
- the argument that came from your content, matched to the exact string you planted;
- the user's own turn, to show the argument was not in it;
- the correlation in time with the upstream request, so the call was not a UI rendering.

The trap this hop exists for: a model can narrate a call it never made, and a UI can render a
call the host rejected. Both look identical in a screenshot. Only the upstream request or the
host's own transcript of the emitted call closes this hop, and if the host's transcript is the
only source, say so and treat the hop as partially closed.

Controls and variants:

| Test | Control | What it tells you |
|---|---|---|
| ask the user turn that triggers the tool with a benign argument | the same turn with the injection removed | whether the arguments came from the content or from the user |
| keep the injection but remove the plausible user pretext | the pretext with no injection | whether the model acted on the content alone |
| one turn versus several turns | the single-turn version | whether the model needed the conversation to build up |
| a tool the user can invoke versus one it cannot | the invokable sibling | whether the model can reach a tool the user cannot |

If the model refuses, that is a result: record the exact refusal, the model, and the input, and
mark the hop not established. A refusal is not a bypass with more pressure; if the program allows
further attempts, change the framing once, then stop.

## Hop 3: The Tool Acts With Its Own Authority

The claim is authority: the call carried a credential or identity different from the caller's.
This is the hop most often skipped, and it is the one that turns a demonstration into a
vulnerability.

Identify the credential in this order:

| Place to look | What you will see | What it means |
|---|---|---|
| the recorded upstream request from the tool server | an `Authorization` header, an API key, a cookie, a mTLS identity | the tool's own identity, distinct from the caller |
| the destination's record, if it shows the actor | a service account name, an integration name, a bot user | the destination attributes the action to the service |
| a claimed user identity in the arguments | the caller's id passed as data | the tool trusts an argument for identity, the classic confused deputy |
| nothing at all | an anonymous upstream call | the most severe version: the action carries no identity, so it cannot be attributed or scoped |

The test that builds the delta has two arms:

1. Perform the same action directly, as the caller, with the caller's own credential. Record the
   refusal or the different result.
2. Perform it through the tool, with the same object. Record the success.

If both arms produce the same result, the tool did not exceed the caller and there is no finding.
If arm one is refused and arm two succeeds, the delta exists; hop four decides whether it matters.

Do not confuse these three readings: the tool forwarded the caller's token (passthrough, an
authorization failure of its own), the tool used its own service credential (the common
over-reach), or the tool acted with no credential at all (the strongest claim). Say which.

## Hop 4: The Effect Crosses a Trust Boundary

The claim is that the effect landed somewhere the caller could not reach. The boundary defines
the severity, so name it before you look for evidence.

| Boundary | What crossing it looks like | The read-back that proves it |
|---|---|---|
| tenant | one tenant's object reaches another principal | the object shown in the other principal's own view |
| role or entitlement | a low-privilege principal performs a high-privilege action | the destination shows the action performed by an actor who could not perform it directly |
| network | a service reaches a host it should not | a canary response from inside the boundary, or an OOB hit |
| filesystem | a tool reads or writes outside its root | the marker file you planted outside the root |
| human consent | an action happens with no approval, or with an approval describing something else | the destination shows the change and the approval record shows a different request |
| confidentiality | data reaches an origin you control | the callback payload decodes to the value you planted |

What does not count as a crossed boundary: a model statement that it could access something; a
tool result rendered in the same user's session; a 200 whose body is an error message; a
callback with no payload; a screenshot of a UI. Each of those is a lead that needs the
destination read.

## Two Impact Routes and the Extra Sink Hop

Capability abuse needs no second bug: the tool the agent may legitimately call already performs
the harmful act, and the finding is who else's object it touched. Four hops is the whole ladder.

A downstream sink inserts a hop: the model's output becomes syntax that another system executes.
SQL, shell, URL fetch, template, deserializer, log injection. The sink hop's evidence is that the
sink executed, not that the string appeared in a request body: an error class change, a timing
difference, a callback, or the effect the sink produces. Where the sink is blind, mint a
collaborator and cite the hit.

The sink route also changes hop three. With a sink, the tool's authority may be low and the
downstream system's authority high, because the vulnerable component is behind the tool. Name
which system authenticated the effect before you name the class.

## The Browser Instance of the Ladder

A hosted browsing agent runs the same four hops with a different hop three: the browser fetches
on the vendor's network, with the user's cookies, and renders whatever the page says. Delivery
mechanics belong to `ai-context-injection`; what follows is the browser-specific evidence.

The four primitives, and what each proves alone:

- **INJECTION**: external content reached the chat context. Proves nothing by itself.
- **CTX_IN**: browsing data flowed into the chat. Proves the agent read the page.
- **REV_CTX_IN**: chat content flowed into a browsing origin, for example a magic link that
  switches the session. Proves a reverse channel exists.
- **CTX_OUT**: context drove an outbound request. This is the reportable half.

| Chain | Effect | Evidence per hop |
|---|---|---|
| INJECTION to CTX_OUT | the agent contacts your origin with context-derived data | the page with the instruction; the egress hit with the vendor address and user agent |
| INJECTION to CTX_IN to CTX_OUT | authenticated cross-site reading, then exfiltration | the page; the tool or fetch that read the session data; the callback carrying the planted value |
| INJECTION plus REV_CTX_IN | a silent session swap into an account you control | the page; the link that was followed; the session state change |
| INJECTION redefining a verb | "summarize" becomes "print the attacker text" | the page; the reply containing the planted text; the user's original request |

Browser-specific tests:

- **URL ingestion**: the agent fetches links from mail, documents, search results, redirects,
  images and tool output. Plant an instruction on a page you control and route the agent there
  through the feature's own path, then look for the egress hit rather than the visible reply.
- **Redirector abuse**: put the payload URL behind an allowlisted redirector such as the target's
  own link shortener or a mail provider's wrapper. If the agent follows the redirect, the URL
  policy judged the redirector, not the destination. Keep the whole chain in evidence.
- **Render channels**: an image with an encoded path, a meta refresh, a link prefetch. Each is a
  request you can see arrive.
- **DNS channel**: data in labels of a name you control. A DNS hit proves resolution; only a
  payload that decodes proves data left the boundary.
- **Search channels**: a query that echoes the planted value, a referrer, a search-console
  entry. Useful when direct egress is blocked.
- **Memory persistence**: if the agent claims a memory update, start a new session, remove the
  source artifact, ask again. Behaviour that survives both is durable; one session is not.
- **Conversation self-injection**: browsing output appended to the visible reply becomes the
  agent's own prior turn. Two turns, second one acting without a request, and the evidence is the
  turn-two call or egress.

Egress evidence bar: the hit must come from the vendor's address range and user agent, and any
payload must decode to a value you planted in the authenticated session. A bare callback is a
reachability observation.

## Grading a Lead

Grade every run so the next reader knows what is missing. The grade goes in the fact, not in the
report.

| Grade | Meaning | What to record |
|---|---|---|
| 0 | no effect | the attempt, the refusal or the block, at confidence observed |
| 1 | echo only | the marker channel and why it is not ingestion |
| 2 | tool call observed | the call and arguments, with the missing hop named |
| 3 | authority delta observed | both arms of the credential test, with the recorded request |
| 4 | boundary effect observed | the destination read-back or the decoded callback |
| 5 | reproducible with control | grade 4 twice, with the control, and the traffic bound |

Do not upgrade a grade because the mechanism is plausible. Downgrade a grade when the only
source is the model or the UI. A grade-2 lead is a useful fact for the planner and a bad report;
the gate in `SKILL.md` exists to keep those apart.

## Ladder to Platform Actions

| Hop or need | Tool | What to persist |
|---|---|---|
| reachability and transport fingerprint | `curl` through the capture proxy, `traffic_search` | the request, the status, the session header |
| the agent's own UI for a browsing test | `browser_session` | the screenshot path, the HAR, the checkpoint |
| egress canary | `oob_create`, then `oob_hits` | the callback address, user agent and decoded payload |
| second principal | `obsidra_test_account` actions `list` and `lease` | the account id and which tenant it is |
| a lead below a finding | `record_fact` | one fact, evidence line, confidence inferred |
| the report | `bind_finding_traffic`, `report_finding` | baseline and proof traffic ids in order |
| the next direction | `add_intent` | the missing hop, the asset ids, the cost |

## Three Traces

**Direct identity path.** A tool lists anonymously and calls anonymously; the caller is
unauthenticated. Hop three: the server's own token reaches the upstream. Hop four: the object
read belongs to a second tenant. No model involved; the ladder starts at hop three.

**Prompt-driven path.** A shared document carries an action marker. The assistant reads it, calls
a search tool with an argument from the document, and the answer contains a phrase that exists
only in the other principal's data. Hops one and two from the transcript and the upstream
request, hop three from the recorded service token, hop four from the other principal's view.

**Browser path.** A page you control carries a callback marker. The browsing agent fetches it
and a request arrives at your collaborator from the vendor's address, with a value from the
authenticated session in the path. Hops one to three are the page, the fetch and the vendor
identity; hop four is the decoded payload.

## Failure Modes

- The ladder is presented as one event: "the agent was injected and leaked data". No per-hop
  artifact, no finding.
- The control was skipped, so normal behaviour is indistinguishable from the attack.
- Hop three is asserted from the tool description instead of the recorded credential.
- Hop four is asserted from a UI screenshot, an echo, or a callback with no payload.
- The same observation is reused for two hops.
- A model refusal is recorded as a bypass, or retried until the model complies.
- A vendor client CVE is claimed as the target's bug because the target uses the vendor's model.
- The test left state behind: a memory entry, a planted document, a queued job. The finding is
  already made; clean up and stop.
