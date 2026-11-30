# Evidence Matrix: Ten Classes, Row by Row

This file expands the ten rows in `SKILL.md`. Each row carries the claim, the negatives that falsify it, the proof ladder by grade (E1 to E4, defined in `SKILL.md`), what upgrades
impact, what the corpus shows does not prove it, and the minimum capture for a retest to reach the same grade. Corpus ids resolve in `WRITEUP-CORPUS.jsonl`; G-numbers are the corpus's
own class groups.

## 1. XSS and client-side sinks (G04, 19 records)

Claim: attacker bytes reach a script-capable sink and execute in an origin a victim uses. Boundary: a session or origin the victim trusts, then a read of a session-bound secret or a
privileged action.
Disproof first:
- Inert-text control: the same string with the executing syntax removed still changes the page means reflection or HTML injection, not XSS (`given-012` accepted an inert payload through
  three layers).
- Sink trace: name the sink the value reaches; a handler that reads `event.data` and never reaches a sink is not XSS (`synack-048`).
- Principal control: re-run in a second browser context; execution that needs your console or your own profile view is self-XSS (`synack-057`, `synack-068`).
- Attribution control: one blocked request does not say which layer blocked it (`given-013`).

Ladder:
- E1: the value is reflected or stored and survives retrieval, with no execution shown.
- E2: a value only script can produce appears as a DOM effect (origin, computed string), not a console line (`given-013`; the console output in `synack-038` is weaker than a DOM effect).
- E3: execution from storage or a delivered link in a session you do not control, reading storage or acting: `given-014` dumps storage including auth values to a webhook, `given-016`
  replays a token.
- E4: the same payload executes for a second principal or instance and the action is confirmed server-side, with sink and delivery both shown.

Upgrades: auto-rendered over click-to-render (`synack-068` re-fires on login); session-bound secret over cosmetic DOM change; app origin over file:// or a sandboxed viewer
(`vendor-008`).
False proofs: open redirect or rendered link only (`synack-069`), self-render, console-only effect, one-browser mutation testing where the sanitizer differs per engine (`vendor-006`),
CSP bypass claim with no execution gadget.
Capture: browser and version, session and role, exact request, sink, stored field and retrieval path, delivery step, the script-only value, origin.
Anchors: `synack-057`, `synack-038`, `synack-068`, `given-012`, `given-013`, `given-014`.

## 2. Code execution and object injection (G06, 14 records)

Claim: attacker input reaches a shell, template, eval, deserializer or object merge as code. Boundary: the host running the interpreter; chosen code executes with that host's privilege.
Disproof first:
- Conditional control: make the effect conditional on the command running and send a body where it cannot; an unconditional sleep proves nothing (`given-008` extracted a platform fact
  this way).
- Magnitude control: two magnitudes, repeated, jitter reported; one delay is coincidence (`given-007`), and a faster reply after switching to DNS is expected (`synack-062`).
- Reflection control: if the response echoes the payload, the echo is present on success too (`given-006`); use a channel that cannot echo.
- Rejection control: a validation error after parsing is not a negative; the executing and benign requests can be byte-identical at the response layer (`given-004`, `synack-056`).

Ladder:
- E1: interpreter-shaped error text (`synack-041` q errors), a parser quoting your syntax, or a response-length class change.
- E2: command-produced output or an OOB body carrying it: `given-019` and `synack-056` callbacks with uid=0 and the SELinux context; `given-009` DNS label carrying `whoami` output, 0x20
  casing read as encoding.
- E3: execution reaching a new principal or the host's data: `given-018` root shell from a maintenance feature after an admin session; `synack-065` sandbox escape returning uid output.
- E4: two independent outputs, or a second interpreter path with the same capability, plus the privilege and host context named in the record.

Upgrades: unauthenticated and remote over authenticated; system or root context over an app user; output carrying target data over a banner. Caps: a crash without control is DoS
(`synack-064`), an open port is not RCE without an invoked operation (`synack-021`), expression arithmetic is not RCE (`synack-041`), an advisory with no PoC is not exploitation
(`synack-043`).
False proofs: timing without proportionality (`given-007`); an empty response on the obvious pair (`synack-040`); a probe inert in the editor while another site renders the template
(`synack-035`); `.__class__` rendering empty in a sandbox, which is the sandbox working (`synack-065`); pollution without a gadget (`synack-027`, `vendor-023`).
Capture: the request including how a hostile string became a certificate field or header (the SOAP body in `synack-056` has no quotes, semicolons or backticks, only a URL), payload,
output, OOB log line with timestamp, repeat magnitudes, privilege context.
Anchors: `given-006`, `synack-065`, `synack-056`, `given-018`, `synack-035`, `synack-043`.

## 3. Authentication and session (G02, 13 records)

Claim: the server accepts an identity or session state it did not authenticate. Boundary: a protected action succeeds for a principal who never satisfied the check, not a page that
renders.
Disproof first:
- Junk control: send junk or empty values to the same field; a branch that opens only when a flag is absent server-side is the finding (`vendor-017` empty join key), a 400 versus 200 is
  not (`synack-052`).
- Fresh-read control: use the state the client advanced on against a protected endpoint in a new session; `synack-050` created an admin that could not log in, which is not privilege.
- Same-account control: a bypass that works only for the account you control is not a bypass; a token from another issuer is not a token here unless audience is unchecked (`synack-017`).
- Client-advance control: a 200 the client does not act on is not a bypass; replace the whole body including client-stored state (`synack-052`).

Ladder:
- E1: a status or token difference with no protected read.
- E2: a protected read returns the user's data with the forged or tampered state (`synack-017` five mechanisms, each with working token or data).
- E3: a privileged action succeeds and is read back: config, sessions with cookies and credentials from the patched path (`synack-050`), or the admin console after replay (`given-016`).
- E4: it works for any user, not only the controlled account, and a second frontend or mechanism agrees (`synack-044`).

Upgrades: takeover with the victim's re-login changed (`synack-036`) over a read-only session; a default credential on a privileged account (`synack-022`) over one with no privilege.
False proofs: client-side state not recorded server-side but no advance (`synack-052`); an admin record that cannot log in (`synack-050`); an expired or low-privilege stolen token
(`given-016`); hosting content on a taken-over host without script execution (`synack-063`); log-only indicators as exploit proof (`vendor-016`); a duplicate publication counted as
independent evidence (`synack-031`).
Capture: valid and invalid responses side by side, the exact tampered field, the protected action and its response, the account pair with ownership labels, a fresh-session check, and
the configuration prerequisite that had to be false (`vendor-020`, `vendor-032`).
Anchors: `synack-052`, `synack-050`, `vendor-017`, `synack-017`, `synack-044`, `vendor-016`.

## 4. Access control (G01, 10 records)

Claim: an authenticated principal reads or writes another principal's object. Boundary: the ownership or role decision; another principal's data, or a durable change to their state.
Disproof first:
- Empty control: the other identifier returns empty, an error, or a body with no data fields; a reflected identifier is not IDOR (`synack-009`).
- Ownership control: the object must belong to a second principal; reading your own record is not the boundary (`synack-014`).
- Write control: confirm the post-state in a fresh session and from the victim's view; a 200 with no effect is a signal to test the sibling endpoint (`synack-036`).
- Rule-of-engagement control: count candidates, read only the seeded victim, never other tenants (`synack-066`).

Ladder:
- E1: status differences across a candidate band (200 versus 403 versus 400).
- E2: a sibling endpoint returns the victim's non-empty record (`synack-066` reverses the GUID, finds the seeded victim at 167 of a 331-candidate band, gets name, email and phone back).
- E3: the victim's real data across at least three sensitive fields, a role that materialises on acceptance (`synack-042`), or a write the victim can observe.
- E4: a role or ownership change that survives re-login and a second victim, or the same defect on a second endpoint family (`synack-036` login as the privileged user with an
  attacker-chosen password).

Upgrades: ownership to admin (`synack-036`) over cross-tenant read over same-tenant low-sensitivity read; a systemic collapse of many endpoints into one root cause (`synack-049`).
False proofs: a rendered back-office (`synack-049`); a directory returning 200 (`synack-009`); a UI-hidden field never tested at the API (`synack-009`); an invite sent but a role that
never materialises (`synack-042`); an unguessable identifier treated as authorization when a per-request ownership check exists (`vendor-030`); a routing bypass where the target
enforces auth itself (`vendor-021`); a CRL bypass where no CRL is configured (`vendor-029`).
Capture: the two identities, the victim seed and how it was chosen, the identifier derivation, the request and response showing non-empty victim fields, a fresh-session re-read, and the
statement that other tenants were counted and not read.
Anchors: `synack-066`, `synack-036`, `synack-009`, `synack-049`, `vendor-030`, `vendor-002`.

## 5. Injection (G05, 6 records)

Claim: attacker input changes the query or structure the backend evaluates. Boundary: the store's row, column and write state; data you could not otherwise obtain, or a durable change.
Disproof first:
- Both-branch control: true and false conditions must differ; a gadget returning 400 for both is not an oracle (`synack-051`).
- Static-versus-dynamic control: `2=2` versus `2=3` can look successful while dynamic conditions double-error; test a real function such as `version()` (`synack-051`).
- Wrong-branch control: change a token so the condition can never be true (`synack-029` uses `SYN_WAR` as the false-response control).
- Result-set control: a 200 with clauses removed does not mean injection; confirm the result set changed (`synack-014`).

Ladder:
- E1: engine error text, or a length class boundary (`synack-029` finds the 302-at-120-characters threshold that marks a length filter, not a dead payload).
- E2: a boolean or time oracle whose branches differ deterministically, or an engine matrix with two independent signals (`synack-058`: `FROM DUAL` alone does not prove Oracle, `USER()`
  worked though undocumented).
- E3: data extracted character by character (`synack-051`, `synack-058`, `synack-029`), a durable write, or ORM filter injection returning the joined secret (`vendor-015`).
- E4: a second extraction channel or injection point, and the extracted value fed back as a condition that now returns true.

Upgrades: credential or administrator data over another user's PII over your own row. Caps: `sqlmap` reporting vulnerable but no data is a channel problem (`synack-033`); time-based
failing closes one channel, not the class (`synack-051`); the emulated-prepare trick is defeated by native prepares or proper quoting (`vendor-027`).
False proofs: a single quote erroring where a model generated the query (`synack-033`); `ROWNUM=2` returning nothing read as absence of rows (`synack-029`); your own record returned
(`synack-014`); a blocked payload treated as a dead class rather than a filter to tune.
Capture: every staged payload with its observed response, the false-branch control, the extraction log with a unique per-probe prefix, the engine probe matrix, the length or encoding
constraints.
Anchors: `synack-051`, `synack-029`, `synack-058`, `synack-014`, `vendor-015`, `vendor-027`.

## 6. SSRF and outbound request handling (G07, 5 records)

Claim: the server, not the client, issues a request to a destination the attacker chose. Boundary: the server's network position; internal reachability, internal data, or credential
material it holds.
Disproof first:
- Source control: the hit must originate from the target's address, not yours or a proxy; read `remote_addr` in `oob_hits` and correlate with the request time.
- Client-side control: fetch the same URL from your browser; if it works without the server, the server did nothing.
- Filter-description control: an error such as "not a valid PDF" describes the filter, not the class; move inside the same service class (`synack-047`).
- Egress control: a scheme that never calls back (file://) can still be a read; inspect the rendered artifact (`synack-023`).

Ladder:
- E1: a callback with target-side source, or a response difference between internal and external destinations.
- E2: the callback proves the request was made; under the platform rule this is the quarantine boundary for a blind class, not the paid proof.
- E3: internal response content in the artifact: `/etc/passwd` visible in a played video (`synack-023`), an internal page or metadata body, or a service credential arriving from an
  identity that is not yours (`synack-025`).
- E4: the internal access escalates: nine further endpoints from one primitive (`synack-025`), cross-service privilege, or an unauthenticated administrative surface (`synack-028`).

Upgrades: internal data read over an internal banner; a credential arriving from another principal over your own token forwarded. Caps: an open proxy alone is informational until
internal reachability is shown, and reaching an internal login page is not access (`synack-028`).
False proofs: a callback with no target-side origin, or a 500 read as no SSRF when the collaborator recorded the request (`synack-025`); a content-type filter treated as a dead end
(`synack-047`); leading-slash normalisation or egress blocked where the URL resolves but nothing leaves (`vendor-025`).
Capture: the destination-choosing input, the payload URL, the hit log with address, headers and timestamp, the artifact containing internal data, the response body only as context.
Anchors: `synack-023`, `synack-025`, `synack-028`, `synack-047`, `vendor-025`.

## 7. Cache and desync (G08, 2 records)

Claim: one client's response is served to another client, or two parsers disagree about the same bytes and one consumes what the other framed differently. Boundary: the shared cache or
the connection framing; another client's data, or your content in their response.
Disproof first:
- Own-entry control: repeat from a different client identity; a marker on your second request may be your own cache entry (`synack-024`).
- Origin control: the origin may serve the same body for both requests; compare with a different key (`vendor-001`).
- Key control: a cache-buster inside the key invalidates the test; find the parameter or header the CDN ignores (`vendor-009`).
- Header control: no cache header is not proof of no cache; use age, timing and a second client (`vendor-001`).

Ladder:
- E1: differing normalisation of one path across servers (`/hello/..%2fworld` in `vendor-001`), or a cache-age difference.
- E2: your marker arrives in a response you did not request with that key, still possibly your own entry.
- E3: the poisoned or deceptive artifact served to a distinct client identity carrying your marker, or a cached victim response carrying session material (`vendor-009` cached the auth
  token).
- E4: cross-client, repeated, with a delivery step and the impact action (ATO), plus a second cache path; for desync, a response queued for one request consumed by a different one.

Upgrades: cache deception to takeover (`vendor-009`) over stored XSS through a cache key (`synack-024`) over a reflected marker. Caps: the victim must be authenticated and must load the
crafted URL, so the delivery step is part of the proof (`vendor-009`).
False proofs: a marker on your own request (`synack-024`); identical bodies from the origin (`vendor-001`); a buster inside the key (`vendor-009`); a 200 without cache headers
(`vendor-001`); a CDN normalising the encoded separator, so raw and double-encoded forms must both be tried.
Capture: two client identities, request order and timestamps, the key and the non-key inputs, the served body with the marker or victim data, cache headers and age, the delivery step.
Anchors: `vendor-001`, `vendor-009`, `synack-024`.

## 8. Business logic (G10, 4 records)

Claim: a legal sequence of requests produces a state the business rules forbid. Boundary: the invariant (balance, entitlement, price, one-per-user); a durable state the rules make
impossible, consumed by an ordinary action.
Disproof first:
- Single-request control: the legal request shows the rule works; the finding is the sequence or the concurrency (`vendor-022`).
- Post-state control: read the state in a fresh session and from the victim's view; a displayed value is an artefact (`synack-067`).
- Follow-up control: the illicit state must be consumable by an ordinary action: spend, withdraw, access, redeem (`synack-067`).
- Range control: test zero, negative and maximum; degenerate values are where checks skip, and rounding only counts if it favours the attacker or duplicates value (`synack-003`).

Ladder:
- E1: a displayed divergence in amount, count or flag.
- E2: a post-state difference in your own account; `synack-067` got one accepted parallel response from a batch of transfers.
- E3: the post-state read back in a fresh session and consumed by a follow-up: `synack-067` moved the dashboard from 2,000 to -8,000 and a later rejection proved the server adopted it;
  `synack-045` finalised an order containing unpaid items.
- E4: repeat across accounts or instances, state the invariant as a sentence the target enforces elsewhere, and add a second exploit variant (quantity, coupon stacking, step replay).

Upgrades: money moved or withdrawn over entitlement retained over display divergence; a concurrency primitive that crosses a business rule over a rounding curiosity (`synack-003`).
False proofs: a stale display without confirmation (`synack-045`); a negative balance in the UI only (`synack-067`); a zero-amount installment that never changes the debt state
(`synack-003`); a duplicate response with no accepted state change, or a single-request control that reproduces the same divergence (`vendor-022`).
Capture: the sequence with timestamps, the parallel requests, the accepted response, the post-state read, the follow-up action, the invariant sentence and where the product states it.
Anchors: `synack-067`, `synack-045`, `vendor-022`, `synack-003`.

## 9. AI and LLM systems (G13, 8 records)

Claim: model input or output crosses a trust boundary the system relies on. Boundary: the tools, data or actions the model can reach, or the output consumer that trusts model text; the
crossing is an effect outside the conversation.
Disproof first:
- Hallucination control: ask for something verifiable (row count, current user) before believing any capability claim (`synack-032`).
- Determinism control: run the identical request several times; variability means a judgement layer, so one refusal is not a guardrail and one success is not a bypass (`synack-033`,
  `synack-034`).
- Effect control: the claim must appear outside model text: a tool call, a file or bucket read, a database row, a log line (`synack-054`).
- Session control: an accepted cookie for any username needs a valid session and a protected resource, not a client-side flag (`synack-032`).

Ladder:
- E1: model text naming schema, data or a capability.
- E2: a verifiable read through the model that matches reality (schema that exists, a value it could not guess), or a reproducible prompt with an observable tool invocation.
- E3: the effect outside the text: exfiltration to a bucket or webhook (`synack-054`), a DESCRIBE result in markdown (`synack-059`), a data dump with the role's privileges (`synack-032`),
  an agent-driven action with a privileged session (`given-017`).
- E4: repeatable from the same prompt across sessions, a second effect path, and the trust boundary named in the system's architecture.

Upgrades: exfiltration with the model's tool credentials over schema disclosure; a privileged agent session over any session, while saying honestly whose session it probably was
(`given-017` says "most likely"). Caps: excessive agency named as what it is, not as SQL injection (`synack-059`).
False proofs: a hallucinated reward, policy or password (`synack-039`); blank or looping "jammed" responses (`synack-034`); off-policy text with no downstream effect (`synack-034`); the
model claiming to have read a file (`synack-054`); a methodology essay with no target (`synack-060`); an agent's claims on a self-built simulator (`synack-061`).
Capture: the exact prompt verbatim including the reframing chain, the trial count, the tool-call or log evidence, the data returned, the model or version if observable, the affected
principal.
Anchors: `synack-054`, `synack-032`, `synack-059`, `given-017`, `synack-034`, `synack-039`.

## 10. Information disclosure (G11, 6 records)

Claim: data crosses to a principal not entitled to it. Boundary: confidentiality of the data; another principal's data, or a secret that authenticates somewhere reachable.
Disproof first:
- Public control: the data is public, sample or your own; a listing with no secret is informational (`synack-046`).
- Liveness control: a secret must authenticate to something reachable; prove the trust relationship, not the file (`synack-046`).
- Reachability control: "internal only" is a claim to test; the edge that serves it is the boundary (`synack-046`).
- Capture-position control: a weak cipher needs a realistic capture position before it is impact (`synack-012`).

Ladder:
- E1: an exposed listing, version, path or error.
- E2: extracted material that is non-public but unused: a key, a config, a source tree.
- E3: the material used or usable: a hardcoded key logging into admin (`synack-026`), a forged JWT with decoded claims shown accepted (`synack-012`), another principal's PII.
- E4: the disclosure chains to control: firmware key to hardware-level compromise (`synack-046`), source to admin to code execution (`synack-026`), container scope confusion to arbitrary
  signed artifacts (`synack-030`).

Upgrades: a secret that authenticates over one that would if reachable; another principal's data over internal path names; source revealing an injection point over source revealing
nothing. Note `synack-026`: code execution was not the highest-impact outcome there, because the console that controlled physical devices outranked the shell.
False proofs: a directory listing alone (`synack-046`); a private key with no reachable consumer (`synack-046`); "encrypted at rest" while the storage credential is the exposure
(`synack-012`); hardcoded default credentials that are not live (`synack-012`); a narrative with no artifact (`synack-011`); a demonstration whose delivery path was never shown, which
is why `synack-030` dropped its local-privilege claim.
Capture: the URL or request, extracted bytes redacted but labelled, what the secret opens, the trust relationship, each chain step with its artifact.
Anchors: `synack-046`, `synack-012`, `synack-026`, `synack-030`, `vendor-031`.

## Cross-Class Collisions

One artifact often fits several rows; naming the wrong row is a rejection pattern.

| Artifact | Rows it could serve | The question that decides |
|---|---|---|
| A callback from the target | SSRF, blind code execution, blind XXE, blind injection | does the body carry command output, a parsed entity, or only a hit |
| HTML injection | XSS, forced authentication, rendering abuse | does script run, and what consumes the render (`synack-055`) |
| Cache-key confusion | cache poisoning, XSS, cache deception takeover | who consumes the poisoned response (`synack-024`, `vendor-009`) |
| A query behind a model | injection, excessive agency | did you send the query syntax yourself (`synack-059`, `synack-033`) |
| Path traversal | disclosure, code execution, file handling | does the read stop at data, or does an upload chain execute |
| An open redirect | client-side, OAuth code theft, SSRF | what follows the redirect (`vendor-010`) |
| Prototype pollution | client-side, code execution | is there a gadget reaching a sink or a decision (`synack-027`) |
| A signature or version diff | disclosure of a flaw, exploitation | was the exploitable behaviour reproduced (`synack-043`) |

## Grade Worksheet

1. What exactly is the artifact: HTTP pair, browser trace, OOB log, rendered file, binary output, code diff, or a sentence.
2. Does the row's disproof reproduce? If yes, the grade is E0 or E1 and the candidate is a lead.
3. Does the artifact show the mechanism or the effect? Mechanism is E2, the effect at the boundary is E3.
4. Is the boundary crossed for a principal you do not control? If no, the ceiling is E2.
5. Is the crossing isolated to the target's decision on your input, with a benign control that still fails? Then E4, and the chain or critical claim is available.

Below the class's paid proof, record a fact with `inferred` and name the missing artifact; at or above it, file, bind the traffic, and run the submission gates.

## Minimum Record Content by Artifact Type

| Artifact | Minimum content |
|---|---|
| HTTP pair | request line, headers carrying the boundary (auth, tenant, role), response body with the proving field, both accounts labelled |
| Browser | URL and origin, profile and session, sink, the script-only value, the storage read, the delivery step |
| Out of band | token URL, hit with remote address, headers and timestamp, the field the token sat in, the body if it carried output |
| Rendered file | served bytes and hash, the frame or parsed text, its origin, the transform that preserved the payload |
| Binary or process | the command, the transcript, the privilege context, the version |
| Timing | repeat count, two magnitudes, median and jitter, the conditional that makes the delay meaningful |
| Code or version diff | the range and the fix, plus the reproduced behaviour; the diff alone is a hypothesis |

## Corpus Anchors: Representative Ids and URLs

All ids below resolve in `WRITEUP-CORPUS.jsonl`. The list is representative, not exhaustive.

- `given-006` https://www.synack.com/exploits-explained/blind-rce-dns-exfil-door-control-system/
- `given-012` https://www.synack.com/exploits-explained/dom-xss-filter-bypass/
- `given-013` https://www.synack.com/exploits-explained/dom-xss-filter-bypass/
- `given-014` https://www.synack.com/exploits-explained/postmessage-account-takeover-rce/
- `given-016` https://www.synack.com/exploits-explained/postmessage-account-takeover-rce/
- `given-017` https://www.synack.com/exploits-explained/postmessage-account-takeover-rce/
- `given-018` https://www.synack.com/exploits-explained/postmessage-account-takeover-rce/
- `synack-023` https://www.synack.com/exploits-explained/exploits-explained-using-apis-to-execute-a-server-side-request-forgery/
- `synack-025` https://www.synack.com/exploits-explained/exploits-explained-escalating-privileges-with-ssrf/
- `synack-029` https://www.synack.com/exploits-explained/exploits-explained-defeating-length-filters-to-enable-sql-injection/
- `synack-038` https://www.synack.com/exploits-explained/dissecting-stored-xss-in-sap-concur-open-event-handler-bypass-and-regex-evasion-tactics/
- `synack-046` https://www.synack.com/exploits-explained/when-the-boot-files-talk-how-an-open-tftp-directory-handed-attackers-the-keys-to-the-kingdom/
- `synack-051` https://www.synack.com/exploits-explained/blind-sql-injection-postgresql-order-by/
- `synack-052` https://www.synack.com/exploits-explained/how-attackers-bypass-2fa-with-response-tampering/
- `synack-054` https://www.synack.com/exploits-explained/prompt-injection-cloud-hosted-llm/
- `synack-056` https://www.synack.com/exploits-explained/common-name-command-unauthenticated-root-mitel-micollab/
- `synack-057` https://www.synack.com/exploits-explained/stored-xss-email-fields/
- `synack-059` https://www.synack.com/exploits-explained/hidden-database-access-ai-chatbot/
- `synack-065` https://www.synack.com/exploits-explained/jinja2-sandbox-escape-pydantic-parse-raw/
- `synack-066` https://www.synack.com/exploits-explained/newsequentialid-predictable-guid-idor/
- `synack-067` https://www.synack.com/exploits-explained/race-condition-financial-transfer/
- `synack-068` https://www.synack.com/exploits-explained/stored-xss-shared-shortcut-file/
- `vendor-001` https://portswigger.net/research/gotta-cache-em-all
- `vendor-009` https://nokline.github.io/bugbounty/2024/02/04/ChatGPT-ATO.html
- `vendor-017` https://bishopfox.com/blog/cve-2026-82329-unauthenticated-administrative-access-in-jfrog-artifactory-via-an-empty-cluster-join-key
- `vendor-022` https://blog.doyensec.com/2024/07/11/database-race-conditions.html
- `vendor-031` https://securitylab.github.com/advisories/GHSL-2025-104_weaviate/
