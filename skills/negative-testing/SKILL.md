---
name: negative-testing
category: methodology
description: Detect controls that are absent rather than flawed - authorization, validation, rate limiting, audit logging - with differential probes, conflict-free 401 403 404 reading, policy-gated limits, and evidence that proves the missing check
depends_on: [surface-mapping, auth-matrix-systematic]
---

# Negative Testing

Taint analysis and fuzzers find vulnerabilities in code that exists. Many critical
flaws are the code that is not there: a missing authorization check, a missing
length limit, a missing throttle, a missing audit record. Absence cannot be found
by following data, because there is no flow to follow. It is found by stating what
the control owes you, removing the condition it should check, and observing that
the result is unchanged.

This skill is the absent-control half of testing. It assumes the surface is
already registered (`surface-mapping`) and the endpoint x principal matrix is the
planned worksheet (`coverage-and-stops`). Its product is facts that say which
control was tested, on which asset, with which principal, and what was observed.

## When to Use

- After endpoint discovery, before deep class-specific payload work.
- When the target has multiple roles, tenants, sessions, or credential types.
- When an endpoint accepts an object identifier, a role field, or a quota value.
- When a policy promises a limit, a lockout, a notification, or an audit log.
- When a class-specific finding needs the control around it mapped before it can
  be called exploitable.

## Preconditions

- **Assets and identifiers.** Endpoint assets with methods and parameters, or the
  test list is guesswork. `list_assets` and the intent's asset ids are the source.
- **Principals.** At least two accounts at the same privilege, plus anonymous, and
  if possible one elevated and one expired session. `obsidra_test_account` plans,
  leases, and verifies accounts; an inventory of contexts without tokens is a plan
  that cannot execute.
- **Policy and constraints.** The program's policy negative list decides whether
  load, brute force, social engineering, or DoS-shaped probing is allowed at all.
  The task's operation constraints are injected into the system prompt at highest
  priority and can forbid the whole class of probe. Read both before a burst.
- **A writable graph.** Every probe outcome is a fact with the tested asset ids.
  A private matrix that never becomes facts is invisible to the planner and to
  coverage.

## Probe doctrine

A negative probe is three requests, not one:

1. **Baseline**: the request the control should allow, from the principal that
   should be allowed. It proves the operation works and fixes the response shape.
2. **Condition change**: the same request with exactly one property changed -
   another principal's credential, another object id, a removed token, an invalid
   value, a rate that exceeds the promise.
3. **Compare**: the changed request must fail in the way the control promises. If
   it succeeds with the same effect as the baseline, the control is absent.

State the expected failure before sending. "I will remove the CSRF token and the
request should be rejected with a token error" is testable; "let me see what
happens" produces a fact nobody can read. Change one property per request, or a
success has three possible causes.

### Who should own the control

Absence is easier to attribute when you name the component that owes the control.
The verdict "absent" means the component that should enforce it did not.

| Control | Expected owner | Absence looks like |
|---|---|---|
| object ownership | application authorization layer | peer object returned or mutated for a principal that does not own it |
| role or function permission | application route guard, sometimes the gateway | admin or staff operation executed from a lower role |
| input shape and bounds | request parser and model validation | invalid value stored or used |
| request throttle | gateway, quota service, or identity provider | unbounded repeated attempts within the policy budget |
| audit record | application event pipeline, identity provider | operation succeeds with no trace in any observable channel |
| session invalidation | session store and every verifier | old token accepted after logout, password change, or privilege change |

## Phase 1: Authorization

Authorization controls answer "may this principal do this to this object". They
are absent when the answer is yes to a request the design should refuse.

### Object level (BOLA)

Inventory every parameter that references an object: path segments, query values,
body fields, JSON-LD ids, filenames, message ids. For each, with user A holding
A's object and user B holding B's object:

1. A requests A's object: baseline, expect success.
2. A requests B's object by id: expect 403 or 404, not data and not a state change.
3. A requests a nonexistent object: compare the error with step 2. A different
   answer (403 there, 404 here, or vice versa) is an existence oracle even when no
   data leaks.
4. Repeat for every verb the resource supports: read, update, delete, list,
   sub-resource create. The common miss is a clean read test on a resource whose
   update path never checks ownership.
5. Repeat for tenant or organization identifiers where the app is multi-tenant:
   the tenant selector is an object id with a bigger blast radius.

A create or assign endpoint that accepts an owner-shaped field (`owner_id`,
`tenant_id`, `assignee`, `recipient`) is a separate test: create an object in your
own scope, then create one aimed at another principal's scope. Many systems gate
reads and forget creation.

### Function level (BFLA)

1. Call an admin or staff operation from the lowest-privileged authenticated
   context. A 403 is a control; a 200 means the operation's role check is absent
   or the route is not the one enforcing it.
2. Call the same function through a different verb, a bulk endpoint, an export
   endpoint, or an older API version that serves the same operation.
3. Call internal-looking routes (`/internal`, `/admin`, `/debug`, version
   prefixes) discovered in bundles or traffic, with and without credentials.
4. Compare the response body, not just the status: a 200 with an empty list from an
   admin endpoint is data leakage if the list should not exist for that role.

### Principal axes

Test every endpoint from every context available: anonymous, expired or revoked,
lowest privilege, a second account at the same privilege, elevated, admin, an
API-key or token type different from the session. If the app supports several
credential mechanisms, each is a separate axis: a cookie and a bearer token may be
validated by different code. Use `auth-matrix-systematic` when the matrix is the
deliverable; use this phase to decide the absent-control verdicts inside it.

### The contexts and what each one proves

| Context | What a success proves |
|---|---|
| anonymous, no credential | the route has no authentication control at all |
| expired or revoked token | the verifier accepts stale credentials |
| lowest-privilege account | the operation does not check the role it claims to require |
| second account at the same privilege | ownership is not checked; role alone is not the boundary |
| elevated or staff account | the check is role-based but the role is too broad |
| admin | the control exists but does not distinguish admin from a delegated admin |
| alternative credential type (API key, OAuth token) | a second validation path exists with different or missing checks |

A success in a lower context is stronger evidence than a failure in a higher one:
one allowed request from the wrong principal proves the absence, while one denied
request only proves that one spelling of the request was denied.

### Do not stop at the first one

The first unprotected endpoint is a finding, not the end of the phase. Sweep every
object parameter across every endpoint to the same depth, and record the negative
results too: "object authorization probed on every id parameter of the orders
family; all but one enforced ownership" is a fact that lets the planner stop
spending on that family.

## Phase 2: Validation

Absent validation means the server accepts input it promised to reject. The goal
is not one injection payload; it is to learn which parameters are raw pass-through.
That table is the input for later class work.

### Probe classes

| Class | Values to try | What acceptance means |
|---|---|---|
| Presence | empty string, null, missing key, extra key | no presence check; required fields are optional in one code path |
| Type | string where a number is expected, array where a string is, object where an array is | no type enforcement; parser may coerce |
| Size | 10x expected length, a multi-megabyte body field, a 64 KB path segment | no length limit; storage, truncation, or memory risk |
| Boundary | 0, -1, max int, max int + 1, empty array, single element | no range check; arithmetic and pagination abuse |
| Charset | quotes, angle brackets, backslashes, control characters, null byte | no character filtering; the input reaches a later sink |
| Format | malformed email, invalid date, wrong country code, invalid enum | no format validation; downstream assumptions break |
| Structure | duplicate JSON keys, duplicate query keys, trailing data, mixed encodings | parser ambiguity; two components may read different values |
| Cross-field | total below line items, start after end, currency mismatch | no invariant check; business-logic abuse |

### Classify honestly

| Result | Evidence needed | Verdict |
|---|---|---|
| validated | a clear validation error naming the field or rule | control exists for that probe class |
| silently accepted | success, plus a read-back proving the value was stored or used | absent validation for that class |
| coerced | success with a different stored value (`"abc"` becomes `0`) | validation may be absent; coercion can mask logic bugs, so read back and compare |
| ignored | success, and a read-back proves no effect | not a validation verdict; the parameter may be unused on this route |

A 200 is not proof of acceptance; a read-back is. A 400 on one malformed value
does not prove the class is validated; try the other classes before writing
"validated".

### Validated is not safe

A field can be strictly validated and still dangerous: an enum containing a
dangerous value, a URL that passes a format check and reaches a fetcher, an id that
passes a numeric check and is used without an ownership check. Record what the
validation constrains, not just that it exists.

## Phase 3: Rate limiting

Rate limiting is an availability protection and an anti-abuse control. It is the
one absent-control class where the test itself can harm, so it runs only under an
explicit policy gate and a bounded budget.

### Gate first

- The program policy must permit the operation at the intended rate. If the policy
  forbids load, DoS-shaped testing, or brute force, the correct state is
  tested-blocked with the policy reason, never clean.
- The task's operation constraints override any technique in this skill. A deny on
  "no repeated authentication attempts" ends the phase.
- Use disposable accounts you created or leased for the test, never another user's
  account and never an account you would lock out for real.
- Prefer the smallest burst that can prove the control. If the limit is disclosed
  by a header, an error message, or documentation, test at that boundary instead
  of guessing upward.
- Stop immediately on account lockout, a WAF page, a captcha, or repeated
  connection resets. That is a control (or a defense) doing its job; record it and
  stop, do not escalate to get past it.

### What to test

Sensitive operations: authentication, password reset, OTP verification, account
creation, invite, API-key or token creation, value-bearing mutations, resource
creation, and lookup by identifier.

For each operation, with the budget and window recorded:

1. send a burst sized to the disclosed limit or to the smallest count that would
   make the absence visible (for example 10 to 20 identical requests within one
   window), one request per command so a throttle or block is attributable to a
   specific request;
2. record the success count, the status transitions, response time trend, and any
   throttle headers (`Retry-After`, `X-RateLimit-*`);
3. if nothing throttled, say exactly what was tested: "20 requests in 15 seconds
   on the login endpoint, all returned 200; no throttle observed within budget",
   not "no rate limit exists".

"Not observed within budget" and "absent" are different facts. The first invites a
larger bounded test; the second is a claim the evidence has to support.

### What evidence of a limit looks like

| Observation | Control present? | What to record |
|---|---|---|
| 429 with `Retry-After` | yes, explicit | limit, window if disclosed, the axis it keys on |
| progressive delay without an error | yes, silent | latency trend and the request at which it starts |
| captcha or challenge page | yes, but it changes the test | stop; record the challenge and the request count |
| account lockout | yes, for the account | stop; record the lockout and the disposable account used |
| connection reset after a burst | ambiguous | one retry; if it repeats, record a defense, not a missing control |
| all requests succeed within the budget | not observed | exact count, window, and statuses; absence is still unproven |

### Granularity

A rate limit that exists but keys on one axis is bypassable on another. Probe by
rotating one axis at a time: source IP, credential or account, endpoint path
alias, HTTP method, token type, query parameters. Also check whether the limit is
per-operation or shared across the endpoint family. Record the axis you found and
the axis that was not checked.

## Phase 4: Audit logging

No observable trace is a finding about observability, and it is always scoped to
the channels you can see. You cannot prove a log file on a server you cannot read
does not exist, so the claim is "no observable trail in the available channels".

Auditable operations: authentication events (success, failure, logout, password
change, MFA change), authorization changes (role grant, permission change, group
membership), data modification (profile, email, export, deletion), value-bearing
mutations, administrative actions, and security events (key creation or
revocation, session invalidation).

| Channel | How strong the signal is |
|---|---|
| account activity or audit list the user cannot delete | strong: the record exists and is durable |
| admin or operator audit view | strong, if you can read it |
| email or in-app notification | weak: user-facing, often suppressed or batched |
| response request id that resolves in an audit endpoint | medium: proves a record was minted |
| webhook or SIEM delivery | strong, if you can observe the delivery |
| absence in every channel you can see | a scoped absence claim, not proof |

For each auditable operation, perform it once, then check each channel in order
of strength. Do not repeat the operation to trigger a notification; a duplicate
operation is a second change on the target.

Record: operation, channel checked, what was expected, what was observed, and the
time window. "Password change produced no session-invalidation event and no
activity entry in the account log" is falsifiable; "no logging" is not.

## Phase 5: Supporting absent controls

These are cheaper to test and often change the impact of a primary finding.

- **CSRF**: for every state-changing endpoint, probe token removed, token empty,
  token from another session, and token reused. Classify: no token required,
  presence-only check, value checked, value bound to session. Then identify the
  protection class (synchronizer token, double-submit cookie, `SameSite`,
  custom-header requirement, origin or referer check) and test its known weak
  point, not just its presence.
- **Security headers**: sample every category, not the home page: API responses,
  error pages, redirects, static assets, and authenticated pages. The finding is a
  middleware gap ("present on HTML, absent on API"), which is more actionable than
  a list of missing headers.
- **Session lifecycle**: after logout, after password change, after MFA change,
  and after privilege change, test whether the old token still works. A control
  that exists on login and is absent on change is a negative control result.
- **Enumeration oracles**: compare error text, status, length, and timing between
  valid and invalid users, objects, tokens, and invite codes. An oracle is a
  missing uniform-response control; record it as such, then hand it to
  `user-enumeration` or `predictable-token-enumeration` for exploitation depth.

## Worked verdicts

Four examples of the same doctrine against different controls.

**Object authorization.** User A owns one order and user B owns another. Reading
B's order id with A's token returns B's order. Verdict: authorization absent on
read for that endpoint. Evidence: A's own 200 baseline, the 200 carrying B's data,
and the fact anchored to the endpoint asset. Variant: the same id with PATCH
changes B's order - the same missing control, now with a write impact.

**Function authorization.** An analyst account calls the staff export endpoint
found in a bundle and receives the export file. A 403 on the same call from a
fresh analyst account would mean a role check exists and the first account held an
extra grant; a 200 means the route lacks the check. Verdict only after the second
account is tried, because one account's 200 can be a misconfigured grant rather
than an absent control.

**Validation.** A quantity field accepts `-5`. The first request returns 200; a
read-back of the resource shows `-5` stored and a later total is reduced. Verdict:
range validation absent for that field, with a business effect. If the read-back
shows `0`, the value was coerced and the arithmetic effect must be tested
separately before claiming an impact.

**Audit trail.** A password change succeeds, the old session still works, and no
activity entry appears in the account log. Two absent controls, recorded
separately: session invalidation and audit record. Both are anchored to the same
endpoint asset, with the channels checked named in the detail line.

## Conflict-free status rules

A status alone is ambiguous. Read status, body shape, and side effect together.

| Observation | Misread | Correct reading | Next probe |
|---|---|---|---|
| 401 without a credential, 200 with one | "401 means protected" | authentication control exists; authorization not yet tested | repeat authenticated as another principal |
| 403 for a peer's object | "403 means secure" | authorization control answered; it may be role-based, not ownership-based | test as a principal with the same role, and through another verb |
| 404 for a peer's object | "not found, so safe" | hiding or a missing object; indistinguishable from one probe | compare with a nonexistent id and with your own id |
| 403 for a peer's object but 404 for a nonexistent one | nothing noticed | the status pair maps object existence, which is an enumeration oracle | build the full status matrix per principal and per object |
| 405 on a verb | "not allowed" | route exists; the verb is rejected, other verbs are not tested | try PUT, PATCH, DELETE, and method override |
| 400 and 422 on invalid input | "validation exists" | validation exists for that class; it may be shape-only | probe the other classes and the error text |
| 200 with an empty result | "no data, no access" | possible silent filtering or an absent join; not a clean authorization result | compare the owner baseline and the peer with data |
| 302 to login from an API route | "unauthenticated, so safe" | an edge or session control redirected; the API behind it is untested | send the API request without redirect following, with a token |
| 500, stack trace, parse error | "crash, low value" | a parser or validation gap, possibly worse than the missing control | rerun with a controlled value and record the error class |
| WAF block page | "blocked, no bug" | one parser refused one encoding; the seam is still there | reduce to the request that reaches the app, or use `block-bypass-strategies` |
| A platform governance block, framed as a platform decision | "target defense" | policy, not the target; evasion is wrong and futile | record blocked with the policy reason and pivot |
| Timeout or connection reset | "failed probe" | no verdict; the service may have rejected, hung, or died | one retry with a smaller payload, then record blocked |

Two rules follow. Never merge 401 and 403 into "blocked": one is authentication,
the other authorization, and they point at different code. Never treat a single
403 or 404 as proof of a control; the answer must be consistent across the
principals, objects, and verbs that should all receive it.

## Evidence bar

Every absent-control claim carries:

1. **Asset and principal.** The endpoint asset id, the method, and the exact
   principals used (with account ids or labels, never "user A" with no record).
2. **The baseline pair.** The allowed request and its result, so the probe has a
   reference.
3. **The violating request and result.** The request that should have failed,
   what came back instead, and the side effect or data that proves the effect.
4. **The read-back.** For a state change, a follow-up request proves the state
   actually changed. For validation, the read-back proves the value was stored or
   used.
5. **Scope of the claim.** What was tested, what was not, and the budget or window.
   "Absent" is claimed only for the tested mechanism; "not observed within budget"
   is the honest weaker verdict.

Record it as a fact with `evidence` holding the decisive line and `detail` holding
the pair. Mark `observed` only when the means were exhausted; mark `inferred` when
one probe or one spelling was tried and the control is suspected rather than
proven. A confirmed exploitation goes to `report_finding` with the traffic ids;
a missing control with no demonstrated impact is a fact, and its impact comes from
the chain work, not from the absence itself.

## Dedup before claiming

- **Canonical key**: endpoint asset, method, control, principal pair, and variant.
  The same control on the same asset with the same principals is one claim.
- **Check first**: `list_findings` and the facts already in your task context
  before writing, and `search_all_worker_traces` when sibling work may have
  covered the same endpoint. Reporting the same absent control twice burns the
  report and the budget.
- **Variants fold**: another object id, another verb, or another tenant on the
  same missing control is detail or an impact sentence in one claim, not a second
  finding. A genuinely different control (missing authorization versus missing
  audit trail) is a separate claim even on the same endpoint.
- **After triage**, do not re-file the same issue. Test the fix's siblings - the
  other verbs, the older version, the other tenant - and record them as facts.

## Handoff

- **To the planner**: one fact per control family per asset family, with the
  asset ids and the tested means. Blocked control classes name the policy or
  precondition that would reopen them. `coverage-and-stops` turns the untested
  cells into intents; do not dispatch yourself if you are not the planner.
- **To class work**: missing object authorization to `idor` and
  `bola-systematic-enumeration`; function-level gaps to `auth-bypass` and
  `broken-function-level-authorization`; accepted raw fields to the matching
  injection class, and `mass-assignment` for writable privilege fields; throttling
  gaps to `rate-limiting-bypass`; enumeration oracles to `user-enumeration` and
  `predictable-token-enumeration`; CSRF and session gaps to `csrf` and
  `session-security`; boundary behavior to `trust-boundary-mapping` and
  `boundary-spec-violation`; chain construction to `chain-building`.
- **To triage**: `triage-validity` decides whether an absence is reportable;
  `defense-aware-validation` matters when a control exists but is bypassable
  rather than absent. Do not pre-empt either with a severity guess.

## Stopping the negative-testing pass

Stop the pass, not the task, when:

- every control family in scope has at least one fact per asset family, with
  tested means and named gaps;
- the remaining untested cells are blocked by a stated precondition (policy,
  principal, credential, scope) rather than by time;
- two consecutive loops add no new absent-control verdict and no new asset on the
  frontier;
- the next unit of effort is better spent exploiting a confirmed absence than
  searching for another one.

When you stop, the facts name what was not tested. A pass that ends with "all
controls tested" and no named gap is the one verdict this skill forbids.

## Failure modes

| Failure | Why it happens | Fix |
|---|---|---|
| Testing authorization only on read | read endpoints are the first ones tried | same matrix for every verb |
| Treating a 403 as a passed authorization test | the status looks like a control | check consistency across principals, objects, verbs |
| Accepting client-side validation as server-side | a UI error is visible, the server is not | replay raw requests without the client |
| Calling a missing control a vulnerability | absence alone is not impact | state the effect, or record a fact and chain it |
| Stopping a rate-limit test at one or two requests | no throttle seen yet | use the disclosed limit, or a small bounded burst under policy |
| Claiming no audit trail from one channel | only one channel was checked | list channels, scope the claim |
| Reporting each probe as a finding | the graph grows and triage drowns | one claim per control and asset, variants as detail |
| Retrying a platform-blocked operation in another encoding | it looks like target defense | it is policy; record blocked and move on |
