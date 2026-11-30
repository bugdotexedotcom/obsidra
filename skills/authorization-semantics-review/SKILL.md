---
name: authorization-semantics-review
category: methodology
aliases: ["authz-predicate-review", "authorization-logic-review"]
description: Read an authorization decision as a predicate - recover its subject, object, default state, enforcement site and route coverage, then prove with A/B controls which request makes it true for the wrong caller
depends_on: [auth-matrix-systematic, authority-graph, trust-boundary-mapping]
---

# Authorization Semantics Review

A capability matrix tells you which cells exist. This skill reads the decision inside a cell. Every authorization check
is a predicate: `allow = P(subject, object, action, context)`. Most authorization findings are not a missing `if` and
not a weak password. They are predicates that cannot return deny for the caller in front of them: a comparison of two
defaults that agree, an identity read from a field the requester sets, a grant written as a prefix, a second route to
the same handler where the predicate was never wired, or a verdict the client keeps because the server never stored it.
This skill owns the shape of that predicate, not enumeration, the role matrix, or the object-level exploit procedure.

The review produces one sentence per enforcement point, plus the experiment that falsifies it:

> Allow if {subject source} is {relation} to {object selector}, decided at {enforcement site},
> defaulting to {allow or deny} when {unset, empty, null, zero}, and evaluated on {which
> routes, verbs, content types and listeners}.

If you cannot write that sentence, the endpoint is unreviewed; if you can, the sentence names the cheapest thing to try.
Predicate families with their probes and controls: `references/authorization-predicates.md`.

## When This Applies

- Endpoints take an object selector: id, uuid, slug, guid, file id, order id.
- Roles, tenants, orgs, teams, shares, invites, API keys or service accounts exist, or one sibling endpoint behaves
  correctly while another touching the same object does not.
- A client bundle hides or disables an action (hiding is a claim, not a control), or a prior report describes an
  authorization fix (the fix is a lead, not a wall).
- A product has legacy clients, multiple listeners, an admin plane or a gateway in front, or a deny you expected did not
  happen.

Not for: enumerating objects after the predicate is known broken (idor, bola-systematic-enumeration), sweeping the role
matrix (auth-matrix-systematic), or a route with no authentication at all (auth-bypass).

## Ownership Boundaries

| Question | Owner |
| --- | --- |
| Object enumeration and impact procedure | idor, bola-systematic-enumeration |
| Role x endpoint x method coverage; privileged action with no action check | auth-matrix-systematic, broken-function-level-authorization (BFLA) |
| Route with no authentication; authentication enforced on some surfaces only | auth-bypass, inconsistent-authentication |
| Tenancy axis and cross-tenant test matrix | cross-tenant-isolation |
| Extra fields bound into an object | mass-assignment |
| Delegation, share, invite and second-order authority | authority-graph |
| Where a trust boundary sits; control parity on retired or parallel surface | trust-boundary-mapping, retired-endpoint-drift |
| Hypothesis grading and stop rules; one finding per root cause | hunting-decision-logic, duplicate-convergence |

## The Eight Invariants

Each pass tests one invariant; a finding is an invariant the target cannot keep while keeping its documented behaviour.

| # | Invariant | Pass |
| --- | --- | --- |
| I1 | Every unset, empty, null or zero input lands on deny | 1 |
| I2 | The subject is derived server-side from a credential, not read from a field | 2 |
| I3 | The object is bound to the subject by a server lookup, not a request field | 4 |
| I4 | Every name of the route evaluates the same predicate | 5, 6, 7 |
| I5 | The predicate reads the source of truth at decision time | 8 |
| I6 | The predicate's inputs cannot be derived from public constants | 3 |
| I7 | The verdict and the effect are atomic, or the predicate is re-evaluated | 8 |
| I8 | Every grant is bounded by the grantor's own authority and scope | 3 |

## Pass 1 - Default State

Ask: can an object the attacker owns, in its pristine state, satisfy this predicate? Anchor: `vendor-013` - an access
check compared the caller balance with a cached supply field that stays zero for non-fixed-supply tokens, so the
predicate reduced to 0 == 0 and passed for everyone.

Run the default sweep on every identity, ownership and role input: omitted, empty string, `null`, `false`, `0`, `"0"`,
`[]`, `{}`, and a value copied from another context. Each spelling asks whether the predicate has a branch that treats
no answer as permission, or compares two empty values as equal. Then sweep object state: create an object and act as the
wrong principal while it is still default. New tenants have empty role lists, new objects a null owner, new tokens a
zero supply, new policies no rules. A check written as "caller value equals stored value" is weakest at exactly that
moment. A predicate satisfiable from the default state needs no bypass: record it as a predicate defect and name the
values that produced the allow.

## Pass 2 - Asserted Identity and Role

Ask which inputs feed the subject slot, and whether the requester can write them. Claim a victim identity you control a
second account for through each candidate input: `X-User`, `X-User-Id`, `X-Username`, `UserName`, `X-Forwarded-User`,
`X-Remote-User`, `X-Tenant`, `X-Org`, `X-Account`, then body and query fields, path segments naming the subject, cookie
fields, certificate subjects and token claims. Four shapes recur; name the shape first.

- Presence is proof. `synack-044`: an empty custom auth header `{}` was accepted; the check asked whether a header
  existed, not whether it was valid.
- Claim agreement is proof. `synack-044`: a JWT with an invalid signature was accepted when a separate `UserName` header
  matched the payload. Two attacker-set values agreeing is not authentication.
- Existence is proof. `vendor-016`: identity came from a certificate subject GUID and the gate asked a global table "is
  this agent logged in anywhere" - knowledge, not identity.
- Prior vouch is proof. `synack-047`: a downstream service accepted a JWT whose authorization code was client-supplied
  and never re-derived the subject. Mint a token for account A, call service B; if B does not re-derive, the claim is
  the credential.

A self-asserted identity is a finding only when the claimed identity produces a server-side effect; an admin name in a
log line is not one. Where two components parse the same identity string differently (`vendor-002`), the predicate reads
a different identity than the one that acts; that differential belongs to parser-differential-kit.

## Pass 3 - Derivable Defaults and Prefix Grants

Two families that hand out more authority than the issuer intended.

Derivable defaults. The predicate expects a value, and the value is computable or published. Anchors: `vendor-017` (the
join key defaulted to the empty string, so its id was the SHA-1 of the empty string and anyone could sign a cluster-join
request), `vendor-020` (a boolean decided whether an optional certificate payload was validated; the patch deleted the
flag, so the default path was the bypass). List every configuration value the predicate reads, ask what it is before an
operator sets it (empty string, absent file, false flag, empty allowlist, default password, product default key), derive
the constant, confirm the effect the operator never intended.

Prefix grants. A prefix, range, wildcard or "contains" grant covers more than the issuer pictured. Anchors: `synack-009`
(paid-directory entitlement on the index path only), `vendor-029` (a key range grant checked the granted range, but an
open-ended watch streamed beyond it), `vendor-021` (a gateway rule shared a target group with a weaker rule; the weaker
rule defined the security), `synack-066` (an unguessable-looking id was a global counter, so bracketing turned guessing
into a small fence), `synack-042` (invite acceptance conferred a role without checking the inviter's authority). Probe
the boundary, not the middle: empty suffix, sibling prefix, case, trailing separator, dot segments, delimiter variants,
open-ended and from-key ranges, wildcard and `contains` comparisons; then ask whether the prefix check and the effect
agree about where the prefix ends.

## Pass 4 - Client-Supplied Ownership and the Selector Split

Ask two questions about the same request: which object does it act on and who chose it, and which facts does it assert
and does the predicate read them? `synack-036` is the canonical split: the edit-user request checked WHICH FIELDS the
caller may change (the protected email returned 200 with no effect, proving a field-level check existed) but never
checked WHICH USER the selector named, and the body accepted a password field the UI never sent. Check-what is not
check-who.

Test ownership fields in both positions: on create (`owner`, `owner_id`, `user_id`, `account_id`, `tenant_id`, `org_id`,
`created_by`), on update (the same plus `role`, `plan`, `verified`, `is_admin`, `status`, `mfa_enabled`, `email`), on
read (`as_user`, `on_behalf_of`, `tenant`, `org`, `view_as`), on transfer (`from`, `to`, `new_owner`, `target_user`).
Create with the victim as owner and read as the victim. A field absent from the UI is not evidence the API rejects it; a
field protected on your own account is the first field to try on a privileged target. Field binding belongs to
mass-assignment.

## Pass 5 - Route Shadowing and Alias Routes

A route is not a path. It is a tuple: `(scheme, host, listener, normalized path, method, content type, api version,
framework-internal headers)`. Two requests with different tuples can reach the same handler, so the control is only as
strong as the weakest tuple that reaches it. Anchors: `vendor-021` (an ALB listener is a priority-ordered rule chain;
the same target group was reachable through a less restricted rule, another listener, or the origin directly),
`vendor-032` (a framework header `x-middleware-subrequest` skipped the middleware that was the only authorization
layer), `synack-044` (path trimming turned an uninteresting path into a live React app), `given-001` (the UI dropped a
feature; the handler stayed mounted, so the server still answers routes no current client calls).

Enumerate cheapest first: method variants (HEAD, OPTIONS, PUT, PATCH, DELETE on the same path); path spelling (trailing
slash, duplicate slash, case, extension, dot segments, selector moved into the body, suffix trimmed one segment at a
time); version and alias (v1/v2/v3, `/api/` versus `/internal/`, deprecated prefix, singular versus plural, mobile
prefix); host and listener (alternate host header, direct origin, alternate port, second protocol listener); then
rewrite headers (`x-original-url`, `x-rewrite-url`, `x-forwarded-*`). For every tuple that reaches the effect, ask
whether the predicate ran; the finding names the tuple, not just the URL.

## Pass 6 - Enforcement-Path Divergence Between Siblings

Ask: which other endpoints touch this object type, and do they agree? Anchors: `synack-066` (the read endpoint correctly
nulled guest PII for orders you do not own, but an older account-creation sibling accepted the same order guid with no
ownership check and returned PII plus a session token), `synack-009` (an API response returned other users' tokens
because the response was not scoped), `vendor-029` (the HTTP listener enforced the CRL; the gRPC listener never received
the TLS settings).

Map every route that names or implies the object type (read, export, invoice, attachment, preview, webhook, share,
support tool, account creation, legacy version, admin panel, bulk operation); run the object-vary test on each with an
object you own and one you do not, within your own accounts and the program's rules; build the verdict matrix. The
column where one route returns a server-side effect while the intended route denies is the finding. Attribute the cause:
no check, a different check, a different object binding, a different subject derivation. The working endpoint is the
control - the pair is the proof, and a 200 alone is not, because you may simply be authorized. The correct endpoint is
also the specification of the predicate: read it to learn what the app thinks owner, tenant and role mean before testing
the sibling.

## Pass 7 - One Verb, One Content Type

Authorization implemented in a method handler, a route group or a body parser fires only on the branch it was written
for. Probe one path across methods (GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS), content types (json, form, multipart,
xml, text/plain, no body, case variants), parameter position (path, query, body, header, cookie, duplicated in two
positions) and encoding (urlencoded, double-encoded, chunked, duplicate keys).

The question is not whether the parser accepts the variant - that belongs to parser-differential-kit - but whether the
authorization predicate ran on that branch. A write that succeeds through the form-encoded branch while the json branch
denies is a predicate-coverage finding: same effect, enforcement absent. Content-type switching for field binding
belongs to mass-assignment.

## Pass 8 - Two Representations and Stale Authority

Predicates of the form `caller_value == stored_value` are only as good as the stored value. When one fact has two
representations, test them for divergence: a cached counter against the live ledger (`vendor-013`), a session claim
against the current database role, a denormalized owner column against the ownership join table, an event-sourced
projection against the event stream, a client-held flag against server state (`synack-049`: an `is_active` flag returned
to the client was honoured on a write; `synack-052`: an OTP verdict was returned to the client and never recorded, so
the client decided the gate).

Procedure: change the live fact inside your own account (rename the role, transfer the object, revoke the grant,
deactivate the user), then replay the request that the old representation authorized. If the stale representation still
authorizes, the predicate reads a copy; if both representations are attacker-influenced, the predicate is satisfiable by
construction. The concurrency version belongs to race-conditions; report here only the semantic version.

## The A/B Negative-Control Discipline

A verdict is meaningless without a control proving the endpoint can return the other verdict. Every experiment changes
exactly one axis. Four requests per hypothesis, identical in method, path, content type and body bytes except the axis
under test:

| Request | Principal | Object | Purpose |
| --- | --- | --- | --- |
| A allow | owner or entitled principal | own object | proves the request shape works |
| B deny | entitled principal | object or action it must not reach | proves the endpoint can deny |
| T1 subject-vary | attacker principal | victim object | tests the subject slot |
| T2 object-vary | same principal | victim object, selector changed | tests the object slot |

- If A fails the experiment is invalid: a broken route is neither secure nor vulnerable. If no natural B exists, use a
  documented denial or a non-existent object so the endpoint is shown to deny something.
- One axis per request; two changed axes give an unattributable verdict. Use a fresh session per principal, because
  reused cookies, cached responses and shared profiles are the three usual reasons a control lies.
- Read the verdict shape, not just the status. 401: no subject reached the check. 403: the predicate evaluated and
  denied. 404: possibly deny-by-obscurity, confirm with a known object. 200 with fields nulled: a field filter fired and
  an object-level check may not exist. 200 with unchanged state: a silent no-op proving a server-side check exists HERE,
  which is exactly why the same field belongs at the sibling endpoint. 400: contract violation, not an authorization
  verdict. 500: the check crashed, conclude nothing. 302 to login: an authentication gate.
- Confirm at the server: re-read as the legitimate principal or read the state change. UI rendering, local storage and
  toasts are not evidence. Prefer read-only probes; for writes use reversible state on objects you own, read back, then
  clean up.
- Count, do not read: when a sweep crosses into other tenants, record existence and status shape, then stop. Reading
  content converts an experiment into an incident (`synack-066`).

## Evidence Bar

A predicate finding needs all five: the predicate sentence (subject source, relation, object selector, site, default,
coverage); transcripts for A, B and the varying request with the one-axis difference visible; the server-side effect
observed from a second request or a state read; the coverage statement (routes, verbs, content types and listeners
tested, and which share the defect); and the honest boundary (what was not tested, what was inferred, what proof would
be needed beyond scope).

Not proof: a rendered page, a client-side guard, a status code with no state change, a self-only effect, an allow on a
route with no deny control, a reflected payload, a scanner assertion.

## Platform Execution Path

- `obsidra_test_account` supplies principals. Actions: `plan`, `register`, `import`, `list`, `get`, `verify`, `confirm`,
  `delete`, `email_check`, `lease`, `renew_lease`, `release_lease`, `lease_status`. Registration and verification reach
  the network only when requested, capped per target; use program-provided accounts and test only accounts you own.
- `traffic_search` (host plus optional `contains` and `body_contains`), then `traffic_get` or `traffic_blob` for the
  bytes; replay the captured request so A and T differ only on the axis.
- `browser_session` for SPA-only flows, storage-held flags and client guards, then the API; `js_pipeline` (via
  `SearchExtraTools`, `source=traffic`) for guards and permission flags.
- `recon_run` for archived routes (wayback, commoncrawl, urlscan) and retired or alias route discovery, paired with
  retired-endpoint-drift; `list_assets`, `list_untested_assets` and `insert_assets` keep route inventory aligned with
  what was tested.
- `program_intel` for scope facts and limits, `service_intel` for the product fingerprint that default-configuration
  predicates are matched to, `honeypot_check` before trusting an easy allow on an odd service.
- `hunt_memory` before repeating a dead direction; `attack_chain_guide` for the chain shape; `record_fact` for the
  predicate sentence and control results with `confidence` observed or inferred; `report_finding`,
  `bind_finding_traffic`, `update_finding_report` for the finding.

## Stop Rules

- A predicate is strong when A succeeds, B denies, and every alias, verb, listener and sibling evaluates the same
  decision. Record it and move on; do not probe a closed predicate.
- A cross-tenant allow: record status and shape, stop reading, report with the boundary stated.
- A divergence you can see but cannot legally exercise is a hypothesis to report as such.
- One root cause, one finding. Route and verb variants belong in the same report as a coverage matrix;
  duplicate-convergence owns the identity.
- If an allow needs a destructive write to prove, do not make it. Prove the read half and state the write half as
  inferred.

## Predicate Checklist

- [ ] Predicate sentence written for every effect in scope.
- [ ] Default sweep run (omitted, empty, null, false, 0, [], {}) and the object tested at its pristine default state as
  the wrong principal.
- [ ] Every identity, role, owner and tenant input claimed as a second account; configuration defaults and derivable
  constants checked per product family.
- [ ] Prefix, range, wildcard and contains grants probed at the boundary.
- [ ] Selector and body tested separately: check-what versus check-who.
- [ ] Route tuple enumerated (method, spelling, version, host, listener, headers); sibling endpoints compared against
  the correct one.
- [ ] Verb and content-type matrix run on the same effect; two representations of one fact tested for divergence.
- [ ] A allow, B deny and one-axis variance recorded per test; server-side effect confirmed by a second read.
- [ ] Coverage matrix and honest boundary in the report.

## Corpus Basis
- `synack-009` - authorization enforced at a different layer: UI-hidden field, directory entitlement on the index only,
  unscoped API response, role grant from a non-admin -
  https://www.synack.com/exploits-explained/preventing-broken-access-control-the-no-1-vulnerability-in-the-owasp-top-10-2021/
- `synack-036` - check-what versus check-who; 200-with-no-effect proves a field-level check exists at that endpoint -
  https://www.synack.com/exploits-explained/exploits-explained-going-from-idor-to-account-takeover-for-fun-and-profit/
- `synack-042` - invite flow granted a role on acceptance without checking the inviter's authority over the target -
  https://www.synack.com/exploits-explained/how-i-ended-up-managing-the-worlds-elite/
- `synack-044` - empty custom header accepted, JWT signature unverified, sibling paths and path trimming exposed other
  front ends -
  https://www.synack.com/exploits-explained/from-osint-to-exploit-uncovering-auth-bypass-and-leaked-credentials/
- `synack-047` - downstream service trusted a claim whose authorization code was client-supplied and never re-derived
  the subject - https://www.synack.com/exploits-explained/microservices-attack-vectors-in-modern-web-applications/
- `synack-049` and `synack-052` - a server-returned privilege flag honoured on a write, and an OTP verdict returned to
  the client and never stored; the valid/invalid response diff is the method -
  https://www.synack.com/exploits-explained/client-side-authentication-bypass-3-real-world-pentesting-case-studies/ and
  https://www.synack.com/exploits-explained/how-attackers-bypass-2fa-with-response-tampering/
- `synack-066` - scoped read endpoint and unscoped account-creation sibling on the same object; the correct endpoint is
  the specification - https://www.synack.com/exploits-explained/newsequentialid-predictable-guid-idor/
- `vendor-002` - the identity string the predicate reads is parsed by a different component than the one that routes it
  - https://portswigger.net/research/splitting-the-email-atom
- `vendor-013` - an authorization predicate reduced to 0 == 0 against a cached shadow field; fail-closed defaults are
  the fix - https://blog.trailofbits.com/2026/08/25/state-divergence-enables-unauthorized-access/
- `vendor-016` - identity read from a self-asserted certificate subject and checked against a global logged-in table -
  https://bishopfox.com/blog/a-guid-is-not-a-credential-unauthenticated-rce-in-veeam-service-provider-console
- `vendor-017` - a secret defaulting to the empty string made its derivation public -
  https://bishopfox.com/blog/cve-2026-82329-unauthenticated-administrative-access-in-jfrog-artifactory-via-an-empty-cluster-join-key
- `vendor-020` - a boolean decided whether optional validation ran; the patched build deleted the flag -
  https://labs.watchtowr.com/marking-your-own-homework-check-point-remote-access-vpn-ikev1-authentication-bypass-cve-2026-50751/
- `vendor-021` - routing shadow: same target group reachable through a weaker rule, another listener, or the origin
  directly - https://blog.doyensec.com/2026/05/25/cloudsectidbits-elbaph-alb.html
- `vendor-029` - authorization enforced on one listener but not its twin, and an open-ended range streamed past a narrow
  key grant -
  https://www.nccgroup.com/research/finding-two-authorization-bypasses-in-etcd-through-a-vulnerability-research-llm-assisted-pipeline/
- `vendor-030` - an unguessable id used as the whole predicate; random is not authorization -
  https://www.nccgroup.com/research/toxic-tokens-using-uuids-for-authorization-is-dangerous-even-if-they-re-cryptographically-random/
- `vendor-032` - middleware-only enforcement skipped by a framework-internal header -
  https://cryptocat.me/blog/ctf/monthly/intigriti/hackdonalds
- `given-001` - the current client is not the route inventory; the server still answers retired handlers -
  https://www.cyberdefensemagazine.com/the-app-was-deprecated-the-endpoint-wasnt/
