# Authorization Predicate Catalogue

The SKILL.md review reduces every enforcement point to one sentence. This file is the lookup for that sentence's shape,
so the next test is chosen from the shape instead of from memory.

For each entry: Shape is the predicate as code. Opens is why the wrong caller can satisfy it. Probe is the one-axis
request. Control is what must happen for the result to mean anything. Anchor is the corpus record showing the shape in a
real target.

Order of use: write the sentence from observed behaviour; find the closest shape; run its probe inside the A/B controls;
confirm a server-side effect before writing a finding; hand off when the shape belongs to another owner. Owners are
listed at the end.

## A. Fail-open defaults

### 1. Self-comparison of defaults
Shape: `caller_value == stored_value` where both are zero, null or empty for a new object. Opens: two absent facts
compare equal, so the predicate is true before anyone configured it. Probe: create your own object, leave it at default,
act on it as a second principal. Control: the same comparison on an object with a non-default stored value must deny.
Anchor: `vendor-013`.

### 2. Nothing configured means permit
Shape: a policy or role list is scanned for a match, no match falls through to allow, and an empty list is read as "no
restriction". Opens: the default branch is permissive, so any value no rule mentions passes: a new resource type, an
unlisted verb, an empty policy id, an empty membership list. Probe: send an action, type or object no configured rule
names, and act on a fresh object whose member list is empty. Control: one deny the configured rules do produce, proving
the rules are read at all. Anchor: `vendor-013` (fail-closed named as the fix).

### 3. Absent configuration secret
Shape: `expected = config.get(key, "")` and the signature check accepts the empty key. Opens: the secret is a public
constant before an operator sets it, and its identifier is sometimes a hash of the constant. Probe: compute the
documented default (empty string, shipped key, default password), sign a request with it, look for acceptance. Control:
a deliberately wrong key must fail, proving the check runs. Anchor: `vendor-017`.

### 4. Presence is proof
Shape: `if header.get(name) is not None: authenticated = true`. Opens: the predicate asks whether a value was supplied,
not whether it is valid. Probe: send the header with an empty string, `{}`, `null`, a value from another environment or
from another user. Control: the same header with a random value, and a request with the header omitted. Anchor:
`synack-044` (empty custom auth header accepted).

### 5. Shape and claim agreement are proof
Shape: the token parses, has the expected segments and claims, or a separate identity header matches the token payload,
and that agreement counts as authentication. Opens: syntax and internal consistency are checked where trust is needed;
the signature is not verified, or not verified against the claim that is authorized. Probe: mint a token with an invalid
signature or an edited claim, keeping the shape valid, with a matching identity header; then change only the signed
portion. Control: a validly signed token must succeed, and a changed signed portion must fail. Anchor: `synack-044`.

### 6. Existence lookup is authorization
Shape: `if session_table.contains(claimed_id): allow`. Opens: the table records that an id is known or logged in
somewhere, which is knowledge, not identity; anyone who learns an id inherits that session's authority. Probe: claim
another principal's id in the header, body or certificate subject. Control: the same request with a random id (must
deny) and with your own id (must allow). Anchor: `vendor-016`.

### 7. Verification is optional by default
Shape: `if verify_optional: skip_check()`, a default-false verification flag, or a rule written as "must not contain X"
that passes when X is omitted. Opens: the weaker path is the default path, and it is reached by omitting the optional
element, attribute or certificate. Probe: walk the flow with the optional element omitted, then with it present but
invalid. Control: a target where the option is documented as enabled must differ. Anchor: `vendor-020`.

## B. Asserted inputs

### 8. Subject read from a request field
Shape: `subject = request.header("X-User")` or `request.body.user_id`. Opens: identity is data, so the caller chooses
it, and the predicate faithfully checks the wrong subject. Probe: set the field to a second account you control and act
on that account's object. Control: the same action with the field omitted or with your own id. Anchor: `synack-044`,
`synack-047`.

### 9. Role, plan or flag read from the request
Shape: a role, plan or capability flag from the body, or a server-returned flag later honoured on a write. Opens: state
the client reports about itself is treated as a fact about its authority. Probe: flip `role`, `plan`, `is_admin`,
`verified`, `is_active` or `can_*`, then find a write whose behaviour changes. Control: the same write as the legitimate
principal, and one write the app must refuse. Anchor: `synack-049`.

### 10. Identity from a certificate subject
Shape: `company = subject.O`, `agent = subject.CN`, then a lookup by those strings. Opens: the client writes its own
subject fields, and the server treats a self-description as an attested identity, especially with a permissive
certificate policy. Probe: connect with a certificate whose subject carries another agent's or tenant's id. Control: the
same connection with your own subject against an object you own. Anchor: `vendor-016`.

### 11. Identity from a client-supplied code or exchange
Shape: mint a token from a code the requester supplies, then exchange it for a service token. Opens: whoever supplies
the code chooses the subject, and the downstream service trusts the claim instead of re-deriving the subject from its
own credential. Probe: take a token minted for account A to service B, varying only the account in the code. Control:
service B must deny or re-scope when the claim and its own credential disagree. Anchor: `synack-047`.

### 12. Identity string parsed differently by predicate and actor
Shape: the check extracts a domain or normalized form; the mailer, router or downstream uses the raw form. Opens: the
value that was authorized is not the value that acts. Probe: use the sub-syntax the format allows (quoted local part,
encoded word, plus tag, comment, punycode, unicode overflow) so the check reads a trusted value while the effect goes
elsewhere. Control: prove routing with a mailbox or callback you own, never from the validator response. Anchor:
`vendor-002`. Procedure owner: parser-differential-kit.

### 13. Owner or tenant field from the request
Shape: `object.owner_id = request.body.owner_id` at create; `object.tenant_id` read from the body on update. Opens: the
caller decides who owns the object or which tenant it belongs to, and the later predicate faithfully compares against
the forged owner. Probe: create an object naming the victim as owner and read it as the victim; or update a foreign
selector while setting `tenant_id` to your own. Control: create with your own id and confirm the victim cannot read the
object. Anchor: `synack-036`. Field mechanics owner: mass-assignment.

## C. Compared representations

### 14. Two representations of one fact
Shape: the predicate compares a cached, denormalized or projected value, or two values read at different times. Opens:
the copy can diverge from the source of truth, so the predicate authorizes against a memory of the state, or against
authority revoked since. Probe: change the live fact in your own account (rename role, transfer object, revoke grant,
deactivate user), then replay the request the old representation authorized. Control: re-read the live fact to confirm
the change took effect. Anchor: `vendor-013`. Concurrent form owner: race-conditions.

### 15. Check-what without check-who
Shape: the handler verifies which fields may change, then applies them to a selector the caller chose. Opens:
field-level authorization is mistaken for object-level authorization. Probe: send a body with a protected field and a
foreign selector; note whether the protected field returns 200 with no effect (proof of a field check) and whether other
fields apply. Control: your own selector with the same body must behave identically. Anchor: `synack-036`.

### 16. Comparator coercion
Shape: `if caller_tenant == object_tenant` where a side can be a string, number, array, boolean or duplicated parameter.
Opens: coercion decides the comparison, so a value the author did not picture satisfies it (`0`, `"0"`, `[]`,
`[victim]`, duplicated keys, `true`). Probe: send each coercion candidate in the field the predicate compares. Control:
a plain mismatch must deny. Anchor: `synack-052` (client and server disagreed about the verdict field shape).

### 17. Pattern matching and normalization in the comparison
Shape: `startswith`, `endswith`, `in`, substring or wildcard match for host, domain, path, scope or role, on a value
that is normalized on one side only. Opens: the grant covers every value sharing the pattern, and two spellings of one
identity can differ for the check and agree for the effect. Probe: find a value that matches the pattern but not the
intent (attacker prefix plus allowed domain, sibling prefix, case, trailing dot or separator), and send normalized and
raw spellings. Control: a value matching neither pattern nor intent must deny. Anchor: `synack-009` (directory prefix),
`vendor-002` (domain matching and normalization).

## D. Grant shapes

### 18. Prefix grant
Shape: an entitlement is checked on a parent (directory, group, namespace, path prefix) and children inherit it. Opens:
the check is anchored at the entry point, not at the resource, so sub-paths inherit access without re-evaluation. Probe:
reach a child directly: sibling path, sub-directory, deeper id, alternate case, trailing separator, dot segment.
Control: the parent must allow and a non-child must deny. Anchor: `synack-009`.

### 19. Range or scan grant
Shape: the grant names an inclusive range; the server accepts an open-ended or from-key range as covering it. Opens: the
range form is trusted to be narrower than it is. Probe: convert the granted range into its open-ended, prefix, pattern
or wildcard form and read beyond the boundary. Control: an exact-key request inside the grant must succeed and one
outside it must fail. Anchor: `vendor-029`.

### 20. Wildcard scope or inherited token scope
Shape: a scope string matched by prefix or `*`, or a token that inherits every scope of its issuer. Opens: a formatted
grant is read as a set membership test. Probe: request a scope string that shares the prefix but widens the action, or
use a delegated token outside its intended context. Control: a token with the narrow scope must fail on the widened
action. Anchor: `synack-047`.

### 21. Grantor authority unchecked, including at acceptance or default role
Shape: the grant endpoint checks who may call it, not whether the caller may grant this role on this object; acceptance
materializes the privilege, or a default role is assigned at join. Opens: authority over the target is never derived,
and the missing check lives one step before the visible grant, so the acceptance handler looks correct. Probe: invite an
address you control to a target you do not own, accept, reload, and enumerate the privileged fields the role unlocks;
separately, inspect the default role a new account lands with. Control: the same grant on an object you do own must
succeed, and a known restricted role must deny the same action. Anchor: `synack-042`.

## E. Coverage

### 22. Per-listener or per-protocol propagation gap
Shape: one listener, proxy or protocol stack applies the policy; its twin does not receive the same configuration.
Opens: the policy is configured per surface rather than centrally, so the forgotten surface becomes the enforcement
path. Probe: present the same credential and request to each listener (HTTP and gRPC, TLS and h2c, admin port, Unix
socket) and compare verdicts. Control: the enforcing listener must deny what the other accepts. Anchor: `vendor-029`.

### 23. Middleware-only enforcement
Shape: the only authorization layer is a middleware or framework hook that can be told to skip itself, or a rewrite
header that re-routes around it. Opens: internal framework headers and skip parameters are trusted because they are
assumed to be framework-set, not client-set. Probe: send the framework's skip header, path prefix or rewrite header on a
protected path; if patched, re-check whether route handlers authorize on their own. Control: the same path without the
header must deny. Anchor: `vendor-032`.

### 24. Route or rule shadow
Shape: the same handler or backend is reachable under several names: alias, version, retired route, weaker gateway rule,
another listener, or the origin directly. Opens: the control is attached to a route or a rule rather than to the
handler, so coverage was argued over paths and the weakest road to the handler defines the security. Probe: enumerate
the tuple (method, trailing slash, case, extension, version, host, listener, mobile prefix, retired route from archives)
and reach the backend directly past the edge. Control: the current, documented, protected route must deny the same
request. Anchor: `given-001`, `synack-044`, `vendor-021`. Deeper parity procedure: retired-endpoint-drift.

### 25. Sibling endpoint on the same object
Shape: a newer endpoint checks ownership; an older or adjacent endpoint touching the same object type does not. Opens:
the object is reachable by several routes, and the check was added per route. Probe: map every route naming the object
type, then send one foreign object to each. Control: the correct endpoint denies the same object. Anchor: `synack-066`.

### 26. Per-branch coverage
Shape: authorization is written in one method handler, route group, body parser path or client guard. Opens: other
verbs, content types or the API behind a hidden button reach the same effect through a branch where the predicate was
never wired. Probe: replay the effect with PUT, PATCH, DELETE, HEAD, OPTIONS, then as form, multipart, xml, text or no
body, then directly against the API the UI calls. Control: the branch known to check must deny. Anchor: `synack-009`
(settings PUT), `synack-036` (body fields), `synack-049` (client guard).

## F. ID trust

### 27. Opaque id as the whole predicate
Shape: possession of an unguessable id is treated as authorization. Opens: randomness only stops guessing; ids leak
through logs, exports, share links, referrers and error text, and new routes forget the check. Probe: harvest ids from
leak surfaces, then replay them through sibling routes with a second account. Control: the same id from a principal
owning nothing must still deny if a check exists. Anchor: `vendor-030`. Enumeration procedure owner: idor.

### 28. Predictable id exposes a weak or absent predicate
Shape: the id space is enumerable, so a weak or absent predicate becomes exploitable at scale. Opens: the team treats
"hard to guess" as the control while the id is a counter in another encoding. Probe: create three objects and diff the
ids; undo vendor byte order; bracket a target with your own objects to shrink the candidate set. Control: an id you
never created must behave differently from one you own. Anchor: `synack-066`. Procedure owner: idor,
bola-systematic-enumeration.

## Probe sheets

Default sweep, one value at a time in every identity, ownership and role input:

```
omitted | "" | null | false | 0 | "0" | [] | {} | "true" | another context's value
```

Route tuple sheet, run against one effect:

```
method: GET POST PUT PATCH DELETE HEAD OPTIONS
path: /x, /x/, //x, /X, /x.json, /x/../x, /x/%2e, /x;param, /x?y=z
version: /v1/x, /v2/x, /x, /api/x, /internal/x, /mobile/x
host: canonical, alternate vhost, origin address, localhost override
headers: x-middleware-subrequest, x-original-url, x-rewrite-url, x-forwarded-*
```

Boundary sheet for prefix, range and wildcard grants:

```
empty suffix | sibling prefix | case variant | trailing separator | dot segment
delimiter variant | open-ended range | from-key range | wildcard | contains-match
```

Verdict sheet, recorded for every request in the A/B set:

```
status | state changed | fields nulled or omitted | redirect target | cache indicator
```

## Predicate inventory template

| Effect | Request | Subject source | Object selector | Site | Default when unset | Route names | Verb and type | A allow | B deny |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| read account | GET /accounts/{id} | session cookie | path id | handler | unknown | v1, internal | GET only | owner | other account |

Empty cells are the test plan. A row with no B deny has no proof yet.

## Owners for the procedures this catalogue points at

| Procedure | Owner |
| --- | --- |
| Object enumeration and impact | idor, bola-systematic-enumeration |
| Role x endpoint x method coverage | auth-matrix-systematic |
| Function-level and admin action checks | broken-function-level-authorization |
| Missing authentication, middleware and routing bypass | auth-bypass |
| Tenancy axis testing | cross-tenant-isolation |
| Field binding and content-type switching | mass-assignment |
| Delegation and second-order authority | authority-graph |
| Boundary inventory | trust-boundary-mapping |
| Control parity on retired or parallel surface | retired-endpoint-drift |
| Parser and canonicalization differentials | parser-differential-kit |
| Concurrency form of check-then-act | race-conditions |
| Hypothesis grading and stop rules | hunting-decision-logic |
| Duplicate identity and one finding per cause | duplicate-convergence |
