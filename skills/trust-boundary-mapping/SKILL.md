---
name: trust-boundary-mapping
category: methodology
description: Map the seams between systems - edge and backend, CDN and origin, identity provider and app, queue and consumer - as a repeatable boundary matrix, prove each divergence with a differential evidence pair, and emit it as assets and facts
depends_on: [boundary-spec-violation]
---

# Trust Boundary Mapping

Bugs live at seams. When two systems meet, each makes assumptions the other does
not enforce: an edge proxy normalizes a path one way and the backend another, a
cache keys on fewer request properties than the origin uses, an identity provider
exposes attribute changes the app assumes impossible. Audit each system alone and
the assumptions look safe. Audit the boundary and the divergence is the bug.

This skill produces the boundary map: every seam in the request path, the input
that crosses it, the decision each side makes, and a differential that proves the
two decisions differ. Mapping is not testing. The map ends as assets and facts,
and the testing intents are the planner's to dispatch.

## When to Use

- Before testing a target whose request path has more than one system in it.
- When captured traffic shows proxy, CDN, WAF, gateway, or IDP fingerprints.
- When one action is implemented for several clients or API versions.
- When a feature lets user input become a URL, a callback, or an upstream
  response: webhooks, integrations, app proxies, URL previews, OEmbed.
- When a clean result was obtained under an assumed architecture that no fact
  supports.
- When an earlier boundary fact invalidates the model the current intents use.

Preconditions: you need captured request/response pairs, the host's response
headers, and the endpoint assets for the hosts on both sides of the seam. A map
built from the shape of the URL alone is speculation, not evidence.

## Seam signals in the evidence

Before naming boundaries, collect the evidence that more than one system is in
the path. Each signal below is cheap to observe and names a seam to map.

| Signal | Where to look | What it suggests |
|---|---|---|
| two different server or technology markers on one response, or across hosts on one domain | response headers, fingerprints | at least two parsers with their own normalization |
| a header that records a hop (`Via`, request ids, ray ids, proxy markers) | response headers | a hop that may strip, add, or trust headers |
| error bodies naming an upstream (`upstream connect error`, service names) | 5xx bodies | internal topology and a service-to-service seam |
| a cookie set on a parent domain and read by several hosts | `Set-Cookie`, cookie scope | identity shared across systems with different controls |
| several auth mechanisms accepted on one route (cookie, bearer, key) | observed requests, 401/403 variance | fallback chains and precedence confusion |
| an OAuth/OIDC redirect to a provider plus a local session | redirects, cookies | identity-provider attribute trust |
| webhook or integration registration endpoints | API docs, bundle strings, traffic | untrusted external input that changes internal state |
| several API versions or gateway prefixes for one operation | URLs, docs | a control added on one route only |
| client bundles calling an internal-looking host or an unversioned API | bundles, traffic | a surface behind a different gateway |
| retry, idempotency, or delayed-effect markers | traffic, docs | an async boundary with deserialization trust |

## Boundary taxonomy

Four families cover almost every boundary. Name the family before you probe; the
family decides what a differential looks like.

### 1. Inter-system seams

Two different components process the same request. The seam is a hop that makes a
decision: routing, authentication, authorization, cache selection, encoding,
identity resolution.

| System A -> System B | Usual divergence | First probe |
|---|---|---|
| edge proxy or load balancer -> application | path and header normalization: decoding, dot segments, duplicate headers, case | send an encoded path and a duplicated header, compare the route the edge took with the response the app produced |
| CDN or cache -> origin | which request properties select the response; unkeyed inputs | add an unkeyed header or parameter, compare the cached response with a cache-busted one |
| WAF or IDS -> application | which parser validates the body versus which parses it | send a body whose declared and actual formats differ, compare block with processing |
| identity provider -> application | attribute, verification, and group claims; which of them the app trusts | change an attribute through the provider's API where the app UI forbids it, observe the app |
| API gateway -> microservice | identity propagation and route matching | send the internal identity header from the client and observe acceptance |
| reverse proxy -> upstream app | trust in response headers set by the upstream | if you influence an upstream response, return a redirect or file header and observe |
| message queue producer -> consumer | schema and validation trust on deserialized messages | write a message that departs from the schema, where you can influence the producer |
| external callback -> application | signature verification and field binding | replay a captured callback with the signature removed, then with a changed field |
| old API version -> same backend | controls added on one route only | call the older version for the same operation |
| partner or SDK API -> core service | weaker credential model on the wider route | present the weaker credential type to the stronger route |

Before treating a seam as a boundary, prove both sides exist. Two response
headers, an error body that names an upstream service, a cookie set at two
domains, or a JavaScript bundle that calls two hostnames are evidence. One header
that looks like a proxy is a lead.

### 2. Parser differentials

The same bytes are parsed by two parsers with different rules. This is the most
productive boundary class and the easiest to test wrongly.

Where parsers sit on opposite sides: edge versus framework (path, header,
query), WAF versus application (content type, body format, encoding), browser
versus server (cookies, URL encoding), gateway versus handler (route matching),
serializer versus deserializer (JSON quirks, duplicate keys, Unicode).

The repeatable method:

1. name both parsers and the input that reaches both;
2. read what each one implements, especially deprecated or optional features the
   other still supports;
3. craft an input that is valid under both rules but means something different;
4. find an observation channel for each side (response difference, access log,
   error text, side effect) and compare the two readings.

Keep the payload craft in `boundary-spec-violation`; this skill contributes the
seam and the differential design, not a second copy of the encoding list. A
boundary row that says "parser differential" without naming both parsers and the
observation channel is not yet a row.

### 3. Header chains

Headers cross hops. Each hop may add, strip, normalize, or trust a header set by
the previous hop. The bug is a header the infrastructure is supposed to set that
a client can also set, or a value the next hop trusts without the hop that set it
being the one that validated it.

| Header | Normally set by | Trusted by | Probe and what proves trust |
|---|---|---|---|
| `X-Forwarded-For`, `X-Real-IP` | load balancer, CDN | IP allowlists, rate limiting, geo rules | set it from the client; trust is proven when the decision changes (allow becomes deny, bucket changes) |
| `Host`, `X-Forwarded-Host` | client, proxy | link generation, password reset URLs, virtual-host routing | send a different host; trust is proven when the generated link or the routed host changes |
| `X-Original-URL`, `X-Rewrite-URL` | reverse proxy | routing decisions | set it from the client; trust is proven when a path-based control is skipped |
| `X-Forwarded-Proto` | load balancer | redirect generation, secure-cookie decisions | set `http`; trust is proven when the redirect or cookie attributes change |
| `X-Accel-Redirect`, `X-Sendfile` | trusted upstream | nginx or Apache response handling | return it from an upstream you influence; trust is proven by an internal location served |
| `Authorization` | client | backend and cache layer together | vary its value and presence; a cache that keys on presence but an origin that ignores the value is the seam |
| `Cookie` | browser | server cookie parser | send duplicate names and quoted values; the parser that wins reveals the seam |
| `Content-Type` | client | WAF validates, backend parses | declare one format, send another; trust is proven when the validating parser and the processing parser disagree |
| `Transfer-Encoding`, `Content-Length` | client | front end and back end differently | send both headers; a desync proves the two parsers count bytes differently |
| `X-HTTP-Method-Override` | client convention | framework route and method checks | send `POST` with an override; trust is proven when a method control is skipped |

A header appearing in a response is not evidence that a decision depends on it.
Echo, reflection, and pass-through are not trust. Trust is proven only by a
behavior change caused by client-controlled input.

### 4. Auth propagation

Identity crosses systems too, and every carrier has its own validation. Map the
carriers before testing them: session cookie, access token (JWT or opaque),
refresh token, API key, signed request, client certificate, trusted identity
header, service-to-service token, delegated or impersonation token.

For each carrier, ask and record:

- who mints it, who validates it, and whether every system in the path validates
  it or merely forwards it;
- what audience, issuer, scope, and subject it carries, and whether each hop
  checks them;
- how long it lives, how it is revoked, and whether revocation reaches other hops;
- whether identity or tenant is taken from the token or from the request body.

Propagation failure modes worth a probe each: audience or issuer unchecked; scope
checked only at the gateway; an identity header injected by the gateway but also
accepted from the client; a token accepted by a service that never expected it; a
cached authenticated response served to a different identity; a tenant id read
from the request while authorization is read from the token; impersonation or
delegation headers accepted without a matching permission.

Evidence here is pairwise: the same request with a token from another audience,
another client, another scope, expired, or replayed after revocation. A differing
decision is the seam; an identical decision is a clean result only if the probes
covered both carrier and audience.

## The boundary matrix

One table, repeatable per target. Produce it before probing and let each row earn
its evidence.

Columns: input source | system A decision | system B decision | observation
channel | divergence | reachable impact | evidence | confidence | next probe.

Procedure:

1. **Inventory the systems in the path** from evidence: response headers, error
   bodies, DNS and CNAMEs, cookie domains, TLS chains, bundle strings, timing.
2. **Inventory input sources** at each system: path, query, body, headers,
   cookies, uploaded files, multipart names, GraphQL variables, WebSocket
   messages, webhook payloads.
3. **Inventory the sinks** on each side: routing, authentication, authorization,
   cache key, identity resolution, template rendering, storage, command
   execution.
4. **List candidate rows** where two systems make a decision about the same input
   but could differ. Only rows with two real decisions are boundaries.
5. **Test one variable at a time.** Send the same bytes, change one property, and
   observe both channels. A probe that changes three properties proves nothing.
6. **Record the row** with the evidence pair, then mark it observed or inferred.
7. **Decide reachability**: what does an attacker gain if the divergence is real?
   A divergence with no reachable impact is a fact for the planner, not a finding.

### Three worked rows

| Input | System A decision | System B decision | Divergence | Next probe |
|---|---|---|---|---|
| `/public/..%2Fadmin/users` | prefix `/public/` matches, request forwarded | path resolves to `/admin/users` | routing on the raw path versus resolution on the decoded path | variants `..;/`, `%2e%2e`, double encoding; compare with a direct `/admin/users` denial |
| `Authorization: <garbage>` on a cached page | header presence bypasses the cache and reaches the origin | origin ignores an invalid token and returns the public page | cache key on presence versus origin variance on value | confirm a later clean client receives the stored variant; try a header the origin reflects |
| email attribute change through the provider API | provider accepts the change and marks the address unverified | app looks up the account by address and ignores the verification flag | attribute trust versus verification state | phone and group claims; case and Unicode variants of the address |

Rows are not findings. A row earns a queued test only when the divergence and the
impact are stated; the first two rows above need a reachable sink and an
observable victim, the third needs a login that proves the identity was taken over.

### Two passes over the matrix

- **Source-first**: take one input the client controls (path encoding, a header, a
  callback body, a token claim) and walk it forward through every hop. Record what
  each hop does with it: parse, transform, decide, forward.
- **Sink-first**: take one security decision you can observe (a password-reset
  link's host, an access check, a cache hit, identity resolution) and walk
  backwards to every input that feeds it. Sink-first finds seams that endpoint
  enumeration misses, because the reset link's host often comes from a header no
  endpoint list mentions.

Run both and keep rows found from either direction. A row that appears from both
is high confidence; a row that appears from neither is a guess and stays out.

### Inventory the hops from evidence

| Hop | How you know it exists | Decisions it makes | Observation channel |
|---|---|---|---|
| edge proxy | response headers, redirects, TLS terminator, connection drops | routing, redirect, coarse ACL, encoding | response status and final path |
| CDN or cache | `Age`, cache-status headers, CNAME to a provider, anycast addresses | cache key and freshness | hit or miss, age, body identity |
| WAF or IDS | block page shape, 403 with a vendor marker, inconsistent rejection | allow or block per encoding | block versus processing difference |
| API gateway | route prefixes, 401/404 split, gateway error bodies | authentication, rate, version routing | which error comes from which prefix |
| application | framework headers, cookie shape, error format | authorization, parsing, business rules | response body and side effects |
| identity provider | `/authorize` and `/token` redirects, token claims, consent pages | identity, attributes, scopes | token contents, attribute-change result |
| queue and consumer | retry or idempotency headers, async side effects, queue error text | deserialization, schema trust | delayed state change and duplication |
| external service | webhook registration, signature docs, callback shape | trust in event content | state change after a replayed callback |

Read the matrix for coverage, not as an endpoint list: a seam is mapped when its
highest-value input source has been considered as both an input and a sink. Stop
mapping when the top endpoints have each been considered both ways or the time box
ends; do not chase every header on every path.

## Evidence requirements

A boundary claim needs a differential pair:

- the exact request that crosses the seam, with encoding preserved (`%2F` stays
  `%2F`, duplicate keys stay duplicated, header case and order as sent);
- one observation from each side that disagrees: response A versus response B,
  routed path versus returned resource, one identity allowed and the other
  denied, one cache hit for a response the origin varies on.

Three grades, recorded honestly:

- **observed differential**: both sides observed to disagree. This is the only
  grade that supports a confirmed vulnerability.
- **observed trust**: client-set input changed a decision on one side. A boundary
  gap is established; the impact still needs a reachable sink.
- **inferred**: the divergence comes from configuration, source, or behavior that
  was only seen from one side. It is a hypothesis for the planner, and the fact
  must say which side was unobserved.

A boundary you probed and found consistent is a clean result only with the probe
listed. One request is not proof that two parsers agree; state the variants tried
and the ones not tried. Never paste secrets, session tokens, or personal data into
a fact's evidence line; cite the request shape and the status difference, and bind
the actual exchange by traffic id when reporting a finding.

## Ordering the boundaries

Map in this order unless a fact says otherwise:

1. **Reachable identity and authorization decisions**: token acceptance across
   clients, gateway identity headers, IDP attribute trust. These decide who the
   attacker becomes, so a divergence here is the shortest path to impact.
2. **Cache keys and response selection**: a wrong cache decision serves one
   user's context to another, at scale, and is observable without a victim.
3. **Routing and normalization at the edge**: one crafted path can bypass a
   front-end control, and the probe cost is one request.
4. **Inbound callbacks from external systems**: replayable state changes with no
   victim interaction.
5. **Parser selection inside the application**: content-type and encoding
   confusion that defeats a validating layer.
6. **Everything else**, by reachability first and blast radius second.

Skip nothing that a fact names as suspicious, but spend the budget top-down: the
matrix will always have unmapped rows, and the honest map names them.

## Emit assets and facts, not a private map

The map is only real when the platform can read it.

1. **Register the assets at both ends** with `insert_assets`: the endpoint or
   service assets on each side of the seam. A boundary no asset points at cannot
   be dispatched.
2. **Write one fact per boundary**, not one per header or per probe. Summary names
   system A, system B, the input source, and the diverging decision; detail holds
   the probes and the differing readings; evidence is one line that shows the
   divergence; confidence is the grade above; `asset_ids` lists the endpoints on
   both sides.
3. **A second probe of the same seam extends the same fact** only when it adds new
   information. Two facts for one seam are noise; the graph is not a log.
4. **Findings need a trigger.** A confirmed exploitation you reproduced becomes
   `report_finding` with the traffic evidence. A boundary that looks wrong but was
   not exploited stays an inferred fact, and the fact says why it was not
   triggered.
5. **The planner creates the testing intents.** If you are the mapper, hand over
   the fact and stop there. If you are the planner, `add_intent` with
   `parent_ids` pointing at the boundary fact and `asset_ids` at the endpoints on
   both sides; never anchor an intent on a hunch.
6. **Do not keep a boundary map in a file, a JSONL export, or report prose.** No
   agent reads it, and it will drift from the graph within one loop.

## Missing-check signals

When reading source, configuration, or behavior, these patterns mark a boundary
that was not enforced. Treat each as a row to test, not a finding.

| Signal | What it suggests |
|---|---|
| a security decision reads a client-settable header | IP, host, or scheme trust without a hop that sanitizes it |
| a proxy forwards upstream response headers unchanged | internal redirect or file-serving headers trusted from the app |
| signature verification absent, or verified over different fields than are read | callback replay and field substitution |
| a validator and a parser select the format differently | WAF or gateway bypass by content-type confusion |
| identity is read from a request field on some paths and from the token on others | identity or tenant substitution |
| a cache stores authenticated responses with a key that omits identity | cross-identity response leakage |
| one API version enforces a check that its sibling does not | version-based bypass of a newer control |
| an admin, internal, or debug route shares the seam with the public one | weaker control on the same backend |

## Pitfalls

- **Echo is not trust.** A header reflected into a response proves nothing until a
  decision changes.
- **The front end is not a boundary.** Hiding a field, a button, or a route in the
  client is a UI decision; the API is the boundary.
- **One hop is not the path.** CDN, WAF, gateway, and app can all normalize the
  same path. Model every hop before claiming which one decided.
- **401 versus 403 versus 404 are different answers.** Authentication, authorization,
  and hiding are separate controls; merging them loses the boundary signal.
- **A WAF block is not absence of a bug.** It is one parser refusing one encoding;
  the seam still exists. Hand the bypass to `block-bypass-strategies`.
- **A platform governance block is not target defense.** When a block is framed as
  a platform decision, it is policy; record it blocked and pivot, never re-encode
  to evade.
- **Scope applies to the seam.** An origin address or internal host discovered
  behind a boundary is a hypothesis until it is authorized; map it into a fact,
  do not probe it as a shortcut.
- **Unobservable claims are not rows.** If you cannot observe both sides, mark the
  row inferred and name the missing observation; do not write it as observed.
- **Chains before differentials are fiction.** Confirm the divergence first; the
  chain belongs to `chain-building` and `authority-graph`, not to the map.
- **Duplicating the parser payload battery** wastes the round and drifts from
  `boundary-spec-violation`, which owns the encodings.

## Termination

A boundary map is done when:

- every seam in the request path has a row, and every row ends as an observed
  differential, an observed trust, an inferred fact with the missing observation
  named, or an explicit not-tested note;
- the top-priority endpoints have each been considered as both an input source
  and a sink;
- every row that could carry impact has a corresponding fact with asset ids, and
  confirmed exploitation has a finding with evidence;
- remaining hypotheses are stated as facts with the next probe named, so the
  planner can dispatch them.
