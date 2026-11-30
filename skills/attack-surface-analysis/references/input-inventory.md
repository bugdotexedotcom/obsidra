# Input Inventory

The per-class procedure behind Step 3 of `SKILL.md`. The unit is an input, not a URL: a
URL list always grows, an inventory closes because every row ends in a disposition. This
file defines the row, the completeness rules, how static and runtime evidence share a
row, how a row moves between dispositions, and the procedure for every input class.

`surface-mapping` Lane 5 owns the request-capture wash (one exemplar per request, auth
state as a separate axis). This file starts where that stops: the row exists for the
input, not for the request that carried it.

## The row

| Field | Meaning | Example |
|---|---|---|
| `id` | derived, recomputable: `<entry_point>/<location>/<variable>` | `POST /api/v2/orders/body-json/items[].price` |
| `entry_point` | canonical operation from Step 1: `METHOD` plus normalized path, host-prefixed when two hosts serve the same path | `POST /api/v2/orders` |
| `location` | one token from the vocabulary below | `body-json` |
| `variable` | the exact expression the parser reads, not a display label | `items[].price` |
| `source_type` | `runtime exchange`, `bundle call-site`, `spec`, `archived artifact`, `client binary`, `inferred`, `no-input endpoint` | `runtime exchange` |
| `trust` | one of six trust levels, or the required-auth name on a synthetic row | `attacker-controlled` |
| `disposition` | one of six ledger states | `untested` |
| `evidence` | artifact plus locator on one line, hashable where possible | `traffic 8f21; bundle 4c9a.js:1` |

```json
{"id": "POST /api/v2/orders/body-json/items[].price",
 "entry_point": "POST /api/v2/orders", "location": "body-json",
 "variable": "items[].price", "source_type": "runtime exchange",
 "trust": "attacker-controlled", "disposition": "untested",
 "evidence": "traffic 8f21; bundle 4c9a.js:1"}
```

`id` is derived, never invented: a renamed variable retires the old row and adds a new
one, because reusing an id destroys the diff between passes. `entry_point` resolves to
one endpoint asset id and the inventory fact records those ids. Two hosts serving the
same path are two entry points: the store keys on url plus method, and host routing is a
trust boundary, not a spelling.

Location vocabulary, one token per row. Path: `path`. Query: `query`. Body: `body-form`,
`body-json`, `body-xml`, `body-protobuf`, `multipart-field`, `multipart-file-name`,
`multipart-file-content-type`, `multipart-file-content`, `multipart-boundary`.
Transport: `header`, `cookie`, `content-type`, `header-name`, `method-override`,
`path-encoding`. GraphQL: `graphql-operation`, `graphql-argument`, `graphql-variable`,
`graphql-persisted-hash`, `graphql-directive`. gRPC: `grpc-method`, `grpc-field`,
`grpc-metadata`. Realtime: `ws-handshake`, `ws-subprotocol`, `ws-frame`, `sse-parameter`.
Events: `webhook-body`, `webhook-signature`, `queue-message`, `job-argument`,
`serverless-event`. Delegation: `oauth-parameter`, `saml-assertion`, `saml-relaystate`,
`jwt-claim`, `deeplink`, `postmessage`, `storage-reentry`, `import-file`, `template`.
Synthetic: `none`. A value the server reads in two places gets two rows; ambiguity is how
one input becomes two half-tested rows.

## The three completeness rules

**Rule 1: every entry point gets at least one row.** An endpoint that parses nothing gets
the synthetic row (`location: none`, `variable: N/A`, `source_type: no-input endpoint`,
`trust` = the auth it requires). It is the only row shape that carries the
missing-authentication class, and an endpoint returning a constant is still an entry
point.

**Rule 2: a parser that yields N inputs gets N rows.** Count the fields the parser
accepts, not the security-relevant subset. Eleven JSON keys and one price is eleven rows;
a provably ignored key still gets a row, with disposition `false-input` and the reason.
"Only the dangerous ones" is how the second field of a validation pair goes untested.

**Rule 3: the same name at a different route is a separate input.** `id` on
`GET /orders/{id}` and `id` on `GET /users/{id}` reach different handlers, queries and
checks. Before calling a name covered, grep it across every entry point with
`traffic_search` (`contains`, `body_contains`) and across the bundle set.

Two supporting rules. **Siblings travel together**: `items[].sku`, `items[].quantity` and
`items[].price` are three rows. **Promoted infrastructure variables are inputs**: when a
proxy trusts a forwarding header (`trust proxy`, `set_real_ip_from`, `ForwardedHeaders`, a
`X-Forwarded-For` trusted from any source), the derived client IP, `remote_addr` and
`server_name` become attacker-controlled for allowlists, limits and canonical URLs, and
are recorded on every entry point that consumes them.

The count check proves rule 1: `rows(entry point) = max(1, literal inputs)` and
`rows(total) = sum over entry points`. Publish the per-entry-point table with the total; a
total that cannot be reproduced from that table was estimated, not counted.

```json
{"entry_points": 6, "rows": 19, "by_source_type": {"runtime exchange": 11,
 "bundle call-site": 4, "spec": 2, "archived artifact": 1, "no-input endpoint": 1},
 "by_disposition": {"untested": 16, "out-of-scope": 2, "false-input": 1}}
```

## Static and runtime rows are the same row

| `source_type` | Evidence form | What it licenses | Promotion trigger |
|---|---|---|---|
| `runtime exchange` | `traffic <id>` plus the block read | existence, method, wire spelling, response shape | none; top evidence kind |
| `bundle call-site` | `bundle <sha8>:<line>` | the client sends it, the name and encoding | a captured exchange with the same key |
| `spec` | `spec <url> sha256:<hash> path=<path>` | declared contract, required field, enum, type | a sample that agrees or contradicts |
| `archived artifact` | `archive <url> <timestamp>` | a retired or versioned contract | live traffic or a live fetch |
| `client binary` | `apk <sha8> <path>:<line>` | a host, header or parameter the client builds | traffic from the same build |
| `inferred` | the sibling row it came from | a hypothesis; no probe may cite it as proof | structural evidence of any kind |
| `no-input endpoint` | the request line with no parameters | the endpoint exists and parses nothing | a later sample that carries input |

Same `(entry_point, location, variable)` is one row. A runtime sighting appends its
exchange id to `evidence`, sets `source_type` to `runtime exchange` and may raise `trust`;
it never creates a second row and never lowers trust without structural evidence (a
server-side re-derivation) in `evidence`. Static rows are earlier rows, not weaker ones: a
bundle call-site proves an input exists where traffic never captured the call, and a spec
names a required field no sample filled. What a static row cannot do is prove the server
reads it, so it cannot carry `tested-clean`.

## Trust levels

| Level | Set by | What it licenses | Misclassification symptom |
|---|---|---|---|
| `attacker-controlled` | the client sends it; a runtime exchange shows the wire value | injection, IDOR, mass assignment, SSRF, redirect targets | marked server-derived because a UI computed it |
| `attacker-influenced` | derived server-side from attacker data | second-order and cache classes after the derivation is traced | treated as fully controlled, so the trace is skipped |
| `authenticated-semantic` | settable but expected to be re-derived from the session | privilege and logic classes; the test is whether re-derivation happens | filed as server-derived because "the session decides" |
| `server-derived` | computed from server state, no attacker path found | nothing until a type or duplicate-key bypass exists | assumed safe without naming the derivation |
| `config-derived` | deployment, flag or environment value | misconfiguration and flag classes with a reachable toggle | promoted to attacker-controlled by wishful thinking |
| `unproven` | origin not shown | one cheap probe to grade it | left unproven through the whole audit |

Trust is a claim about the code path, so it moves only with evidence. The one documented
exception is the synthetic `no-input endpoint` row, whose `trust` field carries the auth
requirement (`none`, `session`, `admin`) instead of a data-provenance level.

## Disposition ladder

| State | Written by | Required evidence | Moves out when |
|---|---|---|---|
| `untested` | inventory creation | none; the honest default | a probe runs, or the row is ruled out |
| `tested-clean` | the probe that ran | a fact naming probes and response shape | a new payload family or a contract change |
| `tested-positive` | `report_finding` with traffic bound | a finding that cites the row | never; the finding carries the verdict |
| `blocked` | the blocker | a fact naming the precondition and the reopen condition | the precondition appears |
| `out-of-scope` | the policy | the policy citation, not an opinion | the scope changes |
| `false-input` | the ruling-out | a fact naming why | the client starts sending it |

Only an anchored fact moves a row, and the fact names the row id, the entry point asset id
and what was observed: an attempt without a fact leaves the row `untested`, which is what
"skip" means and is never a pass. `tested-clean` needs named probes, and a `404` or `400`
is not clean unless the probe reached the parser at the correct method and auth state.
`blocked` needs the reopen condition in the same sentence (no second identity, no capture,
no browser engine, rate-limited, approval missing). `false-input` needs one of four
reasons: the server re-derives it, no client ever sends it, it is a protocol constant, or
the handler does not read it. A changed contract returns the row to `untested` (Step 9),
and the diff is the fact that moved it.

## The classes

Each class gives how data enters, how to enumerate it, what to record and its trust, the
disposition trap, and a command or platform call. `api.example.com` stands in for the
host in the asset graph. A direct fetch of an in-scope URL is a probe, not a capture: only
exchanges that passed through the recording proxy become traffic, so route fetches through
it or import a HAR with `browser_session` `action=har`.

### Path segments
Entry/enumerate: router variables from URL segments (object id, tenant, version, slug); templated routes first, then each recorded request.
Record/trust: one row per templated segment (`{id}`, `{tenant}`), the concrete value in evidence; attacker-controlled, because an id is not server-derived just because the client computed it.
Trap: one row for the whole path template, so the ownership check on the second segment is never tested, and `{id}` rows from different hosts merged.
Call: `traffic_search host=api.example.com contains=/api/v2/`, then `traffic_get` per id; a spec adds the declared path parameters.

### Query string
Entry/enumerate: pairs after `?` including repeated keys, arrays (`a[]=1`), encoded separators and ordering; recorded keys first, archived URLs second, discovery last.
Record/trust: one row per key, duplicate keys as one row with the duplicate behaviour in evidence; attacker-controlled.
Trap: counting a key once across routes (rule 3), and letting an `arjun` hit become a `runtime exchange` row when it is a discovery candidate.
Call: `traffic_search` with `contains=?` and `body_contains=<key>`; `unfurl keys` over archived URLs for the historical key set; `arjun -u https://api.example.com/api/v2/orders -m GET` for hidden keys, recorded as `inferred`.

### Form, JSON, XML and protobuf bodies
Entry/enumerate: the body parser reads urlencoded pairs, JSON object paths, XML elements and attributes, protobuf fields by number; read the recorded body, paging past the inline clip.
Record/trust: one row per leaf the parser accepts, full path included (`items[].price`, `/order/item[2]/price/@currency`, field `4` with a name once a descriptor exists); JSON, form and multipart are different parsers; attacker-controlled.
Trap: collapsing an array of objects into one row, inventing protobuf field names from numbers, treating a framework-validated body as server-derived.
Call: `traffic_get` then `jq` for JSON paths; `traffic_blob` past the clip; `python3` with `xml.etree` for XML; `xxd` for a protobuf frame.

### Headers
Entry/enumerate: custom (`X-Tenant-Id`), forwarding (`Forwarded`, `X-Forwarded-For/-Host/-Proto`), negotiation (`Accept`, `Content-Type`), auth (`Authorization`, `X-Api-Key`, `X-CSRF-Token`), conditionals (`If-None-Match`, `Range`); the raw request compared with the framework's trusted-header list.
Record/trust: one row per header name with case and reading layer; client-set headers are attacker-controlled, forwarding headers are config-derived until the trust config promotes them, auth headers are credentials.
Trap: recording a forwarding header as trusted infrastructure and never testing the allowlist, or recording `Content-Type` as protocol and missing the parser selection.
Call: `traffic_get` request block; the proxy or app config when it leaks through an error page or a repository.

### Cookies
Entry/enumerate: the `Cookie` header parsed per framework, with path scope and duplicate names; every traffic request carrying it plus the `Set-Cookie` attributes.
Record/trust: one row per cookie name the server reads; a serialized cookie (Rails, Django, Laravel, ASP.NET) gets one row per visible piece of state; attacker-controlled up to the signature.
Trap: marking a client-written preference or role cookie server-derived, so it is never tested.
Call: `traffic_get`, and `traffic_blob` when the value is large enough to page.

### GraphQL
Entry/enumerate: one POST endpoint reads operation name, arguments, variables, directives and a persisted hash when an allowlist exists; each operation, argument, variable and hash is its own row; the endpoint asset stays one row.
Record/trust: operation name, variable keys and types, directive (`@include`, `@skip`), hash; attacker-controlled, because the operation name selects the resolver.
Trap: inventorying `POST /graphql` as one input, which makes per-operation authorization look covered, and calling an introspection-disabled schema unknown when names and variables sit in the bundle.
Call: `traffic_get` on a captured POST body; `js_pipeline` for operation and hash strings; one calibrated introspection request when policy allows.

### gRPC
Entry/enumerate: method path (`/package.Service/Method`), message fields by number, metadata headers; method paths from bundles and grpc-web traffic, message fields only after a descriptor exists.
Record/trust: one row per method, per field (number plus descriptor name), per metadata key, with `-bin` keys noted as base64 on the wire; attacker-controlled.
Trap: calling gRPC covered because the HTTP endpoint is inventoried, claiming field names from numbers, treating a binary body as a contract before a descriptor.
Call: bundle grep for `/[A-Za-z0-9_.]+\\.[A-Za-z0-9_]+/[A-Za-z0-9_]+`, then `traffic_get` (grpc-web bodies carry a five-byte prefix). Reflection needs `grpcurl`, absent from the base image, so a missing reflection probe is `blocked`, not inferred.

### WebSocket
Entry/enumerate: the handshake is an HTTP GET with query parameters, `Sec-WebSocket-Protocol`, cookies and `Origin`, then frames; handshakes from traffic, frames only from a HAR or operator capture.
Record/trust: one row per handshake parameter and subprotocol, frame rows naming the event and shape and never sensitive body content; attacker-controlled after the upgrade even when the handshake authenticated.
Trap: counting the handshake as the whole contract, and leaving frames out because capture was unavailable, which is `blocked`, not `tested-clean`.
Call: bundle grep for `new WebSocket(`, `io(`, `EventSource(`; `traffic_get` on the upgrade; `browser_session` `action=har` to import an operator capture.

### File uploads
Entry/enumerate: multipart filename, part `Content-Type`, the bytes, archive member names and in-file metadata (EXIF, XMP, ICC, document properties); each part as name, content-type and content rows, an archive as one row per member path.
Record/trust: filename row (traversal, extension, double extension), content-type row (part header versus sniffing), content row, one row per metadata field the server later reads; attacker-controlled.
Trap: one row called "upload" that tests the extension only, while archive members and served-back metadata go untested.
Call: `traffic_get`, `traffic_blob` for the multipart body, `unzip -l` for archives, `strings` for embedded metadata.

### Serverless event sources
Entry/enumerate: the function's event object: API Gateway path, query, headers and authorizer context; S3 keys; SQS or SNS records; schedules; function URLs; CloudFront viewer requests; from deployment artifacts, error output and the bundle.
Record/trust: one row per event field the function reads, the event source as the entry point; attacker-controlled through every stranger-reachable ingest path, and a function URL is its own entry point because it bypasses the API layer.
Trap: inventorying only the HTTP projection, so queue and function-URL inputs stay uninventoried.
Call: grep bundles and repositories for `execute-api`, `lambda-url`, `.on.aws`, `cloudfront.net`, `SQS`, `SNS`; mark `inferred` when no artifact names the field.

### Webhooks and callbacks
Entry/enumerate: an inbound POST body, a signature header (`X-Hub-Signature-256`, `Stripe-Signature`, `X-Slack-Signature`), a timestamp, a delivery id, sometimes a secret in the path; docs and admin UI first, then recorded ingress.
Record/trust: one row per body field, per signature or timestamp header, and for the path token; whether the signature is verified is a finding question, not a row; attacker-controlled, because anyone who learns the URL can post.
Trap: treating a signature header as authentication instead of a value that may be unverified, and missing the replay window.
Call: `recon_run` urlscan and wayback sweeps for `webhook` and `callback`, then `traffic_search` `contains=webhook`; docs through `browser_session` `action=navigate`.

### Message queues and jobs
Entry/enumerate: queue message body and properties, job arguments, a routing key, a cron-triggered read of an attacker-writable store; code references, exposed management interfaces and error output.
Record/trust: one row per consumed field with the queue or job as the entry point; unproven until the producer is traced, because a job consuming data another service accepted from a user inherits attacker control.
Trap: assuming internal means trusted, leaving the email address or object key in the payload uninventoried.
Call: grep bundles for `amqp`, `sqs`, `redis`, `kafka`, `rabbit`, `bull`, `celery`; management interfaces appear as host and port assets from discovery.

### Template and rendering inputs
Entry/enumerate: a template name, layout, theme, locale or format selector, template source stored in a record, user text rendered to HTML, email or PDF; parameters named `template`, `layout`, `view`, `theme`, `lang`, `locale`, `format`, `render`, `include`.
Record/trust: one row per selector and per stored field reaching the renderer; attacker-controlled for selectors and user text, config-derived for paths the server chooses.
Trap: recording only the visible text field and missing the selector that decides which template compiles it.
Call: `traffic_search` `contains=template` and `body_contains=<field>`; error bodies usually name the template file, which is the artifact locator.

### Mobile deep links and intents
Entry/enumerate: a URI scheme plus host, path and query; an Android intent with extras; a universal or app link; an exported component; manifest intent filters, scheme strings and route tables from the build.
Record/trust: one row per scheme, host, path segment, query key and intent extra the app reads; every host a build names is a lead until traffic proves it reachable; attacker-controlled, because any app on the device can send it.
Trap: registering an APK string as a confirmed host, and missing parameters a deep link forwards into an API request.
Call: `apktool d app.apk -o out`, `aapt dump xmltree app.apk AndroidManifest.xml`, `jadx -d out app.apk`, then grep for `scheme`, `android:host`, `intent-filter`.

### OAuth and OIDC redirect parameters
Entry/enumerate: authorize and token parameters (`redirect_uri`, `state`, `nonce`, `scope`, `response_type`, `response_mode`, `code_challenge`, `client_id`, `resource`, `prompt`, `login_hint`, `id_token_hint`); one recorded flow, plus the discovery document.
Record/trust: one row per parameter on both requests, with `redirect_uri` also a redirect-target row; attacker-controlled, and `state` and `nonce` are control claims whose validation is the finding question.
Trap: testing only `redirect_uri` and missing the parameter selecting the tenant (`login_hint`, `domain_hint`, `idp`), which is a boundary input, not a UI hint.
Call: `.well-known/openid-configuration` fetch, `browser_session` `action=navigate` through the flow, then `traffic_get` on the authorize request.

### SAML assertions
Entry/enumerate: a base64 `SAMLResponse` posted to the assertion consumer service plus `RelayState`; inside, `InResponseTo`, `Destination`, `Audience`, `Subject` and `NameID`, attribute statements and the signature; decode the captured POST locally.
Record/trust: one row per assertion element and attribute, one for `RelayState`, one for the signature location; attacker-controlled, because the assertion arrives from the browser and only the signature makes it trustworthy.
Trap: treating `RelayState` as opaque bookkeeping when it is a redirect target, and inventorying the whole assertion as one input.
Call: `traffic_get` on the ACS POST, `traffic_blob` for large assertions, decode with `python3`; IdP metadata names the accepted audience.

### Multipart boundary and part abuse
Entry/enumerate: `boundary` in `Content-Type`, part count, part headers (`Content-Disposition`, `Content-Type`, `Content-Transfer-Encoding`), duplicate part names, preamble, nested `multipart/mixed`; a recorded body read part by part.
Record/trust: one row per part name, per part header, and for the boundary shape; attacker-controlled, because the boundary is attacker-chosen and parsers disagree about quotes, length and duplicates.
Trap: recording the boundary as protocol; a duplicated part name resolved first-wins or last-wins is the finding, so the duplicate stays visible in the row.
Call: `traffic_get` request block, `traffic_blob` past the clip, then count `Content-Disposition` occurrences in the raw body.

### Header-name case and duplicate headers
Entry/enumerate: the same header in different case, repeated headers, multi-value lists, obsolete folding, and names with `_` or spaces that one layer accepts and the next drops; compare the client's case with the framework's documentation.
Record/trust: one row per spelling the server might read (`header-name`), duplicate handling noted for `X-Forwarded-For`, `X-Tenant-Id` and `Content-Length`; attacker-controlled.
Trap: lowercasing everything in normalization and losing the differential; keep the canonical case in `variable` and the wire spellings in evidence.
Call: `traffic_get` raw request; `curl -H 'X-Tenant-Id: a' -H 'X-Tenant-Id: b'` is the probe that follows the row, never the inventory source.

### Path normalization, semicolons and matrix parameters
Entry/enumerate: `;jsessionid=` and `;param=value` suffixes, percent-encoded separators and dots, duplicate slashes, trailing dots, backslashes, unicode normalization, case; traffic paths compared with the spec and with framework routing.
Record/trust: one row per variant that reaches a different decision layer, canonical path in `entry_point`, variant in `variable`; attacker-controlled.
Trap: registering the encoded variant as a new endpoint asset (it is the same operation) or dropping it (it is a parser differential worth a probe).
Call: `traffic_get` and `katana` output compared against the spec path set; `curl --path-as-is` sends a variant unnormalized.

### JSON duplicate keys and type confusion
Entry/enumerate: duplicate keys (first-wins or last-wins per parser), a field accepting scalar, array or object, numeric versus string ids, `null`, big integers, escaped unicode, key case, unknown keys mass assignment accepts; literal bodies in traffic, the client builder for the intended type.
Record/trust: one row per key with the accepted type set in `variable` (for example `items` as scalar-or-array); an accepted unknown key is its own row; attacker-controlled.
Trap: one row per key name with no type note, so a scalar-or-array collapse or a duplicate key never becomes a probe.
Call: `traffic_get` for the literal body; `python3` with `json.loads(body, object_pairs_hook=lambda pairs: pairs)` to see duplicate keys as sent.

### The synthetic no-input endpoint
Entry/enumerate: none; the endpoint parses no path parameter, query, body, cookie or header it uses in a decision; count rows per entry point after the inventory pass.
Record/trust: `location: none`, `variable: N/A`, `source_type: no-input endpoint`, `trust` = the auth it requires, `evidence` = the request line with the empty request.
Trap: leaving it out because "there is no input to test", which hides the missing-authentication class on exactly the sensitive operations that need it, or marking it `false-input` because the route looks public, a disposition decision that needs evidence.

## Worked example

Six entry points, nineteen rows; eight rows shown across six classes.

| id | location | variable | source_type | trust | disposition | evidence |
|---|---|---|---|---|---|---|
| `GET /api/v2/orders/{id}/path/{id}` | `path` | `{id}` | runtime | attacker-controlled | untested | `traffic 8f21` |
| `GET /api/v2/orders/{id}/query/include[]` | `query` | `include[]` | runtime | attacker-controlled | untested | `traffic 8f21` |
| `POST /api/v2/orders/body-json/items[].price` | `body-json` | `items[].price` | runtime + bundle | attacker-controlled | untested | `traffic 9a02; bundle 4c9a.js:1` |
| `PATCH /api/v2/me/header/X-Tenant-Id` | `header` | `X-Tenant-Id` | runtime | authenticated-semantic | untested | `traffic 9b31` |
| `PATCH /api/v2/me/body-json/avatar_url` | `body-json` | `avatar_url` | runtime | attacker-controlled | untested | `traffic 9b31` |
| `POST /graphql/graphql-operation` | `graphql-operation` | `operationName` | runtime | attacker-controlled | untested | `traffic 7c11` |
| `POST /graphql/graphql-persisted-hash` | `graphql-persisted-hash` | `sha256Hash` | bundle call-site | attacker-controlled | untested | `bundle 4c9a.js:1` |
| `POST /internal/reindex/none/N/A` | `none` | `N/A` | no-input endpoint | `none` | untested | `traffic 6d08 request line` |

Read it as a test plan. The third row asks whether the server reprices `items[].price`; the
fourth whether the tenant header is re-derived from the session; the last is the missing-auth
candidate a URL list never produces.

## Reconciliation

- Run the count check before any handoff: a row count that does not equal the sum over
  entry points means a class was skipped or a parser under-counted.
- Grep each variable name across every entry point before calling it covered (rule 3); the
  same name at a different trust level on two routes is a finding lead.
- An input the inventory says a client sends but that never appears in `traffic_search` is
  `inferred`, not `runtime exchange`.
- The ledger consumes rows by disposition, not by class: a class whose rows are all
  `untested` is a named gap, not covered surface.
- Hand rows to the class skills: object identifiers to `idor`, URL and file inputs to
  `ssrf` and `path-traversal-lfi-rfi`, renderers to the injection classes, boundary and
  duplicate-key rows to request-smuggling and parser-differential work. This file
  enumerates; the class skill proves.

## Where the depth lives

| Topic | Owner |
|---|---|
| Request capture schema, auth state as an axis, request dedup | `surface-mapping` Lane 5 |
| Parameter discovery by fuzzing (`arjun`), normalisation traps | `recon-content-discovery` |
| Input locations in source, interceptor and filter entry points | `trust-boundary-mapping` |
| Authority cells per input (read, create, update, delete) | `authority-graph` |
| Class payloads and proof bars | the class skills under `obsidra-vulnerabilities` |
| Disposition states, gaps to intents, coverage numbers | `coverage-and-stops` |
