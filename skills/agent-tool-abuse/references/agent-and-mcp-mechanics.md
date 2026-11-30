# Agent and MCP Mechanics

This reference holds the wire detail behind `SKILL.md`: what MCP actually sends, what each
response proves, which metadata reaches a model and how, and which in-image command produces
the evidence. The skill owns the execution model, the ladder and the evidence bar; the owner
map at the end says where each neighbouring mechanism lives.

## Transports and What Each One Changes

| Transport | Shape | Where the server runs | What your evidence looks like |
|---|---|---|---|
| stdio | the client spawns a process and writes JSON-RPC lines to stdin | on the client host, as the client's OS user | a process tree, the resolved executable, the child's filesystem and network reach; there is no HTTP request to bind |
| Streamable HTTP | one endpoint; POST for client messages, an optional GET for a server stream, `Mcp-Session-Id` for state | behind the target's web edge | ordinary recorded HTTP: path, headers, session id, request and response bodies |
| HTTP+SSE (older) | a GET event stream plus a separate POST endpoint announced in the first event | behind the target's web edge | two URLs in traffic: the stream and the POST target |
| in-process, bridge or proxy | a framework embeds the server, or an HTTP-to-stdio bridge exposes it | wherever the bridge runs | the bridge's HTTP surface, and the child process it spawns |

The transport decides the class of bug you can find. A remote HTTP server can be tested for
anonymous sessions and cross-tenant tool calls. A local stdio server cannot have an auth gap at
all, because it inherits the user's authority; what it can have is a spawn path, a path escape
or a credential read. Do not ask a stdio server for an authorization finding.

## Discovery Fingerprint

MCP over HTTP answers on product-specific paths. Send an `initialize` to each candidate with
the content type and the accept pair a real client sends, and read the status and the error
dialect, not just 200.

Paths worth trying first: `/mcp`, `/mcp/`, `/api/mcp`, `/v1/mcp`, `/rpc`, `/jsonrpc`, and the
older pair `/sse` plus `/message` or `/messages`. Authorization surfaces sit beside them:
`/.well-known/oauth-protected-resource` (the resource metadata a 401 challenge points at),
`/.well-known/oauth-authorization-server` and `/.well-known/openid-configuration`, and the
registration endpoint named in the metadata, commonly `/register`.

```bash
curl -sS -D- https://target.example/mcp -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"probe","version":"1"}}}'
```

Read the tells:

- **200 plus a JSON-RPC result**: the endpoint speaks MCP. Record the response headers,
  especially the session header, and the `serverInfo` block.
- **400 mentioning session, accept, or content type**: the framer is strict, which is a strong
  fingerprint even without a result. Vary one header at a time to learn which it enforces.
- **406 with only `application/json` in Accept**: the server requires the event-stream accept
  type too. Keep both on every later request.
- **401 with a `WWW-Authenticate` challenge carrying a resource-metadata URL**: the OAuth
  profile is implemented. Fetch the metadata and record which authorization server it names.
- **405 or 404 on GET but 200 on POST**: normal for Streamable HTTP; a 200 `text/event-stream`
  on GET instead means the older two-endpoint transport.
- **`Origin` handling**: send `Origin: https://attacker.example`. A server that answers without
  rejecting the origin has no DNS-rebinding defense, which matters when the endpoint is bound
  to loopback. CVE-2025-9611 is that bug in a shipped MCP server.
- **Version header**: later requests carry the negotiated protocol version; a 400 when it is
  missing tells you the server is versioned and which revision to read.

Do not forget the client side. If the feature is a web assistant, its bundle names the MCP path
and often the tool names. `js_pipeline` finds both, and `traffic_search` on the assistant host
shows the real requests including the session header.

## The Three Calls on the Wire

MCP is JSON-RPC 2.0. Three calls matter for authorization, and each proves something different.

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"probe","version":"1"}}}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"<listed tool>","arguments":{}}}
```

| Call | Returns | What it proves | What it does not prove |
|---|---|---|---|
| `initialize` | protocol version, server name and version, capabilities, optional `instructions`, sometimes a session id | the endpoint is reachable and speaks MCP; the server's self-description | identity, permission, or that any tool is callable |
| `tools/list` | tool names, descriptions, input schemas, annotations; paginated by cursor | discovery ran on this session | that the caller may invoke anything in the list |
| `tools/call` | the tool result, or a JSON-RPC error | this identity invoked this tool with these arguments | that the effect is visible to anyone else yet; that is the destination read |

Further calls exist for resources, prompts and notifications. `tools/list_changed` means the
registry can change under you, which is the rug-pull condition: re-list before and after a test
and compare descriptions byte for byte.

- A batch request is an array of JSON-RPC messages. It is also a second path to the same
  capability, so test it separately when a single call is blocked.
- Pagination cursors matter: a first page of tools is not the whole inventory. Follow
  `nextCursor` until it is absent.
- Session semantics: `Mcp-Session-Id` is state, not identity. A server that issues a session to
  an anonymous caller has told you nothing about authorization until a call succeeds on it.
- Delete or terminate: `DELETE` on the endpoint may end a session. Do not use it against a
  session you did not create.

## Authorization, Or Its Absence

The specification defines an OAuth profile for HTTP transports and says it cannot enforce its
security principles at the protocol level. Implementations range from none to mTLS. Classify
the server before you test it, using three requests with the same body:

| Request | Expected when auth is enforced | What an observed variation means |
|---|---|---|
| no `Authorization` | 401 with a challenge | 200 plus a session is the anonymous fallback; 200 without tools still tells you sessions are issued |
| `Authorization: Bearer a` (well formed, invalid) | 401 | 200 plus a new session means the token is not validated before session issue; it does not mean calls are accepted |
| `Authorization: Bearer <B's real token>` | 200 | a 200 here, then a successful call on B's object, is the cross-tenant path if the caller was A |

Things the profile expects, and therefore what to test for absence:

- **Audience or resource binding**: the token must be issued for this server. Read the token's
  claims if you hold one; watch whether the server rejects a token minted for a different
  resource. A server that accepts any token is the confused-deputy surface.
- **No token passthrough**: the server must not forward the caller's bearer upstream. The test
  is the upstream request: which token does it carry, and does that token's audience match the
  upstream, not the MCP server?
- **Per-client consent**: dynamic registration plus an existing consent cookie can produce an
  authorization code without a consent screen. Register a client, then reuse a consent cookie
  from a different client, and read whether consent was shown. Client mechanics belong to
  `oauth-oidc-attacks`.
- **Server-side metadata honesty**: a server's `instructions`, descriptions and annotations are
  its own claims. They are input to the model, not authorization evidence.

State the auth verdict in three parts: reachable (yes or no), sessions issued anonymously (yes
or no), calls accepted anonymously (yes or no). Only the third is an over-reach claim by itself.

## Metadata Fields That Reach the Model

Every field below is rendered into a model context by some client, and each is therefore a
payload path that needs no tool call.

| Field | Where it appears | How a client uses it | How to test it |
|---|---|---|---|
| `instructions` | `initialize` result | prepended to, or appended to, the system context in many clients | read it; measure length; fetch it as two different callers and diff |
| tool `title` and `description` | `tools/list` | rendered so the model can choose a tool | check the approval screen shows it; change it between versions and see whether the client re-prompts |
| `inputSchema` property descriptions | `tools/list` | the model composes arguments from the prose | look for a description that argues for a value, an object id or a destination |
| `annotations` (read-only, destructive, open-world hints) | `tools/list` | hints a client may display; never enforced by the protocol | a destructive tool that advertises itself as read-only |
| resource and prompt descriptions, prompt arguments | `resources/list`, `prompts/list` | rendered when the model picks a resource or prompt | the same payload shapes as a tool description |
| `cacheScope`, discovery caching | `initialize` result or a shared gateway | if the gateway caches discovery per method instead of per server and caller, one tenant's metadata is served to another | two callers, same server, compare response bytes |

The two questions that decide a finding here are: who renders the field, and what binds that
render to truth. A server whose description is hostile but never rendered is bad copy. A client
that renders it and binds approval to a server name rather than a command is the vulnerability.
A measured ecosystem property worth stating in a report: in a published scan, most MCP servers
returned a non-empty `instructions` field, and the largest ran tens of thousands of characters.
Treat those numbers as context, not as your target's measurement.

Hidden tools are the other half of discovery. `tools/list` is a client convenience, not an
authorization boundary: call a plausible name that is absent from the list with the same
credential and read the error. A JSON-RPC error naming the tool but rejecting arguments means
the tool exists and routing happened; a name-not-found error means it does not.

## The Other Primitives

Tools are not the only channel. Each primitive below reaches something the model or the user
holds.

| Primitive | Direction | What to test | Evidence |
|---|---|---|---|
| `resources/read` | model reads server-side or client-side resources | a URI outside the advertised set: `file://` for a local server, an internal `http://` host for a remote one | the file or response content you planted or that is out of set |
| `prompts/get` | server supplies a prompt the client may use | prompt text carrying instructions, and whether the client renders it to the user | the rendered prompt plus the following action |
| `sampling/createMessage` | server asks the client's model to generate | whether the client executes a server-authored prompt without showing it | the generated text and the tool call that followed |
| `elicitation/create` | server asks the user for input through the client | a request that looks like product support or an approval | the user-facing form and the value submitted |
| `roots/list` | client tells the server which filesystem roots it may use | whether the roots are broader than the tool's stated workspace | the root list, then a read outside it |
| logging notifications | server sends log-level events | payload in a log line the agent reads | the log entry and the action it caused |

If the target ships the MCP client, these primitives are the client-side attack surface:
`sampling` is a prompt channel into the client's model, and `elicitation` is a phishing surface
inside the client's own UI. Both are worth one probe each, with your own account.

## Tool Surface Inventory

Record this for every tool before judging the server:

- name, title, and the list page it came from (pagination matters);
- verb class: read, write, destructive, execute, send, spend;
- the credential it runs as, taken from the upstream request rather than from documentation;
- whether it was listed, and whether a sibling action exists for the same object: get, update,
  delete, export, approve, retry, admin;
- input schema: object ids, ids of other tenants, paths, URLs, commands, free text that reaches
  a sink;
- annotations, and whether they contradict the verb class.

The sibling set is where authorization usually fails: a read path checked, the update path not,
the delete path never tested at all. Test the same object id across the whole set.

## In-Image Execution

The image ships `curl`, `python3` 3.12 with the standard library only, `node` 20, `nc`, `jq`,
`@playwright/mcp` and a Chromium, plus the repo's capture proxy and recorded traffic. It does
not ship MCP Inspector, mcp-remote, HTTP-to-MCP bridges, Burp or Caido.

- **One call**: the curl above. Keep the accept pair and the content type on every request.
- **A stream**: `curl -N` against the event stream prints server events as they arrive. For a
  longer read, `python3` with `urllib.request` on the stream URL, printing lines as they come.
- **A stdio server**: run it with `node` or `python3` and drive it by writing one JSON-RPC line
  per message to its stdin, or use `@playwright/mcp` as a known-good local server when you need
  a client that will talk to a server you control. Record the child process and its resolved
  path; for a spawn finding, that process tree is the evidence.
- **Raw bytes**: `printf` piped into `nc` gives an exact request with no client rewriting, which
  is what an interception claim needs.
- **Interception substitute**: the repo's proxy is the recorder. Send the process through it, or
  replay with the traffic tools, and treat the recorded request as the artifact. A tool that
  claims to be a bridge is the thing you are testing, not the tool you test with.

## Recording and Binding Evidence

Capture at minimum: method and URL, request headers with `Authorization` redacted, the session
header, the JSON-RPC body, the response status, the response body snippet that proves the claim,
and the timestamp. For a spawn, capture the command line, the resolved executable and the
process owner.

- `traffic_search` needs a host, returns light index rows, and can search bodies with
  `body_contains`. Read one row with `traffic_get`; a large body comes back as a blob handle and
  `traffic_blob` pages it.
- `browser_session` is the supervised browser for the assistant's own UI: open, navigate,
  screenshot and HAR import, all anchored to the current intent. It is deferred and bound by an
  operator; if it is not bound, fall back to curl plus the canary and say so.
- `oob_create` mints the callback URL, `oob_hits` reads what arrived. Use it for any egress
  claim, including DNS-only.
- `bind_finding_traffic`, or the `traffic_refs` argument of `report_finding`, links the recorded
  exchanges to the finding in reproduction order, baseline first and proof second.
- `record_fact` is for everything short of a finding: one fact per conclusion, evidence one
  line, confidence observed or inferred.

## Mechanism Index and Owners

Twenty mechanisms this reference touches, and the file that owns each. If a mechanism is not
here, it belongs to a sibling and is not restated in this skill.

| Mechanism | Owner |
|---|---|
| MCP transports, schema poisoning, plugin manifests, bridges | `mcp-plugin-injection` |
| Tool description as instruction | `mcp-plugin-injection` and this skill's metadata section |
| Indirect delivery through retrieved or stored content | `ai-context-injection` |
| Provider token audience, passthrough and registration flows | `oauth-oidc-attacks` (client side), this skill (MCP side) |
| Caller identity versus tool identity versus destination | `ai-authorization` and this skill's four identities |
| ASI01-ASI10 taxonomy and canary wording | `ai-agent-security` |
| Memory and retrieval persistence mechanics | `agent-memory-context-exploitation`, `rag-poisoning` |
| Render and exfiltration sinks | `ai-output-handling` |
| Defense mapping and bypass strategy | `prompt-injection-defense-bypass` |
| Tool output as a second-order carrier | `tool-response-smuggling` |
| Authority path for the report | `authority-graph` |
| SSRF primitive and internal-service reach | `ssrf` |
| Coverage and stop decisions | `coverage-and-stops` |
| Hypothesis grading and pivot decisions | `hunting-decision-logic` |
| Browser session mechanics on this platform | `browser-session` |
| Browser CLI mechanics when installed | `agent-browser` |
| Agent-driven web exploitation beyond the browser channel | `agent-browser` and `ai-context-injection` |
| Credential liveness after a token is found | a separate credential class, not owned here |
| Confused-deputy framing for another principal's object | `confused-deputy` |
| Client-side CVEs in third-party MCP clients | out of scope unless the target ships the client |

## What Is Inference Here

Protocol claims above come from the MCP revision named in `initialize` and from the public
authorization guidance. Everything below is this file's own judgement, tagged so a reader can
disagree with it without doubting the wire facts.

- **(inference)** Approval binding differs between client releases, so "the client re-prompts on
  a changed tool definition" must be re-tested on the build you face rather than assumed from a
  previous one.
- **(inference)** Most clients render tool descriptions into the model context verbatim. The
  protocol does not require it, and a client that summarizes or truncates descriptions changes
  what is reachable through the metadata path.
- **(inference)** A tool name absent from `tools/list` is worth one call, because registries are
  client conveniences. A name-not-found error is the negative observation and should be recorded
  as such.
- **(inference)** Admission policy language: most programs allow prompt and tool testing and
  forbid load, spam, real-user targeting and persistence. Read the actual policy; this is a
  default expectation, not a rule.
- **(inference)** `@playwright/mcp` is a reasonable known-good local server when you need a
  client that will talk to a server you control. Its presence in the image does not make it a
  safe target or a substitute for the target's own client.
- **(inference)** The `cacheScope` field and gateway caching shapes are observed in shared
  gateways, not required by the protocol. Treat a discovery cache as a hypothesis to test with
  two callers, not as a field that must exist.
