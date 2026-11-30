---
name: js-runtime-audit
category: reconnaissance
description: "Dynamic JavaScript analysis for when static fails: DevTools breakpoints, fetch and XHR monkey-patching, service-worker and storage audits, postMessage and WebSocket interception, source-map-assisted debugging, and evidence capture through browser_session and recorded traffic"
depends_on: [js-analysis, browser-session]
---

# JavaScript Runtime Audit

Static analysis tops out when the value you need is not a literal: a URL assembled from runtime config, an authorization header derived from a secret and a timestamp, the meaning of a storage key, a request rewritten by a service worker, an origin check inside a message handler, or the first frame of a WebSocket protocol. Runtime is for questions whose answer exists only while the code runs. When the answer is a
signing scheme, a PoW token or an anti-bot gate, hand the reconstruction to
**client-protocol-reversing** and keep the runtime session here.

It is also the most expensive recon mode: it needs a browser, a scope-checked session, and often a human at the console. Decide what it buys before spending it.

## When to Use

- A request path, header or signature is assembled at runtime and static extraction cannot name the inputs.
- Auth tokens are derived rather than copied (`HMAC(secret, timestamp)`, nonce, device fingerprint).
- You need the contents and meaning of storage, cookies or caches, not just the key names.
- A service worker intercepts, rewrites or caches requests invisibly to static analysis.
- postMessage, WebSocket or SSE establishes trust or authorization between contexts.
- Source maps were recovered and you need to step original code to confirm behavior.
- Not this skill when the question is "which strings/endpoints exist" (js-analysis), "which endpoints exist and with what parameters" (api-recon), or "is this input vulnerable" (the class skill). Runtime observation records behavior; it does not test it.

## Platform reality: what the agent can and cannot drive

The deployed agent cannot evaluate arbitrary JavaScript in the page. There is no click, fill-and-submit, or DOM-reading host action; that is not deferred, it is absent. Knowing exactly what is available prevents both fabricated procedures and wasted budget.

| Capability | Real mechanism | Limit |
|---|---|---|
| Load a page and capture what it sends | `browser_session` `action=navigate` to an in-scope URL | gate-checked before any request leaves; redirects outside the flow rules are refused with a typed outcome; subresources are observations, never scope |
| Fill fields | `browser_session` `action=navigate` with `fill` (selector to value) | approval-gated; sets values only, does not click or submit |
| Evidence | `action=screenshot` (SHA-addressed PNG pointer), `action=checkpoint` (storage-state pointer), `action=audit_identity` | pointers only; never page content or storage values |
| Import an operator capture | `action=har` with the HAR JSON | deterministic `har-<sha8>` exchange ids; re-import stores zero new rows; bodies land in recorded traffic |
| Read captured requests/responses | `traffic_search` then `traffic_get` | host required, light index first, body keyword search at least three characters |
| Analyze captured JavaScript | `js_pipeline` | pointers and counts only; never bodies or secret values |
| In-page instrumentation (breakpoints, monkey-patching, storage dumps, postMessage/WS hooks) | an interactive browser console the operator controls | the agent cannot see it; the operator returns notes, exports or a HAR |
| WebSocket/SSE frame capture | operator console only | the handshake may appear as a recorded HTTP exchange; frame capture is deferred |

There are therefore three execution modes, and a runtime task without any of them is blocked, not clever.

| Mode | Holder | Answers | Evidence produced |
|---|---|---|---|
| A - agent-driven capture | agent with `browser_session` | which requests fire on route load, headers/cookies sent, lazy bundles, response classes | recorded exchanges, screenshots, checkpoint pointers, HAR ids |
| B - operator console | human at DevTools on the same target | breakpoint stacks, derived values, storage/cache contents, postMessage/WS frames, crypto inputs | console exports, HAR, notes with file:line or stack citations |
| C - HAR-only | operator captured earlier | authenticated and click-driven flows the agent cannot reproduce | imported exchanges only; no console state |

## Inputs and preconditions

| Input | Needed for | How to confirm |
|---|---|---|
| A decidable question | choosing instrumentation | one sentence: what value, which request, which context |
| `browser_session` engine | modes A and HAR import | `open` fails with a typed `engine ... is not registered` when the deployment has none; do not assume |
| Task scope containing the target host | every navigation | the tool refuses out-of-scope hosts and refuses to follow an out-of-scope redirect |
| Traffic recording on | mode A value, HAR import value | `traffic_search` returns rows after a navigation; capture is a platform setting |
| `js_pipeline` binding | analyzing JS bodies captured at runtime | deferred host tool, worker-bound by default, requires a task |
| An operator with an interactive browser | mode B | confirm before Phase 4; without one, mode B recipes are handoff documentation, not executed steps |
| Approval path for sensitive actions | form fills, downloads | fills and downloads return `APPROVAL_REQUIRED` until a human approves on the approvals page |
| Authorized test identity if authenticated flows are needed | mode B/C authenticated capture | never guess or request credentials; a platform-provided identity is recorded as the auth state |

## Phase 0 - Frame the question and pick the mode

**Goal.** Convert "look at the runtime" into one decidable question, one chosen mode, and a stop condition, before any browser opens.

Write `runtime_plan.json` with: question ("which header carries the tenant and how is it derived"), the requests that would answer it, the flow that produces them, the mode, the evidence artifact, and the budget (flows, passes, minutes).

```bash
for t in node python3 jq curl; do command -v "$t" >/dev/null && echo "OK $t" || echo "MISSING $t"; done
```

A missing `node`/`python3`/`jq` does not block mode A capture, but it blocks exporting and parsing the console output in mode B; note it in the plan rather than discovering it at the end.

**Decision gate.** Four checks in order, and the first failure changes the plan:

1. Could `js-analysis` or `traffic_search` answer this from existing artifacts? If yes, do that; runtime is not needed.
2. Does the question require in-page execution (derived value, storage contents, message handler trust)? If no, mode A or C suffices.
3. Is a mode available? No engine and no HAR means blocked; record the blocker, hand off to `js-analysis`, and stop.
4. Is the target in scope and is an authorized identity available for the flow? If not, choose the anonymous route or record the authenticated half blocked.

**Failure modes and fallbacks.** A vague question ("understand the auth") produces a vague plan and an unbounded run; rewrite it or drop it. A question that already has an artifact answer is a static task wearing a runtime label.

**Artifact.** `runtime_plan.json` (question, mode, flow list, budget, stop condition).

## Phase 1 - Read what is already captured before opening a browser

**Goal.** Existing traffic often answers the header, token-shape and endpoint questions without any new navigation. Runtime budget should buy missing behavior, not replay captured behavior.

`traffic_search` requires a host and returns a light index; page it, then `traffic_get` the promising ids.

```
traffic_search host=app.example.com contains=/api page=0
traffic_search host=app.example.com contains=login
traffic_search host=app.example.com body_contains=Authorization
traffic_get id=<exchange id from the index>
```

For each flow, extract from the captured exchange: method and URL, request headers of interest (authorization scheme, tenant, version, CSRF, idempotency), cookie names and flags, body keys, response class, and ordering relative to other requests. Redact values in notes; keep fingerprints.

**Decision gate.** Either the question is answered from the store (record the fact, close the phase, stop) or the missing behavior is named exactly: which flow, which request, which value, and why the store cannot show it.

**Failure modes and fallbacks.** No captured rows: recording is off or the flow was never driven; go to mode A/B. Body truncated in `traffic_get`: the exchange still proves headers and shape; capture the body specifically in the next run. Third-party hosts in the store are observations, not target surface.

**Artifact.** `runtime_baseline.json` (exchange ids, extracted header/body inventory, open questions).

## Phase 2 - Drive the flow (mode A, `browser_session`)

**Goal.** Produce recorded exchanges for the routes that matter, in scope, with the minimum number of navigations.

```
action=open                                  -> lease_id, engine, identity audit, capabilities
action=navigate lease_id=<id> url=https://app.example.com/dashboard
action=navigate lease_id=<id> url=https://app.example.com/settings fill={"#user":"tester@example.test"}
                                             -> APPROVAL_REQUIRED with an operation_id (first time)
                                             -> APPROVED with a one-use token after a human allows it
                                             -> re-invoke with token=<token> to perform exactly that fill
action=screenshot lease_id=<id>              -> SHA-addressed PNG pointer, anchored to the intent
action=checkpoint lease_id=<id>              -> storage-state pointer for this lease
action=har lease_id=<id> har=<HAR JSON>      -> deterministic har-<sha8> exchange ids
action=close lease_id=<id>
```

What navigate really does: the preflight request is made through the engine egress path under the navigation gate before the page loads, redirect chains are resolved by the flow rules (an out-of-scope redirect is refused and the `Location` header is still recorded), then the engine loads the allowed destination. Subresources, fonts and SSO widgets are recorded as observations and never promoted into scope. The form fill sets values through a fixed expression and returns the count applied; it does not press a button, so a flow whose only entry point is a submit button needs mode B or a HAR.

**Decision gate.** Each planned route has at least one captured exchange with its method and path, and the missing flows are named with the reason (no click tool, approval pending, redirect refused, engine absent).

**Failure modes and fallbacks.** `engine ... is not registered`: mode A unavailable; record it. `out_of_scope` or `redirect_out_of_scope`: correct behavior, stop pushing; the off-scope host was never requested. Approval timeout blocks the lease until a human clears it; close and reopen rather than retrying a blocked lease. A filled form that did not submit is expected; do not loop re-navigating. A click-driven flow: switch to mode B or import a HAR.

**Artifact.** Exchange ids and artifact pointers recorded in `runtime_plan.json`; captures remain in the traffic store and protected artifact roots.

## Phase 3 - Classify the session from captured exchanges

**Goal.** Turn captured requests into a session model: what is sent, how it is derived, and which items require in-page observation next.

Build a per-flow table from `traffic_get`: header name, value shape (scheme plus parameter names, lengths, fingerprint), where it could come from (cookie, storage key, computed), and whether it changes between requests (nonce/timestamp) or sessions. Extract the same for cookies and body fields. Signature-looking headers (HMAC, `X-Sign`, `X-Timestamp`, nonce) are the strongest signal for Phase 9.

**Decision gate.** Every header and body value in a flow is classified as literal, copied from storage/cookie, or computed; computed values become Phase 4/9 targets; nothing is tested yet.

**Failure modes and fallbacks.** Encoded values (base64, JWT): decode locally with `python3`/`node` and record claims and parameter names, not raw secrets. Values that change per request cannot be replayed with a captured copy; they need the derivation, which is the whole point of the runtime pass. If the only value wanted is a token, hand the test to `authentication-jwt` after capture; do not reverse it as a puzzle.

**Artifact.** `runtime_session_model.json` (flow, header, shape, source guess, volatility).

## Phase 4 - DevTools breakpoints and source-map-assisted debugging (mode B)

**Goal.** Stop execution at the exact line that builds the value, and read the call stack instead of guessing.

Set up: open the interactive browser on the same target, DevTools, Sources; enable "Preserve log" in Network; reload once if bootstrap behavior matters. Then arm breakpoints before reproducing the flow.

| Breakpoint | Catches | Where | Use first when |
|---|---|---|---|
| XHR/fetch URL breakpoint | every request matching a substring, before it sends | Sources > XHR/fetch Breakpoints > `+` | locating the assembly function without reading code |
| Event listener breakpoint | the handler that triggers the request (click, submit, message) | Sources > Event Listener Breakpoints | the flow starts from UI, not route load |
| DOM mutation breakpoint | script injection, third-party SDK loading, hidden UI appearing | Elements > right-click node > Break on | new scripts or routes appear without navigation |
| Exception pause | errors swallowed by try/catch, failed signature checks | Sources > Pause on caught exceptions | a request fails silently |
| Conditional breakpoint / logpoint | specific input, or logging without pausing | right-click gutter | noisy code paths; logpoint keeps timing intact |

Workflow: set the URL breakpoint on the endpoint's path fragment, reproduce the flow, and at the pause read the call stack bottom-up; the frame that builds the URL/header is the target. Use "Async" stack frames to cross `await` boundaries. Blackbox framework/vendor scripts so stepping lands in application code. Evaluate arguments in the paused scope (console) to capture the derived values and their inputs.

Source-map-assisted debugging: if the map loaded, Sources shows the original file tree; set the breakpoint in the original source and verify the minified mapping. If the map is blocked, add the recovered tree from `js-analysis` as a Filesystem workspace, enable source maps, and set breakpoints on the recovered files; when the map does not cover the chunk, pretty-print (`{}` button) and search the anchor string, then set a line breakpoint there. A stack frame citation (`original.ts:line`) is evidence; "I found it in the code" without a line is not.

**Decision gate.** The code path that produces the target value is identified with a file:line or stack citation, and its inputs are named. If the breakpoint never fires, the code is not in this context: check iframe, worker or service-worker targets before concluding it is unreachable.

**Failure modes and fallbacks.** Breakpoint never hits: page executed before arming, wrong URL pattern, source map mismatch, or the request comes from a worker/service worker (switch the DevTools context to that target). Stack unreadable after async boundaries: enable async stacks and re-arm. Source map points at wrong lines: compare the mapped location against the pretty-printed minified line; trust the minified execution, use the map for names.

**Artifact.** `breakpoints.jsonl` (breakpoint, trigger, stack, file:line, inputs found).

## Phase 5 - Fetch/XHR monkey-patching (mode B)

**Goal.** Log every request and response with full headers and bodies, including requests that fire before you can use breakpoints, without breaking the page.

Paste this as a DevTools Snippet and run it before reproducing the flow. It is bounded, restorable, and writes to a page global you can export.

```javascript
(() => {
  const RT = window.__RT_AUDIT__ = { start: Date.now(), fetch: [], xhr: [], max: 500 };
  const push = (kind, entry) => { if (RT[kind].length < RT.max) RT[kind].push(entry); };
  const hdrs = h => { const o = {}; try { new Headers(h || {}).forEach((v, k) => { o[k] = v; }); } catch {} return o; };

  const origFetch = window.fetch;
  window.fetch = async function (input, init = {}) {
    const req = input instanceof Request ? input : null;
    const entry = {
      t: Date.now() - RT.start, method: ((init.method || (req && req.method) || "GET") + "").toUpperCase(),
      url: req ? req.url : String(input), reqHeaders: hdrs(init.headers || (req && req.headers)),
      reqBody: init.body === undefined ? null : String(init.body).slice(0, 2000), status: 0, respLen: 0
    };
    push("fetch", entry);
    try {
      const res = await origFetch.apply(this, arguments);
      entry.status = res.status;
      try { const clone = res.clone(); clone.text().then(t => { entry.respLen = t.length; }).catch(() => {}); } catch {}
      return res;
    } catch (e) { entry.error = String(e); throw e; }
  };

  const p = XMLHttpRequest.prototype, origOpen = p.open, origSend = p.send, origSet = p.setRequestHeader;
  p.open = function (m, u) { this.__rt = { method: (m + "").toUpperCase(), url: String(u), headers: {} }; return origOpen.apply(this, arguments); };
  p.setRequestHeader = function (k, v) { if (this.__rt) this.__rt.headers[k] = v; return origSet.apply(this, arguments); };
  p.send = function (body) {
    const entry = Object.assign({ t: Date.now() - RT.start, reqBody: body ? String(body).slice(0, 2000) : null, status: 0, respLen: 0 }, this.__rt);
    push("xhr", entry);
    this.addEventListener("loadend", () => { entry.status = this.status; entry.respLen = (this.responseText || "").length; });
    return origSend.apply(this, arguments);
  };

  window.__RT_DUMP__ = () => JSON.stringify({ start: RT.start, fetch: RT.fetch, xhr: RT.xhr });
  console.log("runtime patch armed; export with copy(__RT_DUMP__())");
})();
```

Late patching misses bootstrap requests. When the login request must be seen, do not rely on the snippet: use the Network panel with Preserve log and export a HAR, then import it through `browser_session` so its exchanges become recorded traffic. The snippet is for behavior after the app is already loaded; the panel and HAR cover what happened before.

**Decision gate.** The log contains URL, method, request headers, request body, status and response length for each XHR/fetch after arming; the count is consistent with `traffic_search` for the same window; every request the console shows exists in captured traffic (if not, a service worker or another context is intervening, see Phase 6).

**Failure modes and fallbacks.** The app stored a reference to `fetch` before the patch (`const f = window.fetch.bind(window)`): later requests bypass the wrapper and only the Network panel sees them. Request made from an iframe: patch every frame context. Worker or service-worker requests never appear in the page wrapper: Network panel and recorded traffic are the source. Cloned response body already consumed: the entry still proves the request and status. CORS-opaque responses have no readable body: record status only.

**Artifact.** `rt_log.json` (exported from the snippet, values fingerprinted in the write-up), plus captured exchange ids.

## Phase 6 - Service worker and cache audit

**Goal.** Find the layer that runs before the network: what it intercepts, what it adds, and what it serves from cache without any request.

```javascript
// registrations, scope and state
navigator.serviceWorker.getRegistrations().then(rs => rs.forEach(r =>
  console.log("SW", r.active && r.active.scriptURL, "scope", r.scope, "state", r.active && r.active.state)));

// fetch the worker source itself
navigator.serviceWorker.getRegistrations().then(async rs => {
  const url = rs[0] && rs[0].active && rs[0].active.scriptURL;
  if (url) console.log(await (await fetch(url)).text());
});

// cache storage: names, then keys per cache
caches.keys().then(names => Promise.all(names.map(async n => {
  const c = await caches.open(n), keys = await c.keys();
  console.log("cache", n, keys.length, keys.slice(0, 20).map(k => k.url));
})));

// background sync and push
navigator.serviceWorker.ready.then(async r => {
  const tags = r.sync ? await r.sync.getTags().catch(() => []) : [];
  const sub = await r.pushManager.getSubscription().catch(() => null);
  console.log("sync tags", tags, "push endpoint", sub && sub.endpoint);
});
```

Compare what the page thinks it fetched with what the traffic store recorded: a request present in the page wrapper but absent from traffic may have been answered by the worker; a request present in traffic with headers the page never set was added by the worker. Cached responses for authenticated endpoints are session-surviving data and a candidate for `cache-poisoning`/`web-cache-deception` follow-up, not a finding yet.

**Decision gate.** For this origin: no service worker (recorded), or the intercepted route families, the headers/body it adds, and the cached endpoint set are named. If a route is served from cache, say so, because "the request was not seen" is not "the request was not made".

**Failure modes and fallbacks.** SW registered on a narrower scope than the page: check scope before concluding absence. `importScripts` inside the worker: fetch the worker source and follow the imports for the interception logic. Stale worker serving old logic: hard reload with "Update on reload" in Application > Service Workers; do not unregister unless the scope authorizes state changes. Cache API unavailable (insecure context or unsupported browser): record it.

**Artifact.** `sw_audit.json` (registrations, scope, intercepted families, cache names and key counts, sync/push facts).

## Phase 7 - Storage audit

**Goal.** Enumerate what the client persists, classify each key by what it is and which request consumes it, and record names and fingerprints instead of values.

```javascript
// web storage with sizes, no full values
for (const [label, store] of [["local", localStorage], ["session", sessionStorage]]) {
  const rows = Object.keys(store).map(k => {
    const v = store.getItem(k) || "";
    return { label, key: k, len: v.length, kind: v.startsWith("eyJ") ? "jwt-like" : v.startsWith("{") ? "json" : "string" };
  });
  console.table(rows);
}

// cookies visible to script (HttpOnly ones are not here; read them from captured request headers)
console.log(document.cookie.split(";").map(c => c.trim().split("=")[0]));

// IndexedDB: databases, stores, key counts and a bounded sample
indexedDB.databases().then(dbs => Promise.all(dbs.map(async ({ name }) => {
  const db = await new Promise((ok, no) => { const r = indexedDB.open(name); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
  for (const store of db.objectStoreNames) {
    const tx = db.transaction(store, "readonly"), req = tx.objectStore(store).count();
    req.onsuccess = () => console.log("idb", name, store, "count", req.result);
  }
})));

// JWT claims only (no signature verification)
const dec = t => { try { return JSON.parse(atob(t.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"))); } catch { return null; } };
```

Classify every key: session material (access token, cookie mirror), refresh material, role/permission blob, tenant/org id, feature flags, PII, encryption key material, analytics ids. Map each to the request that consumes it by matching value shapes against Phase 3 headers or bodies; an unmapped key is a question, not a finding.

**Decision gate.** Each key has a class, a size, and either a consuming request or a recorded "unmapped". Auth-relevant values are recorded as fingerprints; no value is written into a fact.

**Failure modes and fallbacks.** HttpOnly cookies are invisible to script: read them from captured request headers instead, and record the flag as evidence. IndexedDB in a worker or another origin: separate context; enumerate there. Values rotate per load: record the key and shape, and classify by the request that carries it. An encrypted blob: do not spend the budget breaking it; hand the key-hunting to the class skill.

**Artifact.** `storage_map.json` (key, storage, class, size, consumer, fingerprint where sensitive).

## Phase 8 - postMessage and WebSocket/SSE interception

**Goal.** Record the cross-context protocol: who talks to whom, what origin check exists, and which message types carry auth or state. Frame capture is not a platform capability, so this phase is operator-only.

```javascript
// incoming messages: origin, source, data, and a stack to find the handler registration
window.addEventListener("message", ev => {
  console.log("PM in", ev.origin, ev.data, ev.source && ev.source.location && ev.source.location.href);
  console.trace();
}, true);

// outgoing messages
const origPM = window.postMessage;
window.postMessage = function (data, targetOrigin) {
  console.log("PM out", targetOrigin, data);
  return origPM.apply(this, arguments);
};

// frames on the page and their origins
[...document.querySelectorAll("iframe")].forEach((f, i) => console.log(i, f.src, f.contentWindow && f.contentWindow.location && f.contentWindow.location.href));

// WebSocket: URL, subprotocol, first frames, binary size only
const OrigWS = window.WebSocket;
window.WebSocket = function (url, protocols) {
  console.log("WS open", url, protocols);
  const ws = new OrigWS(url, protocols);
  ws.addEventListener("message", e => console.log("WS in", typeof e.data === "string" ? e.data.slice(0, 500) : "binary " + (e.data.byteLength || e.data.size)));
  const send = ws.send.bind(ws);
  ws.send = function (d) { console.log("WS out", typeof d === "string" ? d.slice(0, 500) : "binary"); return send(d); };
  return ws;
};
window.WebSocket.prototype = OrigWS.prototype;
Object.assign(window.WebSocket, { CONNECTING: 0, OPEN: 1, CLOSING: 2, CLOSED: 3 });

// SSE
const OrigES = window.EventSource;
window.EventSource = function (url, init) {
  console.log("SSE open", url);
  const es = new OrigES(url, init);
  es.addEventListener("message", e => console.log("SSE in", e.data.slice(0, 500)));
  return es;
};
```

In the DevTools console, `getEventListeners(window).message` lists registered handlers; inspect `handler.toString()` for origin checks (`if (ev.origin !== "...")`, `event.source` comparison) and for the actions a message can trigger. Record message type, direction, participants, origin validation and payload shape. Do not craft or send messages: testing a trust gap belongs to the class skill that owns the context (`websocket-security`, `postmessage-security`, `xss`); this phase records the protocol and hands it over.

**Decision gate.** For each channel: participants named, origin check present or absent with a citation, message types listed with direction, and auth-bearing messages identified. Handshake-only evidence from traffic is labeled as such.

**Failure modes and fallbacks.** Frames that never arrive because the connection is in a worker: enumerate there or use the Network panel's WebSocket frames view. Binary or compressed frames: record sizes and the first decodable prefix; the full protocol is a handoff. Reconnections hide early frames: arm the wrapper before load via the Network panel or reload with the wrapper already registered. Nested cross-origin iframes: each frame has its own window and its own listeners; `window.open`ed popups are separate contexts.

**Artifact.** `messaging_map.json` (channel, participants, direction, type, origin check, auth-bearing).

## Phase 9 - Crypto and WASM at runtime

**Goal.** Name the signing or encryption scheme behind a request well enough that a replay client can reproduce it, or prove that it cannot be reproduced.

```javascript
// WebCrypto + common library entry points
const wrap = (obj, name, tag) => {
  const orig = obj && obj[name];
  if (typeof orig !== "function") return;
  obj[name] = function () {
    console.log(tag, name, "args", [...arguments].map(a => a && a.constructor ? a.constructor.name : typeof a).join(","));
    return orig.apply(this, arguments);
  };
};
wrap(window.crypto && window.crypto.subtle, "encrypt", "subtle");
wrap(window.crypto && window.crypto.subtle, "sign", "subtle");
if (window.JSEncrypt) wrap(window.JSEncrypt.prototype, "encrypt", "jsencrypt");
```

When a breakpoint lands in the signing code, capture algorithm, IV/nonce generation, key source (constant, storage, server endpoint), what is signed (path + body + timestamp ordering), and whether the key is fetched. Record key material as a fingerprint and the algorithm parameters as facts. For WASM, reuse the Node import/export listing and string scan from `js-analysis` Phase 7, then confirm at runtime which export the signing path calls; if the signing lives inside WASM, reproduction is usually cheaper through a replay client than through reverse engineering.

**Decision gate.** Either the scheme is named (algorithm, inputs, key source) and handed to `traffic-to-client` for reproduction, or the blocker is recorded ("WASM signing, key in module memory") with the handoff.

**Failure modes and fallbacks.** Monkey-patching a native method fails silently in some bundles: patch at the breakpoint instead, or observe the request bytes and infer the algorithm from length and structure. Key fetched from a server endpoint: capture that endpoint (it is part of the session model) and check it with the class skill that owns key exposure. Anti-debugging loops: stop static reversing, record the blocker, move on.

**Artifact.** `crypto_notes.json` (algorithm, inputs, key source, reproducibility verdict).

## Dedup rules

Runtime data duplicates itself across runs, modes and contexts. Collapse it before writing facts:

- **Exchanges**: dedupe on `(host, normalized path template, method, auth state, body shape)`, not on the raw URL. Different auth states are separate rows even on the same path. A re-import of the same HAR stores zero new rows by design; do not re-import to "refresh" a capture.
- **Screenshots and checkpoints**: one pointer per evidenced state; a second screenshot of the same state adds nothing.
- **Storage keys**: key on `(storage kind, key name)`; a value that rotates per load is the same key, not a new item.
- **Messages**: key on `(channel, direction, type)`; repeated frames of one type collapse into one schema entry with a count.
- **Facts**: one fact per runtime question, merging every observation that supports it. A fact per console line makes the graph unreadable and hides the conclusion.
- **Against captured traffic**: an exchange already in the store is referenced by id, never copied into notes; the evidence bar below requires the pointer anyway.

## Evidence capture and recording contract

Runtime produces evidence that must stay pointers and shapes, never raw credentials.

| Artifact | Source | Record as |
|---|---|---|
| recorded exchange | `traffic_get` id | fact evidence line: `traffic_get id=<id>` plus method/path/status |
| HAR import | `browser_session action=har` | deterministic `har-<sha8>` ids, re-import zero new rows |
| screenshot | `browser_session action=screenshot` | SHA-addressed pointer, anchored to the intent |
| session state | `action=checkpoint` | pointer and checkpoint sequence |
| console export | operator `copy(__RT_DUMP__())` saved to a file | `rt_log.json` with fingerprint fields for sensitive values |
| breakpoint stack | operator note | file:line or stack citation |
| storage/messaging map | operator console | key/message metadata, no values |

Write one `record_fact` per runtime question with the asset ids it concerns: the answer, the evidence line, and `confidence: observed` only for what was seen directly. A value that was observed but not explained is `inferred`. Open an `add_intent` only when the runtime pass found new surface to test, with the target `asset_ids` and `parent_ids` naming the facts that justify it. Never call `report_finding` from this skill.

**Evidence bar.** A runtime claim needs a pointer: exchange id, artifact path, or stack citation with file:line. "The console showed the token" is not evidence; "traffic_get id=482 shows header Authorization with scheme Bearer and a 3-part value; fingerprint ..." is. Secret values never enter a fact; a header's presence, scheme and fingerprint do.

**Decision gate.** Every claim in the write-up maps to a pointer, every pointer resolves, and no secret value appears in a fact. If a claim cannot be tied to a pointer, it is a hypothesis, not a runtime finding.

**Artifact.** The fact ids, exchange ids and artifact paths that make up the runtime evidence chain.

## When runtime is worth the time

| Question | Cheapest answer |
|---|---|
| which endpoints/parameters exist | static plus recorded traffic, not runtime |
| what a request sends and when | mode A capture or HAR; `traffic_get` |
| how a header or signature is derived | mode B breakpoint on the assembly function |
| what a storage key means and who consumes it | mode B storage dump plus Phase 3 mapping |
| whether a service worker rewrites traffic | compare page wrapper, captured traffic and cache |
| whether a message handler checks origin | mode B console plus code citation |
| what a WebSocket protocol does | mode B frame wrapper; the handshake alone is not enough |
| whether a bundled library version is reachable | static and `advisory-evaluation`, not runtime |

Runtime stops being worth it when static already answered the question, when no mode is available, or when the remaining question is "is this input vulnerable" (that is testing).

## Budgeted stop rules

Declare the budget in Phase 0: flows to drive, console sessions, minutes. Stop when any of these holds and say which:

- the question is answered with a pointer, or proven unanswerable in the available modes;
- two attempts on the same flow produce no new exchange, message type, storage key or stack;
- the mode is unavailable or an approval/engine/scope block appears; record the blocker and hand off;
- the Exit Criteria (below) are met.

Priority when the budget shrinks: derived auth and signing over message protocols; storage keys consumed by authenticated requests over unused keys; service-worker rewriting over cache contents. Never claim runtime completeness from one flow.

## Pitfalls and recoveries

| Pitfall | Symptom | Recovery |
|---|---|---|
| Expecting click/DOM automation from the agent | repeated `navigate` with no new behavior | mode B or HAR; `fill` does not submit |
| Patching after bootstrap | login request missing from the log | HAR from the Network panel, imported via `browser_session` |
| App captured a `fetch` reference early | wrapper sees nothing | Network panel and recorded traffic are authoritative |
| Worker or iframe context | breakpoints never fire, requests absent | switch DevTools context or enumerate per frame |
| Service worker serves from cache | request not in traffic | treat absence as cache, not as no request |
| Response body consumed | clone throws | record request/status only; body from traffic |
| Source map mismatch | breakpoint line does not match code | trust minified execution; map for names |
| Breakpoints left armed | page hangs after close | disable all breakpoints; close the lease |
| Live token pasted into a fact | secret in the graph | fingerprint only; value stays out of evidence |
| WS frames missing from traffic | only handshake in store | platform does not capture frames; operator wrapper or handoff |
| Running runtime on a static question | time spent, no new fact | return to `js-analysis` |

## Composes With

| Skill | Direction |
|---|---|
| `js-analysis` | Static half: bundles, source maps, endpoint extraction; supplies the anchors this skill breaks on. |
| `browser-session` | Owns the lease, gate, approval and evidence semantics used in mode A. |
| `api-recon` | Consumes the runtime session model for method/parameter inventory. |
| `traffic-to-client` | Reproduces a captured or derived request as a replay client. |
| `websocket-security` | Tests the WebSocket surface this skill records. |
| `frontend-backend-parity` | Uses the observed client behavior to test what the backend fails to enforce. |
| `authentication-jwt` | Tests the token issuance and validation observed here. |
| `source-map-exposure` | Proves an exposed map that made this debugging possible. |

## Exit Criteria

- The runtime question is answered with a pointer, or blocked with the exact mode/engine/scope reason.
- Every driven flow is in the traffic store, or its capture gap is named.
- Derived values are explained at the code level (file:line or stack) or explicitly left as fingerprints.
- Storage and messaging maps classify every key/message, with consuming requests where known.
- Service-worker interception is recorded as present, absent, or blocked with the scope.
- Evidence is pointer-based; no secret value appears in a fact.
- The runtime facts are written with asset ids, and any new surface is an intent parented to those facts.
- The closing fact records the budget spent, modes used, and what was not run.
