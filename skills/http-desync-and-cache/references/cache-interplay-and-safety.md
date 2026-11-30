# Cache Interplay and Safety

Companion to `SKILL.md`. A desync is a disagreement about request boundaries; a cache is a
disagreement about which bytes are the key. When both exist, the desync chooses the bytes and
the cache decides how long they persist and who receives them. That combination is the
difference between a one-connection curiosity and a stored payload served to every user of a
key, so it is also where the blast radius and the safety rules live.

## Which desync effects are cacheable

| Effect | Cacheable? | What makes it stick |
|---|---|---|
| Smuggled request that sets a response body for a static key | Yes | The response is cacheable, the key is attacker-chosen, and a clean fetch returns it |
| Smuggled request that sets a redirect (`Location`) for a key | Yes, often | Redirects are frequently cached with their own TTL; check the redirect's cache headers |
| Smuggled request that reflects the victim's data into a static key (deception direction) | Yes | The private response is stored under a key the attacker can fetch |
| Smuggled request that triggers an error page | Sometimes | Error caching policy differs per CDN and per framework; `Age` on the error is the tell |
| Response queue shift alone | No | A queue effect is a mapping error, not a stored object |
| Request hijacking alone | No | Nothing new is stored unless the captured request also sets cached bytes |
| Response splitting inside a response body | Depends | If the forged block includes a cacheable response for a key, it can be stored |

Rule: an effect is only a cache finding when a *clean* client, with no cookies and no marker,
fetches the key and receives the attacker-chosen bytes. Anything short of that is a lead
about the parser pair.

## Key discovery in a desync context

The smuggle changes which request sets the object, so key discovery starts from the smuggled
request, not from the page you are on.

1. Choose a key that is cacheable and low-traffic: a static asset path inside a cached prefix,
   a versioned asset, or a framework data route. Avoid the main page, login and checkout.
2. Confirm cacheability from the carrier and from the smuggled path separately: fetch each
   twice and read `Age`, `X-Cache`, `CF-Cache-Status`, `X-Served-By`, `X-Cache-Status`.
3. Read `Vary`. A key that varies on `Accept-Encoding` gives you a legitimate way to store and
   retrieve a probe without touching what a browser would receive: request the encoding you
   poisoned and a browser requests its own variant. This is the safest available buster.
4. Infer the key by changing exactly one component: query string, path segment, cookie,
   header. The component whose change yields a `MISS` is in the key; the component that yields
   a `HIT` is unkeyed.
5. Prove with a second client: `curl` with no cookies and no marker, plus a different
   `User-Agent`, then compare to the poisoned response byte for byte. `traffic_search` the
   host afterwards to keep the proof exchange; `traffic_get` for the body.

Do not assume one key. CDNs often key differently for the same origin across PoPs, and a
framework cache underneath the CDN can hold a second copy with its own rules.

## Poisoning vs deception vs framework cache

| Direction | Who is harmed | What the cached body is | Typical key |
|---|---|---|---|
| Poisoning | Everyone who requests the key | Attacker-chosen content | Static asset, redirect, error page |
| Deception | One victim | The victim's private response | Static-looking extension or delimiter on a private path |
| Framework-internal | Whoever hits the route | Whatever the framework cached, sometimes private | Framework's own route cache |

Testing order: find a key whose *response* you can influence (poisoning) first, because the
proof is a clean fetch. Only test deception when a victim session is available and the account
is yours or a supplied test account (`obsidra_test_account`); deception proof requires the
victim's request to happen before the attacker's fetch, which is why it is bounded to one
victim request.

Framework-internal caches are the case where no external CDN exists: a header can flip the
response's `Cache-Control` and the framework's own route cache stores it. Treat it as a
poisoning test with the framework as the cache, and read the framework's cache headers, not
the CDN's.

## Negative caching and error pages

A desync that makes the origin answer `404`, `421`, `501` or `505` can be cached, so an error
page becomes a stored artifact with `Age`. Two consequences:

- The effect may be a cache-DoS finding even when no attacker content is served. Report it as
  such, not as XSS.
- A cached error can make a later successful probe look broken. Read the error's cache headers
  before concluding the target changed or the bug is fixed.

## Response queue poisoning and cache

| Interaction | What happens | Consequence |
|---|---|---|
| Queue shift then cache fetch | A queued response is delivered to a client that then caches it | The queued response may name a key you control |
| Cache HIT for a poisoned key | Persistence after your connection closes | One desync becomes a mass effect |
| Victim's response cached under your key | Deception through a queue effect | Two classes in one report; describe both |
| Cache serving a stale queue artefact | Old poisoned bytes after a fix | Retest with a buster inside the key, not the cache |

The queue shift is not cacheable; the entry it produces is. Report the cache effect as the
impact and the queue shift as the proof that bytes crossed a parser boundary.

## Cache-buster caveats

A cache buster is the standard safety device and it can also be the reason a desync-cache test
proves nothing. Decide from the matrix before sending.

| Buster placement | Stays safe? | Proves production impact? | What to do |
|---|---|---|---|
| Extra query parameter not in the key | Yes | No, the poisoned key is the unbustered one | Use it while probing; remove it only for a controlled clean fetch after the effect is proven safe |
| Inside the key (framework route, path segment) | Yes | Yes, because the buster changes the key entirely | Prefer this when available; a unique key per test is both safe and provable |
| Header in `Vary` (e.g. `Accept-Encoding`) | Yes | Yes, for that variant | Best default: store a variant no browser receives |
| No buster possible (framework-internal live key) | No | Yes, but it hits real users | Stop and record blocked unless the program approved it |
| Buster stripped by the cache | No | Yes | Treat as no buster: blocked unless approved |

Never remove a buster "to prove production impact" on a live key. A program that requires that
proof is asking for a production incident; ask for a staging host or an isolated key instead,
and record the request.

## Shared-connection etiquette

A desync lives on a connection that other requests share. Etiquette is what keeps an
authorised probe from becoming someone else's outage or data exposure.

1. Use your own socket. Never reuse a browser's, a user's, or a scanner's connection to test a
   queue effect.
2. Mark every request: unique path, unique cookie, or a unique header value. Attribution is
   what lets you identify your own response without reading a stranger's.
3. Bound the victim step: one request, one extra read, then close the socket.
4. Do not run a desync probe against a host you share with other testers without a marker that
   distinguishes your traffic.
5. Do not leave a poison in a connection pool. Close sockets after each experiment; if a
   proxy keeps a connection alive, drain it with a normal request before moving on.
6. Do not probe during a change window or an incident: a shared-connection effect is
   indistinguishable from a real outage to the operator.
7. If the program has a load or rate limit, desync probes count: they are extra requests on a
   shared path, and some payloads keep a backend thread waiting.
8. Keep a rolling count of probes per endpoint and stop at twenty; write the count into the
   fact so the next worker does not repeat the lane.

## Never poisoning or capturing a real user's session

This is the failure mode that turns a valid finding into an incident, and it is documented
rather than hypothetical: a CRLF/CL.TE desync on a profile-update endpoint logged real users
into the tester's own account, and on a retail target users fought over the tester's shopping
cart. A queue shift reads the next response on the connection; if that connection is shared
with the public, the next response may be a real user's.

Rules that follow:

- Prefer cache-direction proofs over queue-direction proofs when both are possible: a cache
  proof reads your own fetch, a queue proof may read a stranger's response.
- Stop at the first foreign response. Do not seek a second, do not search it for tokens, do
  not store its body.
- If a foreign response is captured, record only: that it was foreign, its status line, one
  header name that proves the mapping error, and the timestamp. Do not retain session
  identifiers, cookies, personal data or message content.
- If a real user's data is exposed, stop the whole lane, notify per the program's policy
  through the reporting path, and do not repeat the payload.
- Never construct a proof that requires a real user to be logged in as you, or you as them.

## Stop rules with numbers

| Condition | Action |
|---|---|
| Differential pair exists (one variable, two outcomes) | Stop probing that payload |
| One queue shift observed | Stop; do not read a second foreign response |
| One clean-fetch cache proof | Stop; do not poison a second key |
| First unexplained block or `429` | Stop and record; a mitigation turning on is not a target becoming vulnerable |
| Twenty probes on one endpoint | Stop and record what the lane learned |
| Any sign of real-user data | Stop the lane, retain nothing, escalate per policy |
| Change window or active incident | Do not start |

Caps are counts, not judgements: a lane that hits a cap without a finding records the tested
dimensions as a clean pass or as unexplored, never as a negative result for the class.

## Blocked verdicts

When a safe test is impossible, the verdict is a recorded blocked fact with the prerequisite
and the reopen condition. Three templates:

- **Cache is live and shared**: blocked because the only key is the live main-page key, no
  buster can sit inside it, and poisoning would affect real users; reopen with a staging host,
  an isolated key, or program approval for a bounded production test.
- **No victim path**: blocked because no second connection, session or test account is
  available, so only a parser difference could be shown; reopen when a test account or a
  second host is available.
- **Policy forbids state change**: blocked because the program forbids cross-user or
  state-change tests; reopen under an approved window or after a scope change.

Use `record_fact` with `confidence="observed"` and the exact probe that was refused, so the
next worker can reopen without re-deriving the prerequisites. A silent skip is indistinguishable
from an untested lane.

## Honest limits

- A parser difference without a victim pattern is not an impact, however clean the timing.
- A cache `MISS` after a poison proves nothing about the parser; it proves the key or the
  timing was wrong.
- A `HIT` on a key you did not poison is not your finding.
- A shared cache in front of a staged environment is not a production liability, and a
  production key is not a lab; do not borrow one for the other.
- A program policy that forbids load, state change or cross-user effect makes the class
  untestable regardless of skill; record blocked, then move to a class the policy allows.

## Recording the lane

- `record_fact`: one fact per lane with the pair, the tested dimensions, the endpoint, the
  probe count, and the verdict (finding, clean pass, blocked). Put the cache key and buster
  reasoning in `detail`.
- `report_finding`: only after the five artefacts in `SKILL.md` Step 7 exist. Set `traffic_refs`
  from the recorded exchanges and describe the cache key, the buster or its impossibility, and
  the victim model (all users vs one supplied account).
- `bind_finding_traffic`: roles `baseline` for the clean exchange, `proof` for the poisoned
  fetch or the bounded queue shift.
- `add_intent`: for a follow-up cache lane after a desync is confirmed, with the endpoint and
  the key named, so the frontier orders the cache work separately from the parser work.

## Related owners

- `SKILL.md`: decision tree, framing algebra, in-image execution, evidence bar.
- `references/framing-algebra.md`: exact bytes and per-variant confirmation signals.
- `cache-poisoning`: unkeyed-input discovery and key normalisation once the desync route is
  proven.
- `web-cache-deception`: key-vs-routing differential and CDN normalisation matrices.
- `coverage-and-stops`: where a blocked lane lands in the coverage ledger.
