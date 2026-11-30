# Oracle Taxonomy

An oracle is a function from a question about the target's hidden state to one observable you can
measure. Three properties matter more than its shape: determinism (the same question produces the
same observation, or a distribution you can model), resolution (how many distinct outcomes one
observation takes, which sets bits per request), and cost (requests per classified bit, once the
channel is calibrated).

A channel is graded A when one request is decidable, B when calibration plus amplification makes one
request decidable, and C when the observation only shifts a distribution you cannot threshold. Grade
C is not a channel yet, it is a hint. The ladder in `SKILL.md` orders these by confidence per
request; this file specifies each: how it moves, how to measure it, what kills it, and which corpus
record earned the lesson.

## Channel Selection Matrix

| Channel | States per observation | Calibration | Requests per bit | Deeper owner |
|---|---|---|---|---|
| status transition | 2 to 4 | none | 1 | this file |
| error text or class | 2 to 6 | none to light | 1 | `sql-injection`, `ssti` |
| body length | 2 to 256 | light | 1 to 2 | this file |
| validator headers | 2 | light | 1 | this file |
| ordering, permutation | 2 to n! | medium | 1 to 2 | `race-conditions` |
| cache state | 2 plus persistence | medium | 1 | `cache-poisoning` |
| out-of-band DNS or HTTP | 2, then a data channel | none | 1 | `blind-evidence-and-exfil` |
| timing | 2 | heavy | 1 after amplification | `timing-side-channels` |
| state delta | 2 plus impact | light | 1 | the class skill |
| cross-user client side | 2 | heavy | 1 | `xs-leaks-client-side` |

## 1. Status Transition

**What moves.** The response class changes with the predicate: 200 for true, 302/400/401/403/500 for
false, or the inverse. The substring matching case found its length cap by watching 302 where the
short payload returned 200 (synack-029). The DECODE case read 200 for a match and 500 for a miss, and
that pair was the entire oracle (synack-058). The GUID bracket method sorted a 331-candidate band by
200 live, 403 other brand, 400 never issued (synack-066).

**Elicit.** True twin and false twin, nothing else changed. Record both statuses before deciding
which is which: an application can invert the convention, and a 302 on the true branch is common in
authenticated flows.

**Measure.** Status code plus `Location` and body length. The status alone lies in both directions: a
302 with a body over forty thousand bytes carried the authenticated page (synack-017), and two 500s
that differ in body are different states, so keep the body hash as tiebreaker.

**Resolution and cost.** One request per bit for a two-state oracle. If the target emits four
meaningful classes (400 error, 401 auth, 403 forbidden, 404 missing), one response carries two bits
and the loop can test four hypotheses per request; enumerate what it can emit before assuming one.

**Dies when.** Every input collapses to one class (the fixed 400 with a thirteen-byte body in
given-003), a WAF answers 403 to anything payload-shaped, or a proxy normalises statuses. Test the
WAF explanation with a benign but payload-shaped request.

## 2. Error Text and Error Class

**What moves.** The presence, type, wording, field name, position marker or code of an error. Three
sub-channels: error versus no error, one class versus another (syntax, type, constraint), and the
error's content (a duplicate-key value, a path, a stack frame).

**Elicit.** Quote parity is the first probe: one quote errors, two succeed, three error again, which
identifies a string context and a working escape (synack-051). Add a parameter to a generic 500 and
watch the text name the missing input; that is how a missing header was found and satisfied with an
empty value (synack-044). Byte-fuzz between quotes to learn the clause you are inside, which is how
the PostgreSQL case learned it was in ORDER BY (synack-051).

**Measure.** Normalise first: strip timestamps, request ids, trace ids, addresses and user-specific
content, then compare the normalised string and the error code field.

**Resolution and cost.** One request per bit, and more when the error quotes a value, which is why
error-based extraction is the cheapest loop when the engine allows it. DECODE turned type resolution
into a clean two-state oracle after every other channel failed (synack-058).

**Dies when.** One generic error page covers every failure, which the PostgreSQL case names as the
real blocker rather than the injection (synack-051); errors are logged not returned; a WAF replaces
the page; localization changes text between requests. Verify both branches: a `1/0` gadget that
errors on both is not an oracle (synack-051).

## 3. Body Length and Body Shape

**What moves.** Byte length, element count, row count, word count or title. The length column of the
length-filter case ran 422k normal, 33k with a quote, and 422k again with a rebalanced tail, so length
was the injection signal before any oracle existed (synack-029). The dispatch case had no output on
the obvious gadget pair, so length and status carried the verdict (synack-040). The Strapi prefix
oracle needed a measurable difference in length or content per matched prefix, and the record lists
its absence as why the oracle would not work (vendor-015).

**Elicit.** True twin and false twin, three baselines each. Normalise dynamic regions first: CSRF
tokens, timestamps, adverts, request ids and cache busters all move length per request.

**Measure.** Exact byte length after decompression, plus structural counts. Prefer the structural
count: JSON elements, rows or list items are far more stable than bytes.

**Resolution and cost.** One to two bits per request. Length becomes ordinal when the body contains
derived data, for example a masked value whose rendered length leaks the secret's length; a few
requests then deliver the shape the extraction loop needs.

**Dies when.** Compression makes length a function of content and entropy; chunked framing splits or
pads; the template has variable slots; a response cap makes every long body identical. Compare ten
identical baselines and require a payload delta of at least twice the observed oscillation range and
32 bytes.

## 4. Validator and Framing Headers

**What moves.** `ETag`, `Last-Modified`, `Content-Length`, `Location`, `Set-Cookie`, `Vary`,
`Content-Type`, `Content-Encoding` and cache headers. The 2025 review lists ETag length leaks among
the year's finalists and puts headers on the observable inventory next to status and length
(vendor-005).

**ETag as an oracle.** An ETag is a validator computed from the representation. When it changes while
the body stays identical, it tells you about something the body hides: a server version, a hash, a
content-derived length. Two useful forms:

- Differential: identical body, different ETag for the twins. One request per bit with no
  dynamic-content problem, because you compare the validator and not the payload.
- Conditional: send `If-None-Match` with a candidate ETag. `304 Not Modified` means the candidate
  matched, `200` means it did not, which turns the validator into a guess-confirmation query.

**Last-Modified as a state bit.** A write updates the validator even when the read path hides the
write. Second resolution, so use it to answer "did the action take effect", not to extract bytes, and
control for servers that stamp the header per request.

**Measure.** Capture every header by name, because cache and proxy vendors add their own (`X-Cache`,
`CF-Cache-Status`, `Age`, `X-Served-By`), and compare across the twins with the body held identical.

**Dies when.** Validators are recomputed per request, a CDN strips or rewrites them, a weak ETag
implies semantic rather than byte equality, or the header is identical for every user by design.

## 5. Ordering, Permutation and Sequence

**What moves.** The order of records, keys, responses or events. The Project Zero work made this a
first-class channel: pointer-keyed structures leak which bucket a secret key lands in through
iteration order, and the takeaway is to diff two responses for permutation rather than content
(vendor-014). The timing research replaced absolute latency with response order, placing two requests
in one TCP packet so the order of the responses is the measurement (vendor-003).

**Elicit.** Compare the same collection under the true and false twins and diff only the ordering.
For the paired form, send two requests that differ by one condition in a single flight and read which
responds first. For a sequence channel, place your own marker events around the target event.

**Resolution and cost.** A two-item comparison is one bit. A full permutation of n items carries up to
log2(n!) bits, which is why a sort-order oracle is worth building when the application will not
answer a direct comparison. The paired form needs one connection and one flight.

**Dies when.** The application sorts before output, the takeaway stated in the same Project Zero
piece; pagination reorders across requests; the query plan changes order for unrelated reasons. Check
stability across ten identical requests before using it.

## 6. Cache State

**What moves.** Hit versus miss, and with it `Age`, `X-Cache`, cache vendor headers and response
time. The cache research states the method: run the non-cacheable baseline first so the hit and miss
comparison means something, then confirm by caching a uniquely identifiable response and reading it
from a second client (vendor-001).

**Elicit.** Request the resource once with a cache buster and once without, then from a second client.
If the second client reads a response carrying data you injected, you have an oracle and an impact,
which is the cross-client confirmation the cache-key case required (synack-024).

**Resolution and cost.** One bit per request for hit versus miss, plus a persistence dimension: a
stored response is an oracle that outlives the request that created it. This rung turns a one-bit
leak into a cross-user read, and it is why a marker read on the second request may be your own entry.

**Dies when.** The cache keys the parameter you vary, forcing a miss; each user has a private cache;
the origin sends no-store; tiered caches answer differently. `X-Cache` absent is not proof of no
cache; check `Age`, timing and a second client (vendor-001).

## 7. Out-of-Band DNS and HTTP

**What moves.** Whether the target's infrastructure contacted a name or URL you control. It is the
highest-confidence binary channel: a hit inside the window, on your token, from an address that is
not your egress, cannot be produced by a cache or a coincidence. The door-control case used it after
timing proved execution but could not return output, and the command's stdout arrived as the first
label of a DNS query (given-009). The SSRF case used the same channel and got more than a hit: the
bearer token the server attached to its outbound call (synack-025).

**Elicit.** Put the token where the sink resolves, fetches, parses or executes it: hostname for DNS,
full URL for HTTP, DTD reference for XML, substitution for a shell. Use two tokens per claim, because
one callback can belong to another test or a crawler.

**Measure.** Hit presence, protocol, host or path, source address, timestamp. For DNS the source is
the recursive resolver, not the target, and names are case-insensitive, so randomised 0x20 casing is
encoding, not corruption (given-009).

**Resolution and cost.** One bit per token for presence; with data in labels or paths it becomes a
data channel of 63 bytes per DNS label, one datum per query, sequenced per chunk. Token and label
mechanics belong to `blind-evidence-and-exfil`; the harness only decides whether this rung is cheaper
than an in-band channel.

**Dies when.** Egress is filtered. Test DNS and HTTP separately, since a target that blocks HTTP
egress frequently still resolves names, which is exactly the case given-009 makes. Also dies on
resolver caching, tokens that expire before the queue drains, and your own egress in the hit list.

## 8. Timing

**What moves.** Latency, as a threshold or as a proportional measurement. The door-control case is the
cleanest calibration in the corpus: clean baseline, `sleep 5` at 5.258s, then a prediction that
`sleep 10` would land near ten seconds, which it did at 10.256s (given-007). A conditional sleep then
answered a platform question through the same channel (given-008).

**Elicit.** Baseline, payload, then a doubled or halved payload to establish proportionality. Use a
conditional payload so the false branch returns at baseline and a false positive needs both a stall
and a correct condition. Amplify with heavier work when the effect is too small to threshold
(vendor-003).

**Measure.** Wall-clock from the last request byte to the first response byte, on a reused connection,
same account and path. Calibrate with ten to thirty samples per branch and compare medians and tail
spread; the timing research uses the bottom quartile of at least thirty samples when absolute time is
the only option and prefers response order when it can (vendor-003). Below roughly ten milliseconds
the scheduler and the network dominate.

**Resolution and cost.** One bit per calibrated measurement after amplification. The difficulty is
that extraction cannot afford thirty samples per bit, so the calibrated threshold becomes a fixed
decision rule and every ambiguous sample is repeated, never guessed.

**Dies when.** Jitter rivals the effect, a WAF tarpit delays payload-shaped input, a cache replays the
fast response, work happens after the response is sent, or the delay lives in the response parser
rather than the backend. The redaction test is clean: if the differential vanishes when the response
is redacted, the delay was in parsing (vendor-003).

## 9. State Delta and Second-Order Observables

**What moves.** The server's stored state. This is the strongest rung because it is simultaneously an
oracle and the impact: the balance changes, the order exists twice, the object is readable. The
financial race proof measured accepted state changes rather than latency and then proved the
corrupted value was authoritative with one ordinary follow-up action (synack-067).

**Elicit.** Perform the action under the true condition, then read state through an ordinary endpoint:
list, detail, export, count, audit, notification. The bracket method turns guessing into fencing:
create one object before and one after the target and the interval is your search space (synack-066).
For divergence bugs, create the intent, mutate through a different surface, then complete and
reconcile (synack-045).

**Resolution and cost.** One bit or more per request, and the observation is durable, so a failed
request costs only time. Remember that a validated-and-rejected request can still have written
something, which is the rejection-is-not-non-execution trap (given-004).

**Dies when.** State is eventually consistent beyond your window, the read path is authorized
differently from the write path, timestamps are coarser than the test, or your test account's state is
not the state the impact needs.

## 10. Client-Side and Cross-User Channels

The harness consumes these and does not own them. The 2025 review put a cross-site ETag length leak
among its finalists (vendor-005); mechanics, browser behaviour and constraints live in
`xs-leaks-client-side` and `compression-side-channels`, with `cache-poisoning` and
`web-cache-deception` covering cache key and cross-user effects. Reach for them when the secret is
rendered to a victim and the only observable is the victim's browser: frame counts, error events,
load timing, resource size, ETag length or cache state.

## Observable Inventory Pass

Run this once per endpoint before choosing a channel. It takes about ten minutes and prevents the
most expensive error in this skill, which is building a loop on the wrong observable.

1. Three unmodified requests: status, every header, length, hash, wall time. That is the baseline.
2. Build the true twin and the false twin, three requests each.
3. Diff the three sets field by field: status, header by header, length, hash, first differing byte,
   chunk boundaries, ETag, Last-Modified, Location, Set-Cookie, cache headers.
4. Normalise the dynamic fields and re-diff, so what remains is a candidate channel.
5. Re-read the effect through every other path that might expose it: list, search, export, feed,
   thumbnail, render, notification, audit log.
6. Grade each candidate A, B or C and note requests per bit, then choose the highest grade that
   survives the negative control and record its calibration numbers before the loop starts.

## Degenerate Channels

| Symptom | Meaning | Action |
|---|---|---|
| twins identical | no channel at this position | climb down a rung or test another observable |
| both twins move | the channel measures payload shape, not the predicate | add a shaped-but-benign control |
| moves on the first request only | cold start, cache fill, connection setup | discard the first sample of each block |
| moves with time of day | load or neighbour noise | re-baseline per window |
| moves for every malformed input | WAF or generic error path | separate inspection from execution |
| converges to a string that fails the whole-value check | escaping, collation or padding error in the loop | rebuild the loop from the escape table |
| one bit off the expected value | quantised channel or comparator off-by-one | verify the comparator on two known characters |

## Multiple Channels at Once

When more than one rung works, run the cheapest as the primary and the second as a verification
channel at a sparse cadence, for example one request in fifty. That catches a drifting baseline early
without paying the second channel's full cost, and it produces the second-channel agreement the
evidence bar asks for. A second channel that disagrees is information: either the loop is wrong or
the environment changed mid-run.

## Corpus Basis

Ids cited here are from WRITEUP-CORPUS.jsonl; the full id, source id and URL table is in the Corpus
Basis section of `SKILL.md`, and each record's URL is in the corpus file itself.

- given-003, given-004: flat response layer, rejection is not non-execution.
- given-006, given-007, given-008, given-009: identical body, proportional timing, conditional
  platform bit, out-of-band channel and casing.
- synack-005, synack-020: timing as a port oracle, inverted direction, callback is contact.
- synack-017, synack-023, synack-024, synack-025: framing and artifact observables, cache and
  out-of-band verdicts.
- synack-029, synack-033, synack-040, synack-044, synack-045: status and length differentials,
  determinism test, error text, state divergence.
- synack-051, synack-058, synack-066, synack-067: quote parity, 200 versus 500, status sort over a
  band, state delta. vendor-001, vendor-003, vendor-005, vendor-014, vendor-015: cache, timing
  statistics, observable inventory and ETag leak, ordering, prefix operator.
