# Signing, Crypto and Protocol Recovery

The client-side half of signed-request work: find the signer, recover its algorithm
and key, rebuild it, then use it to learn what the server actually verifies. The
verifier-side matrix (canonicalisation differentials, replay, nonce scope, mTLS) is
`request-signing-replay`; the replay client is `traffic-to-client`; naming a scheme
at runtime is `js-runtime-audit` Phase 9. This file does not repeat those.

The loop in five lines: capture one valid pair and hash the artifact; find the value
that changes with the request and walk back to the function that computes it; name
the primitive from output shape and behaviour and the key from where it is read;
rebuild and match byte for byte; mutate one field at a time, first with the old
signature then re-signed, and read the delta as the signed set.

## 1. Locate the signer from the wire

Inventory every varying value in the captured request: headers that look opaque,
query parameters with no obvious meaning, body fields with fixed-length or
base64-looking values, cookies minted after a challenge script. Classify session
state (stable, echoed from a login or mint endpoint) versus derived-per-request
(changes with body, path or time). Two derived values in one request (header plus
body field) are independent; only one is usually checked.

Search in this order: the literal header or parameter name from the capture; the
primitive vocabulary (`sign`, `signature`, `hmac`, `digest`, `sha`, `md5`,
`subtle`, `createHmac`, `CryptoJS`, `HmacSHA`, `signMessage`); the canonicalisation
vocabulary (`canonical`, `sorted`, `join`, `encodeURIComponent`, `JSON.stringify`,
`URLSearchParams`); the request builder (`interceptors`, `beforeSend`,
`transformRequest`, `setRequestHeader`, `request.use`); the key vocabulary
(`secret`, `key`, `salt`, `appKey`, `clientSecret`, `__ENV__`, `config.json`).

Interceptor patterns by stack: `axios.interceptors.request.use(fn)`, a fetch wrapper
that merges headers before `fetch`, an Angular `HttpInterceptor`, a generated SDK's
`middleware`, an OkHttp-style `Interceptor` in a mobile client, a `requests.Session`
hook in Python. The signature is attached in one place; find it and the rest is a
backwards walk.

## 2. Identify the primitive

Read the output first; length and alphabet narrow the candidates before code.

| Shape | Candidate |
|---|---|
| 32 hex | MD5, or a 16-byte MAC as hex |
| 40 hex | SHA-1 |
| 64 hex | SHA-256 |
| 44 chars base64 | 32 raw bytes (SHA-256 or HMAC-SHA256) |
| 88 chars base64 | 64 raw bytes (SHA-512 or HMAC-SHA512) |
| three dot-separated segments | JWT: decode the header for `alg`, never trust it alone |
| `AWS4-HMAC-SHA256 Credential=... Signature=...` | SigV4: scope plus signature |
| length a multiple of 16, body unreadable | block cipher over the body (AES-CBC/ECB) |
| 12 or 24 bytes plus ciphertext | AEAD (AES-GCM, ChaCha20-Poly1305) |

Then test behaviour. A pure hash or MAC gives identical output for identical input
twice. A value that changes every send contains a nonce or timestamp; diff two
captures and subtract it. A truncated MAC still shows avalanche: one input bit
flips every output byte.

Hash versus HMAC: a plain hash has no key, so the same message in two sessions with
different secrets yields the same output; an HMAC differs. If every session gets its
own value for identical input, either the key is session-derived or a timestamp is
inside the message; separate those by sending twice in the same second and varying
the session.

Library tells survive minification: CryptoJS (`HmacSHA256`, `enc.Base64`), WebCrypto
(`crypto.subtle.sign`, `digest`), `sjcl`, `forge`, `tweetnacl`, `jsencrypt`, `aws4`,
`@aws-sdk/signature-v4`, `jose`. Algorithm constants also survive: MD5 IVs
(`67452301`, `efcdab89`), SHA-256 IVs (`6a09e667`, `bb67ae85`), the AES S-box start
(`63 7c 77 7b`), the ChaCha20 sigma (`expand 32-byte k`). Grep for them.

## 3. Recover the key material

Where keys come from, in rough order of frequency: a literal in the bundle; a boot
config fetched before first use (`/config.json`, `/env.js`, `window.__CONFIG__`); the
string table after deobfuscation; a server mint endpoint; a derivation from app id,
package name or version; a device or install value; a WASM data segment; a platform
keystore or TEE (not extractable).

Get the encoding right, because a near-match is almost always this: the key may be
the UTF-8 string, its hex decoding, its base64 decoding, or a hash of it. Try all
four against the captured pair before touching the algorithm, and the same for the
message bytes.

Derivations to expect: `HMAC(key, appId + secret)`, `SHA256(secret + timestamp)`,
`PBKDF2(password, salt, iterations)`, and legacy `AES-256-CBC` with
`sha256(appSecret)[:16]`. Reproduce the derivation, not the final value, so the
signer survives session changes. Record only a fingerprint (`sha256` of the bytes)
and the source; the key belongs in the local signer script, never in a fact, report
or message.

## 4. Canonicalisation: where reproduction fails

Primitive and key right, output still wrong means the preimage is wrong.

| Symptom | Cause |
|---|---|
| correct only for an empty body | body hashed as raw bytes versus re-serialised JSON with other key order or spacing |
| correct only for GET | method or path prefix missing |
| constant offset every time | salt, app id or version prepended or appended |
| alternating success | timestamp or nonce inside the message |
| last bytes differ | `%20` versus `+`, uppercase versus lowercase hex |
| only some params matter | sorted subset, whitelist, or empty values dropped |
| header-derived value never matches | `Host`, `Content-Type` or a UA is in the preimage |

Print the preimage from the client at the breakpoint instead of guessing. One
capture of the exact string-to-sign resolves every row above in one step and is
cheaper than three rebuild attempts.

## 5. Rebuild and validate

```python
def sign(method, path, raw_body, ts, key):
    body_hash = hashlib.sha256(raw_body).hexdigest()
    msg = f"{method}|{path}|{body_hash}|{ts}".encode()
    return base64.b64encode(hmac.new(key, msg, hashlib.sha256).digest()).decode()
```

Three tests before anything else: the captured pair reproduces exactly; the same
input twice is deterministic (or the nonce source is named and modelled); one
unrelated field changes the output in the expected direction. A rebuild that matches
one request by coincidence fails on the next body.

Keep the raw bytes of the captured body beside the signer: most reproduction bugs
come from re-serialising before hashing. If the client signs parsed JSON,
canonicalise with the same rules; `sort_keys=True` and tight separators are a guess,
not a default.

## 6. Learn the signed set by tampering

One field at a time, two runs: original signature kept, then recomputed.

| Old signature | Re-signed | Conclusion |
|---|---|---|
| rejected | accepted, effect changes | field signed, rebuild correct, server executes the change |
| rejected | accepted, no effect | field signed, server ignores it (dead parameter) |
| accepted | accepted, effect changes | field not signed, server trusts it: finding direction |
| accepted | accepted, no effect | field ignored by the server |
| rejected | rejected | rebuild wrong, or another control rejects first |

Cover at minimum: method; path and prefix; each query value and its order; duplicate
keys; each body field and the body as a whole; `Content-Type`; `Host`;
`X-Forwarded-*`; an empty body; a trailing `&`. Then the cheap control tests: replay
after the timestamp window, with a stale nonce, with a future timestamp, from a fresh
session. These belong to `request-signing-replay`, but they feed the signer model: a
timestamp accepted with any value means the server binds nothing.

Decorative signature is the common outcome. A mutated request accepted with the
original signature means the server checks presence only, or verifies with a key
every client has. Either is a finding when it reaches a state the caller should not
reach, and never a finding on its own.

## 7. HMAC, encryption and JWT specifics

- HMAC: message bytes matter always, block size only when the implementation is
  wrong. Check double hashing (`HMAC(key, hex(HMAC(...)))`), truncation (first N
  bytes, re-encoded) and HMAC-over-hash versus HMAC-over-body.
- Body encryption: identify the mode by behaviour. CBC with a fixed IV repeats
  ciphertext for repeated plaintext; a random IV changes block one every time; ECB
  repeats 16-byte patterns inside the ciphertext. The IV is often prepended, and an
  IV zero on disk is filled at runtime: read it from the live process once.
- JWT: a client-signed JWT (`alg` HS256, key in the bundle) is a client-side
  credential and usually a real finding when it authorizes anything server-side. A
  server-signed JWT is session state: test the claims, not the signature.
- SigV4: reconstruct the canonical request and signing key only when the secret is
  client-side. A server-issued temporary credential is the normal case.

## 8. Proof of work

A PoW challenge is a hashcash loop: the server issues a challenge and a difficulty,
the client finds a nonce whose hash has N leading zero bits or hex characters, and
submits the solution. Locate the challenge endpoint, read the loop bound or the
comparison from the bundle, and solve once to measure the cost per request.

If one solve fits the budget, the PoW is testable and can be automated; if difficulty
scales with request volume, it is a rate limit and automating it is abuse. Record
difficulty, solve time and accept/reject behaviour. A PoW token accepted from another
session or replayed is a finding direction, not a bypass to report alone.

## 9. Anti-bot and transport fingerprints

| Class | Tell | Reproducible? |
|---|---|---|
| vendor sensor cookie/token | `_abck`/`bm_sz`, `_px*`, `datadome`, `x-kpsdk-*`, `cf_clearance`, TSPD | no, usually out of scope |
| proof of work | challenge endpoint plus solver loop | maybe; cost decides |
| challenge-capable token | third-party captcha or enterprise token | only through the vendor flow |
| TLS/HTTP2 fingerprint | accepted only over the client's handshake shape | not from Python; the browser is the transport |
| device fingerprint | canvas, WebGL, audio, sensor values | sometimes; bound values stay bound |

The validation test is the same for every class: send with the token removed, stale
from the same session, minted for another account, and from a fresh cookie jar. All
accepted means telemetry; only same-session accepted means the server binds it, so
test cross-user replay; only a fresh token accepted means enforced, a wall unless the
program includes bot-mitigation testing.

A request that validates the TLS handshake or the HTTP/2 frame shape cannot be
reproduced from a Python `requests` client however correct the header is. The honest
options are the real browser (`browser_session`), the vendor's SDK, or recording that
the surface is not testable. Do not report "bypassed anti-bot" as a finding; the
report is whatever access the control was protecting.

## 10. Protobuf and gRPC without a compiler

`protoc` and `grpcurl` are absent; decode by hand. A field is a varint tag
`(field_number << 3) | wire_type` plus a payload: 0 varint, 1 fixed64, 2
length-delimited, 5 fixed32. Walk tags in Python, print field numbers and hex
payloads, and recurse into length-delimited fields that parse as valid tags. Never
re-encode a value under a different wire type; the call is dropped without a useful
error.

Schema recovery: generated `*_pb.js` or `*_grpc_web_pb.js` names the service, method
and every field number in its serializers, the schema without `protoc`. Field numbers
plus captured values are enough to mutate a message.

gRPC-Web framing: `application/grpc-web+proto` or `application/grpc-web-text`
(base64), `X-Grpc-Web: 1`, and a 5-byte frame header (1 compression flag byte,
4-byte big-endian length) per message, with trailers as a frame whose flag byte has
the high bit set. Recompute the length after every edit; a stale length is the usual
opaque failure.

Without `grpcurl`, reflection is a raw call on
`grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo`; if enabled, a
hand-built request enumerates methods and schemas. If disabled, the client artifacts
are the only schema source.

## 11. WebSocket schemas

Recover the auth model first: cookie at handshake (common), token in the query,
`Sec-WebSocket-Protocol` carrying a token, or a first message that authenticates the
connection. A handshake-authenticated socket often has no per-message authorization;
that is a `websocket-security` question once frames can be built.

Schema recovery is observation plus diffing: one message per type, compare
successive frames, write down keys, types and required fields. JSON frames need only
a key inventory. Binary frames need a framing hypothesis: length prefix width and
endianness, opcode or type byte, sequence counter, found by which bytes stay constant
across messages of one type and confirmed by re-encoding a captured frame
byte-identically before mutating. `permessage-deflate` (RSV1 set) means compressed:
disable the extension client-side or inflate with raw deflate.

Correlate request and response frames by the id or counter both directions carry;
find it, send a mutated request with a fresh id, read the matching response.

## 12. MessagePack and custom binary

MessagePack: fixmap `0x81`-`0x8f`, fixstr `0xa0`-`0xbf`, `0xc0` nil, `0xcc`/`0xcd`
integers, arrays from `0x90`; decode the subset in use. Custom binary: capture two
messages of one type, diff the bytes, locate magic, length, sequence and checksum by
what stays constant, then write a struct parser and re-encoder, round-trip a captured
frame byte-identically, then mutate.

Batching is a first-class surface: an operations array or `multipart/mixed` body
usually applies authorization per operation, and mixed-identity batches are a classic
gap. Decode the envelope, mutate one operation, hand to `api-security`.

## 13. Validation and stop rules

Reproduction is proven by one captured pair matched byte for byte plus one
independently generated request the server accepts. The signed set is proven per
field by the tamper matrix, never by reading code.

Stop when the request is reproduced (hand the signer to authorization testing); when
only a fingerprint is needed; when the server validates less than the client signs
(the gap is the finding direction, test with `request-signing-replay`); when the
signer is attestation-bound, TEE-backed or inside a VM with no oracle; when anti-bot
is enforced and out of scope; or when two rounds produced no new artefact.

Write the result into the shared artefact record: artifact hash and source, captured
pair, primitive and canonical template, key source and fingerprint (never the key),
reproduced status, signed and unsigned field sets with per-field evidence,
confidence, and the stop verdict. That record is what the next round or owner reads
instead of repeating the work.
