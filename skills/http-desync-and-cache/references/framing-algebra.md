# Framing Algebra: Exact Bytes, Offsets, and What Each Probe Proves

Companion to `SKILL.md`. Every probe is a pair: a carrier request you send, and an
observation request on the same connection whose response tells you what the parsers did.
The carrier response alone proves nothing.

Rules used throughout: `\r\n` is written explicitly (a line break is two bytes); a chunk
size is hex, then CRLF, then that many bytes, then CRLF; `Content-Length` is computed from
the exact body bytes you send, never from source text; every probe carries a unique path or
cookie marker; and a `400`/`411`/`417`/`501`/`505` reject body identifies the parser that
handled the bytes, which is topology information even when the probe fails.

## The four length models

Four length models exist: explicit `Content-Length` (bytes after the count are the next
request), chunked (bytes after the terminating chunk are next), implicit zero (a bodyless
method or a hop that ignores the body leaves the declared body as the next request), and H2
stream length (DATA plus `:content-length`, where the downgrade decides what H1.1 sees).
Classic pairs use the first two; newer variants pair one with implicit zero (CL.0, 0.CL,
TE.0) or with H2 (H2.CL, H2.TE, H2.0).

## CL.TE: timing and prefix

Assumption: both hops use `Content-Length`.
```
POST /obs-clte HTTP/1.1
Host: example.target
Content-Length: 4
Transfer-Encoding: chunked

1
A
```

Body is `1\r\nA\r\n` (five bytes) against a declared four. The front end forwards four
bytes and considers the request complete; the origin reads chunked framing and waits for
the CRLF that terminates the chunk, then for the next size and the `0`.

Signal: delay or no response until close. A delay identical for `Content-Length: 4` and
`: 7` is a fixed timeout, not parsing. An immediate `400` is a reject, not a desync.

Prefix form, once timing is confirmed. The body becomes a complete request whose declared
length is the block:

```
POST /obs-clte2 HTTP/1.1
Host: example.target
Content-Length: 5
Transfer-Encoding: chunked

4b
POST /obs-clte2-probe HTTP/1.1
Host: example.target
Content-Length: 0

0
```

Signal: the observation response answers `/obs-clte2-probe`, or returns a `404` naming it.

## TE.CL

Assumption: both hops use chunked.
```
POST /obs-tecl HTTP/1.1
Host: example.target
Content-Length: 6
Transfer-Encoding: chunked

0

X
```

The front end honours chunked and forwards `0\r\nX`; the origin honours `Content-Length: 6`
and waits for a sixth body byte. Add one byte to complete the read and the rest becomes a
request.

Signal: timing inverted relative to CL.TE, or a sliced request on the observation response.

## TE.TE obfuscation ladder

Assumption: an obfuscated `Transfer-Encoding` normalises identically on both hops. Find a
spelling one honours and the other does not.

Spellings to try: `xchunked`, `chunked ` with a trailing space, ` : chunked` with a space
before the colon, `:\tchunked` with a tab, `gzip, chunked` (first or last list token wins),
and duplicate lines (duplicate handling differs). Send each with a CL body and compare
timing against a no-TE baseline: CL.TE timing means that spelling reduced the pair to
CL.TE, TE.CL timing the other way. Record the exact spelling; fixes are spelling-specific
and usually partial.

## TE.0

Assumption: `Transfer-Encoding` forces every hop to read a body. A front end that sees TE,
rewrites the body as non-chunked and forgets `Content-Length` leaves the origin reading
zero.

```
OPTIONS /obs-te0 HTTP/1.1
Host: example.target
Transfer-Encoding: chunked

41
POST /obs-te0-probe HTTP/1.1
Host: example.target
X-Test: y

0


```

Rules that separate a hit from noise: chunk size is hex (`41` is 65 decimal); two blank
lines follow the terminating `0`; no library may adjust `Content-Length`; vary the method,
since the published TE.0 case was `OPTIONS`-only and `POST`/`GET` behaved differently.

Signal: a follow-up response answers the smuggled request, or a redirect chain points
somewhere you did not ask. A `Location` change alone is a valid observation.

## CL.0

Assumption: the back end consumes a declared body. It does not when it answers first: a
static file, an early redirect, an authorization rejection, a `HEAD` handler, or a path the
front end routes to a bodyless subsystem.

```
POST /static/obs-cl0.js HTTP/1.1
Host: example.target
Content-Length: 53

GET /obs-cl0-probe HTTP/1.1
Host: example.target

```

The declared length equals the smuggled block's byte length. The front end forwards 53 body
bytes; the back end answers the static path and leaves them buffered, where they become the
next request. Signal: the observation response answers `/obs-cl0-probe`, or is a `400`
quoting that request line. Path choice matters more than payload: the early-answer path is
the prerequisite.

## 0.CL and double desync

Assumption: a body the front end never counted cannot reach the back end as a body. When
the front end frames the request as implicit zero and the back end still finds a
`Content-Length`, the back end waits for bytes that the next request supplies.

Signal: the next response is delayed by exactly the prefix the next request provided, or
the next request is sliced: a `405`/`400` naming a path fragment you recognise.

Single 0.CL is often not weaponisable. Convert it into CL.0:

1. Send the 0.CL carrier, leaving the back end waiting for a body.
2. Measure the request you want the back end to read as that body, as bytes.
3. Send it, so the back end's read ends exactly at its last byte.

```python
inner = "GET /obs-0cl-probe HTTP/1.1\r\nHost: example.target\r\n\r\n"
print(len(inner.encode()), repr(inner))   # offset to declare
```

Two failure modes dominate: a wrong offset (back end ends mid-header and the next response
is a `400`) and a request that is not byte-identical to what you measured. Print `repr()`.

## Expect-based desync

Assumption: `Expect` is inert metadata. It changes when a body is read, and it can decide
which response block a proxy believes it is reading.

```
POST /obs-expect HTTP/1.1
Host: example.target
Expect: 100-continue
Content-Length: 56

GET /obs-expect-probe HTTP/1.1
Host: example.target

```

Obfuscated form: `Expect: y 100-continue`, which some front ends treat as unknown and some
back ends treat as `100-continue`. Three impacts: the body is framed one way by the front end
and another by the back end (a free CL.0 or 0.CL shape); the front end answers `Expect` while
the back end still waits (a 0.CL gap); or response-header removal is bypassed, so headers the
edge normally strips appear because the edge read the interim `100` block, not the final
response.

Detector without a payload: `Expect: asdf` on a normal request. `417 Expectation Failed`
proves a parser implements the header; `200` proves it is passed to something that ignores
it.

## CRLF-powered CL.TE

Assumption: header injection needs control of a header value. The stronger version needs a
path or cookie that a proxy decodes before use, such as `proxy_pass ...$uri` or a session
cookie a balancer copies into headers.

```
GET /x%0d%0aTransfer-Encoding: chunked HTTP/1.1
Host: example.target
Content-Length: 54

GET /obs-crlf-probe HTTP/1.1
Host: example.target

```

The front end sees a clean `Content-Length` request; the origin sees the injected
`Transfer-Encoding` and parses the body as chunked. One injected header suffices.

Detection companions: `505 Version Not Supported` and `501 Not Implemented` identify old
parsers, and `Expect: asdf` identifies `Expect` support, which the published research used
alongside the injection. Reverse desync (injected response header) needs `Location`-shaped
control and a redirect handler; test it only where redirects are in scope.

## Trailer merge: TE.TR, TR.MRG, TRAIL.TERM

Assumption: trailers are ignored metadata. RFC 9112 permits merging trailer fields into the
header section after dechunking, so a merging back end turns post-body fields into headers;
a back end that starts a new message turns them into a request.

```
POST /obs-tr HTTP/1.1
Host: example.target
Transfer-Encoding: chunked

0
X-Merge: 1
Transfer-Encoding: chunked


```

Read the response for a merged header (reflection of `X-Merge`, changed access decision,
influenced cache header) and send an observation request to see whether the trailer block
started a message. Documented broken shapes to try: a colon-less trailer line that ends
parsing early, a trailer named as a framing header, and a lone `\n` in the trailer section
(TRAIL.TERM), which smuggles a one-line payload where one hop ignores the bare LF.

## Funky chunks

Assumption: chunk boundaries are parsed identically when no CL/TE conflict exists.

Shapes to try: TERM.EXT (`2;\nxx\r\n45\r\n0\r\n\r\nGET /two...`, a chunk extension
with a bare LF), TERM.SPILL (`5\r\nAAAAA\rX2\r\n45\r\n...`, a missing CRLF after data
spilling into the next size), SPILL.TERM (the size line ends early and the payload
continues), an overread (data longer than declared, the extra bytes shaped as a request),
and TRAIL.TERM (a lone LF in the trailer area). Detection is delay-first, then a prefix:
one hop waits or reads a different byte count, so the timing and echo probes both apply.
Report the exact shape; a fix that normalises one pattern leaves the family open.

## 2026 trigger families

Requests that look clean and still desync.

Triggers: HTTP/1.0 plus `Transfer-Encoding: gzip` (some parsers ignore TE on 1.0 and read
CL), `multipart/byteranges` as a CL.0 body (multipart framing consumed by the front end
only), dual matching `Content-Length` (hops disagree on rejecting or prioritising
duplicates), `CONNECT host:443` followed by request bytes (tunnel setup and framing share a
connection), and an `HTTP/5.1` version string embedded in a body, where a `505` for it is
the cheapest proof that a smuggled block reached a parser: the request need not succeed,
only produce a version-specific error.

## H2.CL and H2.TE

Assumption: H2 framing is immune to H1.1 framing headers. It is, until the edge translates
upstream.

For H2.CL: HEADERS with `content-length: N` and DATA whose total differs from N. The edge
must choose which becomes the upstream `Content-Length` and which becomes bytes.

For H2.TE: put `transfer-encoding: chunked` in the H2 field set (forbidden by
specification, which is the point) with DATA shaped as a chunked body containing a complete
request after the chunk terminator.

Signal: the observation response answers a path sent only inside DATA, or the origin returns
an H1.1-shaped parse error for bytes the edge believed were a body.

## H2.0 and tunnelling

On an early-answer path a valid H2 request's DATA is not consumed: send `GET /obs-h20-probe
HTTP/1.1` plus host and a blank line as DATA, then an ordinary request, and read whether
the follow-up changes. Tunnelling: place a complete request after an early chunk terminator
in one H2 request, or send an outer `HEAD` with non-zero `Content-Length`, and look for a
second H1.1 status line inside the single response body.

## H2 pseudo-header and header-name injection

Assumption: `:path` and `:authority` are validated as values, so CRLF cannot appear. The
downgrade writes them into the H1.1 request line, where CRLF is a delimiter.

Inject CRLF or a bare LF into `:path` (a new header or request line), CRLF into
`:authority` (a second header or request line), or a space or colon into a header name; a
CRLF in a header value is legal in H2 and a delimiter in H1.1. Send raw frames with `node`'s
`http2` (see `SKILL.md` Step 5). An origin `400` quoting a header you never sent is direct
proof that the manufacturing worked.

## Pause-based and browser constraints

A pause can decide a boundary: send headers with `Content-Length` larger than the body,
sleep past the front end's read timeout, then send the remainder; if the front end answers
while the back end still waits, the pause created the disagreement. A browser cannot set
`Transfer-Encoding`, duplicate most headers or send bare LF, so client-side work keeps
CL.0, 0.CL and H2 and drops TE.TE and TE.CL.

## Offsets and arithmetic that goes wrong

Byte length is not visual length: a shell heredoc may not deliver the escapes you expect,
so measure with python and print `repr()`. The terminating chunk `0\r\n\r\n` is part of
the stream, and a smuggled block's length includes its final CRLF pairs.

## Reading responses as a parser signal

A second status line inside one body means two responses for one request (tunnelling or
stacking); a response that answers a path sent only in a body proves the body reached a
parser as a request; a `400` quoting a smuggled request line or a `505` for an embedded
version proves a parser saw your block. Identical timing for different lengths is a fixed
timeout; a delay scaling with `Content-Length` is a hop waiting for exactly that many bytes;
headers the edge normally strips point at an `Expect`-based response-boundary effect.
