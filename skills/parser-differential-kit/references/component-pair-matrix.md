# Component Pair Matrix

Companion to `SKILL.md`. This file answers one question: given two components in a request path,
what do they disagree about, how do you make that disagreement visible with one variable, and where do
you read the answer. Mechanisms, payload grammars and impact belong to the owner skills; only the pair
and the probe are here.

A pair is a hypothesis, not a finding. Write it as: left component, right component, the axis they
disagree on, the one variable that separates them, and the observer that would show it. If any of the
five is missing, the pair is not ready to probe.

## How the Matrix Is Read

- **Decides** is the security question the component answers. That is what a differential must
  subvert, not what the component does in general.
- **Normalizes** is what it does to the bytes before answering. Two components that normalize
  different families, in a different order, or at a different depth will disagree.
- **Fingerprint** is how you know the component saw your bytes at all: a header, an error shape, a
  decode result, a routing decision. A pair you cannot fingerprint is a pair you cannot attribute.
- **Probe** is the one variable. Everything else in the request stays at R0.
- **Read at** is the observer. A response body is the weakest observer; a second position is the one
  that turns a divergence into evidence.

Adjacent hops decide. With browser, edge, WAF, proxy, app server, framework, ORM and storage in one
path there are many combinations, but only the components that both touch the same bytes at the same
boundary can disagree about them: browser to edge, edge to origin, WAF to framework, framework to
driver, driver to database, writer to reader. Far-apart pairs disagree only through a stored or
re-serialized intermediate, which is the replay configuration in `SKILL.md`.

## 1. Browser

- **Decides:** origin and same-origin policy, cookie scope and which cookie wins, cache eligibility
  and revalidation, whether a URL navigates or executes, which response bytes get parsed as which
  document type, CSP enforcement.
- **Normalizes:** backslash to slash in special schemes, dot segments, percent-encoding, scheme and
  host case, IDNA to punycode, default port removal, leading and trailing whitespace in a URL,
  compatibility codepoints in some paths, HTML tree construction with error recovery and foster
  parenting.
- **Fingerprint:** a rendered DOM rather than a raw response, the origin string in a page, which
  cookie was sent, a cache hit on navigation, the difference between `innerHTML` assignment and the
  node that ends up in the tree.
- **Pairs and probes:**
  - Browser versus edge cache key: navigate to a URL that the edge treats as one path and the browser
    as another (dot segments, `%2F`, `;`). Read the body and the cache headers.
  - Browser versus server host allowlist: one host spelling that the browser canonicalizes and the
    allowlist compares as a string (trailing dot, case, IDNA). Read the allowlist verdict.
  - Browser re-parse versus sanitizer parse: assign sanitized markup and compare the serialized result
    with what the sanitizer returned (vendor-006, owner `mutation-xss`).
  - Browser cookie jar versus server header parse: set two cookies with the same name and different
    paths from a position you control, then read which value the server acts on (vendor-011).

## 2. CDN and Edge Cache

- **Decides:** the cache key, cacheability from response headers, origin fetch policy, which
  normalizations happen before keying, whether a path looks static by extension or prefix, image and
  asset proxy allowlists.
- **Normalizes:** dot segments and duplicate slashes (implementation-defined), `%2F` (decode or not,
  and before or after keying), `;` parameters, host case and port, trailing dot, query order and
  parameter order in some products, and selective header exclusion on revalidation.
- **Fingerprint:** `Age`, `X-Cache`, `CF-Cache-Status`, `X-Served-By`, a second fetch by an
  unauthenticated client, a response-time difference that survives repetition.
- **Pairs and probes:**
  - Cache key versus origin router: append one candidate delimiter plus a marker to a known cacheable
    path and compare the stored object with R0 (vendor-001). The marker must not be part of the key.
  - Cache path normalization versus origin decoding: send encoded traversal under a cacheable prefix,
    then read the same URL unauthenticated (vendor-009).
  - Static-prefix rule versus dynamic route: request the dynamic route spelled under the static prefix
    with one dot segment, then check whether the dynamic response was stored.
  - Edge header policy versus browser cache: prime an entry whose response excludes a control header
    from caching, then read it back from a fresh browser context (vendor-028).

## 3. WAF and Bot Management

- **Decides:** allow or block per request, from signatures and rules over a normalized view of the
  request: path, query, headers, and a decoded body if the body type is recognized.
- **Normalizes:** percent-decoding depth (often once), HTML entity decoding, case, whitespace
  collapse, comment handling, charset guessing, parameter parsing with its own duplicate handling,
  header folding, sometimes a second decode after a first pass.
- **Fingerprint:** a block page distinct from the application's error page; a 403 with a product
  header; a request that passes with one spelling and blocks with its synonym; response headers the
  application never sends.
- **Pairs and probes:**
  - WAF versus framework decoder: one payload class member the rule does not name, or one encoding
    depth it does not follow (synack-024, synack-038, synack-069). Layer isolation first: scheme only,
    token only, payload only.
  - WAF versus app-server path handling: one path spelling the rule treats as static and the server
    routes as dynamic (case, `;`, `%2f`, trailing dot).
  - WAF versus cache: a reflected parameter the cache does not key, which makes the WAF's verdict
    irrelevant to other clients (synack-024). This pair is a cache finding, not a WAF bypass.
  - WAF body parser versus application body parser: duplicate keys, a JSON body sent as form, a
    charset parameter the WAF honours and the app ignores.

## 4. Reverse Proxy and Load Balancer

- **Decides:** which backend, route, listener or tenant a request reaches; framing across the hop;
  whether to trust `X-Forwarded-*`, `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Prefix`; whether
  a rule is applied before or after normalization.
- **Normalizes:** RFC 3986 path normalization (dot segments, `%2F`), duplicate slash merging, host
  validation and default port, header folding and duplicate header selection, chunked framing, and
  the request-target form it accepts (origin, absolute, authority, asterisk).
- **Fingerprint:** the proxy's own 400 or 414 body, a `Server` value distinct from the origin's, a
  response header set that changes with the chosen backend, an injected forwarding header echoed in an
  error page.
- **Pairs and probes:**
  - Proxy path handling versus app-server path handling: one spelling of a protected path that the
    proxy normalizes differently from the server (vendor-018, synack-010).
  - Proxy rule versus backend identity: reach the same backend through a route the rule does not
    guard, by listener, host header or direct origin name (vendor-021).
  - Proxy header trust versus framework: one internal header the framework accepts as its own
    (vendor-032).
  - Proxy normalization order versus WAF: same bytes, WAF after normalization and app before it, or
    the reverse.

## 5. App Server

- **Decides:** handler mapping, path parameters (`;jsessionid` and matrix parameters), static versus
  dynamic handling, session lookup, body parsing, whether a URL-decoded `%2F` is a separator, case
  sensitivity for filesystem-backed routes.
- **Normalizes:** path parameters, decoding depth for path and query, character set from
  `Content-Type`, duplicate parameter selection, cookie header parsing, header name case.
- **Fingerprint:** container error pages and their wording, response header order, `Server` and
  `X-Powered-By` values, 400 versus 404 for an encoded separator, session cookie name.
- **Pairs and probes:**
  - App server versus framework: the same query parameter read twice with different duplicate
    outcomes (first versus last) - the grammar inventory is `http-parameter-pollution`, the probe is
    DP-1 in `SKILL.md`.
  - App server versus filesystem: one filename spelling the container canonicalizes and the
    filesystem resolves differently (case, trailing dot, backslash, NUL).
  - App server versus proxy: encoded separator or path parameter as the single variable.
  - App server versus WAF: charset parameter and body type that the two parse differently.

## 6. Framework and Middleware

- **Decides:** route match, parameter binding and merging, body parsing, middleware order, where
  authorization lives, origin and CORS checks, internal-header trust, output escaping.
- **Normalizes:** trailing slash and case in routes, duplicate keys when merging sources (path, query,
  body, headers), JSON duplicate keys, form arrays, charset and content type, error rendering.
- **Fingerprint:** framework error pages, `X-Powered-By`, 405 versus 404 on a method mismatch,
  behaviour differences on trailing slash, body-parser rejection text.
- **Pairs and probes:**
  - Framework validator versus ORM: one key the sanitizer passes through, or one type that coerces
    differently downstream (vendor-015).
  - Framework middleware versus proxy: one internal header trusted from outside (vendor-032).
  - Framework body parser versus stored read path: write through the parsed representation, read
    through a renderer that parses the stored text again (synack-004, synack-020).
  - Framework route matcher versus cache prefix: one path the route treats as protected and the cache
    as static (owner `web-cache-deception`).

## 7. ORM and Database Driver

- **Decides:** how parameters become query predicates or identifiers, operator resolution, relation
  traversal, type coercion, identifier quoting, connection charset, and which collation compares the
  bytes.
- **Normalizes:** key casing, bracket or dot notation into structure, scalar versus list versus
  object, identifier quoting, escaping rules, charset conversion at the connection, trailing-space and
  case rules at the collation.
- **Fingerprint:** generated SQL in an error, a query-DSL error naming a key, a count or ordering
  difference for the same logical query, an error transition that proves the driver reparsed the
  value (vendor-027).
- **Pairs and probes:**
  - Application validator versus query builder: one unknown key or one operator the validator did not
    enumerate (vendor-015).
  - ORM collation versus application check: one case or trailing-space variant of a value that the
    application compares exactly and the database compares loosely.
  - Driver charset versus validator: one multibyte or NUL form that the validator sees as text and the
    driver sees as a terminator (vendor-027).
  - ORM type coercion versus decider: DP-12 type shape, where the check reads a scalar and the query
    iterates a list.

## 8. Email Parser

- **Decides:** the envelope recipient, which local part and domain are valid, which alias or
  subaddress is honoured, how an encoded-word or quoted local part decodes, and where the rendered
  message is injected into a page.
- **Normalizes:** RFC 2047 encoded-words, quoted local parts and escapes, comments, dot-atoms, case of
  the domain, IDNA and punycode, subaddress extension, and MIME header folding.
- **Fingerprint:** the SMTP conversation (`RCPT TO` response), delivery to an inbox you control,
  `Delivered-To` and `Received` headers in the message you receive, bounce text.
- **Pairs and probes:**
  - Application domain check versus MTA routing: one address that validates as trusted and routes to
    your inbox (vendor-002). Never conclude from the validator's response.
  - Application renderer versus MIME parser: one field that the parser preserves and the renderer
    emits unencoded (synack-057).
  - Application store versus mailer send path: the same address written once and re-parsed later.

## 9. XML Parser and Canonicalizer

- **Decides:** well-formedness, DTD and external entity resolution, namespace handling, which element
  a consumer reads, and the canonical form a signature hashes.
- **Normalizes:** namespace prefixes and declarations, attribute order, comments, CDATA, entity
  expansion, whitespace inside elements, and encoding declarations.
- **Fingerprint:** parser error text naming the library or line, entity expansion visible in output,
  a signature verdict that disagrees with the visible content, library version in a stack trace.
- **Pairs and probes:**
  - Signature verifier versus consumer: move the signed element and add a twin the consumer reads, or
    one comment or namespace declaration that changes canonical form without changing the consumed
    text (vendor-012, owner `saml-security`).
  - Write parser versus read parser: store through the hardened path, retrieve through the weaker one
    (synack-020, owner `xxe`).
  - Validate then serialize: one namespace or attribute value the validator accepts and the serializer
    emits unescaped (vendor-028).
  - Parser versus schema: one construct the schema allows and the consumer misunderstands.

## 10. Archive Parser and Container

- **Decides:** which index locates the archive (EOCD versus EOCD64 and their search order), which
  duplicate entry wins, how entry names are normalized, whether the signature covers the bytes being
  loaded, and what a scanner sees versus what an extractor writes.
- **Normalizes:** entry name separators and dot segments, trailing dots and spaces, case, Unicode
  normalization in names, compression method, and central-directory versus local-header metadata.
- **Fingerprint:** the extracted file set, file count, an entry that a scanner reports absent and an
  extractor writes, a loader error naming a malformed index, version of the unpacking library.
- **Pairs and probes:**
  - Signature coverage versus index parser: place an index the parser prefers inside the unsigned
    region and load the archive the signature did not cover (synack-030).
  - Scanner versus extractor: two entries with the same name, one benign to the scanner and one
    written by the extractor.
  - Entry name versus filesystem: one traversal or trailing-dot spelling in an entry name.
  - Container metadata versus served content: MIME type from the container against bytes sniffed by
    the consumer (see the upload pairs in `SKILL.md`).

## Master Pair Table

| Left | Right | Disagreement | Probe | Read at | Precedent |
|---|---|---|---|---|---|
| Browser | Edge cache | path spelling and key | one delimiter or dot segment | body plus cache headers | vendor-001 |
| Browser | Server allowlist | host canonical form | trailing dot, case, IDNA | verdict | vendor-002 |
| Edge cache | Origin router | decode depth of `%2F` and dot segments | one encoded segment | unauthenticated refetch | vendor-009 |
| Edge cache | Origin router | delimiter set | `;` or `?` as path end | stored object | vendor-001 |
| Edge header policy | Browser cache | which headers are stored | selective exclusion | fresh context fetch | vendor-028 |
| WAF | Framework decoder | normalized view | one class member or depth | pass versus block | synack-024 |
| WAF | App server | static versus dynamic path | one path spelling | response body | synack-038 |
| WAF | Cache | keyed versus unkeyed input | reflected unkeyed parameter | second client | synack-024 |
| Reverse proxy | App server | path normalization | `::`, `;`, `%2f`, case | route or status | vendor-018 |
| Reverse proxy | Backend rule | which rule guards the backend | alternate route or origin | unauthenticated access | vendor-021 |
| Reverse proxy | Framework | internal header trust | one internal header | authorization verdict | vendor-032 |
| App server | Framework | duplicate parameter choice | DP-1 swap | bound value | `http-parameter-pollution` |
| App server | Filesystem | name canonicalization | trailing dot, case, backslash, NUL | file served | synack-010 |
| Framework | ORM | key pass-through and type | DP-12 plus one unknown key | query result | vendor-015 |
| Framework | Stored read path | parse on write versus on read | DP-11 replay | rendered page | synack-020 |
| ORM | Collation | case and trailing space | one padded or cased value | lookup result | - |
| Driver | Validator | charset and NUL | one multibyte or NUL form | error transition | vendor-027 |
| App validator | Mailer | address meaning | DP-9 plus encoded-word forms | inbox you control | vendor-002 |
| Signature verifier | XML consumer | signed element versus read element | twin element, comment, namespace | authorization result | vendor-012 |
| XML write path | XML read path | hardening per parse site | DP-11 replay | retrieved document | synack-020 |
| Container signature | Archive index parser | signed byte range | preferred index in unsigned region | loaded content | synack-030 |

## Fingerprinting a Pair from Outside

| Observation | Possible pair | Next variable |
|---|---|---|
| Two cache headers, or `Age` on a dynamic path | edge cache versus router | DP-2 delimiter |
| WAF block page on one spelling only | WAF versus decoder | DP-4 decode depth |
| 400 from one hop and 404 from another | proxy versus app server | DP-3 dot-segment spelling |
| Route behaves differently with `;` or a trailing dot | app server versus app logic | DP-5 case, DP-6 trailing dot |
| Same parameter reads differently in two features | framework versus app server | DP-1 duplicate swap |
| Error text names SQL or a query key | validator versus ORM | DP-12 type shape |
| Stored value changes when read through another feature | write parser versus read parser | DP-11 replay |
| Mail arrives somewhere the validator said it would not | validator versus mailer | DP-9 plus encoded-word |

## Corpus basis

Pairs and precedents above, with the record each comes from.

- vendor-001, https://portswigger.net/research/gotta-cache-em-all : cache key versus origin router; delimiter and encoded dot-segment probes.
- vendor-002, https://portswigger.net/research/splitting-the-email-atom : validator versus mailer; host and address canonicalization.
- vendor-006, https://mizu.re/post/exploring-the-dompurify-library-bypasses-and-fixes : sanitizer parse versus consumer parse.
- vendor-009, https://nokline.github.io/bugbounty/2024/02/04/ChatGPT-ATO.html : edge decode depth versus origin normalization.
- vendor-011, https://snyk.io/articles/hijacking-oauth-flows-via-cookie-tossing : cookie jar ordering versus server selection.
- vendor-012, https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design : signature verifier versus XML consumer.
- vendor-015, https://bishopfox.com/blog/cve-2026-27886-unauthenticated-boolean-oracle-exfiltration-of-administrator-secrets-in-strapi : validator versus query builder pass-through and type coercion.
- vendor-018, https://labs.watchtowr.com/you-wont-hear-about-these-even-in-myths-atlassian-jira-confluence-and-more-pre-auth-arbitrary-file-read-cve-2026-21589/ : application separator surviving a strip-list; proxy versus server path handling.
- vendor-021, https://blog.doyensec.com/2026/05/25/cloudsectidbits-elbaph-alb.html : backend rule versus alternate route.
- vendor-025, https://projectdiscovery.io/blog/how-neo-found-an-ssrf-vulnerability-in-faraday-and-why-it-matters-for-every-team-that-ships-code : URL join versus base host; browser-style authority override in a server client.
- vendor-027, https://www.slcyber.io/research/a-novel-technique-for-sql-injection-in-pdos-prepared-statements : driver scanner versus validator; NUL and charset depth.
- vendor-028, https://www.slcyber.io/research/cache-me-if-you-can-xss-in-cloudflares-cdn-cgi-image : validate-then-serialize; selective header exclusion.
- vendor-032, https://cryptocat.me/blog/ctf/monthly/intigriti/hackdonalds : internal header trust and second-order parser.
- synack-004, https://www.synack.com/exploits-explained/persistent-xss-via-image-metadata/ : metadata writer versus render-time reader.
- synack-005, https://www.synack.com/exploits-explained/a-deep-dive-into-xxe-injection/ : XML parser capability and observation choice.
- synack-010, https://www.synack.com/exploits-explained/path-traversal-paradise/ : encoding depth and filesystem canonicalization.
- synack-020, https://www.synack.com/exploits-explained/exploits-explained-second-order-xxe-exploitation/ : write parser versus read parser.
- synack-024, https://www.synack.com/exploits-explained/navigating-caches-firewall-bypass-xss/ : WAF normalization versus app decoder; cache-key confusion.
- synack-030, https://www.synack.com/exploits-explained/exploits-explained-zip-embedding-attack-on-google-chrome-extensions/ : container signature scope versus index parser.
- synack-038, https://www.synack.com/exploits-explained/dissecting-stored-xss-in-sap-concur-open-event-handler-bypass-and-regex-evasion-tactics/ : signature shape versus browser parse.
- synack-056, https://www.synack.com/exploits-explained/common-name-command-unauthenticated-root-mitel-micollab/ : identity field parsed by a trust-checking component.
- synack-057, https://www.synack.com/exploits-explained/stored-xss-email-fields/ : structured field versus renderer.
- synack-069, https://www.synack.com/exploits-explained/dom-xss-filter-bypass/ : filter layer isolation and terminator handling.
- given-019, https://www.synack.com/exploits-explained/common-name-command-unauthenticated-root-mitel-micollab/ : component fingerprinting from response headers and callback timing.
