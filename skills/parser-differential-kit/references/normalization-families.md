# Normalization Families

Companion to `SKILL.md`. Nine families - case, Unicode, percent, dot segments, semicolon, backslash,
trailing dot, whitespace, NUL - plus the decode-order model that makes them useful. For each family:
the spellings, which parser folds it, the one variable that exposes the fold, and where to read the
result.

Two rules govern every family:

**Depth and order.** A family is not a boolean; it is a step in a pipeline. One side may apply it
once, the other twice, and the two sides may apply it before or after a different family. The
differential is almost always in the depth or the order, not in the family's existence.

**Residue.** After all decoding, whatever remains is what the actor acts on. Any sequence the decider
does not recognize but the actor still treats as a delimiter is a free delimiter - and it is free
because the decider never considered that spelling part of its grammar.

## Family 1: Case

| Spelling | What folds it | What does not |
|---|---|---|
| `GET` versus `get` | lenient servers and gates that upper-case the method | strict servers that reject a lowercase method |
| `Content-Type` versus `content-type` | every HTTP implementation (header names are case-insensitive) | WAF rules that match raw bytes |
| `/Admin` versus `/admin` | Windows and IIS, some CDN static rules, some routers with case-insensitive matching | Linux filesystems, most routers |
| `%2f` versus `%2F` | decoders that accept either hex case | deny lists that block one spelling only |
| `name` versus `Name` | ASP.NET query and form collections (case-insensitive) | PHP and most other binders (case-sensitive) |
| `ADMIN` versus `admin` | case-insensitive SQL collations, unquoted identifiers that fold | case-sensitive collations, quoted identifiers |
| `example.COM` versus `example.com` | host canonicalization (hostnames are case-insensitive) | allowlists comparing raw strings |

Probe: take one value that the application accepts and re-case exactly one character class in it. For a
path, one segment. For an identifier, the whole token (identifier casing is a property of the
identifier, not of a character). Read the route, the lookup result, or the collation match.

The trap: a deny list that blocks `../` in one encoding but not its hex-case twin, and a case-sensitive
WAF rule over a case-insensitive protocol, both produce "the filter is bypassed" without any decode
depth at all. Test the hex case of every percent escape you send.

## Family 2: Unicode

| Spelling | What folds it | Result on the other side |
|---|---|---|
| NFD `e` + combining acute versus NFC `e-acute` | normalizers that compose (NFC) or decompose (NFD) | two different byte strings for one visual character |
| Fullwidth `U+FF1C` versus `<` | NFKC and compatibility folding | a delimiter the filter did not see as a delimiter |
| Kelvin sign `U+212A`, long s `U+017F`, dotless i | case folding | `k`, `s`, `i` in the folded view |
| Codepoint whose low byte is the target: `0x100 + 0x40` = `0x140`, low byte `0x40` = `@` | narrowing conversion in a layer that truncates to one byte | the delimiter appears downstream (vendor-002) |
| Overlong UTF-8, CESU-8, surrogate pair spelled alone | lenient decoders that accept malformed sequences | a byte the strict decoder would have rejected |
| `xn--` punycode label | IDNA decoders in mail and browser stacks | a different label than the allowlist compared (vendor-002) |
| Best-fit charset mapping | Windows codepage conversion that maps an unmappable character to a near ASCII one | a different byte than the canonical encoder (vendor-004) |

Probe: pick the one codepoint whose normalized or truncated form is the delimiter you need, and send
only that. Do not send a homoglyph when the hypothesis is about normalization; homoglyphs are a
display problem, and this kit is about bytes.

Read at: the byte the actor acts on, not the character the page shows. If the observable is visual,
you measured rendering, not parsing.

## Family 3: Percent

| Spelling | What folds it | What does not |
|---|---|---|
| `%41` versus `A` | decoders that decode unreserved characters too | decoders that leave unreserved escapes alone |
| `%2F` versus `/` | path decoders, sometimes after routing and sometimes before | routers that reject encoded separators, or treat them as data |
| `%252F` | a second decode, one layer deeper | a single decoder that yields `%2F` as text |
| `%00` | NUL introduction at decode time | layers that reject or strip the escape |
| `%zz`, `%`, `%2` | lenient decoders that pass invalid escapes through literally | strict decoders that reject the request |
| `%u0041` | some legacy IIS paths | modern decoders that treat it as text |
| `+` versus `%20` | form decoders in query strings | path decoders, where `+` is a literal plus |

Probe: encode exactly one delimiter, at depth one, and compare with the literal delimiter. Then encode
it again (depth two) in a separate round. Depth one is a normalizer test; depth two is a
decode-count differential, and the second is the one that usually survives a WAF.

Read at: the value the actor received - a route, a parameter, a filename - never the reflection of your
own escape.

## Family 4: Dot Segments

| Spelling | Note |
|---|---|
| `../` | the canonical form |
| `..;/`, `..;` | path-parameter aware servers may strip the parameter first, then resolve the dots |
| `..%2f`, `..%5c` | encoded separator; Windows also accepts the backslash form |
| `%2e%2e/`, `%2e%2e%2f`, `.%2e/` | encoded dot, encoded or literal separator |
| `....//` | after one pass removes `../`, the remainder forms a new traversal |
| `..::` | an application or product separator that a strip-list did not know about (vendor-018) |
| `/..` and `/.` as the final segment | resolves to a directory; Java servers may list it (synack-010) |

Probe: the ladder. One spelling per round, same anchor. Anchor the traversal on a file the application
itself has been observed to use, not a guess, and increment depth only after the anchor resolves.

Read at: the file, the listing, or the route that the origin actually served - and separately the cache
state, because the cache and the router resolve dot segments at different points.

## Family 5: Semicolon

| Spelling | What it does |
|---|---|
| `/path;jsessionid=...` | servlet containers strip path parameters before mapping |
| `;` between parameters | some query parsers treat it as a separator; most do not |
| `/static;a/..;/dynamic` | one side ends the path at the semicolon, the other keeps walking (vendor-001 shape) |
| `;` inside `Content-Disposition` or multipart headers | parameter list parsing differs from body parsing |
| `;` in a mailbox / group syntax | mail parsers and mail senders disagree about where the address ends (vendor-002 context) |

Probe: insert a semicolon plus one `name=value` pair at one position in the request target, and compare
the routing, the parameter set, and the stored cache object against R0.

Read at: which handler answered, and which parameters the application saw. The semicolon is the most
productive delimiter in the wild because so few authors enumerate it.

## Family 6: Backslash

| Spelling | What folds it |
|---|---|
| `\` in an URL path | browsers and WHATWG URL parsers treat it as `/` for special schemes |
| `%5c` | a percent decoder that runs before the router |
| `..\` and `..\/` | Windows path resolution |
| `\\` in a JSON string | JSON unescaping, then the consumer sees `\` |
| `\'` and `\"` | SQL or shell escape rules; `NO_BACKSLASH_ESCAPES` and standard strings change this |
| `\0` | language-level NUL literal |

Probe: replace one `/` with `\` and nothing else. A browser-side navigation and a server-side client
that both build URLs will disagree with the allowlist that was written against `/`.

Read at: the authority or path the consumer resolved, and the outbound request when a server-side
client performs the join (vendor-025 shows the scheme-relative sibling of this family).

## Family 7: Trailing Dot

| Spelling | What folds it |
|---|---|
| `example.com.` | DNS treats it as a fully qualified name; string allowlists do not |
| `example.com.` versus `example.com` in a cookie Domain attribute | DNS treats it as fully qualified; the jar may canonicalize while the server compares raw strings |
| `file.php.` | Windows filesystems strip the trailing dot, so an extension check sees `php.` |
| `path/.` and `path/admin/.` | dot-segment resolution yields the directory |
| `entry.name.` in an archive | extractor and scanner normalize names differently |

Probe: append exactly one dot to one host, path segment, extension or entry name, and compare the
allowlist verdict, the cookie sent, the file served, or the entry extracted.

Read at: the decision that was supposed to depend on the string, plus the effect that depended on the
resolved resource. The gap between them is the finding.

## Family 8: Whitespace

| Spelling | Who trims or folds it |
|---|---|
| leading or trailing space in a header value | proxies and servers trim, frameworks often preserve |
| space before the colon in a header | some parsers accept, some reject, some treat the space as part of the name |
| folded header (obs-fold) | HTTP/1.1 parsers may accept, HTTP/2 converts or rejects |
| `+` versus `%20` versus a raw space in a query | form decoders decode `+`; path and JSON do not |
| NBSP, em space, ideographic space, zero-width, BOM | Unicode-aware trim functions, and only some of them |
| trailing space in a value compared by SQL | PAD SPACE collations ignore it; NO PAD collations do not |
| trailing space or dot in a Windows filename | stripped by the filesystem, kept by the string |

Probe: pad one value by one character class - a plain space first, then `+`, then NBSP - and compare the
trim-sensitive decision and the comparison result. One family, three spellings, three separate rounds.

Read at: whether the value matched, and whether the normalized value reached the sink with or without
the pad.

## Family 9: NUL

| Spelling | Where it appears |
|---|---|
| `%00` | a percent decoder introduces the byte at decode time |
| `\u0000` in JSON | JSON unescaping produces a real NUL |
| `%00%00` or a UTF-16 spelling | a decoder that converts the whole value before a consumer sees it |
| `\0` in a language literal | the language string contains the byte; the next C-string consumer truncates |
| a multibyte character whose encoding contains `0x00` | a narrowing conversion produces the byte |

Probe: place one NUL inside the value, at a position where truncation changes the meaning - after a
valid prefix, before a suffix that the decider validated but the actor would not need. Compare the
value the decider validated with the value the actor used.

Read at: the error transition. A scanner that changes its own parse state around a NUL, or a consumer
that reports a shorter value than you sent, is the strongest non-response evidence in this file
(vendor-027 reads the placeholder error as exactly that proof).

## Cross-Family Interactions

The families compose, and the composition is where differentials outlive a single-character deny list.

| Combination | Effect |
|---|---|
| percent plus case | `%2f` versus `%2F` versus `/`: three spellings, three possible rule outcomes |
| percent plus dot segment | `%2e%2e%2f`, `%252e%252e%252f`: removal before versus after decode |
| dot segment plus semicolon | `..;/` requires the parameter split to happen before the traversal resolve |
| dot segment plus backslash | `..\` and `%5c`: Windows resolution on a path parsed as URL |
| Unicode plus percent | a fold that produces a percent sign, or an escape that decodes to a combined character |
| Unicode plus length | a fold changes byte length, so a validator that measured before folding measured a different string |
| whitespace plus percent | `%20` decodes to a space that a trim then removes, so the value the actor sees has no space at all |
| NUL plus percent | `%2500` reaches a consumer that decodes once more than the validator did |
| trailing dot plus case | `EXAMPLE.COM.` versus `example.com`: two string checks and one resolution disagree |

## Order-of-Operations Worksheet

For each side of a pair, write the pipeline you believe it applies. The variable goes at the step where
the two pipelines diverge; if you cannot find the step, you do not yet have a probe.

| Step | Typical left (edge) | Typical right (origin) | Place the variable at |
|---|---|---|---|
| 1 | split request target | split request target | request-target form |
| 2 | decode once | decode once or twice | encode depth |
| 3 | normalize dot segments | normalize dot segments, sometimes after routing | dot-segment spelling |
| 4 | split parameters | split parameters with a different separator set | delimiter set |
| 5 | case-fold host, maybe path | case-fold identifier or collation | case |
| 6 | trim values | preserve values | whitespace |
| 7 | compute cache key | match route and decode route parameters | the last step before keying |

## Corpus basis

Family behaviour and probes above, with the record each comes from.

- vendor-001, https://portswigger.net/research/gotta-cache-em-all : delimiter and encoded dot-segment normalizations across caches; per-character encoding variants.
- vendor-002, https://portswigger.net/research/splitting-the-email-atom : Unicode codepoint truncation, encoded-words, quoted local parts, punycode.
- vendor-004, https://portswigger.net/research/top-10-web-hacking-techniques-of-2024 : charset conversion as a pair axis; parser ambiguity as the dominant class.
- vendor-005, https://portswigger.net/research/top-10-web-hacking-techniques-of-2025 : Unicode normalization named as a live technique.
- vendor-009, https://nokline.github.io/bugbounty/2024/02/04/ChatGPT-ATO.html : encoded traversal under a cacheable prefix.
- vendor-018, https://labs.watchtowr.com/you-wont-hear-about-these-even-in-myths-atlassian-jira-confluence-and-more-pre-auth-arbitrary-file-read-cve-2026-21589/ : `..::` as an application separator surviving a strip-list.
- vendor-025, https://projectdiscovery.io/blog/how-neo-found-an-ssrf-vulnerability-in-faraday-and-why-it-matters-for-every-team-that-ships-code : slash and authority spellings in URL joining.
- vendor-027, https://www.slcyber.io/research/a-novel-technique-for-sql-injection-in-pdos-prepared-statements : NUL inside an emulated statement scanner; error transition as proof.
- synack-010, https://www.synack.com/exploits-explained/path-traversal-paradise/ : dot-segment depth, single and double encoding, case-insensitive path behaviour.
- synack-024, https://www.synack.com/exploits-explained/navigating-caches-firewall-bypass-xss/ : per-character encoding matrix against each filter met.
- synack-038, https://www.synack.com/exploits-explained/dissecting-stored-xss-in-sap-concur-open-event-handler-bypass-and-regex-evasion-tactics/ : a comment as a separator inside a signature-shaped control.
- synack-056, https://www.synack.com/exploits-explained/common-name-command-unauthenticated-root-mitel-micollab/ : a value with no unusual characters still reaching a shell through an identity field.
- synack-057, https://www.synack.com/exploits-explained/stored-xss-email-fields/ : structured-field syntax as free-text carrier.
- synack-069, https://www.synack.com/exploits-explained/dom-xss-filter-bypass/ : substring checks and terminators a client parser ignores.
- given-011, https://www.synack.com/exploits-explained/dom-xss-filter-bypass/ : containment test mistaken for identity test.
- given-012, https://www.synack.com/exploits-explained/dom-xss-filter-bypass/ : comment terminator satisfying a domain check while being inert.
