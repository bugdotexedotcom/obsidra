# Extraction Loops

A calibrated channel is a decoder input. The loop is the decoder: it turns one classified
observation into one element of hidden state, repeats, and stops when the value is complete. Two
things make a loop trustworthy. The invariant, one variable per probe, so a classification is
attributable; and the transcript, one record per probe, so the recovered value can be defended later.

## Loop State

| Symbol | Meaning | Established by |
|---|---|---|
| L | length of the value in the unit the engine counts | length loop |
| i | current position | loop counter |
| K | known prefix or known value so far | confirmations |
| A | alphabet the oracle can distinguish | engine and context |
| m | calibrated decision margin | calibration table |
| r | repeat budget per bit | calibrated ambiguity rate |
| t | transcript | every probe, without exception |

The loop fails more often from a wrong alphabet or a wrong escape than from a wrong algorithm. Fix
those before optimizing the number of requests.

## Choose the Loop

| What the oracle can answer | Loop | Requests per character | Needs |
|---|---|---|---|
| equality only, including prefix and contains operators | prefix search | half the alphabet | exact-match semantics and escaping |
| greater than versus less than | binary search | log2 alphabet, 4 to 7 | a monotone comparator |
| error versus no error | error-based binary search | log2 alphabet plus branch checks | an execution-time failure gadget |
| presence only, out of band | one datum per query | one per datum | unique labels and sequencing |
| existence or count over named objects | dictionary or bisection over candidates | log2 candidates | a candidate list |
| accepted versus rejected state change | fencing and classification | one per candidate | a durable read path |

## Loop 1: Length and Shape First

Extracting characters before knowing the end produces two failures: reads past the end of the value,
which many engines render as NULL or empty and which is indistinguishable from a wrong guess, and
payloads that do not fit the constraint budget.

1. If the engine exposes a length function, binary search it. The length channel is the same oracle,
   used once, and it costs log2(max length) requests.
2. Without a length function, expand exponentially on the substring position until the response is
   the empty-value response, then bisect between the last non-empty and the first empty position.
3. Distinguish the three terminal states: NULL, empty string, and error. In SQL, `SUBSTR` past the end
   returns NULL in Oracle and an empty string in PostgreSQL, and neither is the same as a failed
   predicate (synack-058).
4. Record L, the unit (bytes or characters), and the expected encoding. Multi-byte values make a
   character count and a byte count disagree, which breaks every later position calculation.

## Loop 2: Prefix Search

Use when the oracle answers equality or a prefix operator: `LIKE 'x%'`, `$startsWith`, `starts_with`,
`BEGINS`, `strpos = 1`. The Strapi case is the clean example: a `$startsWith` operator on a reset
token turns a collection endpoint into a character-at-a-time oracle (vendor-015).

```
K = ""
repeat:
  for c in A:
    if oracle(K + c):        # exactly: value starts with K + c
      K = K + c
      break
  if no candidate matched:
    stop
```

Four ways to make it cheap:

- Start the alphabet from context. Hex for tokens and hashes, lowercase and digits for slugs,
  uppercase for unquoted Oracle identifiers, base64url for JWT segments.
- Use a dictionary first when the value space is names: table names, column names, parameter names,
  file names. The length-filter case enumerated a table family with `COUNT(*) ... WHERE table_name
  LIKE 'SYS_______'` rather than character by character, because the payload budget forbade a row
  walk (synack-029).
- Batch candidates with bisection when the operator also orders: compare the prefix against a
  midpoint candidate and drop half the alphabet per request.
- Confirm each match with the terminator included, so a prefix that matches by accident because of a
  wildcard is caught at once.

Escaping is the loop's main correctness risk:

- `LIKE` treats `%`, `_` and the escape character specially. Escape them, declare `ESCAPE`, and never
  concatenate a secret into a pattern unescaped.
- Trailing spaces and case folding break equality: SQL Server and MySQL pad and compare with
  collation, so `id = 'a '` can match `a`.
- Regex contexts treat `.`, `*`, `+`, `?`, `(`, `)`, `[`, `]`, `{`, `}`, `|`, `^` and `\` as syntax.
- JSON and XML contexts eat quotes and ampersands, so a candidate containing one must be encoded.

If the oracle is an application search filter rather than an injection, the same loop works against a
redacted field; that application is owned by `ai-saas` and described there as the search oracle
attack. This file supplies the loop economics.

## Loop 3: Binary Search

Use when a strict comparator exists: `>`, `>=`, `<`, `BETWEEN`, or an ordering operator. The loop needs
monotonicity, a total order over the alphabet, and a reachable equality, in that order.

1. Verify the comparator on two known values, one at each end of the expected alphabet. A comparator
   that answers "no" for both a low and a high probe is broken or mis-escaped.
2. Verify equality once on a character you already know, for example the first character of a known
   value, so the loop's terminal condition is real and not `>` behaving like `>=`.
3. Per position, bisect on the code point: while low is below high, probe "greater than mid" and keep
   the half that stays consistent. Hex needs 4 requests per character, alphanumerics 6, the printable
   set about 7.
4. Extract numbers, not characters, when the engine offers `ASCII`, `ORD`, `UNICODE` or `CODE`. A
   numeric comparator is not subject to collation, so code-point order and comparison order agree.

Collation is the classic failure: a comparator that folds case or accents breaks the code-point
order the loop assumes, so an `ASCII()` extraction is safer than a character comparison whenever the
engine allows both. The PostgreSQL and Oracle cases both extract by comparing substrings, which works
only because the comparison is over a single character at a position and the expected set is known
(synack-051, synack-058).

## Loop 4: Error-Based Ordinal

When the only observable is error versus no error, the comparator is built from the error itself: the
branch that should fail is wrapped so that it errors, and the branch that should succeed returns a
benign value. The DECODE case is the clearest: a numeric first result and a non-numeric default make
the match branch return cleanly while the miss branch forces a conversion error (synack-058).

The trap that costs loops is when the failing expression is evaluated before the branch is chosen.
PostgreSQL validates the whole statement at plan time, so a static `1/0` in the unreached branch
errors on both branches and the oracle dies. The fix is to place the failing expression inside a
scalar subquery in the unreached branch so it is evaluated only when that branch executes
(synack-051). Oracle's trap is different: the default must be genuinely non-numeric, because `'0'`
converts cleanly and destroys the signal (synack-058).

Verification before the loop:

- A known-true condition must succeed and a known-false condition must error. A gadget that errors on
  both is not an oracle, and a gadget that succeeds on both is not either.
- Test a dynamic condition as well, such as a real function result, because static conditions can look
  correct while the dynamic path double-errors (synack-051).
- Then bisect on `ASCII(SUBSTR(value, i, 1))` with the comparison in the condition, and confirm each
  position with one equality probe.

## Loop 5: Out-of-Band Loop

The out-of-band channel is not a character loop by default. One datum per query, sequenced so the
receiver can reassemble: a chunk index in the label, a token that ties the batch to the test, and a
poll after the batch. Token, label and chunk mechanics belong to `blind-evidence-and-exfil`; the
loop-level rules are these:

- One datum per request minimum. If the sink can evaluate a condition and only call out when true,
  the callback itself is a comparison answer, which halves the requests of a blind binary search.
- Unique labels per attempt, because resolver caching answers the second identical lookup.
- Correlate by token and by time window, never by content alone, because two tests can produce the
  same command output.
- Stop the batch when a sequence number is missing after a full wait window, and record the gap; a gap
  is data about the channel, not a reason to retry blindly.

## Loop 6: Constraint-Driven Loop

Real targets constrain the loop more often than they defeat it.

- Payload budget. Bisect the length cap first. The length-filter case found a 120-character limit by
  watching 302 where the short equivalent returned 200, then tracked every extraction payload's
  character count (47 to 120) against that budget (synack-029).
- Compress the grammar when the budget is tight: `CASE` without `SELECT`, no spaces, `1` instead of
  `NULL`, drop `FROM DUAL` where legal, `OR '1'='1` tails trimmed to the minimum.
- Choose the loop that fits. At exactly 120 characters a row address with
  `OFFSET 1 ROWS FETCH NEXT 1 ROWS ONLY` fit; when it did not, `COUNT(*)` with a `LIKE` pattern
  enumerated without offsets at all (synack-029).
- When a filtered characters removes your escapes, replace the vocabulary rather than the objective;
  hand-roll the loop when the tool cannot, which is what happened after the quote and hash characters
  were removed and the scanner could find the injection but not enumerate it (synack-029).
- Dictionary first when the candidate space is names. A wordlist confirmation is one request per
  candidate and needs no character loop.

## Loop 7: State and Order Loops

- Enumeration with a status oracle: bracket the target with two of your own objects, classify the
  candidates between them by status, and stop at the classification. The GUID case sorted 331
  candidates into 200 live, 403 other brand, 400 never issued, then hunted the sibling endpoint that
  lacked the ownership check (synack-066). Count other tenants, never read them.
- Acceptance counting under concurrency: the loop's observation is the number of accepted state
  changes, not the latency. Compute the maximum overrun as requests minus one, times the amount, and
  prove the corrupted value is authoritative with an ordinary follow-up action (synack-067).
- Divergence: create the intent on one surface, mutate through another, complete the action, and
  reconcile the two representations; the divergence itself is the primitive (synack-045).

## Loop Arithmetic

| Alphabet | Loop | Requests per character | 16 characters | 40 characters | 64 characters |
|---|---|---:|---:|---:|---:|
| hex 16 | binary | 4 | 64 | 160 | 256 |
| alnum 36 | binary | 6 | 96 | 240 | 384 |
| printable 95 | binary | 7 | 112 | 280 | 448 |
| hex 16 | prefix, equality | 8 | 128 | 320 | 512 |
| alnum 36 | prefix, equality | 18 | 288 | 720 | 1152 |

Add ten percent for repeats and one verification request, then compare with the window budget and the
rate limit before starting. If the arithmetic does not fit, three options remain: extract a prefix and
state why it is sufficient, switch to a coarser alphabet, or switch to a dictionary loop over
candidates. A token prefix oracle that would need hundreds of requests on a rate-limited host is not
worth starting, which the prefix-oracle record lists among its preconditions (vendor-015).

## Escaping and Encoding

| Context | What breaks | What to do |
|---|---|---|
| SQL `LIKE` | `%` and `_` in the secret act as wildcards | escape them and declare `ESCAPE`, or use equality on `LENGTH` plus `SUBSTR` |
| SQL string | quote parity, backslash modes | match the quote the parser expects and test one, two, three quotes |
| Regex | `.`, `*`, `+`, `?`, `(`, `[`, `{`, `\`, `|` | escape the whole candidate, then verify with a known value |
| JSON | `"` and `\` | encode the candidate as a JSON string value, not as raw text |
| XML | `&`, `<`, `>` | entity-encode |
| Template | delimiters and quote characters | build the literal from primitives the filter allows |
| Shell | quoting, spaces, `$`, backticks | hex, base64, `${IFS}`, or a quote style the parser accepts |
| URL | `%`, `+`, `?`, `&`, `#` | encode per parameter and recompute the payload length after encoding |
| Byte values | invalid UTF-8, NUL, control characters | extract hex or decimal code points, never raw bytes |

## Verification Pass

1. Reconstruct the value from the transcript and check it against the expected shape (length, prefix,
   charset).
2. Send one whole-value equality probe. This is what defeats a loop that converged on a value one
   character off, or on a NULL-padded string (synack-058).
3. Value swap: change the expected value to a sibling and require the opposite response
   (synack-029).
4. Confirm on a second channel, or repeat in a second window at a sparse cadence.
5. If the application offers two known-valid objects, build or confirm the oracle from them so both
   branches are legitimate responses (synack-033).

## Degenerate Loops and Stops

| Symptom | Likely cause | Action |
|---|---|---|
| two candidates both match at a position | the predicate is not equality (wildcards, collation) | fix escaping, re-verify with a known value |
| no progress in twice the alphabet requests | channel drifted, filter changed, cache filled | re-run calibration before continuing |
| the same probe returns both answers | non-determinism or a load-balanced pair of backends | run the ten-request determinism test, model it or stop |
| empty at a position below the known length | multibyte encoding, truncation, or a length unit mismatch | restart the length loop in bytes |
| cost per bit grows over the run | rate limiting, replacing responses, WAF throttling | stop the window, record the limit |
| recovered value fails whole-value confirmation twice | escape or padding error in the loop | rebuild from the escape table, do not patch the output |

Stop the loop when one of these holds: the claim is proven with the bytes already recovered; the
budget or a rate limit is reached; two re-calibrations leave the channel degenerate; or the second
channel contradicts the first. Write the transcript outcome as a fact either way, because a negative
loop result with its calibration is reusable and a negative without it is not.

## Transcript Format

Every probe record carries: index, position, candidate or condition, payload hash, marker, status,
body length, header digest, measured statistic, verdict, repeat count. The file also carries the
calibration block (baseline samples, medians, spread, threshold) and the verification block (the
whole-value probe and the value swap). That transcript is what turns a recovered string into evidence
a reviewer can re-run, and it is what `report_finding` should summarise rather than paste.

## Corpus Basis

| Id | URL | Contributed |
|---|---|---|
| synack-029 | https://www.synack.com/exploits-explained/exploits-explained-defeating-length-filters-to-enable-sql-injection/ | 120-character budget, row addressing overflow, count-based enumeration, value swap |
| synack-033 | https://www.synack.com/exploits-explained/exploits-explained-tricking-ai-to-enable-sql-injection-attacks/ | oracle built from two known-valid values, tool failure as channel failure |
| synack-045 | https://www.synack.com/exploits-explained/manipulating-the-checkout-a-masterclass-in-business-logic-flaws/ | create, mutate elsewhere, complete, reconcile |
| synack-051 | https://www.synack.com/exploits-explained/blind-sql-injection-postgresql-order-by/ | planner-level gadget failure, subquery in the unreached branch, both-branch check |
| synack-058 | https://www.synack.com/exploits-explained/turning-blind-error-based-sql-injection-into-exploitable-boolean-one-part-4-oracle/ | DECODE type resolution, numeric default trap, NULL past end, full-value confirmation |
| synack-066 | https://www.synack.com/exploits-explained/newsequentialid-predictable-guid-idor/ | bracket band, status classification, sibling endpoint |
| synack-067 | https://www.synack.com/exploits-explained/race-condition-financial-transfer/ | accepted state changes as the measurement, overrun arithmetic |
| vendor-015 | https://bishopfox.com/blog/cve-2026-27886-unauthenticated-boolean-oracle-exfiltration-of-administrator-secrets-in-strapi | prefix operator loop, rate-limit feasibility, measurable difference |
| given-009 | https://www.synack.com/exploits-explained/blind-rce-dns-exfil-door-control-system/ | one datum per out-of-band query, label chunking, casing |
