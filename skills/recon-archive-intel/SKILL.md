---
name: recon-archive-intel
category: reconnaissance
description: Historical URL, path and parameter intelligence - recon_run parameters, paging, lease and metadata-only returns, manual archive APIs, one canonical dedup key, a live-verification queue with states, a budgeted stop rule, and the asset and fact handoff.
depends_on: []
---

# Archive Intelligence

Web archives are time machines for reachable-but-unlinked surface. They keep URLs that were published and retired, paths that only existed on staging, parameter names developers reused for years, old JavaScript bundles whose source maps may still be hosted, and pre-WAF versions of pages. The current site answers what it chooses to answer; the archive answers what it used to.

The value is not the URL count. It is the set of paths and parameters that no live crawl reaches, each verified against the live host and registered as an endpoint asset. An archived URL is a lead; only the live check turns it into surface.

## When to Use

- Before content discovery, so the wordlist starts from paths the target actually used.
- When an in-scope host has unknown history, or the live site is new and thin.
- When a current host returns 403, 404, or a WAF page but the target is old.
- When API versions and parameter names must be seeded for api-recon.
- When captured bundles or `.map` files need URLs that the live crawl no longer links.
- When an interrupted archive sweep must continue from its cursor instead of restarting.
- When a program requires a complete surface statement and the archive slice is missing from the fact record.

## Inputs and Preconditions

| Input | Where it comes from | Why it must exist first |
|---|---|---|
| Host list | recon-plan step 1 and phase 3, recon-subdomains, prior facts | `recon_run` takes exactly one host per call |
| Scope and exclusions | recon-plan step 1 | Archiving an out-of-scope host and later probing it is still an out-of-scope test |
| Budget slice | recon-plan (phase 3 minutes, `PLAN_ARCHIVE_CALLS_*`) | Caps pages per host and calls per source |
| `recon_run` availability | the worker task (deferred host tool, worker-bound) | Planner runs cannot call it; a worker must execute the sweep |
| URLScan key | the server provider setting `urlscan_api_key` | Without it the source fails honestly; it does not return empty |
| Archive endpoints | Wayback CDX, Common Crawl index, URLScan search | Reachability decides which fallback rows are executable |
| Prior runs and facts | the graph, the last run's cursor | Avoid re-reading committed pages |
| Canonical rule | this skill, canonicalization section | Every count and dedup depends on it |

Preconditions:

- `recon_run` returns persisted public run metadata only: run id, task attribution, source, target, status, last error, next cursor, counts (pages, records, accepted, skipped), and timestamps. It never returns URL rows.
- Observations recorded by the tool are recon observations, not assets. The platform canonicalizes each URL (lowercase scheme and host, no credentials, default port or fragment removed, path cleaned) and keeps only URLs on the exact target host.
- Promotion to an asset is always a separate `insert_assets` call after a live check. The tool does not and cannot promote.
- One host per call: the target path selects the host and subdomains are excluded. A sweep of ten hosts is ten targets, not one wildcard call.

## recon_run: Parameters and Behavior

| Parameter | Type | Bounds | Meaning |
|---|---|---|---|
| `source` | enum | `wayback`, `commoncrawl`, `urlscan` | All three are implemented; `urlscan` needs the provider key |
| `target` | string | one host or HTTP(S) URL | Paths select the host; subdomains are excluded; one call per host |
| `page_size` | integer | 1 to 1000, default 100 | Maximum CDX records the adapter asks for per page. The adapter may fetch many pages in one call; both CDX providers count `pageSize` in index blocks, so one response can carry more rows than requested |
| `resume` | boolean | default false | Continue the latest persisted next-page cursor for the same source and target; use it after an interrupted, failed, or bound-limited run |

What each source actually queries:

- `wayback` runs the CDX query `url=<host>/*` with timestamp, original URL, mime, status, and digest. There are no mime, status, date, or collapse filters and no parameter mining; those sweeps use the direct CDX API below. This is the historical anchor source.
- `commoncrawl` runs the same CDX shape against the Common Crawl index the server is configured with. That index id is fixed by configuration, so the tool reflects that crawl, not automatically the newest one; for a newer index call the HTTP API and read `collinfo.json` yourself.
- `urlscan` runs a URLScan search for `domain:<host>`, paginated with an opaque `search_after` cursor rather than page numbers. It is a search over submitted scans, not a crawl index.

Paging and checkpoint semantics:

- The call is synchronous and internally paginated. It fetches the first page, then the next while the previous page was full, committing each page's observations and next cursor together, until the index ends or an internal page bound is reached. The call returns after the sweep attempt, not after one page.
- The cursor advances only after a full page; a short page ends the sweep. A page request past the end of a CDX index answers HTTP 400, which the adapter treats as end-of-index, not as a broken source.
- If the internal page bound is reached, the call ends with status `failed` and an error naming the bound, and the committed cursor is still valid. That is an unfinished sweep, not a broken host: continue with `resume=true` until the cursor is absent or the budget stops you.
- If the process dies mid-call, the next call with `resume=true` adopts the same run and continues from the last committed page. A crashed page is re-read and deduplicated by the observation store, so counts do not inflate on replay.
- `accepted` counts canonical rows admitted across pages, not unique URLs. Repeated captures and query variants are still admitted; dedup happens in this skill's canonicalization step.
- `records` is rows seen and `skipped` is rows the adapter could not normalize (malformed archive records); off-host URLs are dropped without being counted. A high `skipped` with few `accepted` is a signal to inspect the host's archive shape, not to retry blindly.
- One response is bounded in bytes, so an extreme `page_size` on a very dense host can fail the page rather than return it. Keep the default unless pages are the bottleneck.

Retry policy: one transient failure is retried with `resume=true`; two consecutive failures on the same source stop that source and are recorded with the last error and cursor. A missing `urlscan_api_key` is a configuration gap, not a source with no results.

## Budget, Lease, and Resume

Archive breadth is unbounded; the budget is not. Default policy, all values operator-set from recon-plan:

- Budget in calls per host and source, not in pages: one `recon_run` call is one sweep attempt for one host and source, and the adapter paginates internally. `PLAN_ARCHIVE_CALLS_PER_SOURCE` (default 40) and `PLAN_ARCHIVE_CALLS_TOTAL` (default 80) are host budgets in disguise, so choose the host queue with that in mind.
- First pass: one call per host per source with `page_size: 1000`, which is the cheapest answer to "does this host have history". If that call ends at the internal bound, the next call for that host is a resume, not a new host.
- Cap a host at three calls per source, counting resumes. A host still holding a cursor after that keeps the cursor in a fact as an intent for the next budget instead of consuming this one.
- Put confirmed hosts before passive-only names in the queue; a passive name that never resolved is a cheaper miss.
- Stop a source when its call cap is spent, two consecutive calls fail, or a completed call accepts zero observations. Record the cursor, the error, and the hosts that did not run.
- Manual sources: one request per endpoint per host, paginating only while new canonical URLs appear. When a documented free-tier cap is hit, queue the remaining queries and record them; do not silently drop the stage.
- Stop the phase when the budget is spent, not when the URL list looks complete. The unrun queue is part of the deliverable.

Concurrency is controlled by the platform, not by you: one lease per source and target, held for the duration of the call and renewed while it runs. A second call on a live lease fails with "claimed by another process; retry after its lease expires". Do not work around it by changing the target spelling or the source. Wait for the lease, then call with `resume=true`. A process that dies mid-run leaves a lease that expires, and the committed cursor is what the next call continues from, so the run is never stuck and never double-counted.

Resume discipline for a multi-host sweep:

1. Record the host queue and the source order in a fact before the first call.
2. For each host and source, call once with `page_size: 1000`; read status, counts, cursor, and last error from the returned metadata.
3. On status `done` with no cursor: the sweep finished. Record it and never resume that host for that source.
4. On status `failed` with a cursor, or after an interruption: call again with `resume=true` for the same host and source, up to the per-host call cap.
5. Record after every call: run id, status, counts, cursor present or absent, last error, and the net-new URL count from this skill's dedup.

## Stage 1 - Wayback CDX (the historical anchor)

The CDX API is free and needs no key. When `recon_run` is exhausted or you need filters the tool does not expose, call it directly.

```bash
CDX='https://web.archive.org/cdx/search/cdx'
Q='url=*.example.com/*&output=json&collapse=urlkey'
curl -s "${CDX}?${Q}&fl=original,timestamp,statuscode,mimetype,digest&limit=100000"
```

| Param | Use |
|---|---|
| `url` | `*.example.com/*` for a whole scope in one sweep, or `<host>/*` per host |
| `fl` | `original,timestamp,statuscode,mimetype,length,digest` |
| `filter` | Repeatable, prefixed with `!` to negate: `statuscode:200`, `mimetype:application/json`, `urlkey:.*\.map$`, `original:.*\?.*` |
| `collapse` | `urlkey` for one row per URL, `digest` for one row per distinct body |
| `from` / `to` | `YYYYMMDD` bounds for era-specific sweeps |
| `resumeKey` | Append from the previous response to page; continue until it is absent |

Sweep sequence, in this order:

1. All 200 HTML pages, `collapse=urlkey`.
2. All JSON responses (`filter=mimetype:application/json`), the API-shaped surface.
3. All JavaScript (`filter=mimetype:.*javascript`) for bundles and source-map discovery.
4. All parameter-bearing URLs (`filter=original:.*\?.*`), the parameter-mining input.
5. Path-signal sweep: `filter=urlkey:.*(admin|internal|debug|staging|test|dev|api/v[0-9]|graphql).*`.
6. Sensitive-artifact sweep: `filter=urlkey:.*(\.git|\.env|\.swp|\.bak|\.old|\.orig|\.backup|\.zip|\.tar|\.sql).*`.
7. Old era only (`from=20100101&to=20180101`) for pre-WAF and pre-auth captures, and recent captures only for the live-priority queue.

Fetch a capture body at `https://web.archive.org/web/<timestamp>/<original_url>`, or `/web/<timestamp>id_/` for the unframed response. Courtesy: Wayback is a free public service, so pace requests, cache bodies locally, and back off on 429 or 503 instead of retrying in a tight loop. A body fetch is a third-party request, not a request to the target.

## Stage 2 - URLScan

`recon_run` with `source=urlscan` covers the per-host search. For the query language and per-path sweeps, call the search API directly:

```bash
curl -s -H "API-Key: ${URLSCAN_API_KEY}" \
  "https://urlscan.io/api/v1/search/?q=domain:example.com&size=10000" \
  | jq -r '.results[]? | [.page.url, .task.time] | @tsv'
```

Useful queries: `domain:` for the apex, `page.domain:` per subdomain, `page.url:example.com/api*` and `.../admin*` for path families, `filename:*.js`, `filename:*.json`, `filename:*.map` for assets, `ip:` and `asn:` to pivot from known infrastructure, and `date:>now-1y` to keep results live-relevant. For each result UUID, `https://urlscan.io/api/v1/result/<uuid>/` returns the full network log (every subresource the browser fetched), and `/dom/<uuid>/` and `/screenshots/<uuid>.png` give the rendered page. The network log is the part CDX lacks: JS-loaded API endpoints, third-party origins, asset hosts.

Coverage bias is structural: URLScan contains only scans someone submitted, so absence means no one scanned it, not that the host has no surface. `domain:` does not include subdomains; query `page.domain:` per host. Check `task.time` before treating a result as current.

## Stage 3 - Common Crawl

Common Crawl publishes recurring crawl indexes and is the free archive with the broadest crawl coverage, which makes it the backup for sites Wayback crawls thinly.

```bash
INDEX=$(curl -s https://index.commoncrawl.org/collinfo.json | jq -r '.[0]."cdx-api"')
curl -s "${INDEX}?url=*.example.com/*&output=json&fl=url,timestamp,mime,status,digest,length,offset,filename&pageSize=1000&page=0"
```

Pick the most recent indexes for coverage and a few older ones for depth; re-read `collinfo.json` at run time because index IDs change monthly. The WARC offset and length in each record fetch the archived response exactly:

```bash
curl -s -H "Range: bytes=<offset>-<offset+length-1>" "https://data.commoncrawl.org/<filename>"
```

An off-by-one produces a corrupt gzip stream; copy the values from the index record. Record which crawl index each URL came from, because two indexes answer differently for the same host.

## Stage 4 - Manual Sources

| Source | Endpoint | Notes |
|---|---|---|
| OTX | `/api/v1/indicators/domain/<apex>/url_list?limit=500&page=N` | Paginate to `has_next=false`; also `passive_dns`, `general`, `malware` |
| VirusTotal | `/api/v3/domains/<apex>/urls?limit=40` | Paginate the `meta.cursor`; also `subdomains`, `historical_ssl_certificates`, `communicating_files`, `downloaded_files` |
| HackerTarget | `/sitemap/`, `/pagelinks/`, `/extracturls/`, `/hostsearch/?q=` | Plain-text lines; free tier caps requests per source IP |
| DNSDumpster | CSRF token from `GET /`, then `POST` with `targetip=<apex>` | Passive DNS context that ties archived hosts to historical IPs; scrapers break on UI changes |

```bash
curl -s "https://otx.alienvault.com/api/v1/indicators/domain/example.com/url_list?limit=500&page=1" \
  | jq -r '.url_list[]?.url'
curl -s -H "x-apikey: ${VT_API_KEY}" \
  "https://www.virustotal.com/api/v3/domains/example.com/urls?limit=40" \
  | jq -r '.data[]? | .attributes.url'
curl -s "https://api.hackertarget.com/extracturls/?q=example.com"
```

`communicating_files` and `downloaded_files` are worth the call: a binary or installer that contacts the target may embed endpoints, debug strings, or credentials that never appeared on the web. Every manual source is optional and rate-limited; a missing key moves that source to the not-run list, not to "no results".

## Stage Gates

Each stage is closed only when its gate is satisfied and its artifact exists; otherwise it is recorded as partially run.

| Stage | Gate | Artifact |
|---|---|---|
| Wayback | Every queued host has a completed call or a recorded resume state; direct CDX sweeps, when used, ran in sequence with 429/503 backoff | Canonical URL list with source and timestamp per row |
| URLScan | Per-host `page.domain:` sweeps ran (not just apex `domain:`); result freshness checked | URL rows plus vendor network-log and DOM captures where useful |
| Common Crawl | At least one current index plus one older index queried for the host queue; index ids recorded | URL rows tagged with the crawl index |
| Manual sources | Each available source queried once per host; missing keys and free-tier caps queued | Per-source row counts and the not-run list |
| Live verification | Every queued row has a state and the unprobed remainder is explicit | Verified rows as assets; states and remainder as facts and intents |

## Canonicalization and the Dedup Key

All sources return the same URL under different spellings. Normalize before counting, exactly once. The dedup key is the canonical URL string:

```
scheme://host[:port]/normalized-path?sorted-query
```

Rules that produce it:

1. Lowercase scheme and host; IDN names in one form everywhere (punycode).
2. Drop credentials, fragment, and the default port for the scheme.
3. Resolve `.` and `..`, collapse duplicate slashes, settle the trailing-slash question once per host, and leave path case alone (paths are case-sensitive).
4. Sort query keys and their values deterministically; keep repeated keys as a set.
5. Drop tracking parameters (`utm_*`, `fbclid`, `gclid`, `_ga`, `mc_cid`, `mc_eid`). They are not interface parameters and they pollute parameter mining.
6. Dedup by the canonical URL string. Do not dedup by path alone: the same path with different parameter sets is different surface.
7. Keep an occurrence record per source, timestamp, and digest. One URL with two digests is one surface row with a content change; one URL captured twice with the same digest is one occurrence.

Merge per-URL evidence: `archive_sources[]`, first and last seen, status codes observed. One row per canonical URL, never one row per archive.

The platform canonicalization inside `recon_run` covers scheme, host, path, and fragment but not query order or tracking parameters, so this rule still applies to everything the tool recorded.

Keep `all_urls.txt`, `parameters_frequency.json`, `endpoints_by_bucket.json`, `sourcemap_candidates.txt`, and the live queue as the working set.

## Pattern Buckets and Parameter Mining

| Path signal | What it is |
|---|---|
| `/api/`, `/v[0-9]+/` | REST endpoint |
| `/graphql`, `/graphiql`, `/playground` | GraphQL endpoint |
| `/admin`, `/wp-admin`, `/internal`, `/staff` | Admin or internal surface |
| `/_next/`, `/_nuxt/`, `/_vercel/`, `/__/` | Framework build routes and data endpoints |
| `*.json`, `*.swagger`, `*.openapi`, `/swagger.json`, `/openapi.json` | Schema and docs |
| `*.map`, `/static/`, `/assets/`, `/dist/` | Source maps and shipped assets |
| `/healthz`, `/metrics`, `/status`, `/server-status` | Operational endpoints |
| `/.git/`, `/.env/`, `/.aws/`, `/.ssh/`, `/backup`, `/dump.sql` | Disclosure candidates |
| `/oauth`, `/auth/`, `/login`, `/sso`, `/saml`, `/.well-known/` | Auth surface |
| `/upload`, `/document`, `/import`, `/export`, `/webhook` | File handling and callbacks |

```bash
# Parameter names and frequency from the canonical URL list
python3 - <<'PY' > parameters_frequency.txt
import collections, re
counts = collections.Counter()
for line in open("all_urls.txt", encoding="utf-8", errors="replace"):
    query = line.split("?", 1)[1].strip() if "?" in line else ""
    for pair in query.split("&"):
        name = pair.split("=", 1)[0]
        if name:
            counts[name] += 1
for name, count in counts.most_common():
    print(count, name)
PY
```

Historical parameter names are the point: a parameter that appeared on `/api/v1/foo` years ago is often still honored on `/api/v3/bar` today, because the same data layer evolved underneath it. Feed the ranked list into recon-content-discovery and api-recon.

## Live Verification Queue

An archived URL is a lead, not surface. The queue is the phase's action list and its states are its deliverables.

1. Build the queue highest-value first: path-signal, auth, API, upload, schema, and source-map buckets before generic HTML.
2. Before each request, confirm the host is still the in-scope host the queue names; a redirect to a third-party host is recorded and not followed into that host.
3. Probe with HEAD, then GET for anything ambiguous (some servers reject HEAD). Compare against a known-404 baseline of the same shape on the same host to detect soft-404s.
4. Classify into exactly one state:

| Live result | State | Next action |
|---|---|---|
| 200 or 3xx | verified | Promote to the active-test queue and register the endpoint |
| 401 or 403 | protected | Promote to the access-control bypass queue; the path exists |
| 404 or 410 | gone | Keep as a fact and a dirfuzz seed for the parent path; de-prioritize |
| 5xx | error | Promote to error-induction review; an old path that crashes the server is interesting |
| Timeout or connection error | unknown | Record once, retry once, then leave unknown |
| Scope guard denial | not tested | Record the denial; do not probe around it |

5. Record per verified URL: live status, content length, title, redirect target where visible, evidence line, and date. A GET body is only fetched where the bucket needs it; the queue is not a crawl.
6. Promote assets from verified rows only. A method is used in an endpoint asset only when the capture or the live request evidences it; otherwise the row is a `service` with its URL and status.
7. Cap the queue by `PLAN_ENDPOINT_PROBES`; when the cap is reached, the unverified remainder stays in the queue file and becomes an intent, not an asset.

```bash
# bulk pass over the high-value queue; keep the JSON for evidence
curl -s -o /dev/null -w '%{http_code}\n' "https://example.com/api/v1/users"
httpx -l high_value_urls.txt -sc -cl -title -fr -silent -json -o live.jsonl
```

## Service intel and the persisted-run rule

`service_intel` provider `urlscan` answers a quick query with compact hits, but it
does not persist a run, a cursor or observations. When the URLScan sweep must be
resumable or auditable, use `recon_run` with `source=urlscan` instead; use
`service_intel` only for a one-off lookup whose result you will record yourself
(`insert_assets`/`record_fact`). The same rule applies to Shodan, VirusTotal,
SecurityTrails, LeakIX, Netlas and FOFA: they are query-only, so anything that
must survive the run has to be written back through the platform's recording
contract.

## Evidence Bar

- An archive capture is `inferred` for liveness and can be `observed` for content: you did see the captured body, but not the current host. Say which one the fact means.
- The `recon_run` run id, source, target, page, counts, status, and cursor are evidence that the sweep happened; they say nothing about what the URLs return today.
- Every verified row carries the live status code and the date, with the request in the evidence line. Every unverified row stays out of the asset store.
- Negative results are facts: "no archive history for this host", "URLScan key unavailable", "all high-value URLs 404 live with a 200-soft-404 baseline". Record what was searched and how the baseline was established.
- A vendor observation (URLScan DOM, screenshot, network log) is a third-party capture: useful, but it does not prove the target serves that today.
- Counts in the closing fact are canonical URL counts and verified counts, never raw archive rows.

## Handoff

- `insert_assets`: one batch per host after verification. `type=endpoint` with `url` and `method` only when the method is evidenced by the capture or by your live request; otherwise `type=service` with the `url` and status. `type=subdomain` for hosts the archive revealed and live resolution confirmed. Parameters go in the endpoint's `params`, and only for parameters actually observed.
- `record_fact`: one fact per host and archive stage, with the asset ids. Evidence is the command plus the one proving line, and for `recon_run` the run id and page. Negative results are facts: "no archive history for this host", "URLScan key unavailable", "no URLScan scan of this host", "all high-value URLs 404 live".
- Observations stay observations. `recon_run` never promotes them to assets, and neither should you: promotion requires a live check.
- The unverified queue becomes intents anchored on the host asset and the fact that named the path, with the probe budget in the summary.
- Do not hand the next stage a raw URL dump. The endpoint assets and the fact ids are the handoff; the file list is working state.

## Output Record

One JSON object per canonical URL, one line each, as the phase's working artifact:

```json
{"canonical":"https://example.com/api/v1/users/{id}","sources":["wayback","urlscan"],"first_seen":"2018-03-04T12:00:00Z","last_seen":"2026-03-15T08:00:00Z","digests":["sha1:a","sha1:b"],"live_status":403,"parameters":["id","fields"],"bucket":"api_v1","queue_state":"protected"}
```

## Pitfalls and Anti-Patterns

- Archive lag: Wayback trails reality, Common Crawl is monthly, URLScan only contains what someone submitted. None is current; verify live.
- Removed paths are the common case. A 2018 capture that 404s today is still useful as a dirfuzz seed, never as a finding.
- A soft 404 or an index page returned with 200 is not a recovered endpoint; without a baseline you will register dead surface.
- Redirects and robots rules mean post-auth pages are under-captured; archive coverage is not surface coverage.
- Encoding drift and query-order variants inflate counts without the canonical key; tracking parameters poison parameter mining.
- Wayback strips fragments, so SPA hash routes are lost; extract routes from the captured JS instead.
- URLScan's `domain:` does not include subdomains; query `page.domain:` per host and check `task.time`.
- Common Crawl indexes change monthly; a URL absent from one index can be present in the next.
- Free tiers are small and differ per provider; queue work instead of burning a cap on one host.
- `recon_run` gives metadata, not URLs. Reading its result as "the tool returned no URLs" is a workflow error; the observations were recorded, and the HTTP APIs above produce the working list.
- Re-running a host without `resume` re-reads committed pages; running a second source for the same host is a different lease and a different sweep, not a continuation.

## Composes With

- `recon-plan` - the phase budget, the canonical host queue, and the stop checklist.
- `recon-subdomains` - archived hostnames add candidates no DNS source sees today.
- `recon-content-discovery` - `endpoints_by_bucket.json` and the parameter list become the fuzzing wordlist.
- `recon-information-disclosure` - archived `.git`, `.env`, dump, and backup paths frequently still serve live.
- `api-recon` - old API versions and parameter names seed modern endpoint testing.
- `js-analysis` - captured JS bundles and `.map` files are analysis input; only bodies captured in recorded traffic are processed.
- `recon-cloud-storage` - archived URLs often name buckets the target forgot.
- `fast-recon` - the fast-win pass on each host can end the run before archive depth matters.
- `surface-mapping` - verified rows become the normalized surface and coverage anchors.

## Exit Criteria

1. Host queue and source order recorded before the first `recon_run` call.
2. For every host and source that ran: run id, status, counts, cursor state, and net-new canonical URL count are in a fact.
3. Every archive source is marked used, exhausted, failed, or not run with its reason; a missing key is a not-run row, never an empty result.
4. All URLs are canonicalized by the single dedup key, and counts are net-new canonical URL and verified counts.
5. Every promoted asset passed a live check; every unverified URL is a queue row plus an intent, not an asset.
6. The live-verification queue has a state for every probed row and an explicit unprobed remainder.
7. The closing fact names the budget spent, the calls made per host, the cursors still open, and the hosts that never ran.
8. The next consumer received asset ids and fact ids, not a URL dump.
