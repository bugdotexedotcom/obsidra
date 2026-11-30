---
name: recon-content-discovery
category: reconnaissance
description: Path, parameter and method discovery in one pipeline - a publishes-first decision tree, crawl, JavaScript, archive, leak, robots/sitemap and framework-default harvest, calibrated wordlist tiers derived from the observed 404/403 behavior, parameter and header discovery, method enumeration, executable dedup, the recording contract, and budgeted stop rules
depends_on: [js-analysis, recon-plan]
---

# Content Discovery

A target already tells you most of its paths through HTML, JavaScript bundles, sitemaps, archives, and leaked collections. Source-derived paths are real paths; wordlist entries are guesses. Run the accurate sources to exhaustion, then spend requests on wordlists - and only when a named gap justifies them. The output is the discovered surface: every path, parameter, and method, registered so later class skills can consume the matrix (IDOR, SSRF, injection, auth).

## When to Use

- The URL inventory exists and the path/parameter surface is still incomplete.
- `js-analysis` produced endpoint extracts; `recon-archive-intel` produced history.
- Before any class skill that needs a parameter or method to test.
- A 4xx/5xx that does not match the calibrated error fingerprint may hide a path.
- An API returns 200 but only part of its documented surface has been seen.
- Not for building the initial host inventory (`recon-subdomains`, `surface-mapping`), for vhost-only apps (`recon-vhost-fuzzing`), or for disclosure-path depth and bypasses (`recon-information-disclosure`).

## Inputs and Preconditions

| Input | Source | Why it is needed |
|---|---|---|
| Confirmed in-scope hosts and base URLs | `recon-subdomains`, `list_assets` services | Fuzzing an unconfirmed host is a wasted budget |
| URL inventory | captured traffic (`traffic_search`), crawl output | The publish-first corpus |
| JS endpoint and parameter extracts | `js-analysis` (`js_pipeline`) | Highest-value real routes after crawl |
| Archive URLs | `recon-archive-intel`, `recon_run`, `gau`, `waybackurls` | Unlinked but live history |
| Tech fingerprints | `httpx -td`, `api-recon` | Framework default paths only apply when the stack matches |
| Session material | cookie jar or the recorded auth entry in `list_assets` | Auth-gated hosts return login redirects without it |
| Prior endpoints | `list_assets` type=endpoint | Dedup and coverage increments |
| Budget and rate | `recon-plan` phase share, program rate limits | Caps path count, tier passes, and request rate |

Preconditions: a calibrated error baseline exists for the host, the rate cap is written down, and the recording contract is understood - an endpoint asset requires `url` and `method`, so a discovered path becomes surface only when both are known or the method is evidenced.

## The Decision Tree: Publishes First, Wordlist by Exception

```
host inventory ready?
  no  -> run recon-subdomains / surface-mapping first; stop here.
  yes -> Phase 1: harvest every published and historical source for this host.
        gate: all six harvest channels attempted, or their absence recorded.
        -> write the gap statement in one sentence:
           "no spec and no JS routes for host X" / "SPA with one HTML shell"
           / "need config and backup basenames under confirmed dir Y"
        gap statement exists?
          no  -> do not wordlist; go to parameters (Phase 4) and methods (Phase 5)
                 on the paths Phase 1 found.
          yes -> Phase 2: build a target-derived list for the named gap, calibrate,
                 then run Phase 3.
```

A wordlist is not a substitute for the crawl. Its only legitimate jobs are: config and backup basenames on confirmed directories, stack defaults when the framework is fingerprinted, and a small generic top layer when the source channels genuinely produced nothing for a host. Write the gap statement before the first fuzz request; it is the difference between discovery and noise.

## Phase 1 - Harvest Published and Historical Paths

**Goal.** Collect every path the target already published or once published, one file per channel.

### 1a. Crawl-derived paths

Paths the application itself references exist with certainty.

```bash
T="https://api.example.com"
katana -u "$T" -d 3 -jc -kf all -silent -o crawl.txt
gospider -s "$T" -d 3 --robots --sitemap -o gs_out/
awk -F/ 'NF>=4 {sub(/^[^/]*\/\/[^/]*/,""); print}' crawl.txt | sort -u > paths_from_crawl.txt
```

Every path here is exercised against every parameter (Phase 4) and method (Phase 5); no wordlist entry outranks it. Before crawling, check recorded traffic: `traffic_search(host="api.example.com", limit=10)` then `traffic_get(id)` returns request URLs and bodies the app already sent, without re-fetching them.

### 1b. JavaScript-derived paths

Bundles carry `fetch`/`axios` calls the UI never triggers - the API surface beyond the clickable one.

```bash
jq -r '.endpoints[]' js_extract.json 2>/dev/null > paths_from_js.txt   # from js-analysis

# Relative route builders (RTK Query): the prefix lives once in a shared baseUrl
grep -rhoE '(baseUrl|baseQuery|fetchBaseQuery)[^,;)]{0,120}' bundles/ | sort -u
grep -rhoE '(url|query|mutation)\s*:\s*`[^`]{1,120}' bundles/ | tr -d '`' | sort -u
```

Resolve relative entries against their base and keep `{id}` placeholders for template segments: an endpoint in the client bundle is reachable by definition. `js_pipeline` already promotes body-evidenced endpoints as assets, so check `list_assets` before registering them again.

### 1c. Archive-derived paths

Archives expose paths that are live but unlinked, plus paths that still answer after being delisted. `recon_run` is the platform's synchronous archive runner (`source` is `wayback`, `commoncrawl`, or `urlscan`; `target` is an exact host; `page_size` 1-1000; `resume` continues the cursor). It returns run metadata only, not URLs, so the URL list comes from the HTTP APIs:

```bash
gau --providers wayback,commoncrawl,otx,urlscan "$DOMAIN" 2>/dev/null > archive_urls.txt
curl -sk "https://web.archive.org/cdx/search/cdx?url=*.${DOMAIN}/*&output=text&fl=original&collapse=urlkey" \
  | awk -F/ 'NF>=4 {sub(/^[^/]*\/\/[^/]*/,""); print}' | sort -u > paths_from_archive.txt
waybackurls "$DOMAIN" 2>/dev/null | awk -F/ 'NF>=4 {sub(/^[^/]*\/\/[^/]*/,""); print}' >> paths_from_archive.txt
```

An archived path is a candidate until it answers live. Old API versions, debug paths, and staging leaks are the reason this channel exists.

### 1d. Code-leak paths

Forges, paste dumps, and public API collections carry hardcoded endpoint URLs, internal hosts, and full request definitions.

```bash
grep -hoE '"/[a-zA-Z0-9_/.?=-]+"' leak_dump/* 2>/dev/null | tr -d '"' | sort -u > paths_from_leaks.txt
jq -r '.collection.item[]?.request.url.raw? // empty' collection.json 2>/dev/null \
  | awk -F/ 'NF>=4 {sub(/^[^/]*\/\/[^/]*/,""); print}' | sort -u >> paths_from_leaks.txt
jq -r '.values[]? | select(.value|test("^https?://")) | .value' environment.json 2>/dev/null
```

Resolved environment values matter most: `{{baseUrl}}` often points at an internal or staging host that DNS intel never showed. Source acquisition lives in `recon-code-leaks`.

### 1e. Published metadata

```bash
curl -sk "$T/robots.txt" | awk '/^(Allow|Disallow|Sitemap):/{print $2}' > paths_from_published.txt
curl -sk "$T/sitemap.xml" | grep -oE '<loc>[^<]+</loc>' | sed 's/<loc>//;s/<\/loc>//' \
  | awk -F/ 'NF>=4 {sub(/^[^/]*\/\/[^/]*/,""); print}' >> paths_from_published.txt
for wk in security.txt openid-configuration oauth-authorization-server webfinger; do
  curl -sk -o /dev/null -w "$wk %{http_code}\n" "$T/.well-known/$wk"
done | awk '$2==200{print "/.well-known/"$1}' >> paths_from_published.txt
```

`security.txt` names the program's contact and disclosure URL; OpenID and OAuth discovery documents name scopes and endpoints that are real surface, not just metadata.

### 1f. Framework default paths

Use these only when the stack fingerprint matches (`httpx -td`, `api-recon`). Probing Spring Boot defaults against a Django app wastes requests.

| Stack | Defaults to probe |
|---|---|
| Laravel | `/telescope`, `/horizon`, `/sanctum/csrf-cookie`, `/storage/logs/laravel.log` |
| Django | `/admin/`, `/api/v1/`, `/static/admin/`, `/__debug__/`, `/media/` |
| Rails | `/rails/info/routes`, `/rails/info/properties`, `/rails/active_storage/` |
| Spring Boot | `/actuator/env`, `/actuator/heapdump`, `/actuator/mappings`, `/actuator/loggers` |
| WordPress | `/wp-json/wp/v2/users`, `/xmlrpc.php`, `/wp-content/debug.log`, `/wp-admin/` |
| ASP.NET | `/elmah.axd`, `/Trace.axd`, `/web.config`, `/aspnet_client/` |
| Next.js / Nuxt | `/_next/data/`, `/_next/static/chunks/`, `/_nuxt/`, `/api/_content/` |
| GraphQL | `/graphql`, `/graphiql`, `/altair`, `/playground`, `/v1/graphql` |
| Jenkins / GitLab / Tomcat | `/script`, `/api/v4/`, `/users/sign_in`, `/manager/html` |

**Decision gate.** Phase 1 ends when all six channels ran, or each absence is recorded with its reason ("no sitemap", "no JS bundle found", "archive provider unavailable"). The union of their paths is the priority set. If it is non-empty, Phase 3 may only target the named gap; if it is empty, the gap statement is "no published paths for this host", and that is what justifies a generic tier.

**Failure modes and fallbacks.** Unreachable archive provider: use `waybackurls`, then one CDX call, then record. JS extraction empty: read `js_pipeline` warnings and route to `js-analysis` rather than guessing from minified text by eye. Crawl blocked by a WAF: record it; a blocked crawl is not an empty site. SPA shell with no links: state "SPA, no server-rendered links" as the gap and go to bundles and archive, then to the wordlist.

**Artifact.** `paths_from_*.txt` per channel plus `paths_union.txt`, with the command line and line count for each channel.

## Phase 2 - Build and Calibrate the List

**Goal.** Turn the gap statement into a small list that matches this target's conventions, and learn the target's miss signature before interpreting any hit.

### 2a. List-build gates

1. Inventory the grammar from Phase 1 and captured traffic: real path segments, parameter names, casing, version and locale prefixes.
2. Classify the stack and take its default-exposure list verbatim.
3. Scale the list to the surface: a target-derived list beats a generic one - bigger is slower and no more conclusive.
4. Compose three tiers feed-forward: target-derived candidates (`tierA`); stack defaults plus config and backup pairs on confirmed basenames (`tierB`); a small generic common-path layer (`tierC`), only when the gap statement says the target published nothing.
5. Regenerate variants in the confirmed style only (`user-profile` vs `user_profile` vs `userProfile`), plus siblings of confirmed resources (`/api/orders` implies `/api/order`, `/api/orders/{id}/items`).

Record each list's filename and line count: list plus command line is the reproducible evidence, not a hit count. Do not assume a wordlist checkout exists - fetch only what a tier needs, or stay generated.

### 2b. Calibration from observed behavior

Never assume what a miss looks like. Sample it.

```bash
T="https://api.example.com"
for i in 1 2 3; do
  curl -sk -o "base_$i.html" -w "shallow $i %{http_code} %{size_download}\n" "$T/zz-nonexistent-$RANDOM"
done
for d in api v1 admin; do
  curl -sk -o "deep_$d.html" -w "deep $d %{http_code} %{size_download}\n" "$T/$d/zz-nonexistent-$RANDOM"
done
for e in bak old json xml env; do
  curl -sk -o "ext_$e.html" -w "ext $e %{http_code} %{size_download}\n" "$T/zz-nonexistent.$e"
done
printf '%s\n' base_*.html deep_*.html ext_*.html \
  | while read -r f; do printf '%s %s\n' "$(python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest()[:12])' "$f")" "$f"; done | sort
```

Calibration decides the matcher, tier by tier:

| Observed baseline | What it means | Matcher and tier decision |
|---|---|---|
| Random paths return one status and one body hash | Clean 404 baseline | Filter that status and size; a differing response is a hit (run tierA, then tierB) |
| Random paths return different sizes of the same error page | Soft 404 with variable length | Match on normalized body hash or title, not size; `ffuf -ac` plus a hash post-filter |
| Random paths all return 200 with one identical body | Catch-all app | Status and size are worthless; only body-hash differences count, and a wordlist is unlikely to produce a signal - stop Phase 3 and record it |
| Random paths 403 but a known public path (robots.txt, favicon) 200 | WAF or auth rule on unknown paths | Status matching is unreliable; test with a session cookie jar and compare to the 403 baseline; if every candidate 403s, stop and record |
| Random paths 401/302 to login | Auth-gated host | Run with the session; a 302 to login for a candidate means the path exists and needs auth, not that it is absent |
| Extension paths return the same page as shallow paths | Extension catch-all | Do not run extension pairing; test extensions only against confirmed basenames |

The baseline is per host and per directory depth; re-calibrate after a WAF block or a redirect. Depth matters: `/api/zzz` can behave differently from `zzz`.

**Artifact.** `calibration.txt` with the sampled URLs, status, size, and body hash; the matcher decision written next to it.

## Phase 3 - Run the Calibrated Tiers

**Goal.** Spend requests only where the calibration says a difference is meaningful.

```bash
# Tier A: target-derived. BASE_SIZE and BASE_STATUS come from calibration.txt.
BASE_SIZE=$(stat -c%s base_1.html 2>/dev/null || stat -f%z base_1.html)
ffuf -w tierA.txt -u "$T/FUZZ" -mc all -fc 404 -fs "$BASE_SIZE" -ac \
  -t 20 -rate 50 -timeout 10 -noninteractive -of json -o tierA.json

# Recursion only on confirmed directories, depth 2, never on a catch-all
ffuf -w tierA.txt -u "$T/FUZZ" -recursion -recursion-depth 2 -mc 200,204,301,302,307,401,403 \
  -t 20 -rate 50 -noninteractive -of json -o tierA_rec.json

# Extension pairing on confirmed basenames only, clusterbomb is the default mode
ffuf -w basenames.txt:B -w exts.txt:E -u "$T/BE" -mode clusterbomb \
  -mc all -fc 404 -t 20 -rate 50 -noninteractive -of json -o tierA_ext.json
```

Rules that change the outcome:

- Rate comes from the program and the `recon-plan` budget, not from a default: start at 50 requests per second with 20 threads, and halve both on the first `429` or `503`, honoring `Retry-After`. A host that rate-limited you is a host whose hits you cannot trust until you slow down.
- Verify every 200 by content, not status: compare the body hash or title against the calibration. A soft-404 is the most common false path in the report.
- Redirects: record `301`/`302` and one `Location` target; a redirect to a login page means auth-gated surface, which is still surface.
- A `403` is a hit: the path exists and is protected. It enters the endpoint set with its status; bypass work is `recon-information-disclosure`.
- Do not run tierB/tierC when the gap statement was already closed by tierA. The tiers are not a ritual.

**Decision gate.** A fuzz result becomes a path only when it differs from the calibration signature, or when it returns an access-control status (`401`, `403`) that the calibration did not produce for misses. Every other result is noise and stays in the output file.

**Failure modes and fallbacks.** Wildcard detected during calibration: switch to a hash matcher or stop Phase 3, and record "wordlist not viable on this host". Rate limit: halve and continue once; two consecutive limit responses end the tier. Tool missing: fall back to a `curl` loop over `tierA` only, and record the reduced coverage. WAF blocks the fuzzer: keep the source-derived set, record the block, and hand the bypass question to `recon-information-disclosure`.

**Artifact.** `tierA.json`, `tierB.json`, `tierC.json` plus the exact command lines; verified paths in `paths_verified.txt`.

## Phase 4 - Parameter Discovery

**Goal.** Find every parameter a route reads, from evidence first and fuzzing second.

### 4a. Extract parameters already in evidence

```bash
grep "?" paths_from_archive.txt | awk -F? '{print $2}' | tr '&' '\n' \
  | awk -F= '{print $1}' | sort -u > params_from_archive.txt
grep -rhoE '(params|data|body|query)\s*[:=]\s*\{[^}]+' bundles/ 2>/dev/null \
  | grep -oE '"[a-zA-Z_][a-zA-Z0-9_]*"' | tr -d '"' | sort -u > params_from_js.txt
grep -rhoE '[?&]([a-zA-Z_]+)=' bundles/ 2>/dev/null | sed 's/[?&]//;s/=//' | sort -u >> params_from_js.txt
grep -hoE 'name=["'"'"'][a-zA-Z_][a-zA-Z0-9_]*["'"'"']' responses/*.html \
  | sed -E 's/.*name=["'"'"']([^"'"'"']+).*/\1/' | sort -u > params_from_forms.txt
```

Then read what the app actually sent: `traffic_search(host="api.example.com", limit=10)` lists recorded exchanges and `traffic_get(id)` returns the raw request, including the query and body parameters the UI used. This is evidence, not fuzzing.

### 4b. Fuzz what evidence did not reveal

Run a parameter pass per endpoint, one family at a time, against the endpoint's own baseline:

```bash
# Query-string parameters; -fs is the baseline body size for GET /path
ffuf -w params.txt -u "$T/path?FUZZ=1" -mc all -fs "$BASE_SIZE" -t 10 -rate 30 \
  -noninteractive -of json -o params_query.json

# JSON body parameters (the request shape comes from js-analysis or traffic)
ffuf -w params.txt -u "$T/path" -X POST -H 'Content-Type: application/json' \
  -d '{"FUZZ":"probe"}' -mc all -fs "$BASE_SIZE" -t 10 -rate 30 \
  -noninteractive -of json -o params_body.json
```

A change in status, size, word count, or error shape means the parameter is read. Families to test, one at a time: object references (`id`, `user_id`, `uid`, `account_id`, `org_id`, `team_id`, `file_id`, `order_id`); fetchers and redirects (`url`, `redirect`, `next`, `return_to`, `callback`, `continue`, `dest`, `image_url`, `proxy`); file and template names (`file`, `path`, `filename`, `template`, `include`, `page`, `document`); query controls (`search`, `query`, `q`, `filter`, `sort`, `format`, `output`); commands and debug switches (`cmd`, `exec`, `command`, `debug`, `test`, `admin`, `verbose`, `trace`, `impersonate`, `as_user`).

### 4c. Header-borne parameters and mapping

```bash
HEADERS=("X-Forwarded-For: 127.0.0.1" "X-Forwarded-Host: localhost"
  "X-Original-URL: /admin" "X-Rewrite-URL: /admin" "Forwarded: for=127.0.0.1"
  "X-HTTP-Method-Override: PUT" "X-Tenant-Id: 1" "X-User-Id: 1")
for h in "${HEADERS[@]}"; do
  curl -sk -o /dev/null -w "%{http_code} $h\n" -H "$h" "$T$ENDPOINT"
done
```

| Parameter family | Test next |
|---|---|
| `id`, `user_id`, `account_id`, `*_id` | `idor` - change values, verify access control |
| `url`, `redirect`, `next`, `callback` | `ssrf`, `open-redirect` - external and internal targets |
| `file`, `path`, `template`, `include` | `path-traversal-lfi-rfi`, `ssti` |
| `search`, `query`, `filter`, `sort` | `sql-injection`, `xss` |
| `cmd`, `exec`, `command` | `command-injection` |
| `format`, `output`, `xml` | `xxe` - request the XML parser |
| `debug`, `admin`, `test`, `internal` | `recon-information-disclosure` - hidden features |
| `tenant`, `org`, `workspace`, `project` | `cross-tenant-isolation` - cross-object reads |

**Decision gate.** A parameter is recorded when a differential response proves it is read, with the control request alongside. A parameter that changed nothing is a negative fact, not an asset detail.

**Failure modes and fallbacks.** A parameter batch where every response equals the baseline means the fuzzer is not reaching the handler (wrong method, route, or content type): re-check the request shape against `traffic_get` before calling the route quiet. A WAF block mid-batch ends the batch and is recorded; a blocked batch is not evidence that no parameters exist. With no `ffuf`, run a `curl` loop over the family list and diff sizes.

**Artifact.** `params_<route>.txt` per route with location and the differential line, plus the negative list.

## Phase 5 - Method Discovery

**Goal.** Find verbs the router accepts but the UI never sends, especially on object routes.

```bash
curl -skX OPTIONS -i "$T$ENDPOINT" | grep -iE '^allow:'
for m in GET POST PUT PATCH DELETE HEAD OPTIONS TRACE PROPFIND MKCOL; do
  curl -sk -o /dev/null -w "$m %{http_code}\n" -X "$m" --max-time 8 "$T$ENDPOINT"
done | awk '$2!=404 && $2!=405 && $2!=501'
```

`PUT` or `DELETE` succeeding on a supposed GET-only route is a common REST router misconfiguration and a direct authorization finding when the GET needed a session and the verb does not. Also try `_method=PUT` in the body and `X-HTTP-Method-Override` for frameworks that tunnel verbs.

**Decision gate.** A method is an endpoint variant when it returns something other than the baseline 404/405/501 and the effect is observable and reversible. Destructive verbs on real data are tested only where the program allows state changes; otherwise record "method accepted, effect not exercised" as an inferred fact.

**Failure modes and fallbacks.** An `Allow:` header naming verbs the sweep did not test: add them to the sweep instead of trusting the header. Every method returning the same status is usually a catch-all router: confirm with a bogus path in the same sweep before recording verbs.

**Artifact.** `methods_<path>.txt` with the status matrix and the one effect observed per accepted verb.

## Phase 6 - Normalization, Cache, and Override Handling

- **CDN-cached 404s:** add `?cb=$(date +%s%N)` and `Cache-Control: no-cache`; re-probe before declaring a path dead.
- **Path normalization:** `/admin`, `/admin/`, `//admin/`, `/%2fadmin`, `/admin;x=1`, and case variants are different keys to most routers. Probe each variant, and use `curl --path-as-is` so the client does not normalize the path first.
- **Header override blocked:** try `_method` in the body and `X-Method-Override`; parameter case matters (`?ID=` and `?id=` can differ).
- A variant that produces a distinct response is a distinct surface item; a variant that resolves to the same response is the same path and is not registered twice.

## Dedup Rules

- One endpoint row per `(host, normalized path, method)`: lowercase the host, collapse duplicate slashes, strip the trailing slash, replace numeric/UUID segments with `{id}`, drop the query string (parameters are recorded separately). Unknown method is a distinct key from a known one; when a method is later proven, update that endpoint rather than inserting a second one.
- Parameters merge per route, with their location and source (`crawl`, `js`, `archive`, `traffic`, `fuzz`); the same name from two sources is one parameter.
- Dedup candidates before fuzzing (`sort -u`, `anew` when available) and results before registering: compare against `list_assets(type="endpoint", dsl="url=api.example.com", limit=100)` - a path already registered is not new coverage.
- Compare against `js_pipeline` promotions too: a bundle-evidenced endpoint may already be an asset.
- A path that 404s, a wildcard echo, and a calibration sample are never assets.

## Recording Contract

- New in-scope paths: `insert_assets` with `type: "endpoint"`, `url` (scheme + host + path), and `method` - both required for that type. Add `params` with each parameter's `location` (query, body, header, path), `name`, `value`, `type`; add `status_code` when the endpoint asset carries a response. One batch may mix types, so a newly found service and its endpoints go together; `params` and `auth` append-merge.
- Fingerprints, wildcard behavior, calibration signatures, and negatives ("tier B produced no verified path", "host is catch-all 200") go to `record_fact` with one `summary`, details in `detail`, one-line `evidence` (command plus the proving line), `confidence: observed|inferred`, and the `asset_ids` the lane touched.
- Keep tier files and command lines in the work directory. They are the reproducible evidence; a hit count alone is not.

## Budgeted Stop Rules

- **Tier:** stop a tier when its request cap is spent, when a full pass produced zero verified net-new paths, or when calibration says the tier cannot produce a signal on this host (catch-all, blanket 403). A tier that produced nothing is recorded as a negative fact, not silently skipped.
- **Parameter pass:** stop when two consecutive parameter batches on one endpoint produce no differential response, or when the parameter budget share is spent. A large parameter space is not a reason to keep going; the per-route budget is.
- **Method sweep:** one complete sweep per discovered path is enough; a second sweep only for paths that returned a 5xx or an ambiguous status.
- **Host:** stop when Phases 1-6 ran on the host or the host share of the budget is spent, and write the stage reached and the unrun remainder.
- **Phase:** stop when the `recon-plan` content share is spent. The union of tiers is preferred only while budget remains; budget beats completeness.

There is no "found enough paths" stop. The stop is the budget, a falsified tier, or the named gap being closed - and every one of those is written down.

## Evidence Bar

| Claim | Minimum evidence |
|---|---|
| Path exists | A response that differs from the calibration signature in status, body hash, title, or content type, with the control request |
| Path is access-controlled | `401`/`403` distinct from the miss baseline, or a redirect to a login page |
| Parameter is read | A differential response against a baseline request that differs only in that parameter |
| Method is accepted | Status outside the baseline 404/405/501 set, plus one observation of the effect (a read of the change, or a recorded reversible change) |
| Host is catch-all | Three random paths at two depths returning one status and one body hash |
| Tier exhausted | The command line, the request count, and the statement that a full pass added zero verified paths |
| Wordlist was justified | The gap statement naming what Phase 1 could not answer |

## Pitfalls

| Pitfall | Symptom | Recovery |
|---|---|---|
| Wildcard or soft-404 app | Every path 200 with identical size | Calibrate on random paths at two depths; filter body hash or stop the tier |
| Auth-gated host | Hits are all login redirects | Run discovery with the session cookie jar; record auth-gated paths as surface |
| Rate limit | 429 streak | Halve rate and threads, honor `Retry-After`, re-calibrate because blocks change responses |
| Extension catch-all | `.bak` returns 200 for everything | Compare body hashes; a real backup is not the catch-all page |
| Noisy generic tier | Zero verified new paths after a full pass | Stop that tier; move to parameters and API work |
| Crawl blocked by WAF | No URLs from katana | Record the block; the site is not empty, the crawler is |
| Recursion explosion | Thousands of URLs under one catch-all path | Recursion only on confirmed directories, depth 2 |
| Normalized path confusion | Same page under `/admin`, `/admin/`, `//admin` | Probe variants deliberately; register the one that behaves differently |

## Composes With

| Skill | Direction |
|---|---|
| `js-analysis` | Supplies Phase 1b endpoint and parameter extracts; owns bundle depth. |
| `recon-archive-intel` | Supplies historical paths and the archive source names. |
| `recon-information-disclosure` | Supplies disclosure paths and owns 403 bypass and encoding variation. |
| `api-recon` | Owns API-shaped surface (specs, docs, runtime enumeration); this skill owns the path grid. |
| `recon-plan` | Sets the phase budget and the rate contract. |
| `coverage-and-stops` | Turns verified endpoints into coverage and decides what remained unexplored. |
| `idor`, `ssrf`, `sql-injection`, `xss`, `command-injection`, `xxe`, `path-traversal-lfi-rfi`, `cross-tenant-isolation` | Consume the parameter and method matrix. |
| `ffuf`, `httpx`, `katana` | Tool skills for the CLI primitives behind the phases. |

## Exit Criteria

- All six Phase 1 channels ran or their absence is recorded, and the gap statement is written before any wordlist ran.
- Calibration exists per host and per tested depth, and the matcher decision is recorded.
- Every verified path is an endpoint asset with `url` and `method`; every parameter has a location and a proof of being read.
- Every tier outcome is recorded, including the tiers that produced nothing.
- Dedup against prior endpoint assets and `js_pipeline` promotions ran before any write.
- The closing fact states the budget spent, the stages and tiers reached, and the paths or parameters that remain unrun.
