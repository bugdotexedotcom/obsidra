---
name: fast-recon
category: reconnaissance
description: Time-boxed first-pass recon - five quick-win tiers with concrete commands and a decision gate per tier, operator-set time boxes, breadth-first host triage, dedup against existing assets and facts, an explicit budgeted stop rule, and a finding-class handoff table that names the surviving depth skill for every result
depends_on: [recon-plan, recon-subdomains]
---

# Fast Recon

The fastest path to findings. Five tiers ordered by cost and payoff. Run a tier, and when a check turns positive, leave the tier and follow that lead; a positive result is worth more than finishing the checklist. This skill decides where depth is worth spending and names the skill that continues it; it does not replace the depth.

When the cheap tiers are exhausted and the question becomes "what else does this company own", the depth pass is **recon-asset-discovery**: derivation graph, provider pivots, closure test and coverage ledger. This skill stays the time-boxed first pass.

## When to Use

- First contact with a new target, host, app, or API.
- A new subdomain or host appears mid-engagement and needs the cheap layer first.
- Triaging several hosts to find the weakest one to invest in.
- A prior worker left a host untested and the cheap checks have not run.
- Not for a full disclosure sweep (`recon-information-disclosure`), path and parameter depth (`recon-content-discovery`), setting the engagement budget (`recon-plan`), or class-specific exploitation.

## Inputs and Preconditions

| Input | Source | Use |
|---|---|---|
| Confirmed live hosts with scheme and port | `recon-subdomains`, `list_assets` services | The queue; a host is a `(scheme, host, port)` triple |
| Scope and exclusions | task scope, `recon-plan` | Every request in every tier is gated by it |
| Rate and auth limits | program policy, `recon-plan` | The pass must not get blocked or banned |
| Session material | cookie jar, `list_assets` auth entries | Auth-gated hosts need it for Tiers 3-5 |
| Prior assets and work traces | `list_assets`, `search_all_worker_traces`, `traffic_search`; recent facts arrive in the run context | Dedup before the first probe |
| Budget | operator, via `recon-plan` | Host box, target cap, and the tier shares below |
| Tool availability | `command -v` | A missing tool is a recorded gap with a one-line fallback |

```bash
for t in curl httpx nuclei ffuf jq dnsx; do
  command -v "$t" >/dev/null 2>&1 && echo "OK  $t" || echo "MISS $t"
done
```

Preconditions: the host is confirmed in scope, the rate ceiling is stated, and the dedup pull below has run. A tier run without those is either out of scope or duplicate work.

## Time Boxes Are Operator Budgets

The boxes are not a fixed ritual. The operator sets the target budget; the tier boxes are shares of it. When no budget has been declared, use the defaults below and record them as defaults in the closing fact.

| Tier | Purpose | Share of host budget | Default on a 25-minute host |
|---|---|---|---|
| 1 | Instant checks | 8% | 2 min |
| 2 | File exposure plus disclosure fast-win screen | 16% | 4 min |
| 3 | Configuration leaks | 16% | 4 min |
| 4 | Platform fingerprint and known-misconfig sweep | 20% | 5 min |
| 5 | Self-hosted OSS instance sweep | 40% | 10 min |

A host costs its declared budget if nothing hits; a target is capped at the declared target budget. Defaults until `recon-plan` provides one: 25 minutes per host and 45 minutes per target. Reconcile those defaults with `recon-plan` before the first request: if the phase share is smaller, the boxes shrink proportionally, they do not expand.

A box is a maximum, not a target. When it is spent, move to the next tier even if the loop is unfinished; when a check hits, leave the tier, follow the lead, and return only if the lead dies. Record time spent and the tier reached.

## Breadth Before Depth

Default order is breadth first: run Tiers 1 and 2 on every confirmed host, then spend the remaining target budget on the hosts whose Tier 1-2 output is most interesting (a stack trace, a 403 on a sensitive path, a platform fingerprint with a known misconfiguration, an auth panel). Depth-first on the first host is how a target with ten hosts gets one host tested and nine ignored.

Switch to depth-first when a Tier 1-3 check produced a confirmed positive: the lead outranks the untested hosts for this budget. Record which rule fired.

## Tier 1 - Instant

**Goal.** One request pass that fixes the host's identity and may already end the run.

```bash
T="https://api.example.com"; R="zz-not-exist-$RANDOM"
curl -s "$T/robots.txt"; curl -s "$T/sitemap.xml" | head -50; curl -s "$T/.well-known/security.txt"
curl -s "$T/$R" -o err.html -w 'miss %{http_code} %{size_download}\n'
curl -sI "$T" | grep -iE 'server|x-powered|x-frame|strict-transport|content-security|x-content-type|set-cookie|location'
httpx -u "$T" -silent -json -sc -title -td -server -cdn -cname -tls-grab -favicon -duc > tier1.json
jq -c '{url,status:.status_code,title,tech,cname,cdn:.cdn_name,server:.webserver,san:.tls.subject_an}' tier1.json
```

Checks: `robots.txt`, `sitemap.xml`, `/.well-known/security.txt`; response headers (server, framework, proxy, security headers, cookie attributes); a forced 404 and, if reachable, a forced 500 for stack traces and framework error pages; TLS certificate SANs (one handshake names sibling hosts that no link exposes).

**Decision gate.** A stack trace or debug page ends the tier and becomes a Tier 4 platform check plus a `recon-information-disclosure` handoff. A SAN list with net-new hosts adds them to the queue for a fast pass of their own. A login redirect means the host is auth-gated: record it, and continue with the tier only if a session exists. A Cloudflare/Akamai CDN answer does not stop the pass; it changes the rate ceiling and may hide origin behavior.

**Failure modes and fallbacks.** `000` (connection failed) for both HTTP and HTTPS: record the host as not serving HTTP and move on; port work belongs to `recon-port-service-analysis`. TLS handshake errors: retry with the IP and `Host` header set (one `curl` call), then record. No `httpx`: the `curl` lines above cover the same checks one host at a time.

**Artifact.** `tier1.json` plus the SAN list; any net-new host appended to the queue with its source.

## Tier 2 - File Exposure and the Disclosure Fast-Win Screen

**Goal.** One calibrated pass over the highest-signal disclosure paths, with a hit verified by content.

The screen is the small high-signal subset of Stage 1 of `recon-information-disclosure`; the full catalog, method variation, encoding and casing bypasses, and source-map recovery live there.

```bash
# Calibrate first: three random paths at the same depth
for i in 1 2 3; do curl -s -o /dev/null -w "miss %{http_code} %{size_download}\n" "$T/zz$RANDOM"; done

for f in .git/config .git/HEAD .env .env.local .env.production .aws/credentials .svn/entries \
         .DS_Store .htaccess web.config wp-config.php.bak wp-config.php~ server-status elmah.axd \
         Dockerfile docker-compose.yml .gitlab-ci.yml Jenkinsfile package.json composer.json \
         yarn.lock config.json backup.zip dump.sql robots.txt; do
  c=$(curl -s -o /dev/null -w '%{http_code}' "$T/$f"); [ "$c" = 404 ] || [ "$c" = 000 ] || echo "$c /$f"
done

# Framework and debug defaults for the fingerprinted stack
for p in /actuator /actuator/env /actuator/heapdump /_profiler/ /phpinfo.php /_debug /telescope \
         /_ignition/health-check /rails/info/routes /swagger.json /api-docs /graphql /server-status \
         /_next/static/chunks/main.js.map /static/js/main.js.map; do
  c=$(curl -s -o /dev/null -w '%{http_code}' "$T$p"); [ "$c" = 404 ] || [ "$c" = 000 ] || echo "$c $p"
done

# When nuclei and its templates are installed, the same screen as one pass
nuclei -u "$T" -tags exposure,misconfig -severity info,low,medium -silent -jsonl -o tier2_nuclei.jsonl -duc
```

Also probe `.env.backup`, `.gitlab-ci.yml`, `.dockerenv`, and `elmah.axd`. A `403` is a hit for this tier: the path exists and is protected. A `200` is a candidate until the body differs from the calibration signature.

**Decision gate.** A sensitive path that returns content (config, key, dump, debug page, source map) ends the tier: verify with one content read, hand to `recon-information-disclosure`, and register the URL with its status. A `403` is recorded as access-controlled surface and handed to the same skill for bypass work. A tier where every path is `404` or `000` is finished and does not get a second pass.

**Failure modes and fallbacks.** Wildcard app (all 200): compare body hashes to the calibration; without `nuclei`, the two `curl` loops above are the whole tier. WAF blocking dotfiles with 403: record the block; the bypass question is `recon-information-disclosure`, not a reason to abandon the host.

**Artifact.** `tier2_hits.txt` with status and path; the calibration lines; nuclei output when it ran.

## Tier 3 - Configuration Leaks

**Goal.** Decide whether the host's configuration is looser than its UI.

```bash
curl -sI "$T" -H 'Origin: https://evil.example' | grep -i access-control
curl -sI "$T" | grep -i set-cookie
curl -sI -X OPTIONS "$T/" | grep -i '^allow:'
for m in TRACE PUT DELETE PATCH; do curl -s -o /dev/null -w "$m %{http_code}\n" -X "$m" "$T/"; done
curl -s "$T" | grep -ioE '(generator|powered by|version)[^<]{0,60}' | head -5
```

Checks: CORS reflecting an arbitrary origin (with and without credentials); session cookie `Secure`, `HttpOnly`, `SameSite`, scope, lifetime; `OPTIONS` allow-list, `TRACE`, and `PUT`/`DELETE` on a harmless path; version disclosure from headers and page source; default credentials against the login or admin panel found in Tier 2 - one attempt per default pair only where credential testing is authorized.

**Decision gate.** CORS reflecting an arbitrary origin **with** credentials is a finding-class result: register the endpoint and hand to `cors-misconfiguration` with both headers and the origin sent. A reflection without credentials is a fact, not a finding. Missing cookie flags and missing anti-framing headers are facts for `session-security` and `clickjacking`. A version string is a fact for `advisory-evaluation`; a version match alone is never a finding.

**Failure modes and fallbacks.** A WAF answering 403 for every method: record the block, and keep the CORS and cookie checks (headers survive). Default-credential attempts that lock accounts: stop after a single pair, record the lockout risk, and hand to `default-credentials` where the program allows it.

**Artifact.** `tier3.txt` with the header lines and status matrix.

## Tier 4 - Platform Fingerprint and Known-Misconfig Sweep

**Goal.** Identify the platform from Tier 1 fingerprints and run that platform's first documented check, not a CVE guess.

| Platform | Fingerprint | First check |
|---|---|---|
| Firebase | `firebaseio.com`, `firebaseapp.com`, `web.app` in JS | `curl -s "https://<project>.firebaseio.com/.json?shallow=true"` and `curl -s "https://<project>.web.app/__/firebase/init.json"` |
| Supabase | `*.supabase.co` and an anon key in the bundle | `curl -s "https://<ref>.supabase.co/rest/v1/?apikey=<anon-key>"` |
| WordPress | `/wp-content/`, `/wp-json/` | `curl -s "$T/wp-json/wp/v2/users" \| jq -r '.[].slug'` |
| Spring Boot | `X-Application-Context`, `/actuator` | `/actuator`, then `/actuator/env` |
| Laravel | `laravel_session` cookie | `/_ignition/health-check` |
| Django | `csrfmiddlewaretoken` | `/__debug__/` |
| Express | `X-Powered-By: Express` | Body size and debug behavior on `/`; then `recon-content-discovery` |
| Hasura | `hasura` in error text | POST `{"query":"{__schema{types{name}}}"}` to `/v1/graphql` |
| Auth0 | `*.auth0.com` in the bundle | `/.well-known/openid-configuration`, then scopes and client ids in the bundle |
| AWS Amplify / Cognito | `identityPoolId`, `aws_cognito_identity_pool_id` | Read the pool id from the bundle and hand to `cognito` |

The bundle is the input for the JS rows: `grep -rhoE 'https://[a-z0-9-]+\.(firebaseio|firebaseapp|supabase)\.(com|co)[^"]*' bundles/`. Do not probe a project name that is not in the bundle or in scope.

**Decision gate.** A platform hit ends the tier and becomes one fact plus one handoff: open Firebase rules to `firebase-firestore` (database rules and auth), open Supabase REST to `supabase`, Spring actuator to `spring-boot` and `recon-information-disclosure`, Hasura introspection to `hasura` and `graphql`. The handoff requires the platform, the endpoint, and the evidence line; a fingerprint without a hit is a fact, not a finding.

**Failure modes and fallbacks.** Bundle unavailable (SPA without captured JS): the platform row is skipped and recorded as "fingerprint requires JS". A 403 on every platform path: record auth-gated and move on. Default credentials from Tier 3 are not repeated here.

**Artifact.** `tier4.txt` with platform, probe, status, and body excerpt; the bundle path used for the project name.

## Tier 5 - Self-Hosted OSS Instance Sweep

**Goal.** For every fingerprinted self-hosted product, get its version and try its documented unauthenticated first path.

```bash
for p in /api/health /api/status /health /api/server/version /api/v1/status/buildinfo \
         /-/healthy /api /minio/health/live /v2/ /_cat/indices; do
  code=$(curl -s -o /tmp/probe -w '%{http_code}' "$T$p")
  [ "$code" = 404 ] || [ "$code" = 000 ] || { echo "$code $p"; head -c 160 /tmp/probe; echo; }
done
```

| Software | Fingerprint | Unauthenticated check that returns version or data |
|---|---|---|
| Jenkins | `X-Jenkins` header, `/login` | `/login` page and `X-Jenkins` value; `/script` only after auth |
| GitLab | `/users/sign_in`, GitLab title | `/users/sign_in`; version from page source or headers when exposed |
| Grafana | Grafana title, `/login` | `/api/health` returns version |
| Kibana | Kibana title, port 5601 | `/api/status` returns version |
| Airflow | `/airflow/login` | `/health`, then version from `/api/v1/version` |
| SonarQube | Sonar title | `/api/server/version` |
| Prometheus | Prometheus title, port 9090 | `/api/v1/status/buildinfo` |
| Jupyter | `/tree`, `/lab` | `/api` returns the version list |
| Elasticsearch | port 9200 | `/` returns version; `/_cat/indices` may return data |
| MinIO | MinIO console | `/minio/health/live` |

**Decision gate.** An exact version string is a fact for `advisory-evaluation`, and the advisory check decides whether a CVE path exists; a reached default path that returns data is handed to the product skill (`wordpress`, `spring-boot`, `nextjs`) or, when the instance has no product skill, to `recon-information-disclosure` for the action and `advisory-evaluation` for the version. Never call a version match a finding.

**Failure modes and fallbacks.** Version endpoint auth-gated: record "version not exposed" and try the product's public changelog/footer next. Data endpoint returns 401: that is access-controlled surface, recorded as such. The target's WAF blocks the product path: record the block and keep the version fact if Tier 1 already produced it.

**Artifact.** `tier5.txt` with product, version, probe, and status; one fact per instance.

## Dedup Against Existing Assets and Facts

Before the first probe of the host:

```text
list_assets(type="service",   dsl="url=api.example.com", limit=100)
list_assets(type="endpoint",  dsl="url=api.example.com", limit=100)
search_all_worker_traces(q="api.example.com", limit=100)
traffic_search(host="api.example.com", limit=10)
```

Then apply the rule:

- A check whose result is recorded as `observed` evidence is answered: skip it and spend the box on the next tier.
- A check recorded as `inferred`, probed once, or explicitly unrun is still open: re-run it and record only the increment.
- Register only net-new assets with `insert_assets`; the call dedups repeats, but a duplicate fact is still noise. `insert_assets` also auto-scopes the exact host it is given, so registering an asset adds scope - correct only for a host already in scope.
- Do not re-run a tier because a previous worker "may have missed something" without evidence; that is duplicate work and duplicate report noise.
- If prior output contradicts what you see (a path now 200 that was 404, a header that changed), record the change as a fact: it is a deployment signal and it may reopen a closed lane.
- Recorded traffic is a source, not a check: `traffic_search` first, and only `curl` what is not already there.

## The Stop Rule

- **Check:** stop when the check's result is decided (hit, block, or calibrated miss); do not repeat it.
- **Tier:** stop when the tier's checks have run, a positive result redirected you, or the box is spent. A tier whose batch returned only `404`/`000` is finished and gets no second pass.
- **Host:** stop when all five tiers are done or the host box is spent. Record the tier reached and the remaining checks.
- **Target:** stop when every confirmed live host has had the breadth pass, or the target cap is spent. Write the unrun hosts, tiers, and checks into the closing fact.
- **Early end:** the pass ends early only for a confirmed positive that changes what the next hours should do. A finding is not a reason to stop the pass on other hosts; it is a reason to change the order.

Do not stop a tier because it found nothing: that is information. Do stop it when the budget is spent, and name the skills that continue the depth.

## Finding-Class Handoff

Every positive result has one next skill and one write. The write is always an asset via `insert_assets` plus a fact via `record_fact` carrying the asset ids and the one-line response proof.

| Evidence | Next skill | Write and boundary |
|---|---|---|
| `.env`, `.git`, backup, debug page, source map, server-status | `recon-information-disclosure` | Register URL and status; never paste the secret body into a fact |
| Credentials, keys, tokens | `source-secret-detection`, then `public-credential-disclosure`; provider skill (`aws`, `firebase-firestore`) after validation | One fact per credential family, fingerprint only |
| CORS reflecting an arbitrary origin with credentials | `cors-misconfiguration` | Fact needs ACAO, ACAC, and the origin sent |
| Missing or weak session cookie flags | `session-security` | Register the endpoint; attach the `Set-Cookie` line |
| Missing anti-framing headers | `clickjacking` | A missing header alone is a fact, not a finding |
| Host header reflected or routed | `host-header-injection` | Register the Host sent and the response proof |
| Open redirect parameter | `open-redirect` | Fact with the `Location` returned |
| Reflection or DOM sink in the error or search page | `xss` | Confirm execution before calling it XSS |
| Stack trace with internal paths or versions | `recon-information-disclosure`, then `advisory-evaluation` | Version match is a fact; CVE impact needs the advisory check |
| WordPress, Spring, Next.js, Firebase default misconfig | `wordpress`, `spring-boot`, `nextjs`, `firebase-firestore` | The Tier 4 row names the first path |
| Supabase anon-key data access | `supabase` | Register the REST URL; RLS proof belongs to that skill |
| Hasura introspection | `hasura`, `graphql` | Register the endpoint; schema goes in the fact detail |
| Self-hosted OSS instance with a version | `advisory-evaluation`, then `auth-bypass` or `default-credentials` | Record the exact version string as evidence |
| File or path parameter surface found in Tier 2-3 | `recon-content-discovery` | Register the endpoint with `url` and `method` |
| Dangling CNAME to an unclaimed provider resource | `subdomain-takeover` | Register the subdomain with its CNAME record value |

## Evidence Bar

| Claim | Minimum evidence |
|---|---|
| Host answers | One request with status and content length, from Tier 1 |
| Sensitive path exists | Content differing from the calibration signature, or a `403` against a calibrated miss, plus the path and status |
| CORS misconfiguration | ACAO and ACAC headers as returned, plus the `Origin` sent |
| Cookie weakness | The `Set-Cookie` line and the attribute that is missing or weak |
| Platform identified | The fingerprint line (header, body string, or bundle path) and the probe that confirmed it |
| Version obtained | The exact version string and the endpoint that returned it |
| Tier completed | The command line, the request count, and the check that closed the tier |
| Check already answered | The prior fact or trace hit that recorded it, named in the closing fact |

## Pitfalls

- A `403` is existence, not absence: it is a bypass start, not a dead end.
- A `200` on a catch-all app proves nothing; calibrate before interpreting any hit.
- `000` means the connection failed, not that the path is protected; try the other scheme and port.
- Virus-scanner or CDN interstitials look like findings; check the body and the `Server` header before recording.
- Default credentials can lock accounts and are only for authorized programs; one attempt, then stop.
- A version match is not a CVE hit; advisories belong to `advisory-evaluation`, and triggering belongs to the class skill.
- Do not paste secret material into a fact; a fingerprint and the path are enough for the graph.
- Tier 2 is a screen, not the disclosure catalog: when it misses, the depth skill still has work to do.
- A tier that "found nothing" is a recorded negative, not an unfinished tier; re-running it is duplicate work.

## Composes With

- `recon-plan` - sets the target budget, the phase share, and the rate contract this pass spends.
- `recon-subdomains` - produces the host queue this pass runs against.
- `recon-information-disclosure` - the depth behind Tier 2 and every disclosure hit.
- `recon-content-discovery`, `api-recon` - the depth behind the endpoint and parameter surface.
- `recon-cloud-storage` - the depth behind a storage CNAME or bucket reference.
- `recon-archive-intel` - historical paths the fast screen cannot cover.
- `subdomain-takeover` - the depth behind a dangling CNAME hit.
- `js-analysis` - bundles found in Tier 1 are analysis input, not only fingerprints.
- `coverage-and-stops` - turns the pass's facts into coverage and names what remains unexplored.

## Exit Criteria

- The host had Tiers 1-5 run, or the budget stop is recorded with the tier reached.
- Every hit has an asset write and a fact with the proving line; every tier with no hit is a recorded negative.
- Dedup ran before the first request, and re-runs are increments only.
- Every positive result has one next skill named in the closing fact.
- Time spent per tier and the target-cap decision are written where the planner can read them.
- No out-of-scope host was registered, and no secret value entered a fact.
