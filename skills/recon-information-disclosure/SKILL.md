---
name: recon-information-disclosure
aliases: ["Recon Information Disclosure"]
category: reconnaissance
description: "Disclosure hunting that decides whether a hit is real: artifact catalog (VCS, config, backups, debug, CI, maps), 403/404 existence screening, multi-encoding bypass, content invariants that prove an artifact, decoy detection, error signatures, verbose headers, comment and source-map mining, plus the insert_assets/record_fact handoff and budgeted stops."
depends_on: [recon-plan, recon-content-discovery]
---

# Recon Information Disclosure

Accidents are the most common high-severity recon find: a config file in the webroot, a backup left by a panicked deploy, a source map that returns the whole SPA, a debug endpoint a framework installed by default. The list of paths to try is commodity knowledge. The skill is the second half: deciding whether the bytes that came back are the artifact, or a soft 404, a CDN error page, a WAF block, a themed decoy, or another tenant's page.

This skill owns the artifact class catalog, the existence screen, multi-encoding bypass, and the verification bar. It does not own generic path/wordlist fuzzing (`recon-content-discovery`), archived URL collection (`recon-archive-intel`), or class exploitation (`debug-endpoint-exposure`, `git-exposure`, `information-disclosure`).

## When to Use

- `fast-recon` Tier 2 returned a non-404 on a disclosure path and it needs a truth test.
- A host answers 403 or 500 on a plausible path: 403 is an existence claim, 500 is a crash claim.
- A JS bundle exists: its `.map` and its last 4 KB are disclosure surface.
- A version banner, stack trace, or framework cookie appeared in normal traffic.
- An admin, internal, staging, or dev-flavored host appears in the surface.
- An archive or code-leak fact names a disclosure path; it may still be live today.
- Before class testing on a host: a leaked config changes what is worth testing there.

## Inputs and preconditions

| Input | Source | Required |
|---|---|---|
| Confirmed live host list with scheme and port | `insert_assets` service rows from prior recon | yes |
| Tech fingerprints per host | `surface-mapping` / `api-recon` facts | no, catalog degrades to universal classes |
| JS bundle URLs | `js-analysis` or captured traffic | no, only the map lane |
| Wildcard/soft-404 signature per host | this skill, Stage 1 calibration | yes, Stage 2 cannot judge without it |
| Declared budget and rate ceiling | `recon-plan` | yes |
| Prior facts for the same host | exploration graph | no, used for dedup |

Precondition: if no host is confirmed live, stop and run `fast-recon` or `surface-mapping` first. Disclosure probes against unconfirmed hosts burn budget on DNS failures.

## Scope, rate, and safety rules

- Every probe is a scope-gated request. The declared allowlist wins over any interesting host; an out-of-scope redirect target is recorded, never followed.
- Never register an out-of-scope host with `insert_assets` to "make it probeable": that tool auto-scopes the exact host and widens the task's authorization boundary.
- Rate: one host at a time. Fuzzing bursts use `ffuf -rate 100` (the platform's 300 ceiling is for content discovery; disclosure paths trip WAFs earlier), single verification requests stay at or below 10/second. Halve on 429, honor `Retry-After`, and set `httpx -rl` to the same ceiling.
- Read-only by default. `PUT`, `MKCOL`, `DELETE`, and anything that writes must be allowed by the program and cleaned up; `TRACE` is harmless only if the origin answers it.
- Approval or scope denial is a result, not an obstacle: record the blocked fact and do not retry through another route.
- Do not paste live secrets into facts. Record format, location, hash or prefix, and the one-line proof; liveness and blast radius belong to `public-credential-disclosure` and `source-secret-detection`.
- Follow redirects only within scope and only once per probe, or the redirect chain becomes a second, unpriced scan.

## The recording contract

A disclosure sweep produces three kinds of writes, and nothing else survives:

1. `insert_assets` - one batch per host after verification. `type: "endpoint"` with `url` and `method` for each verified path (200 or verified 403/401 existence); `type: "service"` with `url`, `status_code`, `page_title`, `technologies` for the host itself. `params` and `auth` are append-merge, so later stages enrich rather than overwrite.
2. `record_fact` - one fact per host per stage conclusion, with `asset_ids`, `summary` (one sentence), `detail` (the concrete artifacts and counts), `evidence` (command plus the two proving output lines), `confidence` (`observed` only for content-verified artifacts; `inferred` for 403-only existence and for header-derived fingerprints). Negative results are facts: "no exposed VCS artifact on host X", "catalog ran, all 404 against a stable baseline".
3. `add_intent` - a direction the sweep did not exploit. Every intent carries `asset_ids` and `parent_ids` that name existing fact or finding nodes only; a brand-new direction leaves `parent_ids` empty. Give `vuln_class` (`info-disclosure`, or the class the artifact enables) and `cost_units`.

Dedup rules:

- Keep one append-only list of probed tuples per host, `probes_<host>.txt`, keyed `method scheme host port path encoding`. Dedup candidate and result files with `anew` before a run: `cat candidates.txt | anew probes_<host>.txt` prints only unseen entries, so a re-run spends requests only on new paths.
- A path is probed once per (method, encoding) unless the baseline changed; a re-probe needs a stated reason (new variant, new host, baseline shift).
- Do not write a private `discoveries.jsonl` and call the sweep finished. A file has no reader: the asset store is the inventory, facts are the notes.
- Workers do not see coverage. Do not chase a coverage number; finish the stage, write the fact, name the remainder.

## Budgeted stop rule (applies to every stage below)

Declare before probing: wall-clock minutes, request cap, and host cap (from `recon-plan`). The default per-class shares below are decision rules, not estimates; when a class overruns its share, cut the class (record the cut), not the verification bar.

| Class | Requests per host, default | Stop condition |
|---|---|---|
| 30-path screen | 30 paths x 2 methods | screen finished once; no re-run without a new fingerprint |
| Full catalog | 1 GET pass over the deduped list | list exhausted; extension pairings only on confirmed basenames |
| Bypass set | 14 variants x affected paths, doubled only for the top five artifacts | real-404 control kills the variant, or a uniform WAF page kills the set |
| Error induction | 10-15 probes per parameter-bearing endpoint, 3 families | two identical generic errors in a row |
| Headers and methods | 1 capture per confirmed URL + 1 request per advertised method | every URL captured once |
| Comments and maps | 1 fetch per captured body; HEAD + range before a full map body | body set exhausted |
| Re-verification | 2 fetches per verified artifact | cache-buster and independence check done |

During the sweep:

- Stop a stage for a host when its request share is spent, and write the unrun stage into the closing fact.
- Stop a path class when three encoding/casing variants fail against a verified real-404 control, or when the WAF answers every variant with the same block page.
- Stop the host when the catalog pass and its bypass queue are drained, or the budget is spent.
- Stop the whole run on a hard blocker: scope denial, target offline, credentials unavailable. Never stop because findings arrived early; a later host may be the unhardened one.

## Order, re-entry, and baseline drift

Stages 1 to 6 are ordered by cost and by dependency, not by discovery type:

```text
Stage 1 baseline + catalog
   -> Stage 2 exists?  --no--> negative fact, next path
        | yes
        v
Stage 3 real artifact?  --no--> verdict recorded as generic/decoy, next path
        | yes
        v
Stage 4 errors on live endpoints   Stage 5 headers + methods   Stage 6 comments + maps
        \_____________________________ | _____________________/
                                      v
                             Stage 7 register + hand off
```

Re-entry rules, so a sweep does not restart or stall:

- A new host enters at Stage 1. A new path on a known host enters at Stage 2 with the existing baseline.
- A baseline shift (status, body hash, or WAF page changes on a control probe) reopens Stage 1 calibration for that host and invalidates unverified 403 claims, not verified content.
- A WAF block that appeared mid-sweep reopens Stage 2 for the paths it broke; it does not invalidate artifacts already verified.
- A new fingerprint (framework row discovered by evidence) adds that row's paths to the candidate list; it does not reset the generic catalog.
- A map or bundle discovered in Stage 6 opens one more Stage 3 pass for map URLs; it does not reopen the catalog.


## Stage 1 - Inventory and baseline

Goal: a per-host candidate list built from the target's own evidence first, plus the host's own noise signature, so every later comparison is against that host rather than against an assumption.

Commands:

```bash
HOST=app.example.com; BASE="https://$HOST"
# 1. Calibrate: three guaranteed-bogus paths, plus a dotted and an extension shape
for p in "__nx_$RANDOM" "assets/__nx_$RANDOM.css" ".__nx_$RANDOM"; do
  curl -sk -o /dev/null -D - -w "%{http_code} %{size_download} %{content_type}\n" \
       "$BASE/$p?cb=$RANDOM" | tr -d '\r'
done | tee "baseline_$HOST.txt"

# 2. Source-derived candidates first: crawl, JS routes, robots/sitemap, archive facts
cat paths_from_crawl.txt paths_from_js.txt paths_from_archive.txt 2>/dev/null \
  | sed 's#^/##' | sort -u > candidates_<host>.txt

# 3. Add the class catalog (below), the 30-path screen, framework rows, cloud rows
cat disclosure_catalog.txt 30path_screen.txt >> candidates_<host>.txt
sort -u candidates_<host>.txt | anew probes_<host>.txt > fresh_<host>.txt
```

High-signal 30-path screen (also used by `fast-recon` Tier 2), one line per host with GET plus HEAD:

```text
.git/config  .git/HEAD  .env  .env.local  .env.production  .env.backup  .aws/credentials
actuator  actuator/env  actuator/heapdump  actuator/jolokia  _profiler/  _ignition/health-check
phpinfo.php  _debug  telescope  rails/info/routes  server-status  manage/health
swagger.json  api-docs  graphql  wp-config.php.bak  wp-config.php~  config.json
package.json  composer.json  yarn.lock  Dockerfile  .dockerenv  docker-compose.yml
Jenkinsfile  .gitlab-ci.yml  .svn/entries  backup.zip  dump.sql  _next/static/chunks/main.js.map
```

Gate: continue when the baseline is stable (three probes share status, size band, and body hash) and the candidate list is deduped. If every bogus path returns 200 with the same body, the host is a soft-404 app: switch the differential to body hash plus title and record that. If the baseline changes between probes, re-baseline once; if it still varies, treat the host as non-comparable and record why.

Run the screen as one batch before any per-path work, so the classification is uniform and the budget is visible:

```bash
# Broad match: keep every answer, filter later (a filtered 404 is also a filtered 403)
ffuf -u "$BASE/FUZZ" -w "fresh_$HOST.txt" -mc all -rate 100 -t 10 \
     -of json -o "screen_$HOST.json"

# Rows worth a second look: anything not identical to the baseline, plus every 3xx
python3 - "screen_$HOST.json" <<'PY'
import json, sys
run = json.load(open(sys.argv[1]))
for r in run.get("results", []):
    print(r["input"]["FUZZ"], r["status"], r["length"], r.get("redirectlocation", ""))
PY
```

Failure mode: `-mc all` writes a large result file; the parse step is the filter, not `-fc 404`, because a per-path 404 with a different body is still a candidate. If `ffuf` is present but returns zero rows, check that the URL ends in `FUZZ` and that the wordlist is not empty before concluding the host is clean.

Failure modes: TLS errors need `-k` (this is a probe, not a supply-chain decision); compressed bodies need `--compressed` or the response is not the body; a CDN cached a 404 for a path and will not re-test it, so add `?cb=<random>`; redirects make `-o /dev/null` return the final size, not the first response.

Fallback: no `ffuf` - drive batches with a `curl` loop or `python3` urllib and write the same JSONL; no network path to the host - mine captured responses with `traffic_search` / `traffic_get` and mark paths unseen live; archived paths - `recon_run` records archive observations for the host, then `recon-archive-intel`'s CDX sweep produces the URL rows to verify live with `curl` (recon_run returns metadata only, never URLs or assets).

Artifact: `baseline_<host>.txt` (wildcard signature) and `fresh_<host>.txt` (deduped candidates).

### 1.1 Version control and CI metadata

```text
.git/HEAD  .git/config  .git/index  .git/packed-refs  .git/description
.git/logs/HEAD  .git/logs/refs/heads/master  .git/refs/heads/master
.git/objects/info/packs  .git/objects/pack/  .git/info/exclude
.gitignore  .gitmodules  .svn/entries  .svn/wc.db  .hg/requires  .bzr/README  CVS/Entries
.gitlab-ci.yml  .github/workflows/main.yml  Jenkinsfile  azure-pipelines.yml
.circleci/config.yml  .travis.yml  buildspec.yml  cloudbuild.yaml
Dockerfile  Dockerfile.prod  docker-compose.yml  docker-compose.override.yml
Makefile  sonar-project.properties
```

A 200 on `.git/HEAD` is a repository exposure claim. Recovery and history proof belong to `git-exposure`; this skill only proves the bytes are a repo and registers the endpoint.

### 1.2 Config and secret files

```text
.env  .env.local  .env.dev  .env.development  .env.staging  .env.production  .env.prod
.env.test  .env.example  .env.sample  .env.backup  .env.bak  .env.old  .env~
config.json  config.yml  config.yaml  config.php  configuration.php  web.config
wp-config.php  wp-config.php.bak  wp-config.php.old  wp-config.php~  wp-config-sample.php
settings.py  settings.json  settings.yml  secrets.yml  secrets.json  local.yml
database.yml  credentials.json  .npmrc  .aws/credentials  .aws/config
.docker/config.json  .kube/config  terraform.tfstate  private.key  id_rsa  .ssh/id_rsa
```

`.env.example`, `.env.sample`, and `security.txt` are published on purpose; their presence is a fact, not a finding. The verdict comes from content (1.3 and Stage 3), not from the filename.

### 1.3 Backup and dump variants

For each confirmed live basename (`index.php`, `config.php`, `app.py`, `server.js`, `main.go`), the suffix matrix belongs to `recon-content-discovery` fuzzing; the disclosure classes are:

```text
<file>~  <file>.bak  <file>.bak1  <file>.old  <file>.orig  <file>.original
<file>.swp  <file>.tmp  <file>.save  <file>.backup  <file>.dist  <file>.disabled
backup.zip  backup.tar.gz  backup.tar  backup.sql  backup.sql.gz  site.zip
www.zip  public_html.tar.gz  dump.sql  db.dump  data.sql  release.zip  build.zip
```

Date-suffixed archives (`backup-YYYYMMDD.zip`) are a bounded variant family: current year and month plus the last 30 days is enough to test the convention; enumerating a year of dates is budget spent on one naming guess.

### 1.4 Debug, management, and API documentation

```text
debug  _debug  __debug__/  _profiler/  _profiler/empty/search/results  console  _console
admin/debug  admin/system/info  info.php  phpinfo.php  test.php  _ignition/health-check
_ignition/execute-solution  telescope  horizon  _wdt/  xdebug
actuator  actuator/env  actuator/health  actuator/info  actuator/metrics  actuator/mappings
actuator/beans  actuator/configprops  actuator/threaddump  actuator/heapdump  actuator/jolokia
actuator/loggers  actuator/auditevents  actuator/httptrace  actuator/env/<name>  actuator/gateway/routes
jolokia  jolokia/list  manage  manage/health  manage/env  manage/dump
metrics  _metrics  api/metrics  healthz  readyz  livez  health  version  build-info
swagger  swagger-ui  swagger-ui.html  swagger.json  swagger.yaml  api-docs  api-docs.json
v3/api-docs  openapi.json  openapi.yaml  redoc  graphql  graphiql  playground  altair
_next/build-manifest.json  _next/server/pages-manifest.json  _next/server/middleware-manifest.json
sentry  _sentry  _telescope  _pinpoint  _zipkin  _jaeger
```

`actuator/health` and `/healthz` answering `{"status":"UP"}` is usually deliberate; it is a fact, not an exposure. `actuator/env`, `heapdump`, `jolokia`, and `threaddump` are the ones that carry data.

### 1.5 Published metadata

```text
robots.txt  sitemap.xml  sitemap_index.xml  sitemap-1.xml  humans.txt
security.txt  .well-known/security.txt  .well-known/openid-configuration
.well-known/webfinger  .well-known/assetlinks.json  .well-known/apple-app-site-association
README  README.md  CHANGELOG  INSTALL  SECURITY.md  .idea/workspace.xml  .vscode/settings.json
composer.json  composer.lock  package.json  package-lock.json  yarn.lock  pnpm-lock.yaml
Gemfile.lock  requirements.txt  poetry.lock  go.mod  go.sum  Cargo.lock  pom.xml
```

Parse `robots.txt` `Disallow:` and `Sitemap:` lines and every sitemap `<loc>`; those are paths the developer chose to hide or publish, and both are leads. Lockfiles disclose dependency versions: hand the version set to `advisory-evaluation`, do not call it vulnerable.

### 1.6 Framework rows (apply when the fingerprint matches)

`recon-content-discovery` already owns default-path probing per stack. This table is the disclosure subset: a row runs here only when the fingerprint is confirmed and the path is expected to return an artifact Stage 3 can validate, not merely a different status.

| Fingerprint | Disclosure paths beyond the generic catalog |
|---|---|
| WordPress | `/wp-content/debug.log`, `/wp-content/uploads/<YYYY>/<MM>/`, `/wp-json/wp/v2/users`, `/xmlrpc.php`, `/wp-admin/setup-config.php`, `/?author=1` |
| Drupal | `/CHANGELOG.txt`, `/MAINTAINERS.txt`, `/sites/default/files/`, `/admin/reports/status`, `/core/CHANGELOG.txt` |
| Laravel | `/storage/logs/laravel.log`, `/storage/logs/laravel-<date>.log`, `/_ignition/health-check`, `/telescope`, `/horizon` |
| Spring Boot | `/actuator/*` as listed above, `/v3/api-docs`, `/jolokia/list` |
| Next.js | `/_next/data/<buildId>/*.json`, `/_next/static/<buildId>/_buildManifest.js`, `/_next/static/chunks/*.map` |
| Django | `/__debug__/`, `/admin/`, `/static/admin/`, `/api/?format=api` |
| Rails | `/rails/info/routes`, `/rails/info/properties`, `/rails/mailers` |
| Magento | `/app/etc/env.php`, `/app/etc/local.xml`, `/var/log/exception.log`, `/downloader/` |
| Symfony | `/_profiler/`, `/_wdt/`, `/app_dev.php`, `/config.php` |
| Node/Express | `/node_modules/`, `/package.json`, `/.env`, `/server-status` |

### 1.7 Cloud and source-map classes

Cloud credential/instance paths (`/.aws/credentials`, `/instance-identity/document`, `/.kube/config`, `/service-account.json`, `/user-data`) are a short fixed list here; bucket enumeration is `recon-cloud-storage`, not this skill.

Source maps: for every discovered bundle `B.js`, try `B.js.map`, `B.map`, and the bundler conventions `/_next/static/chunks/<name>.map`, `/static/js/main.<hash>.js.map`, `/assets/index.<hash>.js.map`, `/dist/<name>.js.map`. Also read the bundle's last 4 KB for `//# sourceMappingURL=`; a `data:application/json;base64,` directive means the map is inlined, which is the finding.

## Stage 2 - Existence screen and bypass

Goal: turn every non-404 into one of five decisions - exists and readable, exists but access-controlled, exists but crashes, does not exist, or unjudgeable - and defeat the filter that produced the block.

Classification (against the host's own baseline, not against a textbook):

| Answer | Meaning | Next move |
|---|---|---|
| 200 with distinct body | exists and readable | Stage 3 content verification |
| 403 | exists but blocked (on nginx/IIS and most app servers) | bypass set below, then Stage 3 |
| 401 | exists behind auth | register, park for auth testing (`auth-bypass`, `broken-authentication`) |
| 405 | path exists, method wrong | method matrix; the `Allow:` header names the surface |
| 500 | exists and crashes | Stage 4 error induction on the same path |
| 3xx | redirect to a target | follow once inside scope; a login redirect means 401 in disguise |
| 404 identical to baseline | not present | stop this path |

Bypass set for a 403 or a WAF block (run in this order, cheapest first):

```text
%2Egit/config        %2egit/config        .GIT/config        .Git/config
.git/CONFIG          .git/./config        .git//config       .git%2Fconfig
.git/config?.png     .git/config;.png     .git/config%00.png .git/config%20
/..;/.git/config     /;/.git/config       //.git/config      /././.git/config
%2e%2e/.git/config   %252e%252e/.git/config                  # second decode pass
```

Method matrix: `OPTIONS` and `HEAD` first; add `POST`, `PUT`, `PATCH`, `DELETE` only where the program allows writes; `TRACE`, `PROPFIND`, `MKCOL`, `COPY`, `MOVE`, `SEARCH`, `DEBUG` are disclosure probes - a non-405 answer on any of them is a surface claim that Stage 5 verifies.

Four kinds of 403, told apart before any bypass is spent:

| Evidence | Diagnosis | Action |
|---|---|---|
| 403 for the path, 404 for a bogus twin of the same shape | real per-path block | run the bypass set |
| 403 for the path AND for every bogus twin | deny-by-rule / deny-by-extension | no existence signal; record, skip the host's 403s |
| 403 with a CDN/WAF body (`cf-ray`, `Attention Required`, `Request blocked`) | edge rule, origin unknown | record the rule; try one origin path (vhost/ASN facts) before spending encoding variants |
| 302 to `/login` or `/sso` | auth wall, not a block | register as an authenticated surface for `auth-bypass` |
| 200 with a login form and `Set-Cookie` on every path | app-wide auth wall | park the host; catalog runs after credentials or not at all |

Encoding selection is evidence-driven: try the variant that matches the normalizer you observed, not the whole matrix blindly. A server that answers `/.git/config` with a generic 404 but `/.git/HEAD` with 403 is filtering by extension - go to semicolon, trailing-slash, and case variants first. A server that decodes `%2e` but not `%252e` answered a double-decoder - go to the double-encoded pass. A server whose 403 names a rule set (`ModSecurity`, `nginx`) is worth the full matrix only for the two or three highest-value artifacts; the rest of the catalog gets one variant each.

Gate: continue to Stage 3 when any variant returns a body that differs from the wildcard signature in status, body hash, title, or content type. Skip the path when a real-404 control (a sibling random path with the same shape) returns the same response as the variant. Abort the bypass set for the host when bogus twins also return the "bypassed" answer: that is deny-by-rule or catch-all rewriting, not existence, and continuing burns budget without producing a judgeable result.

Failure modes: WAF 429 or progressive blocking - slow down and change the batch boundary, do not rotate paths faster; encoding normalized once but not twice - keep the double-encoded pass; extension allowlists - use the semicolon and trailing-slash forms before exotic encodings; CDN normalizes the path before the edge rule - record the observed normalization instead of trying random encodings.

Fallback: no `ffuf` - encode variants with `python3 -c 'import urllib.parse...'` and loop with `curl`; `httpx` can batch status/length/title across a host list when only classification is needed; `browser_session` is the fallback when the 403 is a JS challenge rather than a server rule, and then the result is a browser verdict, not a bypass proof.

Artifact: `bypass_<host>.jsonl` with `variant, method, status, size, body_sha12, content_type, delta_vs_baseline`; a queue file of paths whose existence survived.

## Stage 3 - Content verification (the decision core)

Goal: convert a response into one of four verdicts - artifact, alternate artifact, decoy, generic page - with an invariant that another reviewer can re-run.

An HTTP 200 is not an artifact. `.env` returns the site's index page on static hosts; `/backup.zip` returns the SPA fallback; `/.git/config` returns a branded 404 with status 200; a CDN answers with its own error page. The invariant table is the durable part of this skill.

| Artifact class | Invariant that proves the bytes | Disqualifier |
|---|---|---|
| `.git/HEAD` / refs | first line `ref: refs/` or 40-hex object id | HTML, JSON, or site title |
| `.git/config` | INI with `[core]` + `repositoryformatversion` | any HTML tag before `[core]` |
| `.git/index` / pack | magic `DIRC` / `PACK`, binary | text page |
| `.env` | at least two lines matching `^[A-Z][A-Z0-9_]*=` | HTML, markdown, "not found" |
| `wp-config.php` | PHP with `DB_NAME`/`DB_PASSWORD` defines | rendered site HTML |
| archive (zip/tar/gz) | magic `PK\x03\x04`, `\x1f\x8b`, `ustar`; binary content type | HTML body, tiny size vs claim |
| `.sql` / dump | `CREATE TABLE` or `INSERT INTO` statements | index page |
| source map | JSON parses, `"version": 3`, non-empty `sources` | `{ "error": ... }`, HTML |
| `package.json` / lockfiles | JSON parses with `name`/`dependencies`/`lockfileVersion` | redirect page |
| `phpinfo.php` | HTML with `phpinfo()` and `PHP Version` | generic title |
| `/server-status` | `Total Accesses:` or `Scoreboard:` | 403 page |
| `actuator/env` | JSON with `propertySources` | whitelabel error HTML |
| `actuator/heapdump` | `JAVA PROFILE` magic, multi-MB binary | JSON error |
| `actuator/health` | JSON `{"status":...}` (usually intentional) | - |
| `swagger.json` / `openapi.json` | `openapi` or `swagger` plus `paths` | HTML docs page is still a doc surface, but not a spec |
| `_profiler/<token>` | Symfony toolbar/profile HTML with a token | login page |
| `database.yml` / `secrets.yml` | YAML with `adapter`/`database` or secret keys | HTML |
| `id_rsa` / `*.pem` | `-----BEGIN ... PRIVATE KEY-----` | HTML |
| `.DS_Store` | magic `Bud1`, binary | index page |
| GraphQL endpoint | parser answer to `query={__typename}`; introspection needs `data.__schema` | generic 200 HTML |

Independence checks - each one is a hypothesis the page might be a fallback:

1. Re-fetch with `?cb=<random>` and a `Cache-Control: no-cache` header; a CDN-cached body is not your artifact.
2. Fetch a guaranteed-bogus sibling with the same shape (`/config.json` vs `/__nx_123.json`); identical bodies mean catch-all, and the "artifact" is the wildcard page.
3. Compare `HEAD` length with `GET` size and with the response's own `Content-Length`; a mismatch suggests rewriting or decompression, not a file.
4. Fetch over the second scheme (`https` vs `http`) and, if one exists, a second vhost that serves the same app; a "leak" that appears identically everywhere is the framework's default page.
5. For text artifacts, run the class parser: `jq .` for JSON, `python3 -c 'import yaml'` where available, `tar tzf`/`unzip -l` for an archive, a git reader for `.git`. A file that does not parse is not yet proven; record why.

Soft-404 and decoy signals (any one blocks a verdict until disproven):

- Body equals the site index or a themed "page not found" with status 200.
- Very small body (< 500 bytes) for an alleged archive or dump, or a huge body with static-asset content type.
- The body echoes the request `Host`, path, User-Agent, or client IP; static 404 handlers and honeypots both do this.
- Credentials, keys, or an admin panel appear on a mature, otherwise hardened host with exactly the default values.
- The response arrives on a path that the server would normally deny (deny-by-extension config) yet returns 200 without any bypass.
- Response timing or headers disagree with the artifact (e.g. an "SSH private key" served by a CDN with `text/html`).
- A decoy file is load-bearing bait: reading it changes nothing in the app, but the same host logs or alerts on the read. Do not confirm by using a secret; confirm format and place, then hand liveness to `public-credential-disclosure`.

Verdict bar for a real artifact: 200 (or a 403 whose bypass returns the body) + invariant parsed + one independence check passed + a second fetch with a cache-buster returning the same content. Then register and set `confidence: observed`. If only existence is proven (403 without bypass, or a parser-incompatible body), register the endpoint and record the fact `inferred`, naming what failed.

After the invariant passes, the second decision is what the artifact exposes and how far this skill goes before handing off:

| Family | Exposure claim to prove | Minimum extra proof | Stop and hand off |
|---|---|---|---|
| VCS metadata | repository (not a static file) | `.git/HEAD` + one pack/ref path both parse as git objects; `git-exposure` recovers history | do not walk the tree here |
| Config / secret file | live configuration, not an example | key names present and shaped like real config; a value that matches the app's own runtime behavior | secret liveness, permissions of the exposed data |
| Backup / dump | a real archive or database dump | magic bytes + size + one archive entry or `CREATE TABLE` line readable from a range fetch | do not download multi-GB archives; hand the URL and the header proof to `backup-file-exposure` |
| Debug endpoint | runtime data, not a health check | response carries env, thread, heap, or profile data (not only `UP`) | exploitation of the console to the class skill |
| Source map | source tree, not a 404 page | JSON version 3 + non-empty `sources`; sample source path visible | extraction to `js-analysis`, reporting to `source-map-exposure` |
| Error page | stack/config disclosure | a stack frame, absolute path, or DB error that names internals | CVE work to `advisory-evaluation`, injection to the class skill |
| Verbose headers | origin identity or debug link | header value is internal-only (hostname, pod, token) and the link resolves | origin/vhost pivots to the recon skills |

False-positive casebook - each case has one discriminator that settles it:

| Symptom | What it usually is | Discriminator |
|---|---|---|
| Every path returns 200, same size | SPA/static fallback | body hash equals baseline for a random path |
| `.env` returns 200 with the site title | rewrite to `index.html` | grep for `^[A-Z_]+=`; zero matches kills it |
| `/.git/config` returns 403 but bogus twins also 403 | deny-by-rule | twin test; no existence claim |
| `/backup.zip` returns 200, 2 KB body | custom 404 page | magic bytes are not zip; content type is HTML |
| `actuator/health` returns `{"status":"UP"}` | intentional liveness probe | absence of any other actuator endpoint with data |
| `/server-status` returns a themed page | marketing 404 | no `Scoreboard:`/`Total Accesses:` lines |
| `swagger.json` returns an HTML docs page | hand-written API docs | JSON parser fails; still a doc surface, but not a spec |
| Source map 200 returns `<!doctype html>` | CDN/edge error page | JSON parser fails; check `content-type` and body hash vs bogus map path |
| A key appears on a hardened host with default values | decoy or honeypot | the value matches a public example (`AKIAIOSFODNN7EXAMPLE`), or the host is known for traps |
| Stack trace repeats exactly across unrelated endpoints | framework error template | the trace contains no path or frame that changes with input |

Decoy and honeypot handling: a decoy is designed to be reported. Treat as suspect any artifact that (a) is implausibly easy on a host that otherwise blocks everything, (b) contains credentials that look like textbook examples, (c) reflects the request identity back (Host, client IP, User-Agent), or (d) sits on a host whose response timing and TLS fingerprint disagree with the stack it claims. Confirm the artifact by format and by a second independent fetch, never by using the secret. Record it as a fact with `confidence: inferred` and the reason it is suspect; do not file it as a finding.

### Secret triage: what to record, what not to touch

A config file is not a credential finding until a secret in it is real, and proving that is a different skill's job. This stage decides three things and writes them down:

| Secret shape | Record this | Do not do this |
|---|---|---|
| Cloud key (`AKIA...`, `AIza...`, service-account JSON) | key type, account/project id if visible, place, prefix of the value | use the key, call the provider with it, or paste it whole |
| Application secret (`APP_KEY`, JWT signing key, session secret) | key name, length, whether it looks like a real random value | forge a token with it here |
| Password / basic-auth pair | username, where it lives, whether the matching login exists | log in with it unless the program allows credential testing and a class skill owns it |
| Private key (`BEGIN ... PRIVATE KEY`) | key type and length, issuer/host if the file names one | use it against SSH or TLS |
| Placeholder or example value (`changeme`, `example`, `xxxx`, `AKIAIOSFODNN7EXAMPLE`) | nothing beyond the file's existence | report it as a credential at all |

Regression rule: if the same artifact serves the same bytes on several hosts, that is one deployment fact with several asset ids, not several findings. If the bytes differ per host, treat each host as its own artifact and note which is the outlier - a debug-enabled staging copy is a different fact from a production copy.


Gate: record the verdict for every 200 candidate and continue to the next path; only `artifact` and `alternate` verdicts proceed to registration and the impact ladder. A `generic` or `decoy` verdict is a fact, not a reason to stop the class - the next path is independent. Abort the class for the host when three consecutive candidates fail the invariant in the same way (a catch-all that masquerades as every artifact), and record the pattern.

Failure modes: truncated bodies (use `--compressed` and a byte-range fallback); binary bodies that break the shell (write to file, inspect with `file`-style magic bytes in `python3`, never paste raw); an auth wall that returns 200 login HTML on every path - detect it by title and cookie, and park the host; a WAF that rewrites the artifact into a block page with status 200 - compare against a blocked path's body hash.

Fallback: `js_pipeline` with `source=traffic` recovers inline and protected-local source maps from bundles already captured, so a map does not have to be re-fetched; `traffic_get` returns a previously captured body without another request; `browser_session` for content only rendered by JS, with the caveat that viewed content is not a served artifact; `nuclei` with exposure tags is an optional screen that finds candidate paths in bulk, and every hit it reports still needs this stage's verdict.

Artifact: `verified_<host>.jsonl` with `path, method, class, invariant, parsed: true, independence_checks, verdict: artifact|alternate|decoy|generic, evidence_line`.

## Stage 4 - Error induction

Goal: make the app talk about its internals on endpoints that already exist, and fingerprint the stack from what it says.

Probe families (cheapest first, stop a family when answers stop changing):

```bash
# Parameter shape: empty, null, type mismatch, array, object, oversized
for v in "" null 0 -1 1e99 [] [object%20Object] '{"$ne":1}' "'" "../../etc/passwd"; do
  curl -sk -o /dev/null -w "%{http_code} %{size_download}\n" --max-time 8 \
       "$URL?id=$v" -H 'Accept: application/json'
done

# Content negotiation and malformed framing on a JSON endpoint
curl -sk -X POST "$URL" -H 'Content-Type: application/json' -d '{"key": "value'
curl -sk -X POST "$URL" -H 'Content-Type: application/json' -d '{"__proto__":{"polluted":true}}'
curl -sk -X POST "$URL" -H 'Content-Type: application/xml' -d '<foo>&xxe;</foo>'

# Host and path-shape inducement
curl -sk -o /dev/null -w "%{http_code}\n" -H 'Host: localhost' "$URL"
curl -sk -o /dev/null -w "%{http_code}\n" "$URL/%00"
curl -sk -o /dev/null -w "%{http_code}\n" "$URL/$(python3 -c 'print("a"*4096)')"
```

Fingerprint from the error page, not from the status code:

| Page evidence | Stack | What it unlocks |
|---|---|---|
| `at com.` / `Caused by:` / `java.lang.*` | Java | framework + middleware versions, `advisory-evaluation` |
| `Server Error in '/' Application`, `System.`, `ASP.NET` | .NET | viewstate/debug surfaces, `information-disclosure` |
| `Fatal error:` / `Uncaught` / `Warning: mysqli_` | PHP | path disclosure, file include potential |
| `Traceback (most recent call last)` | Python | Django debug settings, `ssti` intake for templates |
| `ActionController::` / `ActiveRecord::` | Rails | route map, mass-assignment hints |
| `SQLSTATE` / `ORA-` / `You have an error in your SQL syntax` | SQL layer | confirms the query path, then `sql-injection` must prove injectability |
| `Whitelabel Error Page` | Spring Boot | `/actuator` priority |
| `Cannot GET /` | Express | route list extraction |
| `Twig_Error` / `jinja2` / `Handlebars` | templates | `ssti` candidate |
| cloud SDK strings (`SignatureDoesNotMatch`, `InvalidClientTokenId`) | cloud SDK | credential and bucket leads |

Extract the leak from the body in one pass and keep only the lines that change a decision:

```bash
python3 - "$ERR_BODY" <<'PY'
import re, sys
b = open(sys.argv[1], encoding='utf-8', errors='replace').read()
keep = []
for pat in (r'[A-Za-z]:\\\\[^\s"\']+', r'/(?:home|var|opt|srv|usr)/[^\s"\']+',
            r'\b(?:MySQL|PostgreSQL|SQLite|ORA-\d+|SQLSTATE[^\s:]*|MongoError)\b[^\n]{0,120}',
            r'\b(?:nginx|Apache|Tomcat|JBoss|WebLogic|Spring|Django|Rails|Laravel|Next\.js)[/ ]?[\d.]+',
            r'\b(?:\d{1,3}\.){3}\d{1,3}\b'):
    keep += re.findall(pat, b)
for line in sorted(set(x.strip()[:200] for x in keep)):
    print(line)
PY
```

The extracted lines are the evidence line; the full body is not. A stack trace that only repeats a generic template is a negative fact, not a leak.

Gate: continue to the next probe families while the error body changes (new stack frame, new path, new parameter name). Stop the endpoint when two consecutive probes return the identical generic 500 - that is the wall. Stop the host when 429 or 5xx rate spikes appear; record the ceiling hit.

Failure modes: the app catches exceptions and returns `{"error":"internal"}` - switch to `Accept` variants and to PUT/PATCH bodies; WAF pages replace errors - compare with a known-good 404 and only count deltas; a stack trace can be staged by a framework debug toolbar that is off under your session - try an anonymous cookie jar and a second hostname.

Fallback: `nuclei` error-based templates as a screen, never as proof; `js_pipeline` for client-side stack traces and source paths; `traffic_get` for errors already captured from browsing.

Artifact: `errors_<host>.jsonl` with `probe, parameter, status, size, body_sha12, leak_class` and the extracted lines (paths, versions, query fragments) needed for the fact.

## Stage 5 - Header and method disclosure

Goal: inventory what the host says about itself in every response and what its method surface exposes.

Header inventory (one `HEAD` and one `GET` per confirmed URL, `-D` to file). Disclosing headers worth recording:

| Header | Leak | Follow-up |
|---|---|---|
| `Server`, `X-Powered-By`, `X-AspNet-Version` | product + version | `advisory-evaluation` (version is a fact, not a finding) |
| `X-Runtime`, `X-Application-Context` | framework and environment | app fingerprint |
| `X-Debug-Token`, `X-Debug-Token-Link`, `X-Symfony-Debug-Toolbar-Token` | callable profiler URL | fetch the token path, verify with Stage 3 |
| `X-Backend-Server`, `X-Server-Hostname`, `X-Forwarded-Server` | internal hostname | `recon-subdomains`, `recon-vhost-fuzzing` |
| `X-Pod`, `X-Container`, `X-Node`, `X-Cluster`, `X-Region` | orchestration identity | `surface-mapping` |
| `Via`, `X-Cache`, `X-Forwarded-*`, `X-Real-IP` | proxy chain, client IP leaks | origin discovery |
| `X-Sentry-ID`, `X-Request-ID`, `X-Trace-ID` | error correlation ids | fetch if a public error page accepts the id |
| `Access-Control-Allow-*` | CORS policy | `cors-misconfiguration` |
| `Set-Cookie` flags | session policy | `session-security` |

Method surface: `OPTIONS` for the `Allow:` header, then one request per listed method. A method that returns something other than 405/501 on a path where GET is public is a surface claim; a `TRACE` that echoes the request is XST only if the origin (not the CDN) answered. WebDAV (`PROPFIND` 207) is a surface, and `PUT`/`MKCOL` success is a write primitive only where the program allows it; clean up and record.

Gate: a debug token/link is fetched and verified before it enters a fact; a method result is recorded only with the exact method and status. If the proxy strips headers, retry with the direct origin (ASN/vhost facts) and record the difference as the finding: "headers present on origin, stripped at edge".

Failure modes: CDN injects its own headers - separate edge headers from origin headers before drawing conclusions; `OPTIONS` lists methods the app does not implement - verify one by direct request; response caching hides `Set-Cookie` - send `Cache-Control: no-cache`.

Fallback: `httpx -irh -json` captures response headers for a host list in one pass; `browser_session` shows headers the browser receives (useful when a proxy rewrites); `traffic_get` returns headers of already-captured exchanges.

Artifact: `headers_<host>.txt` (raw header blocks) and `methods_<host>.jsonl` (path, method, status).

## Stage 6 - Body mining: comments and source maps

Goal: extract names, hosts, and intent from bytes the app already served, and decide whether a map is an exposed source tree.

Comments (HTML and JS), extraction and triage:

```bash
python3 - "$BODY_FILE" <<'PY'
import re, sys
b = open(sys.argv[1], encoding='utf-8', errors='replace').read()
pat = re.compile(r'<!--(.*?)-->|/\*(.*?)\*/|//[^\n]*', re.S)
for m in pat.finditer(b):
    s = (m.group(1) or m.group(2) or m.group(0)).strip()
    if s: print(s[:400])
PY
```

What a comment proves: an internal hostname or RFC1918 IP (feed `recon-subdomains` / `recon-vhost-fuzzing`), an auth-bypass or debug reminder (`add_intent` for `auth-bypass`), a key or token (format it, then `public-credential-disclosure`), a build path (`js-analysis`), or third-party boilerplate. Framework default comments (WordPress, Bootstrap templates) are noise; only org-specific strings become leads.

Source maps:

1. Locate with the bundle-tail directive and the Stage 1.7 guesses.
2. Verify: JSON parses, `"version": 3`, non-empty `sources`; `sourcesContent` is stronger because the original code is inline.
3. Decide: an exposed map is source-code disclosure. Register the `.map` URL as an endpoint and record the fact with the source count and a path sample.
4. Hand the map to `js-analysis` / `js_pipeline` for endpoint, route, and secret extraction. This skill does not re-implement extraction; it proves the map exists and classifies what it exposes.
5. For an inlined base64 map, decode and verify the same invariants; the inline form is the finding (production bundles should not ship maps at all).

Gate: register only after the JSON invariant passes and one independence check (bogus sibling, second fetch) confirms it is a file, not a framework page. A map that 404s on the obvious URL is a negative fact plus a handoff to `js-analysis` (the bundle's build id, archive copy, or `.LICENSE.txt` may name the map).

Failure modes: the map is behind the same auth as the app - register the path and park it; the map is huge (tens of MB) - fetch headers and a byte range first, then decide whether the budget allows the body; the directive points cross-origin - that host is a separate scope question, record it and stop.

Fallback: `js_pipeline` (`source=traffic`) already recovers local and inline maps from captured bundles; `traffic_get` for a captured map body; `recon_run` + Wayback for the map URL if it has since been removed (`recon_run` returns run metadata only - probe the archived URL with `curl` and register what answers).

Artifact: `comments_<host>.jsonl` (source URL, comment, signal class) and `maps_<host>.jsonl` (map URL, sources count, sourcesContent present, verdict).

## Stage 7 - Register, verify impact, hand off

Goal: leave the graph in a state another worker can act on without re-reading your terminal.

For every verified artifact write one asset batch and one fact, for example:

```json
{
  "assets": [
    {"type": "service", "url": "https://app.example.com", "status_code": 200,
     "page_title": "App", "technologies": ["nginx", "Laravel"]},
    {"type": "endpoint", "url": "https://app.example.com/.env", "method": "GET"},
    {"type": "endpoint", "url": "https://app.example.com/_ignition/health-check", "method": "GET"}
  ]
}
```

The fact: summary "Laravel debug endpoints and a production .env are served unauthenticated on app.example.com"; detail names each verified path, the invariant that proved it, and what it exposes (key names only, no values); evidence one line: `curl -s .../.env | head -2` plus the proving output; `confidence: observed`; `asset_ids` from the batch; `intent_id` of the probe intent.

The corresponding `record_fact` call, with the write fields the platform actually reads:

```json
{
  "intent_id": 0,
  "asset_ids": [0, 0],
  "summary": "Production .env and Laravel debug endpoints are served unauthenticated on app.example.com",
  "detail": "/.env returns 412 bytes of KEY=VALUE config (APP_KEY, DB_HOST, REDIS_PASSWORD present). /_ignition/health-check returns the Ignition JSON, /telescope redirects to an open dashboard. Verified by cache-busted refetch; bogus sibling /__nx_123 returns the site 404.",
  "evidence": "curl -s https://app.example.com/.env | head -2 -> APP_ENV=production / APP_KEY=base64:****",
  "confidence": "observed"
}
```

Use the real ids returned by `insert_assets`; the zeros above are placeholders. One fact per host-stage, not one per path - the graph grows without bound otherwise.

Four fact patterns cover most outcomes; write the one that matches the verdict, not a generic "found endpoints" note:

| Outcome | Confidence | Summary pattern | Detail must contain |
|---|---|---|---|
| Verified artifact with data | observed | "<class> exposed unauthenticated on <host>" | path, invariant passed, independence checks, what data classes (no values) |
| Existence only (403, no bypass) | inferred | "<path class> exists but is access-controlled on <host>" | the 403, the bypass set tried, the control that failed |
| Decoy or honeypot suspected | inferred | "<artifact> on <host> is suspect as a decoy" | the signals (a)-(d), the second fetch, why it is not proven |
| Negative sweep | inferred | "no exposed <class> on <host> against a stable baseline" | the classes run, the batch count, the baseline signature, the paths not run |

A negative fact is not a formality: without it the next worker re-runs the same catalog on the same host.


Evidence-line rule for every disclosure fact: command plus the two output lines that prove the verdict. Do not paste the artifact body, do not paste a secret value, and do not cite a path you cannot re-run.

### From artifact to impact: what the next proof would have to show

An artifact earns attention by what it exposes, not by its filename. Decide whether the artifact stays a fact or becomes an intent, using this ladder - each row is a claim the artifact does not make until the extra proof exists:

| Artifact class | What the verified bytes already prove | What a higher-impact claim still needs | Class skill |
|---|---|---|---|
| `.env`, config, key file | configuration disclosure, possibly credentials | a live secret and the data or access it reaches | `public-credential-disclosure`, `source-secret-detection` |
| `.git` metadata | repository and history are recoverable | source, credentials in history, deploy keys, CI tokens | `git-exposure` |
| backup, dump | data archive is fetchable | data classes inside, tenant or PII content | `backup-file-exposure` |
| source map | client source tree is disclosed | API keys, internal hosts, auth logic in the recovered code | `source-map-exposure`, `js-analysis` |
| debug endpoint, profiler | runtime internals are readable | config values, session data, heap content, console execution | `debug-endpoint-exposure` |
| error page | stack and path disclosure | an injectable parameter or a reachable code path | the class the error names |
| verbose headers | version and internal hostnames | a vulnerable version that is reachable (advisory) | `advisory-evaluation` |

Impact verification (before calling anything high severity): does the artifact expose live credentials or customer data, or only configuration and internal names? Prove the artifact class and stop; exploitation and secret liveness belong to the class skills. Do not use a discovered credential.

A worked decision, end to end: `https://shop.example.com/.env` returns 200, 2.1 KB. Stage 1 baseline shows random paths return a 9 KB themed 404, so the size differs - signal. Stage 3 grep finds `APP_NAME=sample` and one real hostname but no secret-shaped values; the response repeats with a cache-buster, and a bogus `/__nx_9f.env` returns the 404 page. Verdict: artifact, config disclosure, no credentials. Register the endpoint, record one fact `observed` with the key names, open an intent for `public-credential-disclosure` against the same host, and move to the next class. No severity inflation, no excluded secret, no second host pass skipped.

Handoff map:

| Verified evidence | Next skill |
|---|---|
| `.git` / VCS metadata | `git-exposure` |
| Backup archive, dump, deleted file | `backup-file-exposure` |
| Source map / recovered sources | `source-map-exposure`, `js-analysis` |
| Secret, key, token in a served file | `public-credential-disclosure`, then `source-secret-detection` |
| Debug endpoint, profiler, actuator data | `debug-endpoint-exposure`, `information-disclosure` |
| Product/version strings | `advisory-evaluation` |
| Internal hostnames or IPs | `recon-subdomains`, `recon-vhost-fuzzing` |
| WAF block on a confirmed path | `waf-bypass` |
| Admin panel behind 401/403 | `auth-bypass`, `default-credentials` |
| Error signatures | `graphql-error-disclosure` where GraphQL; otherwise the class the error names |

Closing fact (write it even when the sweep found nothing): catalog pass count per host, verified artifacts, unverified existence claims, blocked paths, budget spent, and which hosts or classes did not run. Convert the unrun remainder into intents rather than leaving it in prose.

Gate: close the host when its verified artifacts are registered, its negatives are facts, and its unrun paths are named. Close the task when every host in that state also has its closing fact. A stage whose evidence is only in the terminal is not closed.

Failure modes: `insert_assets` rejects an endpoint without `method` or a service without `url`; fix the row and re-drive only the failed entries. A fact written without `asset_ids` cannot be anchored by an intent; re-write it with the ids. Duplicate assets appear when an earlier worker registered the same URL; check `list_assets` before a batch on a re-run.

Fallback: if a class skill is absent from the library, the handoff target becomes `information-disclosure` with the artifact class named in the fact detail - never a made-up skill name. If the graph write fails, keep the fact text in the work directory and record an intent to retry; a terminal transcript is not a substitute.

Artifact: the `insert_assets` response ids and `record_fact` ids, copied into the closing fact so the next worker can address them.

## Pitfalls and anti-patterns

- Treating a 403 as "blocked, move on": 403 is an existence claim and the start of the bypass set; treating it as success is the opposite error - a 403 is not a leak.
- Trusting status 200 as content. Static hosts, SPA fallbacks, and CDN error pages all return 200 for arbitrary paths.
- Skipping the wildcard baseline on a host that "looks normal". Every later verdict depends on it.
- Probing the whole catalog before reading the target's own paths. Source-derived paths are real paths; the catalog is a hypothesis list.
- Burning the budget on one artifact class. A `.env` miss says nothing about source maps and debug endpoints.
- Reporting a version as a vulnerability. A banner is a fact; `advisory-evaluation` decides applicability.
- Pasting live secrets into facts or reports. Record format, location, and proof; liveness is a separate skill.
- Following redirects out of scope or through a second host. A redirect is a boundary signal, not an invitation.
- Letting `nuclei` output stand as proof. Its hits are candidates for Stage 3, no more.
- Re-probing paths already recorded because the list was never deduped. Use `anew` and the per-host probe ledger.
- Calling the sweep done because one host was rich. The next host is where the unhardened staging vhost usually sits.

## Composes With

- `recon-content-discovery` - owns crawl/JS/archive path harvest, wordlists, parameter and method discovery; this skill consumes its path set and supplies the disclosure class catalog.
- `fast-recon` - runs the 30-path screen first; its hits land here for verification.
- `recon-archive-intel` - historical disclosure URLs; `recon_run` fills the archive source, this skill verifies live.
- `js-analysis` and `js-runtime-audit` - bundles and maps; extraction and runtime sinks.
- `debug-endpoint-exposure`, `information-disclosure`, `git-exposure`, `backup-file-exposure`, `source-map-exposure` - class exploitation and proof for each artifact family.
- `public-credential-disclosure`, `source-secret-detection` - what a leaked secret is worth.
- `advisory-evaluation` - whether a disclosed version matters.
- `recon-subdomains`, `recon-vhost-fuzzing` - consume internal names and hosts from headers, comments, and maps.
- `waf-bypass` - the deeper bypass work when this skill's variant set is exhausted.
- `recon-plan` and `coverage-and-stops` - budget, stops, and how the planner reads what was covered.
- `surface-mapping` - the discovery half of the same insert_assets/record_fact handoff.
- `browser_session` - rendering fallback for JS-driven pages and challenge walls.
- `traffic_search`, `traffic_get`, `js_pipeline`, `recon_run` - re-use captured bodies and archive metadata instead of re-requesting.

## Budgeted stop rule and exit criteria

Stop the sweep when the declared budget is spent or the catalog and its bypass queue are drained per host, and write which. Do not stop because:

- the first host produced a hit - each host gets the same screen;
- a host "looks hardened" - hardening is a claim to test, and the failed artifacts are useful facts;
- a WAF appeared - that triggers the bypass set, it does not end the sweep;
- one artifact class was found - the other classes are independent;
- the catalog is long - it is long by design and costs one request per entry.

Exit criteria for the task:

1. Every confirmed host has a stage-1 baseline and a deduped candidate list.
2. Every 403/401/500 on a plausible path has a bypass attempt or a recorded reason it was skipped.
3. Every 200 candidate has a Stage 3 verdict: artifact, alternate, decoy, or generic, with the invariant named.
4. Every verified artifact is registered (`insert_assets`) and concluded in a fact with `asset_ids`, evidence, and honest confidence.
5. Every direction the budget did not reach exists as an intent anchored on assets and parent facts.
6. The closing fact names counts, budget spent, blocked paths, and unrun hosts/classes; no private discovery file is the deliverable.

If any of those is missing, the sweep is not done - it is paused, and the gap belongs in the fact.
