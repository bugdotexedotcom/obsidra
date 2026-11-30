---
name: recon-passive-intel
category: reconnaissance
description: Passive recon through search engines and infrastructure indexes - an anchor-first query pipeline with per-engine decision tables for Google, Yandex, Shodan, Censys, FOFA, ZoomEye and Quake, cross-engine dedup and divergence analysis, access fallbacks, and the evidence bar plus asset and fact handoff.
depends_on: [recon-plan]
---

# Passive Intel

Passive intel reads what indexes already recorded: pages the org published, certificates it presented, banners its hosts returned, favicons it shipped. No request reaches the target, so this phase is cheap, allowed before active confirmation, and the only recon that still works when the target is down, auth-gated, or behind a WAF.

There is one pipeline: anchors, engine selection, layered queries, normalization, dedup, divergence, evidence. The per-engine sections after it translate that pipeline; run it once and translate, never invent it per engine.

## When to Use

- At the start of an engagement, before any packet goes to the target.
- When the program forbids active scanning or caps request rates.
- When an in-scope host is down, auth-gated, or blocked by a WAF.
- When code or archive sources produced hostnames that need historical context.
- When a new brand, subsidiary, acquisition, or token appears and the anchor set must expand.
- When one engine returned little and the question is whether the index or the target is thin.

Not for forges, pastes, and Postman (recon-code-leaks), URL history (recon-archive-intel), or path and parameter depth (recon-content-discovery). This skill produces candidates and provenance; it does not confirm an asset by itself.

## Inputs and Preconditions

| Input | Where it comes from | Why it must exist first |
|---|---|---|
| Anchor table | Scope facts, program page, DNS, prior facts | Every query is anchored; a missing anchor silently narrows every sweep |
| Engine access | A `service_intel` provider (shodan, securitytrails, urlscan, netlas, fofa, virustotal, leakix), or a pre-filled UI URL read with `browser_session` and `playwright-cli` for interaction | Determines which table row is executable |
| Scope and policy | program-intelligence, recon-plan step 1 | Some programs forbid third-party services, engine queries, or both |
| Prior assets | `list_assets`, prior facts | Dedup and cross-task avoidance |
| Budget slice | recon-plan (`PLAN_QUERIES_PER_ANCHOR`, phase 1 minutes) | Caps per-engine, per-anchor query counts |
| Query ledger | Opened before the first query | The only proof the sweep ran and the only way to resume it |

Preconditions:

- Query without cookies or personalization; the UI and the API return different result sets, so record which one produced a hit.
- Engine requests go to the engine, not to the target. That does not exempt them from program policy: if the program bans third-party services, record it and skip this phase rather than hiding behind "passive".
- A hostname in an index is not a live host. Any host used as a target needs a live check in phase 4 or a provenance chain (for example, the exact URL also present in an archive capture).

## Anchors

Build the anchor table before the first query; every query is anchored on something in it, and every new anchor found later gets its own fan-out rather than a passing mention.

| Anchor | Examples |
|---|---|
| Apex and variants | `target.example`, `target-corp.example`, country TLDs, older brand domains |
| Org and legal names | brand name, registered name, RIR org string, certificate subject organization |
| Known hosts | anything from DNS, CT, archives, code, or recorded traffic |
| Email patterns | `@target.example`, `firstname.lastname@` forms, vendor-specific domains |
| Product names | codenames, internal product names, portal names, from career pages and docs |
| Tech indicators | framework names, error strings, unique page titles, favicon bytes |
| Infrastructure handles | ASNs, netblocks, cert issuers, cloud project and bucket naming patterns |

Anchor discipline: quote multi-word names; keep brand and legal entity as separate anchors (indices and RIR data spell them differently); derive email-domain and apex anchors from certificates, not only from the marketing site; and when an acquisition turns up, re-run the org and cert sweeps against it rather than appending one query to the old tree.

## The Pipeline

1. **Anchor.** Write the table, including everything discovered during earlier phases. Queries run against anchors; a missing anchor silently narrows every sweep that follows.
2. **Pick the engine by the question.** Use the selection table, not a round-robin. Different indexes answer different questions and re-running one question on every engine wastes the budget.
3. **Fan out one dork tree per category.** For each category (surface, auth, files, errors, infra, cloud), run three layers: broad (plain anchor), narrow (one operator), specific (two or more operators plus a phrase). A broad layer returning nothing does not skip the narrow and specific layers; a broad layer returning plenty does not skip them either, because specificity surfaces what ranking hides.
4. **Refine from results.** Zero results: try synonyms (password -> passwd, pwd, secret, credential; admin -> administrator, root, console, control) and alternate host spellings. Too many results: add one discriminating operator at a time and note which one changed the set.
5. **Normalize.** Keep host (lowercase, no scheme, no trailing dot), path, parameter names, title, and the engine plus query that produced it. Collapse duplicates at host level for host discovery; keep URL-level records for URL discovery.
6. **Dedup across engines.** One canonical row per host and one per URL, with a source list. Agreement between engines is provenance, not duplication.
7. **Analyze divergence, then verify and hand off.** The engine-exclusive set is the interesting part; classify it, verify liveness where the phase allows, then register assets and facts.

Keep the query ledger while running: engine, access mode (UI or API), query text verbatim, anchor, timestamp, result count, hosts added, and any error. The ledger is the phase's evidence that a category ran and the only way the next run avoids repeating it. A ledger with no rows means the phase did not happen.

## Engine Selection

| Question | First engine | Second, if the first is thin | Why the second differs |
|---|---|---|---|
| All indexed pages and subdomains of an apex | Google | Yandex | Crawl population and geolocation differ; de-indexed content shows on one side |
| Backlinks, anchor text, partner and leak pages | Yandex | Google `site:` on the linking host | Backlink and anchor operators exist on Yandex |
| Certificates, SANs, private CA strings | Censys | Shodan cert operators, then CT via recon-subdomains | Censys keeps full certificate records; Shodan indexes presented certs |
| Services and banners on an IP or ASN | Shodan | Censys, FOFA | Banner coverage and service taxonomy differ per index |
| Hosts sharing an org without sharing a domain | Shodan `org:` | FOFA `org=`, ZoomEye `org:` | Org strings come from different registries and scrapes |
| Hosts sharing a favicon | Shodan hash | FOFA, ZoomEye, Quake | Same mmh3 value, different hash field and coverage |
| Hosts presenting the target certificate without DNS | Censys cert fields | Shodan `ssl.cert.*`, FOFA `cert=` | Index lag and certificate parsing differ |
| Decommissioned or first-seen-window hosts | FOFA dated queries | Archive skill | FOFA exposes dated history; archives keep captures |
| App and version inventory with CVE labels | ZoomEye | Quake, Shodan `vuln:` (premium) | Fingerprint taxonomies differ |
| One query across many content engines at once | A meta-search engine | Each engine separately | Aggregators lag and reorder; confirm on the source |

## What No Engine Sees

Absence from an engine is not absence from the target. Before concluding a class of surface does not exist, check which population the index covers:

| Blind spot | Why | Pivot |
|---|---|---|
| Client-rendered pages | Index crawlers often record the shell, not the rendered route | recon-archive-intel captures, js-analysis, recon-content-discovery |
| Auth-gated and post-login pages | Crawlers do not authenticate | Testing with credentials in phase 4 |
| `noindex`, robots-disallowed paths | Deliberate removal from indexes | Direct path discovery |
| Fresh hosts | Crawl cadence is slower than deployment | Certificate and DNS sources, active confirmation |
| Non-HTML services | Not page-indexed by content engines | Banner indexes (Shodan, Censys, FOFA, Quake) |
| Private-CA certificates | Never appear in public CT | Banner indexes, vhost fuzzing |
| De-indexed and expired content | Removed from the live index | recon-archive-intel |

## Per-Source Pass Gate

A pass is not done because it returned rows. Before moving to the next source or anchor:

| Pass | Gate | Artifact |
|---|---|---|
| Content engine sweep, per anchor | All three dork layers ran; the offset cap is not mistaken for a complete set | Per-engine fact with query text, counts, access mode |
| Banner or certificate index | One query per question in the selection table; each org candidate probed once | Candidate assets plus fact; the no-key gap where applicable |
| Favicon or certificate pivot | Default-versus-custom test done before any pivot | Hash recorded on the asset, or the pivot gap recorded |
| Candidate activation | Every host used as a target has a live response or a stated provenance chain | Asset ids, or the fact carrying the chain |

## Google

| Operator | Use | Example |
|---|---|---|
| `site:` | anchor every query | `site:target.example` |
| `inurl:` / `allinurl:` | path segments | `inurl:admin` |
| `intitle:` / `allintitle:` | page type | `intitle:"index of"` |
| `intext:` / `allintext:` | body strings | `intext:"stack trace"` |
| `filetype:` | content type and extension (`ext:` is not documented, use `filetype:`) | `filetype:env` |
| `"phrase"`, `*`, `-`, `OR`, `( )` | precision | `site:*.apex -www -api` |
| `before:` / `after:` | time bounds | `after:2024-01-01` |
| `related:` | sister sites, when it returns anything | `related:target.example` |

What Google sees that the others do not: the largest general web crawl, the best coverage of documents (PDF, Office, text), and the freshest indexing of commercial and English-language sites. It is the weakest place to look for services and banners, and a poor source for client-rendered applications.

Operational rules:

- Google retired the cached-copy operator; do not build a tree on `cache:`. Use recon-archive-intel for the archived version instead.
- `link:` no longer answers; backlinks are a Yandex question.
- Google has no documented proximity operator. `AROUND(N)` belongs to other engines and is not valid here; use an exact phrase or move the proximity question to Yandex.
- Pagination stops long before the estimated count. When a result set saturates, refine the query instead of paging deeper.
- Stacking many operators can silently drop the deepest one. Verify a critical query by removing one operator at a time.
- A file served with a mismatched content type can miss `filetype:` while appearing under `intext:`.
- Query without cookies, and pin locale (`hl=`, `gl=`) when the target is regional; a localized result set differs.

Programmatic access:

```bash
curl -sG "https://www.googleapis.com/customsearch/v1" \
  --data-urlencode "key=${GOOGLE_CSE_KEY}" \
  --data-urlencode "cx=${GOOGLE_CSE_CX}" \
  --data-urlencode "q=site:target.example inurl:admin" \
  --data-urlencode "num=10" --data-urlencode "start=1" \
  | jq -r '.items[]?.link'
```

The JSON API needs a project key plus a programmable search engine id (`cx`), returns ten results per request, and has a daily quota. It refuses deep offsets, so slice the query (one operator or one subdomain at a time) rather than paging. Without a key, read a pre-filled Google search URL with `browser_session` (navigate only) or use `playwright-cli` when the flow needs typing and submitting; realistic user agent, one locale, paced requests, and a cooldown on CAPTCHA. A CAPTCHA is a delay, not a negative result.

Fallback when Google is unavailable: run the same query on a second content engine (Yandex), record which mode was attempted, and never record the gap as "no results".

## Yandex

| Concept | Google | Yandex |
|---|---|---|
| Domain anchor | `site:` | `site:` (with subdomains); `host:` for one exact host |
| Subdomain wildcard | `site:*.apex` | `rhost:example.target.*` |
| Path | `inurl:` | `inurl:` or `url:` |
| Title | `intitle:` | `title:` |
| Body | `intext:` | `text:` |
| File type | `filetype:` | `mime:` (cross-check `url:.ext`) |
| Backlinks | `link:` (retired) | `link:` |
| Anchor text | none | `anchor:"target"` |
| OR | `OR` or `\|` | `\|` only (`OR` is literal) |
| Exact form | none | `!word`, `!!word` |
| Sentence | none | `<<phrase>>`, `&` (same sentence), `/N` distance |
| Language, region | `gl=` param | `lang:`, `lr=` param |

What Yandex sees that the others do not: backlink and anchor-text relationships (partner integrations, documentation portals, leak forums, third-party wikis that link the target), morphological expansion, sentence-level proximity operators, and a crawl population weighted toward Russia and the CIS, which surfaces regional and translated properties.

Quirks: morphological expansion is on by default, so `!word` locks the exact form. `mime:` follows content type more than extension. Backslashes inside quoted phrases are not honored; URL-encode the phrase. Force `lr=10000` (neutral, non-Russian) for non-Russian targets. CAPTCHA enforcement is aggressive: pace queries, cool down, and resume from the last unexecuted query.

Access: read a pre-filled Yandex search URL with `browser_session`, and use `playwright-cli` when the flow needs typing or clicking. The old XML search interface is retired; if the operator already has a billed Cloud search API key and folder id and has exported it outside the platform, that is the programmatic route. Do not plan a sweep that needs a free scripted Yandex API, because there is no current one.

Fallback: put the same query on Google, and record that the Yandex backlink slice did not run. The backlink slice usually stays a gap rather than being substitutable.

## Shodan

| Operator | Use | Example |
|---|---|---|
| `org:` | RIR org name | `org:"Target Example Inc"` |
| `hostname:` | reverse DNS | `hostname:target.example` |
| `ssl.cert.subject.cn:` / `ssl.cert.subject.o:` | cert subject pivots | `ssl.cert.subject.cn:"*.target.example"` |
| `ssl.cert.issuer.cn:` / `ssl.cert.expired:` | self-signed CAs, legacy hosts | `ssl.cert.expired:true ssl.cert.subject.cn:"apex"` |
| `http.title:` / `http.html:` / `http.component:` | page content and stack | `http.title:"Admin Login"` |
| `http.favicon.hash:` | favicon pivot | `http.favicon.hash:-1234567890` |
| `asn:` / `net:` | AS and subnet sweeps | `asn:AS00000`, `net:198.51.100.0/24` |
| `product:` / `version:` / `port:` | service inventory | `port:9200 product:elasticsearch` |
| `tag:`, `has_vuln:`, `before:` / `after:` | category, CVE, time | `org:"X" has_vuln:true` |

What Shodan sees that the others do not: banners from every port and service, historical certificate records including expired and self-signed, the RIR org string attached to the address block, and mmh3 favicon hashes. It is a service index first and a page index second; do not expect it to describe a client-rendered application.

Org names are stored exactly as the RIR returns them. Normalize before trusting `org:`: pull WHOIS for known IPs and certificate subject organizations, then construct variants (legal suffixes, trailing punctuation, brand vs legal entity, acquired subsidiaries). Probe each candidate once and keep the ones that return hits, then paginate the org sweep by service family so rare services are not buried by web noise. Run each family as its own query and do not exit early: non-HTTP (`-port:80 -port:443 -port:8080 -port:8443`), data stores (9200, 27017, 6379, 5432, 3306, 11211, 9300, 5984, 7474), remote access (22, 23, 3389, 5900, 5985, 5986), mail and file (21, 25, 110, 143, 445, 139, 993, 995), containers (`product:"docker registry"`, 2375, 2376, 2379, 6443, 10250), industrial (`category:ics`), and compromised tags (`tag:malware`, `tag:compromised`).

For every certificate hit, record the IP and the full SAN list; each SAN is a new hostname candidate. `vuln:` and the other CVE filters are plan-gated; on a free key, correlate `product:` and `version:` against public advisories in a fact instead.

Run the query through the platform, not a shell. Provider keys live in instance settings and are stripped from agent Bash environments, so a `curl` with `${SHODAN_API_KEY}` cannot authenticate. The supported path is the deferred `service_intel` host tool: discover it with `SearchExtraTools`, then call it with `{"provider":"shodan","target":"org:\"Target Example Inc\" port:443","limit":50}`. A bare IP or domain target selects the IP or DNS action instead of search, and the tool returns compact field maps, never a raw body or a key. Providers reachable this way are shodan, securitytrails, urlscan, netlas, fofa, virustotal and leakix.

Fallback without a provider key: Censys and FOFA for the same certificate or org question, or a pre-filled Shodan UI URL read with `browser_session` (navigate only; use `playwright-cli` when the UI needs typing or clicking). Record the missing key and the pivots that were not run.

## Censys

Censys is certificate- and service-structured, so its queries ask about fields rather than page text: `services.service_name`, `services.port`, `services.tls.certificates.leaf_data.subject.common_name`, `services.software.product`, `parsed.names`, `autonomous_system.name`, `services.http.response.favicon_hash_sha256`.

What Censys sees that the others do not: parsed certificate chains with subject, issuer, and SAN fields, `parsed.names` for names a certificate covers, and structured service records. Its favicon field is a SHA-256 of the raw favicon bytes, not the mmh3 value every other engine uses, so the hashes are not interchangeable.

```
services.port: 443 AND services.tls.certificates.leaf_data.subject.common_name: "target.example"
parsed.names: "*.target.example" AND parsed.validity.end: [2024-01-01 TO *]
services.software.product: "nginx" AND autonomous_system.name: "Target Corp"
```

Access: the UI is the reliable path for most operators, and a pre-filled search URL can be read with `browser_session` while `playwright-cli` covers typing and clicking. Censys is not a service_intel provider, so a scripted run needs an operator-exported key outside the platform. Censys has changed its API surface and credential model across platform versions, so record the API version and credential type used, and fall back to the UI rather than guessing an endpoint or replaying an old request shape. A refused or unauthorized API call is a recorded gap, not an empty result.

Fallback: Shodan certificate operators for the same CN or organization, plus CT sources through recon-subdomains. When a certificate pivot matters and Censys is unavailable, say so in the fact and hand the certificate to the cert pivot section below.

## FOFA, ZoomEye, and Quake

All three are banner-and-fingerprint indexes; the field names differ and so does the crawl.

| Engine | Domain and cert | Org and ASN | Favicon | Content |
|---|---|---|---|---|
| FOFA | `domain="apex"`, `cert="apex"` | `org="Name"`, `asn="12345"` | `icon_hash="123456"` | `title=`, `body=`, `header=`, `product=`, `version=` |
| ZoomEye | `domain:"apex"`, `ssl:"apex"`, `hostname:"apex"` | `org:"Name"` | `iconhash:"123456"` | `app:"nginx"`, `version:`, `cve:`, `title:`, `banner:` |
| Quake | `domain:"apex"`, `cert:"apex"` | `org:"Name"`, `asn:"12345"` | `favicon:"123456"` | `app:`, `version:`, `service:`, `title:` |

What each adds beyond the others:

- **FOFA** keeps dated history, which is its main advantage: `domain="apex" && after="2023-01-01"` and `before=` split the host set by first-seen window, and `cert="apex" && cert.is_valid=true` cuts dead hosts. It also crawls the Chinese and Asia-Pacific web more deeply than the Western engines. `=` is exact match, `&&`/`||` are boolean, and a leading dot on a host value matches any subdomain.
- **ZoomEye** carries app and version inventory plus a CVE label field, useful for service-family sweeps and for conferring with Shodan on a product.
- **Quake** is service- and banner-oriented with its own app taxonomy and favicon field, and often surfaces a service another banner index recorded differently.

```text
FOFA query syntax stays the reference: domain="target.example" && cert.is_valid=true
Run it through service_intel with provider "fofa" and the query as target; the tool holds
the email:key pair from instance settings and base64-encodes qbase64 itself.
```

ZoomEye's v2 API takes `query=` with an `API-KEY` header; Quake's v3 API takes a JSON body and an `X-QuakeToken` header. Neither ZoomEye nor Quake is a service_intel provider, so treat both as manual UI work or an operator-exported-key exercise, and record the gap when no access exists. For FOFA, service_intel is the supported path. Confirm the version and the field names on the account page before spending budget on a sweep; a guessed endpoint that 404s is a wasted query and must be recorded as a gap, not a negative.

These indexes keep history, so they surface decommissioned hosts. Cross-reference every hit against current DNS with `dnsx` before treating it as live: `dnsx -l fofa_hosts.txt -a -resp -silent`.

Fallback for all three: another banner engine, or the free certificate and page sources. The UI is enough for a one-off certificate or favicon pivot; the API is only worth it for a full org sweep.

## Cross-Engine Dedup

Different engines return the same object under different spellings. Normalize before counting, once:

1. Host: lowercase, strip scheme, path, port, and trailing dot. Keep one form for IDN names (punycode everywhere) or the dedup fails.
2. URL: apply the canonical rule in recon-archive-intel before comparing URL sets; engines differ on trailing slash, query order, and tracking parameters.
3. One row per host and one row per URL, each with a source list. Two engines returning the same host is one asset with two provenance sources.

```bash
# per-engine host lists, canonical, one line each
sort -u google_hosts.txt > g.txt
sort -u shodan_hosts.txt > s.txt
comm -12 g.txt s.txt > both.txt          # corroborated
comm -23 g.txt s.txt > google_only.txt   # divergence candidates
```

Counting rule: count net-new rows from the ids `insert_assets` returns, not from the lines submitted. A host already registered by an earlier phase is not new surface; its new fact is still worth writing, because it records that a second engine sees it.

## Divergence Analysis

Divergence is where crawl gaps, localization, and de-indexing live. Run the same high-value queries on at least two engines that answer the same question, then classify every exclusive hit before acting on it.

| Divergence class | Signal | Action |
|---|---|---|
| Stale | Present in the older index, absent from current DNS and live checks | Fact; dirfuzz seed at most |
| Geo-localized | Yandex or FOFA only, regional TLD or language | Verify live; often a real regional property |
| De-indexed | Google absent, other engine present | Verify live; may be intentionally hidden surface |
| Different crawl cadence | Fresh host in one index, absent from the other | Verify live; treat as current candidate |
| Rendering difference | Content engine absent, banner engine shows the service | Verify directly; the app may be client-rendered |
| Shared infrastructure | One engine attributes a host the others do not | Check certificates, ASN, and ownership before registering |

Procedure: pick the queries that found surface (not the broad anchor), diff the host sets, classify each exclusive row, and label it live, dead, or unknown. Only a live-verified exclusive becomes an asset and an intent; the rest stay facts. Three-way divergence (Google, Yandex, a banner index) can classify source-specific gaps that two-way comparison blurs.

Divergence is a lead generator, not proof. An engine-exclusive URL may be a 404, a parked page, another tenant of shared hosting, or a honeypot. The fact records the disagreement and the classification counts; it does not claim the target owns the host.

## Dork Categories

Sweep every category for every anchor; a category is not skipped because an earlier one was thin.

| Category | What you are looking for | Query shapes |
|---|---|---|
| Broad surface | all indexed pages and subdomains | `site:apex`, `site:*.apex -www` |
| Auth surface | login, SSO, admin, dashboards, password reset | `inurl:login`, `inurl:admin`, `intitle:"sign in"` |
| Sensitive files | env, config, yaml, json, properties, kubeconfig | `filetype:env`, `filetype:yml`, `inurl:docker-compose.yml` |
| Backups and archives | bak, old, swp, zip, tar, gz, rar, 7z | `filetype:bak`, `filetype:zip`, `inurl:backup` |
| Database dumps | sql, sqlite, mdb, dump files | `filetype:sql`, `"INSERT INTO" filetype:sql` |
| Logs | application logs with errors and paths | `filetype:log "exception"` |
| Documents | pdf/doc/xls/ppt/csv with confidential markers | `filetype:pdf "internal use only"` |
| Errors and debug | stack traces, SQL errors, debug flags, path disclosure | `intext:"traceback"`, `"DEBUG = True"`, `"/var/www/"` |
| Directory listings | open indexes of uploads, backups, configs | `intitle:"index of"`, `intitle:"index of" inurl:backup` |
| API specs | OpenAPI, Swagger, GraphQL, docs portals | `inurl:swagger`, `inurl:openapi.json`, `inurl:graphql` |
| Framework defaults | unconfigured or debug-enabled framework pages | query the product name plus the default path |
| Cloud buckets | target content hosted in third-party storage | `site:s3.amazonaws.com "apex"`, GCS/Azure/DO/R2/B2 variants |
| Per-host sweep | what one host indexes that the apex does not | repeat the categories against each interesting host |
| Cache recovery | removed pages still referenced | the archive skill, not the retired cache operator |

Framework default paths (Jenkins `/script`, `/manage`; GitLab `/users/sign_in`, `/api/v4/projects`; Jira and Confluence `/secure/Dashboard.jspa`, `/rest/api`; Grafana `/api/admin/settings`; Kibana `/app/dev_tools`; Spring Boot `/actuator`, `/actuator/env`; Django `/__debug__/`; Laravel `/_ignition/health-check`; Express `.env`, `/graphql`; phpMyAdmin and Adminer; Solr and Elasticsearch admin pages; TeamCity, Concourse, Drone, and Argo) are worth one query each on the engine side; the live check paths and their first probes are in fast-recon. An index hit on a default path is a candidate app, not a vulnerability.

## Favicon and Certificate Pivots

A favicon hash finds every host that ships the same image: main site, admin panels, dashboards, dev clones, forgotten IPs. It is the highest-leverage single query in this skill because it ignores hostname and IP entirely. The snippet needs the `requests` and `mmh3` Python packages.

```python
import base64, hashlib
import mmh3, requests
body = requests.get("https://target.example/favicon.ico", timeout=10).content
signed = mmh3.hash(base64.encodebytes(body))          # Shodan style, signed 32-bit
unsigned = signed + 0xFFFFFFFF + 1 if signed < 0 else signed
print("mmh3", signed, unsigned)
print("sha256", hashlib.sha256(body).hexdigest())     # Censys style
```

- Base64 the raw bytes (standard encoding, not URL-safe) and hash the encoded string; that is the value Shodan, FOFA, ZoomEye, and Quake expect. Some accept the signed form, some the unsigned; keep both.
- Censys wants the SHA-256 of the raw favicon bytes, as above, not the mmh3 value.
- Do not hand-roll the hash and do not quote someone else's value for the target's icon; if the packages are unavailable, skip the pivot and record the gap.
- Hash every favicon met, not just the apex: older branding and separate products are separate pivots.
- Collection contexts: the site root `/favicon.ico` is only the common case. Also hash the `<link rel="icon">` and `apple-touch-icon` targets in the homepage HTML, Open Graph and logo images referenced by the page, and the favicon served by the error page. A CDN-hosted favicon is the same image on hosts that never serve `/favicon.ico`, so hash the resolved image.
- Distinguish org-specific from software-default before pivoting. A default favicon (Jenkins, Tomcat, phpMyAdmin, Django admin, WordPress) matches unrelated organizations. Group hits by org: one org means a custom favicon, many unrelated orgs means a default one. Confirm by fetching the same resource from a clean install of the suspected framework and comparing hashes.
- Record the hash on the service asset with `insert_assets` (`favicon_mmh3`), so the next run does not recompute it and the value is searchable.
- Favicon alone identifies software, not ownership: a match on a host not otherwise attributable to the target is a lead, not an asset.

One hash, every engine:

| Engine | Field | Value |
|---|---|---|
| Shodan | `http.favicon.hash` | signed mmh3; retry with the unsigned form if the query returns nothing |
| FOFA | `icon_hash` | mmh3 (signed is common; retry unsigned) |
| ZoomEye | `iconhash` | mmh3 |
| Quake | `favicon` | mmh3 |
| Censys | `services.http.response.favicon_hash_sha256` | SHA-256 of raw bytes |

Certificate pivot: take the apex certificate, extract subject CN, subject O, issuer CN, and every SAN. Each SAN is a subdomain candidate; a wildcard SAN reveals the naming scheme; an internal-CA issuer string reveals the org's private PKI name. Query those values across Censys, Shodan, and FOFA to find hosts that present the target's certificate without appearing in its DNS. Treat a certificate-only host as inferred until live verification.

## Sharing-Signal Pivots

The engine sections above answer "what is indexed for this anchor". This section answers a different question: what else belongs to the same operator, whatever domain it sits on. It works because operators leave the same identifiers, strings, policies, and certificate fields on every property they run, including brands, subsidiaries, and acquisitions that never appear in the scope.

Every pivot here produces a domain or host candidate, not an asset. The ownership rule at the end governs all of them. The exact query syntax for each provider lives in the pivot cookbook shipped with the recon-asset-discovery skill; this section is the method, not a second catalog.

### 1. Tracker and analytics identifiers

Analytics and tag IDs are provisioned per account or property, and operators copy the same snippet onto every site they control. A shared ID is a same-operator signal that survives a domain change, which makes it the cheapest cross-domain pivot after a favicon.

| Signal | Shape | Where it appears |
|---|---|---|
| Google Analytics, Universal and GA4 | `UA-` plus digits, `G-` plus alphanumerics | inline `gtag` bootstrap and `analytics.js` |
| Google Tag Manager | `GTM-` plus alphanumerics | `googletagmanager.com` script URL |
| AdSense and publisher IDs | `ca-pub-` plus digits | ad slot script blocks |
| Meta pixel | long numeric ID in the pixel bootstrap | inline `fbq('init', ...)` |
| Segment | write key in the `analytics.load` call | inline Segment snippet |
| Hotjar, Yandex Metrica, Matomo, Plausible | numeric site ID, or an instance hostname | inline snippet and script URL |
| Support and chat widgets | widget ID in the embed URL | script tag and iframe source |

Pull the shapes from the markup first, then search each value on its own:

```bash
curl -sL "https://target.example/" \
  | grep -oE 'G-[A-Z0-9]{6,}|GTM-[A-Z0-9]{5,}|UA-[0-9]{4,}-[0-9]+|ca-pub-[0-9]{10,}' | sort -u
```

The pivot tools: Udon and StackScan read a page and surface the identifiers it carries, BuiltWith lists a site's technology and account footprint, PublicWWW searches source snippets, and SpyOnWeb is the classic reverse lookup for Google Analytics and AdSense IDs. One search per value per tool, with the same anchor and ledger discipline as the engine sweeps.

False-positive rule, non-negotiable: a shared ID can be an agency or a platform default.

- An agency, reseller, or white-label platform embeds its own container on every client site, so a shared ID proves a shared vendor, not a shared owner.
- Placeholder and documentation values (`UA-XXXXX-Y`, `G-XXXXXXXXXX`, `GTM-XXXX`) and framework defaults match thousands of unrelated sites.
- An ID found on a page the target does not host (embedded widget, iframe, CDN shim) says nothing about that host's owner.
- Two IDs on one page are one observation, not two signals: GA and GTM are usually provisioned together and are not independent corroboration.

### 2. Copyright and unique strings in page bodies

Bodies carry more ownership evidence than metadata: a legal entity in a footer, an unusual address or phone number, a support mail domain, a proprietary product name, a distinctive bundle name, a legacy typo kept through three redesigns.

Search by body content with Shodan `http.html:"..."` for a quoted literal, PublicWWW for a source-level snippet, and the ordinary `"exact phrase"` query on the content engines. Shodan `http.html_hash` matches pages whose whole body is identical, which is a template signal (same software), not a company signal.

The rule is to pick a string unique enough to mean ownership. Test the string alone before pivoting on it: if the first page of results is the target's own domains and nothing else, the string discriminates; if the results are unrelated sites, it is boilerplate. Good discriminators are a legal entity plus a year, a distinctive misspelling, a long literal sentence from the site, or a rare product name. Bad ones are "All rights reserved", "Powered by", "Privacy Policy", "Contact us", a framework footer, a country name, and an address that belongs to a shared office or a registered agent.

A body match is a lead. Corroborate it with a certificate or DNS signal before the domain is treated as the target's, then hand the confirmed subset to recon-asset-discovery.

### 3. Reverse DMARC and mail infrastructure

A DMARC record is a public, structured, per-domain policy, so fetching `_dmarc` for every domain already in hand becomes a grouping exercise: domains under one operator tend to share policy shape, reporting addresses, and mail platform.

| Field | Signal |
|---|---|
| `p=`, `sp=`, `pct=` | Policy posture; identical unusual combinations cluster |
| `rua=`, `ruf=` | Reporting address: a vendor domain means a shared provider, the org's own domain means in-house reporting |
| `adkim=`, `aspf=` | Implementation detail that copies across an org's domains |
| MX, SPF `include:`, DKIM selectors | The mail platform; a selector named for the org rather than the provider default is a real org signal |

```bash
while read -r D; do
  R=$(curl -s -H 'accept: application/dns-json' \
    "https://cloudflare-dns.com/dns-query?name=_dmarc.${D}&type=TXT" \
    | jq -r '.Answer[]?.data // empty')
  printf '%s\t%s\n' "$D" "${R:-none}"
done < candidate_domains.txt > dmarc_map.tsv
cut -f2 dmarc_map.tsv | sort | uniq -c | sort -rn | head -20
```

- The grouping runs over the domain list you already have, plus whatever DNS-content search the configured provider offers (SecurityTrails, Netlas, Censys DNS datasets). There is no reliable free "every domain with this rua" index; provider syntax is in the cookbook, not repeated here.
- The same reporting address at a shared vendor domain proves the same vendor, not the same owner. The same reporting address at a domain the org controls, or the same unusual subdomain under it, is much stronger.
- Pivot out of the mail record: MX hosts, the SPF `include:` chain, and the DKIM selectors name the mail platform and its edge hosts (`autodiscover`, `owa`, `smtp`, `relay`, `mta`). Those hostnames go to recon-subdomains, where the SPF chain walk already exists.
- Ownership is inference until corroborated: a DMARC policy is configuration, and configuration is copied by agencies, MSPs, and templates.

### 4. CSP-derived domains

A Content-Security-Policy allowlist names every origin the page is allowed to load or connect to. Site engineers wrote it, which makes CSP one of the few places an internal hostname can appear in a public response. Expect three classes: the org's own static and API hosts (sometimes with no public DNS), vendor APIs and CDNs, and sister brands.

```bash
# httpx extracts the domains from the CSP of every host it visits
httpx -l confirmed_hosts.txt -silent -csp-probe -duc -json -o csp.jsonl
jq -r '.csp.domains[]?' csp.jsonl | sort -u > csp_domains.txt

# csprecon does the same job starting from a domain, and filters common third parties
csprecon -d target.example -silent | sort -u > csprecon_domains.txt
```

- The JSON key follows the installed httpx version. Check one record before scripting the filter; a changed response shape is a broken consumer, not an empty result.
- Classify every extracted domain before treating it as a lead. An allowlisted origin that is neither in DNS nor a known vendor is the interesting class: an internal host, a retired brand, or a sibling product. A vendor origin is a vendor. A different apex can be a sister brand or an acquisition.
- A CSP entry can be a vendor or a sister brand. The allowlist says "this page trusts it", never "the target owns it".
- `report-uri` and `report-to` endpoints are configured by the operator and are often an internal monitoring host; `frame-ancestors` names the sites allowed to embed the page, which is a partner graph rather than an ownership one.
- Internal-looking CSP hosts are still subdomain candidates: they go to recon-subdomains for resolution, and to recon-vhost-fuzzing when there is no DNS record.

### 5. Certificate organisation fields

Certificate indexes expose the subject organisation and organisational unit as searchable fields, so this pivot does not need a domain at all. It finds hosts that present a certificate naming the org without appearing in its DNS.

| Engine | Field | Value to search |
|---|---|---|
| Shodan | `ssl.cert.subject.O` | the exact organisation string from the target's certificate |
| Shodan | `ssl.cert.issuer.O` | the org's private CA, or the reseller that issued for it |
| Censys | `parsed.subject_dn` and `parsed.subject.organization` | O and OU substrings |
| Censys | `parsed.issuer_dn` | internal CA names |
| FOFA, ZoomEye, Quake | certificate subject and issuer fields | the same strings |

The OU is the part most sweeps skip: it names a department, a platform, or a product line, and searching it returns the other hosts the same team provisioned.

The loop is recursive: an O or OU pivot adds names, each name has a certificate with its own subject and issuer, and each of those is a new query. Bound it like any other loop:

1. Stop when a round adds no new domain or apex.
2. Cap at three rounds per anchor.
3. Record the chain (organisation string, domain, certificate, new string) in the fact, because a chain is evidence that a single query is not.

Two cautions. An organisation string is self-asserted in a domain-validated certificate, so O pivots are strong on organisation-validated and extended-validation certificates and unreliable on DV. A matching O on a reseller or managed-service CA marks a vendor relationship, not ownership.

### 6. The rule for all sharing signals

- Two independent signals corroborate ownership; one signal is a lead. Independence means different data planes: a tracker ID plus a certificate O, or a CSP self-host plus a DMARC reporting address at the org's own domain. Two values from the same snippet, or two indexes showing the same underlying certificate, are one signal.
- Corroboration moves a lead to likely-related, not to asset. Registration still needs resolution or a live response, which is recon-subdomains and phase 4 work.
- Record every signal with `record_fact`: signal type, value verbatim, source and query, the domains it links, the corroborating second signal, and the date observed. A signal without its query is not reproducible.
- Hand the confirmed domains to recon-asset-discovery for the ownership and pivot graph, and the hostnames to recon-subdomains for resolution. The method above is complete enough to run; the provider syntax for each tool is in the pivot cookbook reference of the recon-asset-discovery skill.
- A sharing signal that reaches outside the program scope does not widen the task. Record the domain, check the program's scope rule, and leave it as a fact.

## Service intel tool (platform)

The platform exposes these providers through the `service_intel` host tool. It
queries the provider server-side and returns compact metadata; API keys stay in the
instance settings and never appear in a command, a prompt or a result. Prefer it
over hand-rolled API calls: it handles pagination limits, quota errors, key
rotation and response redaction.

| Provider | Target | Returns | Quota behaviour |
|---|---|---|---|
| shodan | IP, domain, or query | host ports/banners, DNS records, or search hits | query credits; rotates across the configured key list |
| virustotal | IP or domain | reputation and detection stats | per-key quota; rotates across keys |
| securitytrails | domain | apex record plus its subdomains | monthly account quota |
| urlscan | query | matching scans (page URLs and domains) | search quota; prefer `recon_run` when the run must persist |
| leakix | IP or domain | exposed service events | per-account limit |
| netlas | query (for example `domain:example.com`) | domain and response records | per-account limit |
| fofa | query | host/port/URL records | account query quota may be exhausted |

Rules: pass `limit` (1-50, default 10) and keep samples small; a quota or rejected-
key error is a stop signal for that lane, not a reason to retry in a loop; record
what you learn through `insert_assets`/`record_fact` like any other observation;
never ask for or paste a key into a command.

## Evidence Bar

- An engine hit is `inferred`, not `observed`. `observed` is reserved for a response seen directly, which happens in phase 4, not here.
- Two independent engines agreeing raises confidence; record both engines and query texts in the fact detail rather than upgrading the field. A provenance chain (the exact URL also present in an archive capture) can support an asset without a live check, but the chain is stated.
- Every fact carries: engine, access mode (UI or API), query text verbatim, anchor, timestamp, result count, hosts added, and what was verified live. A hit whose query is not recorded cannot be re-derived.
- Negative results are facts: "Google returned no indexed `.env` for apex", "Shodan org candidates: N attempted, M matched", "Censys API refused with the configured credentials". Each states what was searched and what was not.
- Never register an asset from a single engine hit alone. The exceptions are a live response, a certificate SAN followed by resolution, or an archive capture of the same URL.
- Do not write a hostname into `insert_assets` as a subdomain before it resolves or is otherwise validated; register it as part of a fact and carry it to recon-subdomains.

## Handoff

- `insert_assets` in one wave per category: validated hostnames as `subdomain` (with `record_type` and `record_value` when known), HTTP services as `service` with `url`, `status_code`, `page_title`, `technologies`, and `favicon_mmh3`; API routes as `endpoint` with `url`, `method`, and `params`. `auth`, `technologies`, and `params` append to an existing asset rather than overwrite it.
- `record_fact` once per engine per anchor sweep, with the `asset_ids` it concerns. Detail carries the query ledger rows; evidence is the one line that proves the conclusion.
- Divergence gets its own fact per anchor: engine-exclusive counts, classification, and the live/unknown verdict for each.
- Negative and not-run results are facts, so the next run does not repeat the same queries and does not mistake a gap for an empty category.
- Unverified hosts become intents (activation in phase 4, certificate resolution in recon-subdomains), not assets.

## Access and Fallbacks

| Engine | Usual access | Without a key, over quota, or blocked | What gets recorded |
|---|---|---|---|
| Google | Pre-filled UI URL via `browser_session` (`playwright-cli` for interaction), or Custom Search JSON API | Same query on Yandex; UI with pacing and locale pins | Mode attempted, result count, gap |
| Yandex | Pre-filled UI URL via `browser_session` (`playwright-cli` for interaction) | Same query on Google; a billed Cloud API only if the operator already exported one | Backlink slice not run |
| Shodan | UI, REST search API | Censys and FOFA for the same cert or org pivot | Key absent or quota hit |
| Censys | UI-first; API by platform version | Shodan certificate operators, CT via recon-subdomains | API refused or unavailable |
| FOFA | UI; API with key and base64 query | Another banner engine; UI for one-off pivots | Query not run |
| ZoomEye | UI; v2 API with key | Another banner engine | Version or field mismatch |
| Quake | UI; v3 API with token | Another banner engine | Query not run |
| Any engine | - | Stop the slice, move to the next anchor | A not-run fact; never an empty result |

If a key exists but is exhausted mid-sweep: record the last completed query, keep the remaining queries in the ledger, and resume them in the next budget. A CAPTCHA storm is a delay: slow down, switch engine, and return to the unexecuted query rather than declaring the category empty.

## Budget and Termination

Follow the phase 1 share and `PLAN_QUERIES_PER_ANCHOR` from recon-plan. Within that:

- Cap queries per engine per anchor before starting, and stop the engine for that anchor when the cap is spent.
- Stop a category for an anchor when two successive refinements add no new host; record the empty delta rather than silently dropping the category.
- Stop an engine for the phase after two consecutive failures with the same error; record it and spend the remaining budget on an engine that works.
- The phase ends when the budget is spent or every anchor has run against every category. It does not end because one engine returned a small number, because one category looked thin, or because a key ran out.

## Pitfalls

- An engine index is a snapshot with unknown age; a hostname that was live last year may be someone else's cloud VM today. Verify before probing.
- Operators drift between a UI and its API, and between platform versions. Verify a query with a known-positive before trusting an empty result.
- Retired operators (Google cache, Google link) and retired APIs (Yandex XML) still appear in old writeups. Planning on one wastes the phase.
- Fully client-rendered pages are poorly indexed. Absence from an engine proves nothing; pivot to archives and JS analysis.
- Honeypots and sinkholes exist in banner indexes. A host with an unrealistically easy finding needs a second source before it becomes a lead.
- Shared hosting and CDNs put many organizations behind one IP and one certificate; engine hits can belong to another tenant.
- Free-tier fields are not the same as paid ones; a field that returns nothing may be gated, not empty.
- Some programs forbid third-party scanning and search-engine use. Check policy first and record the restriction as a fact.
- A missing key produces a gap, not a negative. Writing "no results" for a query that never ran poisons the next run's dedup.

## Composes With

- `recon-plan` - the budget slice, scope rules, and the stop checklist this phase runs under.
- `recon-code-leaks`, `recon-archive-intel` - the sibling passive sources; hosts found here are verified there.
- `recon-subdomains` - turns engine candidates into resolved names and runs certificate-transparency sources properly.
- `recon-asn-network-mapping` - org, ASN, and netblock pivots from this skill become the ASN expansion input.
- `recon-cloud-storage` - bucket dorks and naming patterns for the cloud category.
- `recon-vhost-fuzzing` - hosts with no DNS record that the indexes see.
- `recon-information-disclosure` - verbose headers and error strings feed the next product and version sweep.
- `js-analysis`, `api-recon` - client-rendered surface the content engines cannot see.
- `program-intelligence` - scope and policy that decide whether an engine query is allowed at all.

## Exit Criteria

1. Anchor table written before querying, and expanded with every new org, certificate subject, and product name found.
2. Query ledger has one row per engine per anchor per category, including the not-run rows and their reasons.
3. Per-engine, per-category facts carry query text, counts, and verification status.
4. Every host used as a target candidate has a live check or a stated provenance chain; everything else is a fact and an intent.
5. Cross-engine dedup produced one row per host and one per URL with a source list; net-new counts came from `insert_assets` ids.
6. Divergence list exists for at least the high-value queries, with each exclusive row classified and verified or marked unknown.
7. Favicon and certificate values are recorded on the assets they belong to, or the pivot gap is recorded.
8. The unrun slice is written down. A phase that ends with an empty ledger is a failed phase, not a clean one.
