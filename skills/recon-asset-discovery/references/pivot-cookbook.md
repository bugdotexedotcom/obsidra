# Pivot Cookbook

Per-provider query syntax, what each provider cannot see, and the exact
semantics of the platform tools that reach them. Read a provider row
before writing a query against it: the platform can reach seven
providers, and the rest of this file marks clearly which pivots need a
manual path.

## How to use this file

1. Pick the node class from the skill's node table.
2. Use the query rows for that class.
3. Check the blind-spot column before treating a miss as a negative.
4. Record the query text, the record count and the date as a fact.

Evidence markers: `[V]` the command or field appears in the research
files this skill was built from (`mind-recon.md`, `frontier-recon.md`,
`hacktricks-recon.md`, `obsidra-recon-coverage.md`); `[I]` composed by
inference from them, not stated directly. Provider query syntax for
FOFA, ZoomEye and Quake is thin in the research and is marked `[I]`
where it comes from public docs rather than the platform.

## Platform tools: exact semantics

### `recon_run`

| Aspect | Behaviour |
|---|---|
| Input | `source` (wayback, commoncrawl, urlscan), `target` exact host or URL, `page_size` 1-1000 default 100, `resume` bool |
| Subdomains | excluded by design: one exact host per call, `url=<host>/*` or `domain:<host>` |
| Output | run metadata only: id, source, target, status, cursor, counts (pages, records, accepted, skipped), timestamps. No URL rows |
| Persistence | observations stored as `endpoint` records with url, timestamp, mime, status, digest, length; never promoted to assets |
| Paging | cursor committed per page, `resume=true` continues; a page past the end answers HTTP 400 |
| Limits | about 1000 pages per call, 16 MiB page cap, 2 retries on 429 or 5xx with Retry-After capped at 30 s |
| Leasing | one lease per (source, target); a second concurrent call is refused |
| Guard | target normalisation only: **no scope check and no budget enforcement**, so the skill's caps are the guard |
| Keys | urlscan needs the instance key; wayback and commoncrawl are keyless |

Manual CDX (the CDX HTTP API directly) is the path when the actual URL
list is needed; `recon_run` gives counts and provenance. `[V]`

### `service_intel`

| Aspect | Behaviour |
|---|---|
| Providers | shodan, virustotal, securitytrails, urlscan, leakix, netlas, fofa |
| Input | `provider`, `target` (IP, domain, or provider query string), `limit` 1-50 default 10 |
| Action per provider | shodan: IP to host, domain to dns, anything else to search; securitytrails: domain (info plus subdomains); urlscan, netlas, fofa: search; virustotal, leakix: IP or domain |
| Output | `{provider, action, target, count, sample of flat clipped fields, notes}`; no raw body, no key |
| Keys | instance settings only; shodan and virustotal store comma lists, fofa is `email:key` |
| Limits | 15 s per call, 2 MiB body cap, same-host redirects only, no cursor and no pagination |
| Quota | no per-run accounting: one call is one call, so the skill's query budget is the guard |

Consequence: a query that needs three pages must be narrowed, not
repeated. `[V]`

### Recorded traffic and browser

| Tool | Semantics |
|---|---|
| `traffic_search` | host required, `contains` for URL, `body_contains` (3+ chars), limit default 3 max 10, page from 0 |
| `traffic_get` | one row by id: request 2500 B, response 4000 B, oversized body replaced by a `@blob sha256:` pointer |
| `traffic_blob` | read that pointer, 8 KiB per call with offset |
| `browser_session` | open, navigate, audit_identity, checkpoint, screenshot, har, pause, resume, close, status; navigate has an asset gate, redirects resolved before the request, fill and download need approval and a one-use token; it cannot click, type, submit or read DOM text |
| `js_pipeline` | source traffic, manifest or run; needs task context; promotes only endpoints whose verb the body evidences |

UI-only sources need `playwright-cli` in the image, whose traffic is not
recorded unless pointed at the capture proxy. `[V]`

## Shodan

Reached through `service_intel` as `provider=shodan`. A domain target
returns DNS records (action `dns`), an IP returns host details (action
`host`), anything else is a search (action `search`).

| Query | Yields | Source |
|---|---|---|
| `org:"Acme, Inc."` | hosts of that billing org | `[V]` mind-recon |
| `ssl:"Acme Motors"` | cert-subject pivot, recursive on each hit | `[V]` mind-recon |
| `ssl.cert.subject.CN:"acme.com" http.title:"IIS"` | CN plus product | `[V]` mind-recon |
| `http.favicon.hash:<mmh3>` | same favicon across the internet | `[V]` mind-recon |
| `http.html:"Copyright string"` | shared footer string | `[V]` mind-recon |
| `http.title:"login" port:8443` | product plus alt port | `[I]` |
| `net:<cidr>` or `asn:AS<n>` | owned range inventory | `[I]` from documented filters |

Blind spots: CDN-fronted hosts, SNI-routed hosts, domain-only records and
counts inflated by honeypots and shared hosting. `[V]` frontier-recon.
The agent cannot use the Shodan CLI: no key reaches the shell. `[V]`

## SecurityTrails

| Query | Yields | Source |
|---|---|---|
| domain target | domain info plus subdomains, children included | `[V]` |
| inactive and historical records | names that no longer resolve but may still listen | `[V]` mind-recon T14 |
| reverse WHOIS by registrant email | sibling domains | `[V]` mind-recon |
| left-label-only subdomain list | requires re-suffixing by the caller | `[V]` mind-recon |

Blind spots: live-only on the free side, history is paid; the platform
passes a domain and cannot page. `[V]` `[I]`

## urlscan.io

Search target is a query string: `page.domain:"acme.com"`,
`page.domain:(a.com OR b.com)`, date math `date:>now-7d`. `[V]`
frontier-recon.

| Field | Use |
|---|---|
| `page.domainAgeDays:<7` | domain new in the last week |
| `page.apexDomainAgeDays:<30` | new apex |
| `page.tlsAgeDays:<3` | certificate just issued |
| `page.redirected:off-domain` | stale redirect infrastructure |
| `dom.hash`, `text.hash` | structural clustering of look-alike apps |
| `content.technologies`, `content.inputNames` | stack and form fingerprint |
| `websockets.domains`, `frames.domains`, `links.domains` | API and third-party surface |
| `task.source` | feed provenance (`certstream-suspicious`, `urlphish`) |

Blind spots: only hosts urlscan has crawled; regex and leading wildcards
need a signed-in account; brand fields are paid. `[V]`

## VirusTotal and LeakIX

Both take an IP or a domain through `service_intel`.

| Provider | Query | Yields |
|---|---|---|
| virustotal | domain report | subdomains, historical resolutions `[V]` |
| leakix | IP or domain | hosts with exposed services, leak classes `[V]` `[I]` |

Blind spots: VT does not resolve non-existent names; LeakIX shows only
what leaked. Neither is an enumeration source of first resort.

## Netlas

Elasticsearch-derived field syntax over Responses, DNS, IP WHOIS, Domain
WHOIS and Certificates collections. `[V]` frontier-recon.

| Query | Yields |
|---|---|
| `http.title:"Mail server"` | product instances |
| `domain:*.acme.com` | names in the DNS collection |
| `cert.subject.organization:"Acme Inc"` | cert-org pivot |
| `port:(8080 OR 8088) protocol:http` | alt-port web |
| `domain:*.xn--fiqs8s` | punycode coverage |

Blind spots: free tier excludes the Certificates and Domain WHOIS
collections and caps results; indexes are per collection cycle, so a
query answers for one snapshot. `[V]`

## FOFA

`[I]` for syntax, `[V]` for the two fields the research verifies.

| Query | Yields |
|---|---|
| `domain="acme.com"` | indexed hosts of the domain |
| `cert="acme.com"` | cert-subject expansion |
| `icon_hash="<mmh3>"` | favicon pivot, mmh3 not md5 |
| `body="copyright string"` | unique-string pivot |
| `cert="acme.com" && port="443"` | narrowing |
| `app="APACHE-Solr"` | product match |

FOFA is keyed as `email:key`. It has a fields selector and a cursor
pagination API that the platform does not expose: usefulness through
`service_intel` is one page of up to 50 samples. `[I]`

## Censys, ZoomEye and Quake

Not reachable through the platform. Manual only.

| Provider | Query syntax | Path |
|---|---|---|
| censys | CenQL and the legacy field form: `parsed.subject_dn:"O=..."`, `names:"%.acme.com"`, `services.tls.certificates.leaf_data.subject.organization:"Acme"` | `playwright-cli` or operator export; free tier is lookup-only and the old Search dataset is retired |
| zoomeye | `app:`, `site:`, `port:`, `service:`, `title:`, `vul.cve:` | manual |
| quake | `field:value` with uppercase AND/OR/NOT, `include`/`exclude` projection, `pagination_id` cursor expiring in minutes | manual |

Censys free API access beyond 60 days was discontinued in 2024, which is
also what killed the CloudFlair workflow. `[V]` frontier-recon.

## crt.sh, Cert Spotter and Chaos

| Source | Query | Yields |
|---|---|---|
| crt.sh | `https://crt.sh/?q=%25.acme.com&output=json` then split `name_value` on newlines, strip `*.`, lowercase, dedupe | every CT name; `%25` is the URL-encoded `%` wildcard |
| crt.sh | same URL without `output=json` plus a regex over the HTML | quick interactive look |
| cert spotter | issuer and SAN feed by API key | CT with fewer rate limits |
| chaos | `chaos -d acme.com -silent` with a free key in its config | pre-indexed public-program corpus |

Blind spots: crt.sh rate limits make it unreliable as a pipeline
dependency; Chaos covers public programs only; CT is issuance, not
liveness. `[V]` `[I]`

## Archives: Wayback, Common Crawl, gau

| Path | Command | Yields |
|---|---|---|
| platform | `recon_run source=wayback target=<host>` then `resume` | counts and provenance; manual CDX for the URLs |
| manual CDX | `https://web.archive.org/cdx/search/cdx?url=*.acme.com/*&output=json&collapse=urlkey` | actual URL list |
| Common Crawl | `https://index.commoncrawl.org/CC-MAIN-<idx>-index?url=*.acme.com/*&output=json` | archived URL list |
| gau | `gau --subs acme.com` | Wayback, Common Crawl and OTX hosts in one pass |

Archive corpora return long-dead hosts: resolve or probe before they
become assets. `[V]`

## DNS-side sources

Keyless and in the image: `dig`, `dnsx`, `puredns`, `subfinder`, `amass`,
`gau`, `unfurl`, `anew`, `alterx`, `httpx`, `naabu`, `katana`, `ffuf`,
`nuclei`, `masscan`, `nmap`, `rg`, `jq`. `[V]` obsidra-recon-coverage 1.8.

| Technique | Command | Yields |
|---|---|---|
| mail and policy | `dig +short _dmarc.acme.com TXT`, `dig +short MX`, `dig +short NS`, `dig +short TXT` | DMARC `rua`, mail provider, NS pair |
| SPF chain | `dig +short TXT acme.com` then follow `include:` one level per pass | SaaS senders and their hostnames |
| reverse DNS | `dnsx -l ips.txt -ptr -resp-only` | operator names inside owned ranges |
| zone transfer | `dig axfr @ns1.acme.com acme.com` | whole zone, almost always refused |
| NSEC3 walk | `dig @ns A +dnssec` for a nonexistent name, then a walker tool | hashed owner names, partial by design |
| security.txt | `curl -s https://acme.com/.well-known/security.txt` | contacts and canonical hosts |

## Pivots that need something the platform does not have

Record these as not-run with the reason, not as a negative.

| Pivot | Missing | Fallback |
|---|---|---|
| Censys cert or host search | no gateway, retired free API | Shodan or FOFA cert fields, manual UI |
| ZoomEye and Quake | no gateway | manual UI export |
| GitHub code search API | token stripped from the shell | UI via `playwright-cli`, or clone and `rg` |
| Chaos CLI | binary not in the image | subfinder `-all`, operator export |
| ProjectDiscovery associated-domains | PD key not held | operator export |
| Hunter, snov, breach corpora | provider keys not held | `security.txt`, MX, operator export |
| `regulator`, `subzuf`, `cf-hero`, `hakoriginfinder`, `n3map` | optional CLIs not in the image | `alterx` patterns, `httpx -vhost`, origin triad by hand |
| `gitleaks`, `trufflehog`, `s3scanner`, `aws` CLI | not in the image | `rg` over clones, `curl` against S3 REST |

## Provider health, as of the research

| Claim | Status |
|---|---|
| CloudFlair dead (Censys free API removed) | `[V]` frontier-recon |
| Censys legacy Search syntax retired for CenQL | `[V]` |
| Assetnote blog now Searchlight marketing | `[V]` |
| hosted certstream demo feed unreliable | `[V]` repo README |
| `tlsx` and `asnmap` doc pages 404, status unresolved | `[V]` observation |
| S3 email-grantee ACL enumeration discontinued 2025-10-01 | `[V]` hacktricks-recon |
| BGPView shutdown November 2025 | `[I]` unverified, secondary only |
| SecurityTrails free tier effectively gone | `[I]` unverified, secondary only |
| crt.sh rate limits make it a poor pipeline dependency | `[I]` from secondary notes |
| Shodan and Censys counts include honeypots and inflation | `[V]` frontier-recon |

## Cross-engine discipline

- Dedupe on the canonical host, not on the provider's spelling; strip
  trailing dots, lowercase, decode punycode for display only.
- Count net-new identities per engine, not rows returned.
- One engine's silence is one engine's silence. Two independent engines
  missing the same class is a real blind spot worth a fact.
- Log the query string as executed; a provider query that cannot be
  replayed is not evidence.
