---
name: legacy-surface-hunt
category: playbooks
description: Use when a product has shipped a new host, API generation, or auth stack and the retired surface is still live, covering archived URLs, old app builds, old API version families, deprecated endpoint variants, and ghost API namespaces, then drive the workflow to registration and control parity on authentication and MFA.
aliases: ["ghost-api-hunt", "legacy-surface", "deprecated-endpoints"]
depends_on: [recon-archive-intel, surface-mapping, retired-endpoint-drift]
---

# Legacy Surface Hunt

Deprecation is a policy state; reachability is a security state. A retired surface is spread
across archives, stores, registries, docs and parallel hosts, the lanes are cheap, and the cost
is proving an old path still answers. An archived URL is a lead, a live response is surface, and
only a paired request is a finding; this playbook runs that lifecycle and hands each live old
path to `retired-endpoint-drift` with the pair built.

## When to Use

- A product shipped a new host, API generation, auth stack, or client, and the old one may still answer.
- A changelog, status page, or doc says "deprecated", "sunset", "migrate to v2", or names a removal date.
- An old build or SDK release is still downloadable, and scope covers old hostnames, regional deployments, or per-client APIs.
- Not when the product has no previous generation: use `api-recon` for current surface.
- Not when the question is a specific patch or version: use `differential-archaeology`.

## Inputs

| Input | Where it comes from | Why it must exist first |
|---|---|---|
| Scope and exclusions | program and task scope | an old host outside scope stays outside scope |
| Generation boundary | changelog, status page, docs history | every sweep is era-bounded, not "all history" |
| Current-path request | live product, recorded traffic | the pair needs its new side first |
| Product identity | store ids, extension id, npm/PyPI/GitHub names | stores and registries are keyed by ids |
| Seed hosts | subdomain recon, archive, task scope | `recon_run` takes one host and excludes subdomains |
| Own accounts | two tenants, one low-privilege role | auth-form inventory and the A/B need identities you own |

## Lanes

| Lane | Where it hides | Search shape | Artifact |
|---|---|---|---|
| 1 Archives | CDX, Common Crawl, URLScan | era-bounded CDX, JSON filter | old API URLs with dates |
| 2 Product versions | APK/IPA, Electron installers, CRX, npm/PyPI, git tags | version listings, archived downloads | base URLs, route literals |
| 3 API generations | path prefixes, version headers, GraphQL deprecated fields | one request per generation | old-versus-new route table |
| 4 Client routes | old SPA shells, hashed bundles, source maps | CDX map and JS filters, `js_pipeline` | call sites, endpoint literals |
| 5 Docs and help | archived docs, changelogs, status incidents, macros | CDX over the docs host | old paths, parameter names |
| 6 Parallel hosts | old hostnames, staging aliases, regional deploys | CT logs plus resolution | hosts that still answer |

`recon-archive-intel` owns archive mechanics and paging; here the sweep is era-bounded to the
generation you hunt.

`recon_run`, `js_pipeline` and `program_intel` are deferred host tools: when they are not in
the visible tool list, find them with `SearchExtraTools` and invoke them through
`ExecuteExtraTool`. Their schemas are withheld, not the tools themselves.

## Procedure

### 1. Fix the generation boundary

**Entry:** scope locked, seed hosts known. **Exit:** a dated boundary per lane plus a
current-path request per operation you will pair. **Budget:** near zero, no probing.

Name the current generation (host, prefix, auth mechanism, client version) and date the previous
one. Write the pair table now: operation, current request, suspected old request. Without a
current equivalent the lane yields a lead, not a finding.

```bash
curl -s -L https://example.com/changelog | grep -oiE 'deprecat[a-z]*|sunset[a-z]*|v[0-9]+ (api|endpoint)' | sort | uniq -c | sort -rn | head
```

### 2. Collect the six lanes

**Entry:** pair table. **Exit:** every lane produced candidates or is recorded as skipped.
**Budget:** the bulk of the slice; stop a lane when the count stops growing.

Lane 1: size the host with the tool, then pull rows from CDX, which returns URLs; the run
tool returns metadata and counts only.

```bash
recon_run source=wayback target=api.example.com page_size=500
CDX='https://web.archive.org/cdx/search/cdx'
curl -s "$CDX?url=*.example.com/*&output=json&collapse=urlkey&fl=original,timestamp,statuscode,mimetype&filter=mimetype:application/json&from=20150101&to=20200101&limit=50000" -o cdx_old_api.json
```

Lane 2: old builds carry the old base URL and headers; take the earliest published release.

```bash
apkeep -a com.example.app -d apkpure ./apks_old
npm view @example/sdk versions --json | jq -r '.[0:8][]'
npm pack @example/sdk@1.0.0 && tar -xzf example-sdk-1.0.0.tgz
curl -s https://downloads.example.com/latest-mac.yml
gh release list -R example/sdk --limit 100
```

Lane 3: probe each generation once, unauthenticated.

```bash
for v in v1 v2 v3 beta internal; do printf '%s ' "$v"; curl -s -o /dev/null -w '%{http_code}\n' "https://api.example.com/$v/users/me"; done
curl -s -o /dev/null -w '%{http_code}\n' -H 'Accept: application/vnd.example.v1+json' https://api.example.com/users/me
curl -s https://api.example.com/graphql -H 'Content-Type: application/json' -d '{"query":"{__type(name:\"Query\"){fields(includeDeprecated:true){name isDeprecated}}}"}' | jq -r '.data.__type.fields[] | select(.isDeprecated) | .name'
```

Lane 4: a hashed bundle under its old name maps the old API; source maps are JSON, so CDX has
them.

```bash
curl -s "$CDX?url=app.example.com/*&output=json&collapse=urlkey&fl=original,timestamp&filter=urlkey:.*\.map$&limit=2000" -o maps.json
curl -s "https://web.archive.org/web/20210601000000id_/https://app.example.com/static/js/main.4f2a1c.js.map" -o old.map
jq -r '.sourcesContent[]?' old.map | grep -oE '"/api/[a-zA-Z0-9/_.{}-]+"' | sort -u
js_pipeline source=run paths=["old-bundle.js"]
```

Lane 5: archived docs describe the old contract and the parameter names it dropped.

```bash
curl -s "$CDX?url=docs.example.com/*&output=json&collapse=urlkey&fl=original,timestamp&limit=5000" | jq -r '.[1:][] | .[0]' | grep -Ei 'api|reference|migrat|deprecat|v1' | sort -u
```

Lane 6: an old hostname that resolves is the win; one anonymous response, then stop.

```bash
curl -s 'https://crt.sh/?q=%25.example.com&output=json' | jq -r '.[].name_value' | tr ',' '\n' | sort -u
curl -sI https://old-api.example.com/ -o /dev/null -w '%{http_code}\n'
```

Record one fact per lane: counts, era bound, what was skipped, evidence line. Negative lanes are
facts too: "no JSON capture before the boundary".

### 3. Verify live and anonymously, once

**Entry:** candidate list. **Exit:** one state and one evidence line per candidate. **Budget:**
one request each, GET only where HEAD is ambiguous, after a per-host soft-404 baseline.

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://api.example.com/this-path-does-not-exist-a91f
while read -r u; do printf '%s ' "$(curl -s -o /tmp/b -w '%{http_code}' --max-time 10 "$u")"; wc -c < /tmp/b; echo "$u"; done < candidates.txt
```

### 4. Register what answered

**Entry:** verified rows. **Exit:** registered assets with returned ids. Promote only rows whose
method the response evidenced.

```text
insert_assets assets=[{type: endpoint, url: https://api.example.com/v1/users/me, method: GET}]
record_fact  summary: "v1 generation of api.example.com still serves JSON anonymously"
```

### 5. Inventory the credential forms

**Entry:** registered legacy endpoints. **Exit:** one credential-form row per path. For each
live path record the forms it accepts, using only accounts you own: anonymous, own session
cookie, own bearer, HTTP Basic, API key in query and header, signed URL. Inventory, not attack.
Failed forms are negative facts; accepted forms are the hypotheses parity tests across
identities.

### 6. Hand the pair over, then chain

**Entry:** an open pair. **Exit:** a finding or a fact. Hand over operation, old
request, current request, identity, date, and the control the current path should enforce, then
run `retired-endpoint-drift`. An old path answering is surface, not a
missing control.

Then ask what capability it adds: a data class the new path filters, an action it refuses, a
credential strength it rejects, a tenant boundary it enforces. `attack_chain_guide` with
`vulnclass=retired-endpoint` returns the class chain and verify bar. Report only when the pair
reproduces; bind both requests and name the missing control.

## Live Triage

| Result | State | Next action |
|---|---|---|
| 200 with data or a schema | live | register; pair against the current path |
| 200 matching soft-404 | shell | not surface; find the route in the bundle |
| 401 or 403 | protected | record the auth form; try own credentials only |
| 404 or 410 | gone | negative fact; keep the parent path as a fuzz seed |
| 5xx | broken | negative fact; a crashing retired route is an error-review lead |
| "deprecated" JSON body with 200 | ghost | highest value: policy says dead, the server serves |
| WAF or timeout | unknown | record it, one retry, then move on; defeating a block is a different route |

## Evidence Bar

- Proves it: live request line, status, length and a redacted body excerpt with the date, plus
  a working current-path request for the same operation; an old build from an official store or
  the target's CDN, with version and hash, containing the base URL you probed.
- Does not prove it: the capture alone (history is not liveness), a doc saying "deprecated", a
  model's reconstruction, a URL that answered once with no recorded status. Mark `inferred` for
  anything from naming or timing; `observed` only for a held response.

## False Positives and Stop Rules

- Soft-404 and SPA fallbacks answer 200 for any path; compare to the baseline every time.
- A CDN edge, parked page, or redirect to the current host is a name, not a second stack.
- Stop when a lane's count stops growing, the slice is spent, or leads are archive-only; stop at
  the anonymous pass if the program forbids credential or legacy-surface testing, and record that
  limit instead of working around it. Never chase an out-of-scope host.

## Handoff

- `insert_assets` and `record_fact`: verified endpoints, services and app assets, then one fact
  per lane and one for the verification pass, with `asset_ids` and honest confidence.
- `list_untested_assets` and `add_hint`: what remains untested, and the pair table.
- `retired-endpoint-drift`: receives the pair, the identities, and the expected control.
- `report_finding`, `bind_finding_traffic`, `update_finding_report`: only after the drift reproduces.

## Related

`recon-archive-intel` (archive mechanics), `surface-mapping` (registration),
`retired-endpoint-drift` (the comparison this feeds), `api-security` (versioning matrix),
`boundary-spec-violation` (deprecated endpoints), `differential-archaeology` (history when a
fix is the better map), `api-recon` (current surface), `js-analysis`, `recon-mobile-apps`.
