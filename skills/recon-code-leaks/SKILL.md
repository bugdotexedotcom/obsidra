---
name: recon-code-leaks
category: reconnaissance
description: Hunt secrets, internal hostnames and API surface in public code - per-source pipelines for GitHub, GitLab, Bitbucket, Gitea, code indexes, pastes and Postman, fingerprint dedup, credential triage and liveness discipline, and the asset registration handoff.
depends_on: [recon-plan]
---

# Code Leaks

Source recon finds what the target removed from the site but left in repositories: internal hostnames, API routes, configuration, deployment state, and credentials. Four source families leak the same objects differently, so the pipeline runs once over all of them: forges hold history, code indexes hold breadth, pastes hold moments, and Postman holds live request structure.

The output is surface and provenance, not a secret dump. A leaked hostname or endpoint becomes an asset; a leaked credential becomes a triaged fact with an authorization decision, never an excuse to touch a third party.

## When to Use

- After the target's org names and domains are known, before or alongside passive engine recon.
- When the live site is minimal or well-defended and the code footprint is not.
- When a hostname, API path, or credential needs provenance.
- When a program accepts leaked-secret findings and the target has public source or a public workspace.
- When a developer handle or org slug turns up and its other repositories were never checked.
- When a previously found secret must be classified before anyone acts on it.

## Inputs and Preconditions

| Input | Where it comes from | Why it must exist first |
|---|---|---|
| Anchor set | recon-plan step 1, program-intelligence, prior passive facts | Every search is anchored; unanchored queries return other companies' code |
| Forge access | tokens for GitHub, GitLab, Bitbucket where available; a UI session via `browser_session` for a pre-filled search URL, or `playwright-cli` when the UI needs typing and submitting | Determines whether an API row or a UI row is executable |
| Visibility slice | which token sees private repos, which searches are authenticated | A "clean" pass with a token that cannot see the repo proves nothing |
| Program policy | program-intelligence: leaked-secret findings accepted or out of scope; third-party testing rules | Decides whether a credential is a finding or a fact |
| Prior assets and facts | `list_assets`, prior search facts | Dedup and cross-task avoidance |
| Budget slice | recon-plan (`PLAN_LEAK_QUERIES`, phase 2 minutes) | Caps API calls and browsing time |
| Rejected list | previous passes | Stops re-reading the same fixtures and forks |

Preconditions:

- A secret is evidence of exposure, not permission to use it. Validation traffic to any service outside the program's scope needs explicit authorization, and that includes the provider the key belongs to.
- Search operators differ between a forge's web UI and its API. Verify a query with a known-positive before trusting an empty result, and record which interface produced it.
- The phase is passive with respect to the target: forge and index requests go to the vendor. They are still third-party services; if the program bans third-party querying, record it and skip the affected sources.

## Anchors

Build the anchor table first; every source is swept against it and every new anchor gets its own pass.

| Anchor | What it feeds |
|---|---|
| Org slugs | org-scoped code search, all forges |
| Developer handles | personal repos, gists, forks, following graph |
| Domains and hostnames | domain-scoped search across every forge |
| Email patterns | config files, `.gitconfig`, `.npmrc`, commit metadata |
| Product and codename names | repo names, branch names, issue text |
| Known repos | history mining, forks, dependents |

Anchor expansion rules: try natural slug variants (brand, brand-inc, brand-corp, brand-engineering, brand-oss, brand-labs) and acquisition slugs; discover handles from commit authors and org public members, not only from the marketing team; confirm each slug exists and list its public members before searching inside it; and end the handle-recursion pass only when a pass adds no new handle.

## Source Decision Matrix

| Source | Answers | Access | Query shape | Fallback if unavailable |
|---|---|---|---|---|
| GitHub | secrets, history, forks, issues, gists | API with token; UI without | `org:`, `user:`, `filename:`, `in:file`, `path:` | UI search, grep.app, clone plus local history |
| GitLab | public projects, snippets, blob search | API with token; UI without | `scope=blobs`, `scope=projects`, `/snippets` | clone plus local history, engine `site:` |
| Bitbucket | workspaces, snippets | API (public repos) | workspace repo and snippet endpoints | engine `site:bitbucket.org`, clone |
| Gitea/Gogs/self-hosted forges | internal source accidentally public | often unauthenticated | `/api/v1/repos/search`, `/explore/repos` | engine dork for the instance |
| Sourcegraph | regex, structural and diff search across many hosts | public API and UI | `repo:`, `content:`, `file:`, `type:diff` | grep.app, clone |
| grep.app | fast regex across GitHub | public JSON API and UI | literal or regex, language filter | GitHub API search, Sourcegraph |
| PublicWWW | currently deployed HTML/JS, not git | UI; API on paid tiers | script and key fingerprints | engine `site:` plus JS analysis |
| searchcode, NerdyData | legacy and abandoned code, live fingerprints | UI and limited API | plain text, `filename:` | Sourcegraph, archive skill |
| Pastes | one-off dumps, configs, credential lists | site UI, aggregators | `site:` dorks plus aggregator search | engine dorks, archive captures |
| Postman | live request structure, environments, variables | public search UI and JSON | workspace and collection UID | engine `site:postman.com` |

Every source pass ends with a fact, even when the source returned nothing: the anchors used, the searched slice, the cap or error, and the object counts. A source that could not be queried is a not-run fact, never an empty one.

## The Pipeline

1. **Expand anchors.** Forge org discovery first: natural slug variants, acquisition slugs, and reverse user discovery from commit authors and members. Confirm each slug exists, count public repos, and list public members. Members lead to personal repos and gists.
2. **Forge code search, three axes in parallel.** Org-scoped (inside the target's own repos), domain-scoped (across the whole forge, because contractors, integrations, and demo repos leak the target's hostnames), and pattern-scoped (credential prefixes combined with the anchor). An empty org axis does not mean the target has no code footprint.
3. **History recovery.** CODE AT HEAD IS SANITIZED; history usually is not. Issues, PRs, comments, commit messages, removed-credential commits, forks, wikis, and gists each carry a different slice.
4. **Other forges and code indexes.** Same anchors, different corpora; each has its own access limits.
5. **Pastes and Postman.** Pastes catch dumps and copy-paste accidents; public Postman workspaces expose endpoint structure and resolved variables.
6. **Extract and triage.** Turn hits into four object types: credentials, internal hostnames, endpoints and specs, and deployment or IaC facts. Filter placeholders and test fixtures before anything becomes a lead.
7. **Dedup by fingerprint and hand off.** Canonicalize, collapse duplicates and fork families, register assets and facts with provenance, and queue credential candidates for an authorized validation decision.

## GitHub

GitHub is the largest corpus and the one with the richest history. Start with org and people discovery, then search code on the three axes, then mine history.

```bash
# org discovery and member list (token recommended, not required for public data)
curl -s -H "Authorization: Bearer ${GITHUB_TOKEN}" \
  -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28" \
  "https://api.github.com/orgs/${SLUG}" | jq '{login, public_repos, blog}'
curl -s -H "Authorization: Bearer ${GITHUB_TOKEN}" \
  "https://api.github.com/orgs/${SLUG}/public_members?per_page=100" | jq -r '.[].login'
```

| Qualifier group | Qualifiers | Notes |
|---|---|---|
| Scope | `org:`, `user:`, `repo:` | Always anchor; an unanchored pattern query returns the world |
| File | `filename:`, `path:`, `extension:`, `language:` | `filename:.env` and `path:config` are the workhorses |
| Content | `in:file` | Free text plus `in:file` is the domain-scoped axis |
| Repositories | `in:name`, `in:readme`, `fork:true`, `org:`, `user:` | Repo search qualifiers, not code-search qualifiers |

What to search for, config and secrets first, then infrastructure, then specs:

- Environment: `.env` and `.env.local`, `.env.dev`, `.env.staging`, `.env.production`.
- Framework config: `application.properties`, `application.yml`, `appsettings.json`, `web.config`, `settings.py`, `config.json`, `database.yml`, `secrets.yml`.
- Cloud and IaC: `.aws/credentials`, `.s3cfg`, `service-account.json`, `credentials.json`, `kubeconfig`, `terraform.tfvars`, `terraform.tfstate`, `cdk.json`, `Pulumi.yaml`.
- CI, containers, and specs: `Jenkinsfile`, `.gitlab-ci.yml`, `.github/workflows`, `Dockerfile`, `docker-compose*.yml`, `helm/values.yaml`, `kustomization.yaml`, `openapi.yaml`, `swagger.json`, `schema.graphql`.
- Per-tool auth and keys: `.npmrc`, `.pypirc`, `.docker/config.json`, `.gitconfig`, `.netrc`, `id_rsa`, `*.pem`, `*.pfx`.

The pattern axis is a credential prefix combined with the anchor:

| Prefix | Class | Prefix | Class |
|---|---|---|---|
| `AKIA`, `ASIA` | AWS access key | `ghp_`, `gho_`, `ghs_`, `glpat-` | GitHub, GitLab token |
| `AIza`, `ya29.` | Google API key, OAuth token | `sk_live_`, `sk_test_`, `dckr_pat_`, `npm_`, `pypi-` | Stripe, Docker, npm, PyPI |
| `xoxb-`, `xoxp-`, `xapp-`, `SG.` | Slack, SendGrid token | `eyJ`, `AC` plus `auth_token`, `key-` | JWT, Twilio, Mailgun |
| `BEGIN RSA PRIVATE KEY`, `BEGIN OPENSSH PRIVATE KEY` | key material | `BEGIN CERTIFICATE`, `BEGIN PGP PRIVATE KEY` | certificate, PGP material |

Connection strings carry the internal topology and are worth their own query: `postgres://`, `mysql://`, `mongodb://`, `mongodb+srv://`, `redis://`, `amqp://`, `ldap://`, `elasticsearch://`, `s3://`, and the RDS host shapes (`*.rds.amazonaws.com`).

```bash
# code search: one axis per call, sliced so the result cap is not the answer
curl -s -H "Authorization: Bearer ${GITHUB_TOKEN}" \
  -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28" \
  "https://api.github.com/search/code?q=$(python3 -c 'import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1]))' "\"target.example\" in:file org:${SLUG}")&per_page=100" \
  | jq -r '.items[]?.html_url'
```

Operational rules:

- The code search endpoint requires authentication; without a token it refuses instead of returning an empty set. Record the refusal as a not-run fact, then use the UI or grep.app.
- Code search has a separate, much lower rate limit than the rest of the API. Read `X-RateLimit-Remaining` and `Retry-After` and pace by them; do not retry a 403 immediately.
- The result set is capped and pagination is shallow. Slice by `filename:`, `path:`, `language:`, or `repo:` until each call returns a set you can read, and record which slices were searched.
- A repository missing from the results because the token cannot see it is a visibility gap, not proof it is absent. Record the visibility slice with the fact.

History recovery, cheapest first:

- Issues, PRs, review comments: `in:body`, `in:comments`, `in:title`, plus keywords like `redacted`, `internal only`, `rotate`, `oops`, `remove credential`. Pasted stack traces and environment dumps live here.
- Commit metadata: list commits for a path, read author and message, then fetch the commit diff. A commit that removed a secret still shows it in the diff.
- Clone and search locally when cloning is permitted and the repository matters. Local history search is rate-limit-free and exhaustive:

```bash
git clone --filter=blob:none --no-checkout "https://github.com/${ORG}/${REPO}.git" repo
git -C repo log --all --full-history --source -p -- "*.env" "*.config" "*.yml" "*.yaml" "*.json"
git -C repo log --all -p -S "AKIA" --source --all
git -C repo log --all -p -G '(api|secret|token|password)[_-]?key' --source --all
```

- Forks: a rotated secret upstream survives in forks, and a deleted repo survives in every fork. List forks, note owners as likely developers, and diff fork heads against upstream to see what was never pushed back.
- Gists, wikis, Pages, discussions, archived repos, and security advisories are separate indexes. Run them even when the repository search was thin.

Gate: three axes per anchor plus one history pass, each with a fact. Fallback when the API is unavailable: a pre-filled search URL read through `browser_session` (or `playwright-cli` when the UI needs typing and submitting), grep.app, then a clone.

## GitLab

GitLab's public search is project- and blob-oriented, and snippets are a separate index that GitHub does not have.

```bash
# projects, then blobs, then snippets
curl -s -H "PRIVATE-TOKEN: ${GITLAB_TOKEN}" \
  "https://gitlab.com/api/v4/projects?search=${SLUG}&per_page=100" | jq -r '.[].path_with_namespace'
curl -s -H "PRIVATE-TOKEN: ${GITLAB_TOKEN}" \
  "https://gitlab.com/api/v4/search?scope=blobs&search=target.example&per_page=100" | jq -r '.[]? | [.project_id, .path, .data] | @tsv'
curl -s "https://gitlab.com/api/v4/snippets?per_page=100" | jq -r '.[]? | [.id, .title] | @tsv'
```

Operational rules:

- Paginate with the `X-Next-Page` response header; `per_page=100` is the useful maximum. Stop when the header is absent.
- Global blob search needs a token; project-scoped search uses `/api/v4/projects/{id}/search?scope=blobs`.
- Snippets have a raw endpoint (`/api/v4/snippets/{id}/raw`); a public snippet is often a pasted config or key.
- CI configuration and job logs are a leak class of their own: variables, runner labels, and environment dumps appear in job traces. Reading traces needs project permissions, so record it as a look where the token allows.
- A self-hosted GitLab found in the wild is a target only if it is in scope. Inside scope, `/help` gives version, `/explore/projects` lists public projects, and `/.git/config` is the standard exposure; outside scope, record the instance as a fact and stop.

Gate: project search plus one blob pass plus snippets looked at; fact with counts and the token slice. Fallback: clone the projects the token can read, or engine `site:gitlab.com "target.example"` via recon-passive-intel.

## Bitbucket

Bitbucket is workspace-first and its code search is tier-limited, so the reliable path is workspace inventory plus cloning.

```bash
curl -s "https://api.bitbucket.org/2.0/repositories/${WORKSPACE}?pagelen=100" \
  | jq -r '.values[]? | [.full_name, .updated_on] | @tsv'
curl -s "https://api.bitbucket.org/2.0/snippets/${WORKSPACE}?pagelen=100" \
  | jq -r '.values[]? | [.id, .title] | @tsv'
```

When the search API refuses, fall back to engine `site:bitbucket.org "target.example"` and to cloning the workspace repos, then run the same local history commands. Record that search was unavailable rather than "no hits".

## Gitea, Gogs, and Self-Hosted Forges

Small deployments frequently expose repository search and user search without authentication.

```bash
curl -s "https://forge.target.example/api/v1/repos/search?q=${SLUG}&limit=50" | jq -r '.data[]?.full_name'
curl -s "https://forge.target.example/api/v1/version"
curl -s "https://forge.target.example/explore/repos" \
  | python3 -c 'import re,sys;print("\n".join(re.findall(r"href=\"(/[^\"]+/[^\"]+)\"", sys.stdin.read())))'
```

Rules: only query instances that belong to the target or are explicitly in scope; a self-hosted forge found via an engine dork is investigated as a target asset, not as a third party. Version disclosure plus open registration is a lead for the active pass, not a finding by itself. Fallback: engine `site:` against the instance host plus the anchor.

## Code Indexes

- **Sourcegraph** searches many hosts with regex, structural, and diff queries: `repo:`, `content:`, `file:`, `author:`, and `type:diff` for history. Its public search API and web UI expose the same query language; if the API envelope changes, read the request from the browser network log and replay it with `curl` rather than guessing a schema.
- **grep.app** is the fastest GitHub-only regex. Its site issues a JSON search request; read it once from the network log, replay it with `curl`, and paginate. Combine the domain with a credential pattern in one expression and filter by language to keep the result set readable.
- **PublicWWW** searches live HTML and JS, not git. It finds sites embedding the target's SDK, the target's analytics or payment keys, and fingerprints of dev and staging copies. Free results are shallow; treat every hit as a lead to confirm on the live host.
- **searchcode and NerdyData** cover legacy and abandoned code and live fingerprints. Useful for old endpoints nothing else still indexes, and for code that moved hosts; confirm each hit at the source.
- A meta-search engine can hit several of these at once. Treat aggregated results as leads and confirm on the source before recording an asset.

Gate: each index used gets a fact with the query and counts. A code index that returns hits but no verifiable source is a lead list, not evidence.

## Pastes

Pastes are one-off dumps and copy-paste accidents, and they disappear.

- Direct site search is weak. Use each site's own search once, then engine `site:` queries for the aggregators: pastebin, rentry, ghostbin, dpaste, paste.ee, justpaste.it, controlc, hastebin, the Debian paste, termbin, and gist.
- Aggregators index pastes the sites themselves cannot search (IntelligenceX, Psbdmp). Use them for the full-text sweep and for deleted pastes.
- Capture immediately: record the paste URL, retrieval timestamp, and the matched lines in the fact. Check recon-archive-intel for an existing capture; a paste that disappears without a record is unprovable.
- A paste hit mentioning the target is a lead about the target, not a licence to test the paste author or the paste site.
- If the program allows long-running recon, keyword monitoring is a standing intent, not a one-time query.

Gate: each aggregator or site pass ends in a fact with the search terms and hit counts. Fallback when an aggregator is unavailable: engine dorks plus archive captures, recorded as a gap.

## Postman

Public Postman workspaces are a live description of an API, including the values developers were told to fill in.

- Search the public workspace index for the org, product, and domain; open every hit as a workspace, not a single collection.
- The collection export is the evidence: `info.name` gives product naming, `variable` entries hold `baseUrl`, tokens, and ids, `item[].request` gives method, path, headers, and body, and `item[].response` can hold saved example responses.
- Environment and variable definitions are where resolved values appear when the workspace exposes them: `{{apiKey}}`, `{{token}}`, and `{{baseUrl}}` are only a lead until you check whether the value is present. A reference with a hidden value tells you the variable exists and its name, which is still useful for later testing.
- The public search page issues a JSON request (its query parameter is `queryText`); read it once from the browser network log and replay it with `curl`. A workspace or collection UID in a URL resolves to the export JSON.
- Every endpoint found is attack surface: register it, then validate against the live host with the workspace's own auth, in scope only.
- Fallback when the UI is slow or the JSON shape changed: engine `site:` queries against `postman.com`, `documenter.getpostman.com`, and `go.postman.co`.

Gate: workspace reviewed as a whole, endpoints registered, variables triaged; fact per workspace with counts.

## Credential Triage and Liveness Discipline

A match is a candidate, not a vulnerability. Triage in this order and stop at the first bar the candidate fails.

1. **Shape check.** Is the prefix a real vendor prefix with a plausible length and character set, or a placeholder (`your-key-here`, `changeme`, `example`, `xxx`, `<token>`)? A prefix table hit is the start, not the conclusion.
2. **Context check.** What surrounds the value: an assignment in a real config, a connection string, an auth header, or a README example? Files under `test/`, `tests/`, `fixtures/`, `examples/`, `sample/`, and docs are usually fixtures; a real prefix in a real deployment config is the signal.
3. **Ownership check.** Is the credential the target's? Signals: repository owner, hostname or account in the config, commit author on the target's domain, environment naming that matches the target. A credential in a third party's repository that only mentions the target is a lead about the third party, not the target's key.
4. **Service and scope check.** Which service does the value authenticate to, and is that service in scope?
5. **Liveness decision.** Use the table below. Never "just try it" to see whether it works.

| Credential class | Service in scope? | Recon action without further authorization | What would count as proof later |
|---|---|---|---|
| Target app session, API key, or basic auth | Yes, the app host is in scope | One minimal read-only request against the in-scope host, within rate limits | A response showing the identity or data behind it |
| Database connection string | Host in scope and policy allows | One connect and a read-only metadata query, or defer | Access to the named database |
| Cloud provider key (AWS, GCP, Azure) | No, the provider is a third party | Record fact plus validation intent; do not call the provider API | An authorized identity or read-only call proving the account |
| Forge token (GitHub, GitLab) | No, the forge is a third party | Record fact; do not enumerate with it | An authorized API call showing the token's scopes |
| SaaS key (Stripe, SendGrid, Slack, Twilio) | No, the vendor is a third party | Record fact; do not call the vendor | An authorized account-level read proving the key is live |
| JWT signing secret or private key | Offline | Validate offline: verify signatures, decode claims, test whether your own token verifies | A forged-token acceptance by the in-scope app |
| Placeholder or documented example | Not applicable | Record as rejected with the reason | Nothing |

Rules that override convenience:

- A login attempt is traffic. Calling a third-party API with a leaked key is traffic to a party the program did not authorize. Without explicit authorization for that service, stop at the fact and let the planner decide.
- Never use a credential to pivot: not into the vendor's other tenants, not into linked accounts, not into infrastructure the program did not list.
- Offline validation is free and decisive where it applies: a JWT secret or private key can be tested without touching anyone.
- A credential that still works is not automatically a finding. Report only when the access yields data or an action with demonstrated impact; otherwise it is a fact and an intent.
- Record the repository, path, ref, commit, and a fingerprint of the value so the find is re-derivable. Whether the raw value appears in the fact is the program's call: if the program requires redaction, record only the prefix and length; the operator's default is that the value may be recorded where it is needed for the validation handoff.

## Dedup by Fingerprint

The same secret in three repositories is one credential with three occurrences; the same hostname in a spec and a values file is one asset. Dedup on a fingerprint, not on the file path.

```bash
# fingerprint a candidate without putting the secret on the command line
printf '%s' "$VALUE" | python3 -c 'import hashlib,sys;print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:16])'
```

| Object | Canonical key | Occurrence fields |
|---|---|---|
| Credential | type + `sha256(value)[:16]` | source family, repo, path, ref, commit, date |
| Hostname | lowercase host, no scheme, port, or trailing dot | source, repo or workspace, path |
| Endpoint | method + canonical URL (query keys sorted) | source, path, params seen |
| Repository family | upstream repo id | fork owner, fork head, whether content differs |
| Postman request | workspace UID + method + path | collection name, variable names (not values) |

Rules: collapse fork families onto the upstream repo and keep the fork as an occurrence unless its content differs; rank by liveness evidence (a production URL or a live key outranks an old fixture); keep the rejected list with reasons so the next pass does not re-read the same files; count net-new assets from `insert_assets` ids, not from rows submitted.

## Evidence Bar

- A search-result snippet is `inferred`. Opening the file, the commit diff, or the exported JSON makes the matched content `observed`; the credential's liveness is a separate question answered only by the triage table.
- Every fact names the source, interface (UI or API), query, repository or workspace, path, ref, and retrieval date. A hit whose query is not recorded cannot be re-derived or defended.
- The evidence line is the path plus the matched line, with the value handled as the program requires. Large file bodies belong in detail, not in evidence.
- Negative results are facts with the searched slice: "org slug X, code search, `.env` filename, three axes, zero non-fixture hits", "token could not see private repositories". A source that was never queried is not-run, not negative.
- A credential is `observed` as present in the file, not `observed` as live. Liveness is a second, separately recorded conclusion with the authorization that allowed it.
- Counts in the closing fact are per-source object counts and net-new asset counts, never raw hits.

## Asset Registration and Handoff

- `insert_assets`: hostnames as `subdomain` (with `record_type` when known), reachable services as `service` with `url`, `status_code`, `page_title`, `technologies`, and `favicon_mmh3` when fetched, API routes as `endpoint` with `url`, `method`, and `params` when the source shows them. `auth` is appended to an existing service, not overwritten.
- `record_fact`: one fact per source per anchor pass with the `asset_ids` it concerns. Detail carries source, repo or workspace, path, ref, the query, and the matched object type; evidence is one line (path plus the matched line, with the value handled as the program requires); confidence is `observed` only for a file or response read directly.
- Negative results are facts: "org slug X searched for `.env` across three axes, zero non-fixture hits", "GitLab blob search refused with this token", "no Postman workspace matched".
- Credential candidates are facts plus intents, never findings on sight. The intent carries the fact id as parent and the authorization question in its summary.
- `report_finding` only when a leaked credential or endpoint yields demonstrated access, with the request and the response that showed it.
- Downstream consumers: recon-passive-intel uses the hostnames for engine sweeps, recon-subdomains resolves them, api-recon takes the endpoints, program-intelligence takes the policy question.

## Rate Limits and Fallbacks

| Situation | Fallback | What gets recorded |
|---|---|---|
| No forge token | Unauthenticated UI search, grep.app, or a clone plus local history (cheaper than API search for history) | The searched slice and the limit hit |
| Search result cap reached | Add qualifiers (`filename:`, `path:`, `language:`, `extension:`, `repo:`) to slice the set | Which slice was searched |
| Code search API refuses (401/403) | A pre-filled search URL through `browser_session` (or `playwright-cli` for typing and submitting), then grep.app, then clone | The refusal and the token's visibility slice |
| Search API shape changed | Read the request from the browser network log and replay it | The source version and the fallback used |
| Code index lag | Repeat the pass in a later budget for active repositories | The lag and the repeat |
| Gist or paste deleted | recon-archive-intel lookup; record the capture | The archived URL and timestamp |
| Repo too large to clone | `--filter=blob:none`, targeted history on one path, or API commit listing | Depth and path coverage |
| Org or repo renamed | Follow the redirect from the API to the new slug | Old and new slugs |
| Private repositories out of reach | Record the visibility slice; do not imply they were searched | The exact slice that was not visible |

## Budget and Termination

Take the phase 2 share and `PLAN_LEAK_QUERIES` from recon-plan. The sweep is complete for its budget when:

- every anchor has run against every accessible source family on the three axes, and the handle-recursion pass added no new handle;
- one history pass per high-value repository was attempted (clone or API);
- each source has a fact recording its searched slice, cap, or failure.

Stop a source when two successive refinements add no new object, and record the empty delta. A negative source is recorded and the next source runs; no single empty result ends the phase. When a token or quota is missing, the pass is planned around UI and clone paths rather than declared complete.

## Pitfalls and Anti-Patterns

- Scrubbed HEAD is not scrubbed history; a clean repository is the start of the history pass, not the end of the sweep.
- A third-party repo mentioning the target is not the target's asset. Use the leaked hostnames and endpoints; do not test the third party's systems.
- A token's visibility slice limits the answer. "No private repos matched" from a token that cannot see them means nothing.
- Fork owners are not always developers; note the relationship instead of attributing.
- Fixtures, sample apps, and READMEs are full of placeholder credentials. Check shape and context before calling one live.
- Never test a credential against a service outside the target's scope; a login attempt is traffic, and unauthorized validation can be the incident rather than the finding.
- Dumping raw secrets into a report without ownership and liveness is noise; the reporter needs the fact id, the service, and the proof or the explicit lack of it.
- A Postman environment with values is not an authorization to call every endpoint in it; the endpoints still need live validation in scope.

## Composes With

- `recon-plan` - scope rules, budget slice, stop checklist, and the handoff contract this phase follows.
- `recon-passive-intel` - engine `site:` fallbacks for forges and pastes, and the query grammar it owns.
- `recon-archive-intel` - deleted repositories, gists, and pastes through archive captures.
- `recon-subdomains` - resolving and canonicalizing hostnames found in code.
- `api-recon`, `js-analysis` - endpoints found here become the API map and the bundle-mining input.
- `public-credential-disclosure`, `source-secret-detection` - the live-page and source-tree sweeps, and the deeper triage once a repository is available as a source tree.
- `program-intelligence` - whether leaked-secret findings are in scope and what the program expects.
- `recon-information-disclosure` - the live-host counterpart for exposed config and dotdirs.

## Exit Criteria

1. Anchor table written, including slug variants, handles, domains, and product names; handle recursion closed with no new handle.
2. Every accessible source family ran against every anchor on the three axes, each with a fact naming the query, the slice, and the result count.
3. At least one history pass per high-value repository was attempted and its method recorded.
4. Credential candidates are fingerprinted, ownership-assessed, and classified with a liveness decision; none was validated against a third party without authorization.
5. Hostnames, services, and endpoints are registered with provenance; net-new counts came from returned asset ids.
6. Dedup produced one row per credential, host, and endpoint, with occurrences attached and forks collapsed.
7. Rejected items carry reasons, and every unavailable source is recorded as not run rather than empty.
8. The unrun work is queued as intents, not dropped.
