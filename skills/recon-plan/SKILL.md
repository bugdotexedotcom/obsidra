---
name: recon-plan
category: reconnaissance
description: The planner's recon contract - scope interpretation matrix, operator-set budget variables with per-phase caps, a gate and fallback per phase, dedup and ranking rules, a falsifiable stop checklist, a producer-to-asset-and-fact handoff map, and the rules for converting an unspent backlog into intents.
depends_on: [recon-passive-intel, recon-code-leaks]
---

# Recon Plan

Recon is not a tool loop. It is a contract: what is testable, how much of the budget each phase may spend, what each phase must leave behind before the next one starts, and what happens to the surface the budget did not reach. This skill is that contract for the planner. Query craft lives in recon-passive-intel, recon-code-leaks, and recon-archive-intel; active confirmation lives in the recon-* enumeration skills. A worker executes one intent; the planner owns this file.

The discovery system this plan dispatches is **recon-asset-discovery**: the derivation graph, provider pivots, fixed-point closure test and coverage ledger. Load it when deciding what the whole sweep must reach; keep this file for the budget, gates, ranking and stop conditions.

## When to Use

- Before the first probe of an engagement, so scope and budget exist before results do.
- When the program scope, policy, or exclusions change mid-run, or when program-intelligence reports a scope diff.
- When a run is drifting: the same query twice, probes with no writes, or a phase that keeps restarting.
- When handing recon output to active testing, threat modeling, or reporting.
- When resuming an interrupted run from the graph and the ledger rather than from memory.
- When the budget is spent and the remaining asset backlog must become intents instead of being dropped.

## Inputs and Preconditions

| Input | Where it comes from | Needed before |
|---|---|---|
| Program scope, policy, exclusions | program-intelligence, the program page | Any probe |
| Scope-change diff | program-intelligence (previous vs current scope) | Re-planning |
| Task scope entries | the situation block, `add_task_scope` history | Budget split |
| Prior assets, facts, intents | `list_assets`, the exploration graph | Dedup |
| Coverage and untested assets | the planner-only coverage block, `list_untested_assets` | Stop decision |
| Budget values | the operator; the variables in Step 2 | The first probe |
| Authorization limits | program policy: exact hosts, CIDRs, rates, forbidden classes | Phase 4 |
| Tool availability | `recon_run` is deferred and worker-bound; `browser_session` and `js_pipeline` are host tools; the CLI set is the listed recon binaries | Phase choice |

Preconditions that are not negotiable:

- Scope is locked before budget is spent. An ambiguous scope row is a stop, not a judgment call.
- Assets enter coverage only through `insert_assets`; facts enter the graph only through `record_fact`. A private file feeds nothing.
- `recon_run` returns run metadata only and never promotes observations to assets. Promotion is always a separate `insert_assets` call after a live check.
- Only the planner sees coverage; workers do not and cannot add scope. A worker's result is one intent's worth of assets and facts.
- An intent cannot be dispatched without the asset ids it targets and fact/finding parents; plan intents with those fields, not afterward.

## Step 1 - Read the Scope as a Rule Set

Scope is an allowlist, not a target list. Only what an entry names is testable, and the program's own scope syntax is the rule, not DNS intuition.

| Scope form | Grants | Does not grant | Action on discovery |
|---|---|---|---|
| Exact host `app.example.com` | That host only | Siblings, the apex, other ports beyond the policy | Register only if the host or its parent entry is listed |
| Bare apex `example.com` | The apex as written; subdomains only where the program says so | Any subdomain by implication | Treat as `root_domain`; resolve separate subdomain authorization |
| Wildcard `*.example.com` | The label depth the program defines; some mean every depth, some one label | `example.com` itself unless also listed | Record the depth reading as a fact; ask if the text is ambiguous |
| Exclusion (host, wildcard, path, class) | Nothing | Subtracts from every allowlist entry, wildcard included | Exclusion wins every conflict; do not probe; record a fact |
| Third-party host serving the target app | The target's own hostname and application | The vendor's platform, other tenants, the vendor's console | Test the target subdomain, never the vendor |
| Cloud bucket, shared CDN, shared IP | Nothing by name alone | Ownership inferred from a hostname pointing there | Fact plus escalation; do not insert as an asset |
| Acquisition, subsidiary, sister brand | Nothing unless listed | A shared logo, favicon, or ASN | Fact plus escalation; never probe on inference |
| CIDR or ASN entry | Addresses inside the exact range | Peer ASNs, upstream providers, unrelated hosts in the range | Insert as `ip` only inside the listed prefix |
| Mobile app, API base on a third-party domain | Only where the app or domain is listed | The third party's other properties | Fact if unlisted, then ask |

Non-negotiable scope rules:

- An exclusion wins every conflict, including against a wildcard that would add the host back.
- An asset discovered outside the rule stays a fact, not a target. Do not pass it to `insert_assets`: that tool auto-scopes the exact host it is given, so inserting an out-of-scope host silently widens the task's authorization boundary. Record it in a fact detail and, if it matters, escalate to the program.
- Deliberate widening is a separate, reasoned action: `add_task_scope` with a reason for a root domain, a company, a CIDR, or one exact subdomain, and only for surface the program authorizes. It is never a way to make an interesting host fit.
- Record host-independent restrictions as facts so every worker sees them: automated scanning forbidden, request-rate ceilings, staging-first rules, excluded vulnerability classes.
- After any program-intelligence refresh, re-read the scope before dispatching the next intent. A scope change silently invalidates the queue.
- A scope guard denial means not tested. Record it as an inferred fact naming the asset and the denial, and do not retry around it.

## Step 2 - Set the Budget as Operator Variables

Three numbers are mandatory before probing: wall-clock minutes, a request/probe cap, and an asset ceiling (how many hosts and endpoints get tested at all). The defaults below are operator-set starting values, not measured outcomes; every one is overridden from the task, the program's rate policy, or the operator's instruction, and the values actually used are recorded.

| Variable | Default | Unit | Set from |
|---|---|---|---|
| `PLAN_WALL_CLOCK_MIN` | 120 | minutes | operator or task |
| `PLAN_REQUEST_CAP` | 3000 | requests | program rate policy |
| `PLAN_ASSET_CEILING` | 250 | assets tested | operator |
| `PLAN_QUERIES_PER_ANCHOR` | 12 | engine queries | operator |
| `PLAN_LEAK_QUERIES` | 40 | search API calls | operator |
| `PLAN_ARCHIVE_CALLS_PER_SOURCE` | 40 | `recon_run` calls | operator |
| `PLAN_ARCHIVE_CALLS_TOTAL` | 80 | `recon_run` calls | operator |
| `PLAN_ACTIVE_HOSTS` | 80 | hosts confirmed | operator |
| `PLAN_ENDPOINT_PROBES` | 600 | endpoint requests | operator |

Split the wall clock by phase and give each phase the matching cap. The shares are planning parameters, not yields:

| Phase | Share | At 120 minutes | Per-phase cap |
|---|---|---|---|
| 0. Quick wins | 10% | 12 min | one pass per in-scope host |
| 1. Passive intel | 25% | 30 min | `PLAN_QUERIES_PER_ANCHOR` per anchor per engine |
| 2. Code leaks | 20% | 24 min | `PLAN_LEAK_QUERIES` |
| 3. Passive DNS, CT, archive | 10% | 12 min | archive call caps above |
| 4. Active confirmation | 20% | 24 min | `PLAN_ACTIVE_HOSTS` |
| 5. Content and parameters | 15% | 18 min | `PLAN_ENDPOINT_PROBES` |

A phase stops when either its minutes or its cap is spent, even if results are still arriving. New leads become intents for the next budget rather than extending this one. Unspent time from a closed phase rolls forward once; it never reopens a closed phase.

Recompute the split from any wall clock: minutes = share x `PLAN_WALL_CLOCK_MIN`, rounded up to a whole minute, with the same caps. There is no separate contingency bucket; an overrun is charged to the next phase's share. When the operator reduces the budget, cut in this order: phase 5 depth first, then phase 2 breadth, then phase 1 queries per anchor. Never cut phase 0, phase 4, or the evidence and stop work; an unwritten run is not cheaper, it is wasted.

Record the budget itself as a fact before the first probe: every variable value, the split, the cap source, and the start time. A budget nobody can audit is a budget nobody honors.

## Step 3 - Run Six Phases Against Their Gates

Order matters: cheap sources shape the queries that expensive phases make, and each phase narrows the next. Phase 5 ends with the ceiling spent, not with the surface exhausted.

A phase is closed only when its artifacts exist in the graph: assets inserted (ids returned), facts recorded with asset ids, and intents for what it could not finish. A phase that probed and persisted nothing is failed coverage; re-run it inside the same budget or record it as not run with the reason. A private result file is working state, never the gate.

| Phase and goal | Real command | Decision gate | Failure mode -> fallback | Recorded artifact |
|---|---|---|---|---|
| 0. Quick wins: seconds-scale checks that can end the run early | `httpx -l hosts.txt -sc -title -td -cl -favicon -json -o phase0.jsonl` then `curl -sS -D- https://host/robots.txt` | Every in-scope host has a probe record; every positive was followed one step | WAF, timeout, or JS-only page -> single `curl -sS -D- -o /dev/null` and `browser_session` for rendered checks | `service` assets with status, title, tech, favicon; one fact per host |
| 1. Passive intel: engines and infrastructure indexes with no packets to the target | `subfinder -d apex -all -silent \| anew candidates.txt`; then the recon-passive-intel pipeline | One fact per engine per anchor sweep with query text and counts | CAPTCHA, missing key, or quota -> the per-engine fallbacks in recon-passive-intel; record the gap | `subdomain` assets; per-engine facts; divergence list |
| 2. Code leaks: forges, code indexes, pastes, Postman | `curl -s -H "Authorization: Bearer $GITHUB_TOKEN" "https://api.github.com/search/code?q=%22apex%22+in:file&per_page=100" \| jq -r '.items[]?.html_url'` | Three axes per anchor (org, domain, pattern) plus one history pass | No token or API refusal -> UI via `browser_session`, grep.app, or a clone plus local history; record the refusal | Host, endpoint, and credential-candidate facts; rejected list |
| 3. Passive DNS, CT, archive: host and URL candidates without touching the target | `curl -s "https://crt.sh/?q=%25.apex&output=json" \| jq -r '.[].name_value' \| sort -u \| anew hosts.txt`; `gau apex \| anew urls.txt`; `recon_run` (worker) with source, target, page_size, resume | Candidates inserted only when resolved or validated; run metadata recorded with cursor | `recon_run` claimed by another process -> wait for the lease and retry with resume; archive API 5xx -> retry later with resume, resolve candidates with `dnsx` | `subdomain` assets, URL queue, run metadata fact |
| 4. Active confirmation: only in-scope hosts, only now | `naabu -l hosts.txt -top-ports 100 -silent \| httpx -sc -title -td -json -o live.jsonl` | Every in-scope live host has a `service` asset and a status fact | Rate ceiling, scope guard, or connection refusal -> one request per host, record the denial; never bypass | `service` assets; service facts |
| 5. Content and parameters: paths, parameters, routes, APIs | `katana -list live_hosts.txt -d 2 -jc -o crawl.txt`; `cat crawl.txt \| unfurl keys \| sort -u`; `ffuf -u https://host/FUZZ -w tier.txt -mc 200,204,301,302,401,403 -rate 20` | Endpoint assets carry `url`, `method`, and observed `params`; each bucket has a fact | No observable parameters -> archive parameter list and JS routes; wordlist thin -> tiers from recon-content-discovery | `endpoint` assets; discovery facts; intents for untested buckets |

Phase pointers: phase 0's five tiers are specified in fast-recon; phases 1 to 3 are the three recon skills named above; phase 4 is recon-asn-network-mapping, recon-port-service-analysis, and recon-vhost-fuzzing; phase 5 is recon-content-discovery, api-recon, and js-analysis.

## Tool Fallbacks

When the named tool is not available, use the fallback and record the gap. Never invent a script name or a path, and never report a fallback's silence as a negative result.

| Missing | Fallback | Recorded artifact |
|---|---|---|
| Engine key, quota, or CAPTCHA | Second engine, then the UI through `browser_session`; resume from the last unexecuted query | Fact naming the unavailable source and the queries not run |
| `recon_run` (the planner cannot call it) | Intent for a worker; direct CDX or Common Crawl with `curl` only when the worker path is unavailable | Fact with the run id once a worker runs it |
| Forge token | UI search, grep.app, or a clone plus local history | The searched slice and the limit hit |
| URLScan key | Wayback and Common Crawl only; the UI for one-off queries | The source not run |
| A CLI binary is missing | Direct HTTP with `curl`, or the host tool (`browser_session`, `traffic_search`, `js_pipeline`) | The gap and the substitute used |
| Scope guard denies an asset | Do not probe it | Inferred fact naming the denial and the asset |
| A source cannot be reached at all | Mark that phase segment not run | A not-run fact; a guessed result is pollution |

## Plan Variants and Re-plan Triggers

The six-phase default is not the only plan. Pick the variant that matches the program's constraints, record why, and keep the stop checklist unchanged.

| Situation | Phases that run | Phases cut | What replaces the cut work |
|---|---|---|---|
| Program forbids active scanning | 1, 2, 3 (third-party indexes only, no packets to the target) | 0, 4, 5 | Every candidate host becomes an intent for an active budget; the restriction is a fact every worker reads |
| Program forbids third-party scanning or engine use | 0, 4, 5 against listed hosts only | 1, 2, 3 | Direct enumeration from the task's own evidence; record which sources were banned |
| Short budget (operator sets 30 minutes or less) | 0 (one pass), then 4 on the top-ranked hosts from prior graph state; the phase shares are overridden so 4 takes the remainder | 1, 2, 3, 5 | Prior tasks' facts and the untested-asset list are the candidate source, not new discovery |
| Resume after an interruption or block | The phase that failed its gate, then the next | Closed phases that already wrote evidence | The stop checklist is re-run; the backlog intents were already written |
| New critical asset appears mid-run | Re-rank the queue and move the next slice of phase 1 and phase 5 into confirming it | The lowest-ranked content bucket | The reallocation is recorded in the closing fact with the old and new split |

Re-plan when any of these happens, before the next intent is dispatched:

- program-intelligence reports a scope or policy change;
- the same phase gate fails twice with the same failure;
- a scope guard denies an asset the plan had queued;
- the operator cuts or extends the wall clock;
- a newly confirmed asset outranks everything in the current queue.

## Step 4 - Rank the Queue, Not the Graph

Not every discovered asset gets tested. Rank, then spend the asset ceiling from the top.

| Priority | Asset characteristics |
|---|---|
| Critical | Auth endpoints, payment and admin panels, direct origin behind no CDN |
| High | APIs with user data, file handling, integrations, employee-facing tools |
| Medium | Standard application surface, CDN-protected primary app |
| Low | Static content, marketing pages, documentation sites |

Weight up staging and dev environments, recently deployed features, endpoints with many parameters, and services whose versions look behind. Weight down anything whose only evidence is an old index record that does not resolve today.

Endpoint score, for choosing inside an application: 5 for `/admin/*`, `/graphql`, endpoints answering 401/403, and endpoints taking an object id; 4 for `/api/*` with parameters, `/auth/*`, `/upload/*`, `/webhook/*`, `/proxy/*`; 3 for `/users/*`, `/search/*`, JS-discovered and archive-only routes; 2 for `/docs/*`, `/help/*`, `/status/*`; skip static assets, CSS, fonts, and images.

Ranking only orders the queue; it never raises coverage and never substitutes for a fact. Record the queue order and the cut-off in the closing fact so the next run resumes the queue instead of re-deriving it.

## Step 5 - Dedup and Reconcile Before Counting

One canonical form per type, applied before anything is counted:

- Host: lowercase, no scheme, no port, no trailing dot. `example.com.` and `EXAMPLE.com` are one host.
- URL and endpoint: the canonical rule in recon-archive-intel (scheme and host lowercased, default port and fragment dropped, path cleaned, query keys sorted, tracking parameters stripped), plus the method for an endpoint.
- Service: `host:port` with the scheme only when the service is HTTP.
- IP: the address only; a host name is never an `ip` asset.
- Dedup against linked tasks with `list_assets` and `list_untested_assets` before spending budget on a host another task already covered.
- `insert_assets` dedups repeat rows and returns per-item ids; count net-new assets from the returned ids, not from rows submitted.
- One asset can carry many facts. Three phases reporting the same host is one asset with three provenance facts, not three assets.
- Never dedup endpoints by path alone: the same path with different parameter sets is different surface.
- Keep a rejected list with reasons so a later phase does not re-read the same rows.

## Capability routing by scope type

A plan starts from the program's scope types (`program_intel detail` ->
scope_summary), not from a generic web checklist. Route each type:

| Scope asset type | Lane / capability |
|---|---|
| URL, website, WILDCARD | recon-subdomains + recon-content-discovery + surface-mapping |
| api, API | api-recon (documented/leaked/runtime merge) |
| GOOGLE_PLAY_APP_ID, APPLE_STORE_APP_ID, ios, android | `recon-mobile-apps` (store -> APK/IPA -> apktool/jadx/aapt/androguard static extraction -> endpoints, secrets, deep links). IPA decryption and adb/frida are not available: record those as not tested. |
| SMART_CONTRACT | web3-onchain-recon, then the contract class skill |
| SOURCE_CODE | oss-forensics (patch/probe/verify) plus source-aware-sast; stay inside authorized scope |
| DOWNLOADABLE_EXECUTABLES | static triage first (strings/binwalk-class review), then crash-analysis/exploit-development as applicable; record the gap if no triage tooling exists |
| IP_ADDRESS, CIDR, network, Protocol | recon-asn-network-mapping + recon-port-service-analysis |
| HARDWARE | out of scope for this platform: record the exclusion, do not attempt |

Capability gaps (mobile, executables, hardware) go in the plan's not-run list
with the reason, never silently skipped.

## Step 6 - Hand Off: Which Skill Produces Which Class

The handoff is by asset and fact class, not by prose. Each producer owns the registration of its class:

| Producer skill | Asset classes it inserts | Fact class it records | Downstream consumer |
|---|---|---|---|
| fast-recon | `service` (status, title, tech, favicon), `endpoint` for disclosed paths | Quick-win screen result per host | Planner, coverage-and-stops |
| recon-passive-intel | `subdomain`, `service`, `endpoint` | Per engine per anchor sweep; divergence | recon-subdomains, phase 4 |
| recon-code-leaks | `subdomain`, `service`, `endpoint` | Per source pass; credential candidates | Auth testing, program-intelligence |
| recon-archive-intel | `subdomain`, `service`, `endpoint` (method only when evidenced) | Per host and stage; `recon_run` metadata | recon-content-discovery, api-recon |
| recon-subdomains | `subdomain` with record type and value, `ip` | Enumeration conclusion, wildcard signature | recon-port-service-analysis |
| recon-asn-network-mapping | `ip` with bound domains, `subdomain` | ASN and CIDR footprint | recon-port-service-analysis, recon-vhost-fuzzing |
| recon-port-service-analysis | `ip` with open ports, non-HTTP `service` | Service inventory | Vulnerability lanes |
| recon-vhost-fuzzing | `service` for a vhost URL, `subdomain` | Vhost findings | recon-content-discovery |
| recon-content-discovery | `endpoint` with `params` | Discovery result per bucket | api-recon, js-analysis |
| js-analysis | `endpoint` only where the method is evidenced | Bundle analysis, candidates | api-recon |
| api-recon | `endpoint` | API map | Active testing |
| recon-information-disclosure | `service`, `endpoint` | Disclosure result | Reporting |
| surface-mapping | Consolidates the above into one surface | Normalized surface facts | coverage-and-stops |

Write in this order, every time:

1. `insert_assets` - one batch per discovery wave, types mixed. Required by type: `root_domain`/`subdomain` -> `domain` (plus `record_type`, `record_value` when known); `ip` -> `ip` (an address, not a host name); `app` -> `app_name`; HTTP service -> `url` plus `status_code`, `page_title`, `technologies`, `favicon_mmh3` when known; non-HTTP service -> `service_name` and `port`; endpoint -> `url` and `method`, plus `params` and `auth` when observed. `auth`, `technologies`, and `params` append rather than overwrite.
2. `record_fact` - one fact per intent conclusion, with the `asset_ids` it concerns. `evidence` is one line (command plus the proving output); `confidence` is `observed` only for what was seen directly.
3. `add_intent` - each direction carries the `asset_ids` it targets and `parent_ids` naming existing fact/finding nodes only; an intent cannot hang off another intent, a goal, or a hint. A brand-new top-level direction leaves `parent_ids` empty and attaches to the task's origin fact.
4. `report_finding` only when a vulnerability was triggered in this run with reproducible request/response or command output. A version match, a fingerprint, or a CVE correlation is not a finding; it is an inferred fact.

## Dispatch: What a Worker Needs From the Plan

An intent is the unit a worker executes, so the planner's brief has to carry the plan, not just the direction. Every dispatched intent states:

| Item | What it says | What goes wrong without it |
|---|---|---|
| Target | The exact in-scope hosts, URLs, or CIDR the intent may touch | The worker treats an adjacent host as implied scope |
| `asset_ids` | Ids returned by `insert_assets`, never names | Coverage does not count the work, and the direction is deduped wrong |
| `parent_ids` | The fact or finding ids that justify the direction | The intent is a hunch, and a hunch cannot be scored or defended |
| Scope restrictions | Rate ceiling, forbidden classes, staging rules carried from the step 1 facts | The worker probes a class the program excludes |
| Done condition | tested-clean, tested-blocked, or a reported finding, stated in advance | The worker keeps probing past the budget or returns without a fact |
| Budget slice | Minutes or requests this intent may spend, matching `cost_units` | One intent eats a phase's share |
| Required writes | `insert_assets` for net-new surface, `record_fact` for the conclusion including a negative | Probing without a durable write, which is failed coverage |

Workers cannot add scope. A worker that finds a host outside its asset ids records an inferred fact and asks for a new intent; it does not probe the host to make the finding easier.

## Step 7 - Stop Checklist

Stop when any one box is true, and say which one in the closing fact:

- [ ] Wall clock spent: `PLAN_WALL_CLOCK_MIN` reached and minutes per phase are recorded.
- [ ] Request or probe cap reached: `PLAN_REQUEST_CAP` or a per-phase cap is spent.
- [ ] Asset ceiling reached: `PLAN_ASSET_CEILING` tested, top-ranked assets covered, and the rest on the queue.
- [ ] Coverage inventory mapped: every in-scope asset is either anchored to a fact or explicitly deferred with a reason. Use the coverage block as a floor, not a verdict: the denominator is assets, `tested` means anchored to a fact, findings do not raise it, and container-style assets keep it low. Drain `list_untested_assets` first.
- [ ] Hard blocker: scope denied, credentials unavailable, target offline, or the program forbids the next class of work.
- [ ] Backlog converted: every unspent direction is either a queued intent or a recorded rejection.
- [ ] Closing fact written with counts, budget spent, phases run, blockers, and the explicit not-run list.

What is not a stop reason: "everything is done" (the surface exceeds any budget), an empty engine (record it, run the next), a high coverage percentage (it counts fact anchors, not testing), "no findings yet" (the budget decides), or "the list looks big".

## Step 8 - Turn the Backlog into Intents

1. Gather three lists: `list_untested_assets` rows, lanes that ended blocked, and the unspent queue.
2. Classify every row as test-now (still inside budget), intent (needs another budget or another worker), or reject with a reason.
3. Build one intent per direction, not per tool. `summary` states the action and why; `asset_ids` are the assets the direction targets; `parent_ids` are the fact/finding ids that justify it. If no fact justifies it, it is a top-level direction with empty parents, not an invented parent.
4. Set `vuln_class` so the frontier can score it, and `cost_units` for effort. `expected_payout_usd` comes only from the program's own payout table (program-intelligence); when unknown, omit it and let the class prior apply. Never take a payout from a skill, a blog, or a guess. A class prior is the install-calibrated exploitation prior for that class: a stated band, never a measured rate, owned and tabulated by the `asset-prioritization` skill in the class-priors reference in the `asset-prioritization` skill; when the class has no prior, fail closed - tag it `CLASS_PRIOR_ABSENT`, order by cost only, and do not substitute 0.5.
5. Batch the screened directions in one `add_intent` call; a planning round submits the small set it screened, not the whole backlog.
6. Blocked rows become intents with the precondition in the summary or facts naming the blocker. Rejected rows keep their reason in the rejected list; silence is not a decision.

## Adoption defaults: host tools every run must use

The recon capability exists as host tools; a plan that never calls them did not
run. Before a run closes, these calls must appear when applicable:

| Tool | When | Why |
|---|---|---|
| `recon_run` | archive/history lane (wayback, commoncrawl, urlscan) | persisted, resumable, auditable run metadata |
| `service_intel` | passive intel lane, subdomain sources, archive quick lookups | provider keys stay server-side, compact results |
| `js_pipeline` | JS surface lane | captured bodies -> endpoints/secrets without pasting bundles |
| `traffic_search` / `traffic_get` | before curling any URL again | recorded evidence already on disk |
| `insert_assets` / `record_fact` | every lane | the only route into coverage and intents |

Measure adoption per task with `python3 scripts/recon_adoption.py`: a run with
zero `recon_run`/`service_intel`/`js_pipeline` calls is a recon gap that must be
explained in the closing fact.

## Provider budgets for the service_intel tool

External providers are metered per operator account, so treat them as a scarce
budget: at most one `service_intel` call per provider per target/lane, `limit`
small (default 10), and a quota or rejected-key error is a lane stop that goes in
the closing fact, not a retry loop. Shodan and VirusTotal rotate across the
configured key list automatically; SecurityTrails, urlscan, LeakIX, Netlas and
FOFA each have a single account quota, and FOFA can be exhausted at the account
level. Put the provider calls in the phase where they change a decision (passive
intel, subdomain sources, archive checks), and record their output through
`insert_assets`/`record_fact` like any other observation.

## Evidence Bar

- Every asset has an id from `insert_assets`; every conclusion has a fact id from `record_fact` and the asset ids it concerns.
- `evidence` is one line: the command and the output line that proves it. `recon_run` evidence is run id, page, and counts, because that tool returns metadata and not URLs.
- `observed` means the response was seen directly. An engine hit, an archive capture, a certificate, or a search snippet is `inferred` until a live check; an inferred fact can still be strong when two independent sources agree, and the detail says so.
- Negative conclusions are facts: "no login entry on this host", "port closed", "parameter not reflected", "archive source unavailable". Mark them `inferred` unless probing was exhausted, and state what was exhausted.
- No screenshot without its URL, no claim without an id, no finding without a triggered request. Prose retyped from a terminal is not evidence.
- The reporter consumes finding ids, not prose. The next worker consumes asset ids and the fact ids that explain why an asset matters.

## Pitfalls and Anti-Patterns

- Probing a host before the scope question is settled, then rationalizing it afterwards.
- Widening the task through `insert_assets` on an out-of-scope host instead of escalating.
- Treating a budget default as a measured statistic, or quoting a yield number that no artifact supports.
- Running tools in parallel and writing nothing: probing without a durable write is failed coverage.
- Treating an empty result as a finished category. Empty results are recorded, then the next query runs.
- Reading `recon_run` metadata as if it were a URL list, or treating its observations as assets.
- Re-running a phase that already wrote its evidence instead of moving to an uncovered phase.
- Dropping the backlog silently, or shipping an intent whose parent is another intent.
- Reporting assets in prose. If it is not in `insert_assets`, downstream workers cannot test it.

## Composes With

- `recon-passive-intel`, `recon-code-leaks`, `recon-archive-intel` - the phase 1 to 3 executors this contract schedules.
- `fast-recon` - phase 0 tier definitions and per-host time boxes.
- `recon-subdomains`, `recon-asn-network-mapping`, `recon-port-service-analysis`, `recon-vhost-fuzzing`, `recon-content-discovery`, `recon-information-disclosure`, `recon-cloud-storage` - the enumeration skills each phase hands to.
- `api-recon`, `js-analysis` - phase 5 application surface.
- `surface-mapping`, `coverage-and-stops` - consolidation and the honest coverage read the stop checklist depends on.
- `program-intelligence` - scope interpretation, scope-change triggers, and the only legitimate payout table.

## Exit Criteria

1. Scope contract recorded as a fact, including wildcard depth, exclusions, third-party limits, and ambiguities that were escalated.
2. Budget variables recorded as a fact before the first probe, with the source of each cap.
3. Every phase run has an asset batch, at least one fact with asset ids, and a named outcome; an unrun phase is recorded as not run.
4. Stop reason named from the checklist, and the closing fact carries counts, minutes, and blockers.
5. Every in-scope asset is tested, deferred with a reason, or carried as an intent anchored to facts.
6. Every intent has asset ids and only fact/finding parents; no intent holds an invented payout.
7. The dedup count was checked against `insert_assets` returned ids, not against submitted rows.
8. No out-of-scope host was inserted, and no denied asset was probed around the guard.
