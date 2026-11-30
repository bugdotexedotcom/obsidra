---
name: recon-subdomains
category: reconnaissance
description: Consolidated subdomain enumeration - certificate transparency and live certificate SANs, passive DNS and intel APIs, DNS record mining, search-engine and derived seeds, executable canonicalization and cross-source dedup, active resolution with wildcard proof at DNS, HTTP and TLS, learned naming-pattern inference and response-guided brute plus permutation grammar with stop criteria, prior-asset dedup, and the asset plus fact handoff
depends_on: [recon-plan]
---

# Subdomain Enumeration

Every later stage can only test names this stage produced: a host that is never enumerated is never scanned, crawled, or fuzzed. This skill is the single enumeration path for a scope. It merges the passive sweep, active brute force, permutation generation, and certificate SAN harvesting that used to live in separate skills, because they share one candidate list and one failure mode: the same host arriving under several spellings and being counted several times.

The rule that makes the sources additive instead of noisy is the canonicalization phase below. Apply it before counting, before wildcard filtering, before permutation seeding, and before `insert_assets`. After it, every source is a view of one canonical list.

## When to Use

- The scope is a wildcard (`*.example.com`) or a parent domain implied to include subdomains.
- Starting recon with no host list, or a host list that came from one source only.
- You need candidates without alerting the target (the passive ladder sends no packets to the target).
- You have resolved names and need the names the org almost certainly created but never indexed (permutations).
- A wildcard DNS zone is suspected and every candidate resolution must be validated.
- A prior run produced a list but no canonical form, so duplicates and near-duplicates are inflating it.
- An acquisition, new brand, or new apex appears and the enumeration has to restart for it.
- Not for hosts that only appear in captured traffic or browser sessions (`surface-mapping`), for apps reachable by vhost only (`recon-vhost-fuzzing`), or for URL and path discovery (`recon-archive-intel`, `recon-content-discovery`).

## Inputs and Preconditions

| Input | Source | Why it matters |
|---|---|---|
| Apex list, one registrable domain per line | task scope, program page | Every rule is a strict suffix of one of these; never infer the apex from a hostname |
| Optional keys: VirusTotal, SecurityTrails, Censys, Chaos | operator settings | Keyless sources still run; a missing key is recorded, not skipped silently |
| Resolver list | curated public resolvers or the operator's own | Resolution and wildcard behavior depend on it |
| Wordlists: universal short, long tail, org-tuned | operator, or generated per Phase 6 | The long-tail tier is the last thing you spend budget on |
| Prior task output | `list_assets` subdomains, prior facts | Dedup source for the net-new count |
| Budget | `recon-plan` phase share | Wall-clock, DNS-query cap, and per-source call cap |
| Tool availability | `command -v` | A missing tool is a recorded gap with a fallback, not a failed phase |

Preflight, once:

```bash
for t in subfinder amass dnsx httpx curl jq python3 katana; do
  command -v "$t" >/dev/null 2>&1 && echo "OK  $t" || echo "MISS $t"
done
```

Fallbacks for a missing tool: `amass enum -passive` covers part of `subfinder`; the Cloudflare DoH JSON endpoint covers any missing DNS client; a `curl` loop covers `httpx` for one host at a time. Record which tool ran and which was missing in the phase fact.

## Phase 1 - The Passive Ladder

**Goal.** Produce one file per source, so a broken source is visible instead of silent, and union them only after canonicalization. Run the ladder in order; do not stop because an earlier source returned a lot.

### 1. Certificate transparency and live certificate SANs

CT logs are append-only public ledgers of issued certificates; each entry carries the certificate's SAN list. A name in a certificate existed at issuance even if it never resolved publicly.

```bash
APEX=example.com
curl -s "https://crt.sh/?q=%25.${APEX}&output=json&exclude=expired&deduplicate=Y" \
  | jq -r '.[].name_value' | sed 's/\\n/\n/g' | sort -u > src_crtsh.txt

# Second CT source, different completeness window; add a bearer token when rate limited
curl -s "https://api.certspotter.com/v1/issuances?domain=${APEX}&include_subdomains=true&expand=dns_names" \
  | jq -r '.[].dns_names[]' | sort -u > src_certspotter.txt
```

- `name_value` can hold several newline-separated names in one record; split before dedup.
- Exclude expired certificates only when hunting live surface. Retired names are candidates, so a second pass without `exclude=expired` is legitimate when history matters.
- A wildcard certificate (`*.example.com`) hides the individual names under it: never read a wildcard SAN as "no subdomains exist".
- Pivot on issuer organization (`crt.sh/?O=...`) and on certificate serial to find clusters from the same internal CA or reseller.

Harvest SANs from live hosts too. A private CA never reaches CT logs, so the only place its names appear is the handshake:

```bash
httpx -l confirmed_hosts.txt -silent -json -tls-grab -duc \
  | jq -r '.tls.subject_an[]?' | sort -u >> src_live_san.txt
```

### 2. Passive DNS and intel APIs

| Source | What it adds | Access |
|---|---|---|
| VirusTotal `/domains/<apex>/subdomains` | Hosts seen in VT telemetry | Paginate `links.next`; public keys rate limited per plan |
| AlienVault OTX `passive_dns` | Observed hostname/IP pairs with first and last seen | Free read endpoints |
| SecurityTrails `/domain/<apex>/subdomains` | Current plus `include_inactive=true` historical names | Small free quota; cache results |
| Chaos (ProjectDiscovery) | Pre-indexed dataset for public programs | Free for verified hunters; a baseline, not a full view |
| HackerTarget `hostsearch` | Third-party DNS-derived names | Free tier caps requests per source IP |
| Censys certificate and host search | Names in certificates CT misses | API access required; pivot on `parsed.names`, issuer DN, subject DN |
| `subfinder -all`, `amass enum -passive` | Aggregate the above | Passive flags keep target traffic at zero |

```bash
VT="https://www.virustotal.com/api/v3/domains/${APEX}/subdomains?limit=40"
while [ -n "$VT" ]; do
  R=$(curl -s -H "x-apikey: ${VT_API_KEY}" "$VT")
  echo "$R" | jq -r '.data[].id'
  VT=$(echo "$R" | jq -r '.links.next // empty')
done > src_vt.txt

curl -s "https://otx.alienvault.com/api/v1/indicators/domain/${APEX}/passive_dns" \
  | jq -r '.passive_dns[].hostname' | sort -u > src_otx.txt

curl -s -H "APIKEY: ${ST_API_KEY}" \
  "https://api.securitytrails.com/v1/domain/${APEX}/subdomains?children_only=false&include_inactive=true" \
  | jq -r '.subdomains[]?' | sed "s/$/.${APEX}/" | sort -u > src_st.txt

curl -s "https://api.hackertarget.com/hostsearch/?q=${APEX}" | cut -d, -f1 | sort -u > src_ht.txt

subfinder -d "$APEX" -all -silent -o src_subfinder.txt
amass enum -passive -d "$APEX" -o src_amass.txt
```

Inactive names are kept: a host that stopped resolving is still a candidate. It may live on internal DNS, behind a CDN, or return under the same name later.

### 3. DNS record mining

Names leak through records that are not A records.

```bash
printf '%s\n' "$APEX" "_dmarc.$APEX" > apex_names.txt
dnsx -l apex_names.txt -txt -mx -ns -soa -caa -resp -silent -duc > apex_records.txt
grep -oE 'include:[a-z0-9.-]+' apex_records.txt | cut -d: -f2 | sort -u > spf_includes.txt

printf '%s\n' _ldap._tcp _kerberos._tcp _sip._tls _sip._tcp _autodiscover._tcp _xmpp-server._tcp > srv_names.txt
awk -v a="$APEX" '{print $0"."a}' srv_names.txt > srv_fqdn.txt
dnsx -l srv_fqdn.txt -srv -resp -silent -duc

# DKIM selectors: a hit names the mail platform and sometimes a sibling host
for s in default selector1 selector2 google mail s1 s2 dkim k1; do echo "$s._domainkey.$APEX"; done > dkim.txt
dnsx -l dkim.txt -txt -resp -silent -duc

# Zone transfer: one query per nameserver; usually refused, decisive when it answers
dnsx -l apex_names.txt -ns -resp-only -silent -duc | sed 's/\.$//' | sort -u > ns_hosts.txt
dnsx -l "$APEX" -axfr -resp -silent -duc

# PTR on IPs the org owns, from the HTTP probe of confirmed hosts
httpx -l confirmed_hosts.txt -silent -json -ip -duc | jq -r '.a[]?' | sort -u > ips.txt
dnsx -l ips.txt -ptr -resp -silent -duc
```

- Follow `include:` chains in SPF recursively, bounded to one level per pass; each included domain is a candidate apex and its senders are candidate hosts.
- SRV owner names (`_service._proto`) are not hostnames; canonicalize the SRV target, not the owner.
- `NOERROR` with an empty answer is a miss, not a hit.
- When a DNS client is unavailable, query DoH directly: `curl -s -H 'accept: application/dns-json' "https://cloudflare-dns.com/dns-query?name=${APEX}&type=TXT" | jq -r '.Answer[]?.data'`.

### 4. Search-engine host extraction

`site:*.example.com` sweeps add hosts CT and passive DNS missed, and the exclusion chain (`-www -api -static`) walks an engine toward names it has not shown yet. Engine syntax, rate handling, and dork trees live in `recon-passive-intel`; this skill only consumes the extracted hostnames. Query more than one engine: each has a different crawl and expiry window.

### 5. Derived seeds

Once any host answers HTTP, its responses produce more candidates. All of these cost a request to a target host, so mark the source semi-active.

```bash
# Hostnames and registered domains referenced by the body or headers
httpx -l confirmed_hosts.txt -silent -json -efqdn -duc \
  | jq -r '.body_fqdn[]?, .body_domains[]?' | sort -u > src_derived.txt

# Redirect targets and CSP report/connect hosts
curl -sI "https://api.${APEX}/" | grep -iE '^(location|content-security-policy):'

# Captured traffic already contains every host the app called; search before re-fetching
# traffic_search(host="api.example.com", body_contains="example.com", limit=10)
```

`js-analysis` endpoints and `js_pipeline` promotions add hosts the browser never linked. Public repos (`recon-code-leaks`) and archive URLs (`recon-archive-intel`) add retired hosts.

**Decision gate.** The passive phase is done only when every source in the ladder ran once and its file exists or its unavailability is recorded. A source with an empty file is broken until proven otherwise: check auth, quota, and response shape before treating "no results" as true.

**Failure modes and fallbacks.** A key missing or quota spent: record `unavailable`, keep the file empty, and use keyless sources. A changed response shape (jq produces zero names from a non-empty body): treat as broken, not empty. A source returning shared-infrastructure names with no relation to the apex: canonicalization will reject them; check the parser before trusting the rest.

**Artifact.** `src_<source>.txt` per source plus the preflight log; record the count per source before canonicalization.

**Blind spots, and what covers them.**

| Source | Sees | Misses | Compensation |
|---|---|---|---|
| CT logs | Every publicly trusted certificate ever issued for the apex | HTTP-only hosts, private-CA names, names with no certificate, individual names under a wildcard, recent issuances not yet in the log | Passive DNS, live SAN harvest, active resolution |
| Passive DNS | Names that resolved or were queried somewhere in the provider's visibility | Short-lived names the provider never observed, internal-only names | CT issuance events, archives, engines |
| DNS records | Mail, directory, SIP and PTR sibling names | Anything not referenced in DNS | Brute force, permutations, delegated NS enumeration |
| Engines | Indexed pages and hosts | Unindexed, auth-gated, robots-blocked surfaces | Archives, code leaks, derived seeds |
| Derived seeds | Hosts the app itself references | Hosts only referenced by unreachable or client-side paths | Traffic capture, `js-analysis`, `recon-code-leaks` |

## Phase 2 - Canonicalization (the one rule)

**Goal.** One canonical name per host, with all source evidence merged, before any counting, wildcard filtering, permutation seeding, or asset write. Sources return the same host as `API.example.com.`, `*.api.example.com`, `https://api.example.com:443/login`, `xn--...`, and plain duplicates.

Write the rule once as a script and run it on every list:

```bash
cat > canon.py <<'PY'
#!/usr/bin/env python3
"""canon.py <apex> <src files...> -> TSV name<TAB>sources; per-source counts to stderr."""
import ipaddress, re, sys
apex = sys.argv[1].rstrip(".").lower()
files = sys.argv[2:]
counts, seen = {f: 0 for f in files}, {}
for path in files:
    for raw in open(path, encoding="utf-8", errors="replace"):
        s = raw.strip().strip("\"'\u00a0").lower()
        if not s:
            continue
        s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s)          # scheme
        s = s.split("/")[0].split("?")[0].split("#")[0]      # path, query, fragment
        s = s.split("@")[-1]                                 # userinfo / email local part
        s = re.sub(r":\d+$", "", s).rstrip(".")              # port, trailing dot
        if s.startswith("*."):
            s = s[2:]
        try:
            s = s.encode("idna").decode()                    # one IDN form (xn--)
        except UnicodeError:
            continue
        if s == apex or not s.endswith("." + apex):
            continue
        try:
            ipaddress.ip_address(s)
            continue                                         # an IP is not a subdomain
        except ValueError:
            pass
        if not re.fullmatch(r"([a-z0-9_-]+\.)+" + re.escape(apex), s):
            continue
        counts[path] += 1
        seen.setdefault(s, set()).add(path)
for f, n in counts.items():
    print(f"{f}\t{n}", file=sys.stderr)
for name in sorted(seen):
    print(name, ",".join(sorted(seen[name])), sep="\t")
PY
python3 canon.py "$APEX" src_*.txt > canonical.tsv 2> canonical.counts
```

The rule order matters, and each step decides something:

1. Reduce to a hostname: drop scheme, userinfo, port, path, query, fragment.
2. Trim whitespace, quotes and non-breaking spaces; strip a trailing dot; strip any leading `*.`; lowercase.
3. Convert IDN to exactly one form with the `idna` codec and keep that form. Never keep both the Unicode and the `xn--` spelling.
4. Keep only strict label-suffixes of an in-scope apex. The apex itself is not a subdomain. Reject IP literals and tokens with spaces or slashes; a stripped wildcard name is kept only if the remainder is a valid label-suffix.
5. Reduce an email address to its domain, which is the candidate host. When that domain equals the apex it is an apex confirmation for `recon-plan`, not a subdomain.
6. Dedup by canonical name. A name found by one source stays; source agreement raises confidence but is never a filter.
7. Merge per-name evidence into one record: `sources[]`, `first_seen`, `last_seen`, `record_types`, `ips`. Never keep one row per source.
8. Only after all of the above: count, wildcard-filter, seed permutations, and register assets.

Keep the per-source files and compare `canonical.counts` against them. A source whose output is mostly rejected has a parser bug or returns shared-infrastructure names; a source that produced zero canonical names is broken (auth, quota, or changed response shape) and is recorded as unavailable, not as "no results". An underscore label or an IDN label that fails the codec is rejected because it is not a resolvable hostname.

## Phase 3 - Dedup Against Prior Work

**Goal.** Count and register only net-new names, and never re-register a host the task already knows.

```bash
# Pull what the task already has, before resolving anything
# list_assets(type="subdomain", dsl="domain=example.com", limit=100)   # paged
# list_assets(type="service", dsl="url=example.com", limit=100)
```

- Subtract prior subdomains from `canonical.tsv` first; the remainder is the net-new candidate set.
- `list_assets` only returns assets in this task's scope and linked tasks. A prior run outside the scope is not a dedup source, and a name that appears in a prior fact but not as an asset is still a candidate for verification.
- Dedup is by canonical name, not by label prefix: `api.example.com` and `api.dev.example.com` are different hosts.
- When a prior asset exists but has no fact anchored to it, it is still untested for this task. Re-resolving it is legitimate; register nothing again, and write the fact that establishes coverage.

## Phase 4 - Active Resolution

**Goal.** Turn candidates into confirmed names. Resolution is the only stage that proves a name is provisioned today; wildcard filtering decides which resolutions are real.

```bash
dnsx -d "$APEX" -w wordlist.txt -r resolvers.txt -a -aaaa -cname -resp -silent -json -o hits.jsonl
dnsx -l canonical_new.txt -a -cname -resp -silent -json -o resolve.jsonl
```

Wordlist tiers, in the order they earn budget:

| Tier | Composition | Where it runs |
|---|---|---|
| Universal short | Curated common service names across organizations | Apex, then every confirmed branch |
| Org-tuned | Cross-product of tokens observed in confirmed names (regions, envs, teams, colors, numbers) | Apex and confirmed branches |
| Source-derived | Names mined from JS, robots.txt, repos, certificates, job posts | Apex |
| Long tail | Large merged list; low yield per name, real long-tail coverage | Apex and high-value branches only |

Candidate space beats resolver speed: an org-tuned list built from the convention already observed beats any generic list of the same length, and the long tail is the last tier that should get a query. Applied only after the other tiers.

Resolver hygiene: use a curated rotating list (Cloudflare 1.1.1.1 and 1.0.0.1, Google 8.8.8.8 and 8.8.4.4, Quad9 9.9.9.9 and 149.112.112.112, OpenDNS 208.67.222.222 and 208.67.220.220). Keep `-t` and `-rl` moderate because public resolvers are shared. Discard a resolver that answers the bogus probe. Cross-check a sample of hits through a second resolver and require consensus before calling a name confirmed.

Archived CNAME hits count as hits even when the chain ends at a dead target: those are takeover candidates for `subdomain-takeover`.

**Decision gate.** A name is `confirmed` only when it resolves through two independent resolvers and its answer is not a wildcard match. A name that resolves only through one resolver is `candidate`; a name that answers only in archived data is `historical`. Only `confirmed` names become assets.

## Phase 5 - Wildcard Proof at DNS, HTTP, TLS

**Goal.** Separate a real host from a catch-all zone. Wildcards are the largest source of false positives in active enumeration, and a wildcard at one depth does not imply one at another.

DNS proof: query bogus names at every depth and record the full answer set and TTL as the zone's signature.

```bash
: > bogus.txt
for i in 1 2 3; do
  echo "zz$RANDOM$i.$APEX"      >> bogus.txt
  echo "zz$RANDOM$i.api.$APEX"  >> bogus.txt
done
dnsx -l bogus.txt -a -aaaa -resp -json -silent -duc > wildcard.json
jq -r '[(.host),(.a // [] | join(",")),((.ttl // 0) | tostring)] | @tsv' wildcard.json | sort -u
```

HTTP proof: request the wildcard IP with the candidate `Host` and with a bogus `Host`, and compare the whole response identity, not just the status.

```bash
C="api.${APEX}"; IP=$(jq -r '.a[0] // empty' wildcard.json | head -1)
for H in "$C" "zz$RANDOM.$APEX"; do
  curl -sk --resolve "$H:443:${IP}" "https://$H/" -o "body.$$.html" \
    -w "$H %{http_code} %{size_download} %{redirect_url}\n"
  python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest()[:16])' "body.$$.html"
done
```

TLS proof: compare the certificate the candidate receives with the one a bogus name receives.

```bash
for H in "$C" "zz$RANDOM.$APEX"; do
  httpx -u "https://$H" -json -tls-grab -silent -duc \
    | jq -c '{host:.input,an:.tls.subject_an,wild:.tls.wildcard_certificate,fp:.tls.fingerprint_hash.sha256}'
done
```

| DNS signature | HTTP identity | TLS identity | Verdict |
|---|---|---|---|
| Matches wildcard | Same status, size, body hash as bogus | Same fingerprint, wildcard-only SAN | Wildcard echo: not a hit |
| Matches wildcard | Distinct status, size, or body hash | Explicit candidate SAN or distinct fingerprint | Real vhost: confirm and keep |
| Clean | Same as bogus | Wildcard cert matching the apex only | Catch-all at TLS; the HTTP identity decides |
| Clean | Distinct | Any | Real name |
| No answer | - | - | Not provisioned; candidate only |

Delegated wildcard handling belongs to `recon-vhost-fuzzing` when the HTTP layer disagrees with DNS. `dnsx -wd <wildcard-domain>` and `dnsx -auto-wildcard` automate part of the filtering, but the signature above is what makes the decision auditable.

## Phase 6 - Permutation Grammar

**Goal.** Multiply confirmed names into the ones the org created and never advertised, without exploding the query budget.

Pattern families, applied as a union: environment prefix (`dev-api`, `staging-api`), environment suffix or level (`api-dev`, `api.dev`, `api-internal`), region (`us-api`, `eu-staging-api`), service token (`admin-api`, `api-gateway`, `api-v2`), numeric and version (`api-1`, `api01`, `api-old`), delimiter and order mutators (`apidev`, `staging-api`, plural forms), and cloud naming (`example-assets`, `example-tfstate` as CNAME candidates).

```bash
cat > permute.py <<'PY'
#!/usr/bin/env python3
import itertools, sys
envs = "dev staging qa test uat prod preprod".split()
svc = "admin internal api gateway v2 v3 backup static".split()
seeds = [l.strip() for l in open("seeds.txt") if l.strip()]
out = set()
for s in seeds:
    label, _, rest = s.partition(".")
    for e in envs:
        out.update({f"{e}-{label}.{rest}", f"{label}-{e}.{rest}", f"{e}.{label}.{rest}"})
    for t in svc:
        if t == label:
            continue
        out.update({f"{t}-{label}.{rest}", f"{label}-{t}.{rest}"})
for name in sorted(out - set(seeds)):
    print(name)
PY
python3 permute.py > candidates_perm.txt
dnsx -l candidates_perm.txt -a -cname -resp -silent -json -o perm_hits.jsonl
```

Resolve the candidates, filter through the wildcard signature, then feed net-new confirmed names back as seeds. This loop is where internal and pre-prod names appear, and it is also where most budgets are wasted.

**Stop criteria for the loop, all required:**

1. A full pass adds zero net-new **confirmed** names after wildcard filtering; or
2. Three passes have run, whichever comes first; or
3. The permutation share of the DNS-query budget is spent; or
4. Every pattern family has been tried against one representative seed per environment and none produced a net-new confirmed name, and no new token appeared in the confirmed set.

Never continue a pass because "the next pass might hit". Record the pass number, the seeds used, and the query count in the fact; an unrun family is part of the deliverable.

## Phase 7 - Learned Patterns and Response-Guided Brute

Phase 6 applies fixed wordlist families to a confirmed set. This phase runs the other direction: it derives the org's own naming grammar from names that are already confirmed, and it lets the zone's DNS answers decide which candidate to ask about next. Both loops spend queries on names no distributed list contains, so both are bounded by the stop criteria at the end of this section, not by the size of a wordlist.

### 1. Learned pattern inference (regulator-style)

A confirmed set of twenty names is a sample of a grammar, not twenty unrelated strings. The org picks token order, separators, environment vocabulary, region vocabulary and numeric scheme once, and reuses them. Recover the grammar and the candidates it implies are finite, cheap, and mostly real. regulator is the reference implementation: learn rules from the names already found, expand the rules into a brute list, resolve the list with wildcard filtering.

Workflow in regulator's own shape, which is the whole technique (a rules file plus an expander):

```bash
# Learn: apex, run name, and the rules file to write. The tool reads the names you already have.
python3 main.py example.com example example.rules
# Expand: rules file in, candidate list out
./make_brute_list.sh example.rules example.brute
# Resolve with wildcard filtering in the same run; puredns validates hits against the signature
puredns resolve example.brute --write example.valid
```

The rules file is the artifact that matters, because it is readable and editable: delete a rule that overfits one odd name before spending queries on it, and keep the file with the phase artifact so the next run starts from the same grammar. Check the tool's usage line before scripting it; a misordered argument writes an empty rules file that looks exactly like a clean negative.

What a rule must state, whichever generator writes it:

| Field | Meaning | Why it must be explicit |
|---|---|---|
| Token slots and order | The observed sequence, for example role then env then region | Order is the part a wordlist cannot express |
| Separator | `-`, `.`, or none, per rule | `api-dev` and `apidev` are separate rules, not variants of one |
| Vocabulary per slot | Only tokens observed in confirmed names | A guessed token is Phase 6 work, not Phase 7 work |
| Branch | The depth the rule applies at | Tokens at one depth do not license the same tokens at another |
| Support | How many confirmed names justify the rule | A rule derived from one sample is a guess with a query bill |

The same generator written out, for when the rules are derived by hand and regulator is not available:

```bash
cat > learn_gen.py <<'PY'
#!/usr/bin/env python3
"""learn_gen.py rules.json confirmed.txt -> candidate<TAB>rule_id."""
import itertools, json, sys
cfg = json.load(open(sys.argv[1]))
seen = {l.strip().lower() for l in open(sys.argv[2]) if l.strip()}
out = set()
for r in cfg["rules"]:
    for combo in itertools.product(*(r["slots"][s] for s in r["order"])):
        label = r["sep"].join(combo)
        for branch in r["branches"]:
            name = label if branch == cfg["apex"] else label + "." + branch
            if name.lower() not in seen:
                out.add((name, r["id"]))
for name, rule_id in sorted(out):
    print(name, rule_id, sep="\t")
PY
cat > rules.json <<'JSON'
{"apex": "example.com",
 "rules": [
   {"id": "env-role", "order": ["env", "role"], "sep": "-",
    "slots": {"env": ["dev", "stg", "prd"], "role": ["api", "web", "admin"]},
    "branches": ["example.com"]},
   {"id": "role-region", "order": ["role", "region"], "sep": "-",
    "slots": {"role": ["api", "app"], "region": ["us", "eu", "ap"]},
    "branches": ["example.com", "api.example.com"]}
 ]}
JSON
python3 learn_gen.py rules.json confirmed.txt > candidates_learned.tsv
cut -f1 candidates_learned.tsv > candidates_learned.txt
dnsx -l candidates_learned.txt -a -cname -resp -silent -json -o learned_hits.jsonl
```

Join the hits back to the rule that implied them. A hit without its rule is a number, not evidence:

```bash
jq -r '.host' learned_hits.jsonl | sort -u > learned_confirmed.txt
awk 'NR==FNR{want[$1];next} ($1 in want){print $1"\t"$2}' \
  learned_confirmed.txt candidates_learned.tsv | sort -u > learned_confirmed_rules.tsv
```

Rules for the loop: only rules supported by at least two confirmed names, only tokens present in the confirmed set, one rule per depth, and only net-new confirmed names become seeds for the next inference. The grammar changes when a new role token appears; that is the only reason to run another round.

### 2. Response-guided brute (subzuf-style)

subzuf is the second engine, not a second wordlist. It is seeded with names you already have, synthesises candidates from them, and lets each DNS answer steer the next generation:

```bash
# Seed with the names already confirmed; the tool expands from them and re-queries as it learns
echo www | subzuf example.com
```

Port the loop, not the tool:

1. Measure the wildcard signature at the depth you are about to query (Phase 5).
2. Generate a batch from the current model: the learned grammar of part 1, weighted by what the last batch confirmed.
3. Resolve the batch, and classify every answer with the table below before updating anything.
4. Confirmed answers supply the new vocabulary; authoritative negatives lower the combination that produced them.
5. Stop on the fixed point or the round cap in part 8. Never keep the loop alive on "the model is still learning".

| Answer | What it means | Effect on the next generation |
|---|---|---|
| NXDOMAIN with the zone SOA in authority | The label does not exist at this depth, authoritatively | Negative: lower or drop the combination that produced it |
| NOERROR with an empty answer set (NODATA) | The name exists; that record type does not | Query other types before calling it dead; a host with no A record is still a host |
| Answer equal to the bogus-probe signature | Wildcard echo | Discard before scoring, and stop scoring at this depth until the signature is re-measured |
| A or CNAME answer outside the signature | Confirmed name | Positive: its tokens are the new vocabulary |
| SERVFAIL or REFUSED | The resolver failed; the zone said nothing | Retry a different resolver; never a negative |
| Timeout | Throttling or filtering | Back off; never a negative |
| Truncated (TC) | UDP size limit | Retry over TCP before classifying |

Wildcard-safe guard, all of it required:

- A candidate whose answer set and TTL equal the bogus signature is removed before it can become a positive example. This is the one failure that turns the loop into a self-reinforcing wildcard machine: a wildcard teaches the model that every token exists, and the next batch is built from that lesson.
- Score only at depths with a measured signature; a new depth means a new measurement, not inherited trust.
- An ambiguous depth stays `wildcard_echo` until the HTTP identity in Phase 5 separates it.
- Two-resolver consensus still applies to every name the loop calls confirmed. The loop proposes; Phase 4 and Phase 5 dispose.
- NODATA alone never confirms a name: a name with no A record is a name, not a host, until another record type or an HTTP answer lands.

Why this is not another wordlist pass: a wordlist pass is a fixed, finite enumeration whose net-new ceiling is the strings already written in the list. The response-guided loop changes the candidate distribution between batches from the zone's own answers, so it reaches combinations no distributed list contains and spends queries where the zone is showing structure. It is also less auditable by default, which is exactly why every batch, its rule provenance, and its answers go into the ledger.

**The same oracle at the HTTP layer: CORS-origin brute.** An app that returns `Access-Control-Allow-Origin` only for a known origin is a subdomain oracle that needs no DNS record at all. `ffuf` drives it, and `-ignore-body` keeps each request at the cost of a header read:

```bash
ffuf -w dns-subdomains.txt -u http://confirmed-host-or-ip \
  -H 'Origin: http://FUZZ.example.com' -mr 'Access-Control-Allow-Origin' -ignore-body
```

- An app that reflects any origin gives a 100 percent hit rate and is therefore worthless. Run one bogus origin first, exactly like the bogus-name wildcard probe, and discard the oracle if the bogus origin reflects.
- A hit is evidence about a name the app already knows, so its state is `candidate` until Phase 4 and Phase 5 confirm it. A name with a CORS hit and no DNS record is a vhost-only name, which belongs to `recon-vhost-fuzzing`.
- The same response says the origin is trusted by the app. That is input for `cors-misconfiguration`, not a subdomain asset, and it is recorded separately from the name.

**Vhost brute force is a different skill.** `ffuf -u http://<ip> -H 'Host: FUZZ.example.com' -w wordlist -ac` enumerates vhosts on an address, not names in a zone; `-ac` auto-calibration is the whole technique, because a default vhost matches every Host header without it. Those hosts have no DNS record, so they never enter this skill's canonical list. Confirmed IPs are handed to `recon-vhost-fuzzing`, which owns the sweep and its false-positive control.

### 3. Inactive and historical DNS names as a first-class source

A name that no longer resolves is not a dead end. It is a name the org once provisioned, and its backend often still listens on the address it last used: the vhost is still configured, the load balancer rule is still there, the application is still running because nobody decommissioned it. Retired surface is frequently the shortest path to an application with no current DNS defence. Treat history as a source equal to the ladder, not as a footnote to passive DNS.

| Source | What it gives | Caveat |
|---|---|---|
| SecurityTrails `include_inactive=true` | Names the provider once saw | Inactive means the provider stopped seeing it, not that the org decommissioned it |
| VirusTotal historical resolutions | Name to address over time | Resolution history, not an authoritative zone |
| OTX `passive_dns` | Hostname and address pairs with first and last seen | Provider visibility only; high trawl volume |
| Censys and banner-index history | Hosts that presented the target certificate or banner | Index lag; the same address may have changed tenant |
| CT without `exclude=expired` | Names that had a certificate and lost it | A certificate name may never have resolved |
| `recon-archive-intel` | Hosts and URLs in captures | A capture shows the past, not the present |

Provider caveats that change the reading: passive DNS is what a resolver-side observer saw, so a name nobody happened to query can be perfectly alive; providers differ in observation window and record-type coverage, so a name absent from one is not absent from all; and an inactive flag is a statement about the provider's observations, never about the zone. The pivot graph and the exact query syntax for these providers live in `recon-asset-discovery` and its pivot cookbook; this skill consumes the names.

How to verify a name that does not resolve today:

```bash
# 1. Resolve it. A NOERROR/NODATA answer is more interesting here than NXDOMAIN.
dnsx -l historical_names.txt -a -aaaa -cname -resp -silent -json -o historical_resolve.jsonl

# 2. Ask the last-known backend directly, with the name pinned to the recorded address
while IFS=$'\t' read -r NAME IP; do
  curl -sk --resolve "${NAME}:443:${IP}" "https://${NAME}/" -o /dev/null \
    -w "${NAME}\t${IP}\t%{http_code}\t%{size_download}\t%{redirect_url}\n"
done < historical_name_ip.tsv | sort -u > historical_live.tsv

# 3. TLS identity, for the names that still resolve; tlsx reads the certificate the vhost presents
tlsx -l historical_names.txt -san -cn -silent -json -o historical_tls.jsonl
```

For a name with no DNS record, TLS has to be driven through the pinned address and SNI, the same way as the curl call above: a client that resolves the name itself cannot reach a name with no DNS answer. A certificate that names the historical host, or an HTTP identity that matches a confirmed host, proves the vhost is still configured even though the name is dead in DNS.

Rules:

- A non-resolving name is a candidate, not a dead end. It is `historical`, never `confirmed`, and it is never registered: the handoff rule against widening scope to an unvalidated host already forbids it.
- A backend that answers on the legacy address is evidence about the backend, not about the name. The name still does not resolve, so testing it means testing the address's vhost, which belongs to `recon-vhost-fuzzing`.
- A dangling CNAME to a provider that no longer claims the name goes to `subdomain-takeover`; that path is why historical names are worth a pass even when nothing answers.
- Record the provider and the last-seen date per name. A retired name that comes back live in a later task is a fact with history, not a duplicate.

### 4. Chaos/ProjectDiscovery corpus as a pre-index diff

Chaos is a pre-indexed corpus of subdomains for public programs. When the target is public, the corpus is a free baseline of what the internet already knows, and the value is not the names, it is the diff.

```bash
# One-time: the index lists every dataset with program name and last update
curl -s "https://chaos-data.projectdiscovery.io/index.json" \
  | jq -r '.[] | [.name, .program_url, .last_updated] | @tsv' | head

# The target's dataset, when the program is public; chaos-client needs CHAOS_KEY in the environment
chaos -d "$APEX" -silent | sort -u > src_chaos.txt

# API form when the CLI is absent; the free key is issued to verified hunters in the cloud dashboard
curl -s -H "Authorization: ${CHAOS_KEY}" "https://dns.projectdiscovery.io/dns/${APEX}/subdomains" \
  | jq -r '.subdomains[]?' | sed "s/$/.${APEX}/" | sort -u
```

Use the diff, not the list:

```bash
comm -23 <(sort -u src_chaos.txt) <(sort -u canonical.txt) > diff_corpus_only.txt
comm -13 <(sort -u src_chaos.txt) <(sort -u canonical.txt) > diff_ladder_only.txt
wc -l diff_corpus_only.txt diff_ladder_only.txt
```

- Corpus-only names are the ladder's blind spot: a name another hunter already had, that your sources missed, means a source or parser in the ladder is thin. Chase the source that should have produced it instead of just adding the name.
- Ladder-only names are net-new discovery and the value this run added. Count them against the pre-canonicalization dedup pull, like every other net-new count.
- A missing dataset is not an empty result. Private programs have no Chaos dataset, and "no dataset" and "dataset with zero names" are different facts.
- The corpus is a snapshot with an update date; a name in it may be retired today. It seeds resolution, never confirmation.
- Keyless access is rate limited. The free key for verified hunters raises the limit; record it as a configured key and never paste it into a command or a prompt.

### 5. CT-log streaming

The crt.sh and certspotter pulls are history. The live stream is the near future: a background watch on the certificate-transparency firehose delivers every name issued for the apex during the phase, usually hours before the name resolves and days before any engine crawls it.

```bash
# Start at the top of the phase, as a background job, so the watch window covers the whole run
APEX=example.com
certstream --json 2>/dev/null \
  | jq -r --unbuffered --arg sfx ".${APEX}" \
      'select(.message_type == "certificate_update")
       | .data.leaf_cert.all_domains[]?
       | select(endswith($sfx))' >> ct_stream.txt &
CT_PID=$!

# ... ladder, resolution, permutations, historical pass ...

kill "$CT_PID" 2>/dev/null
sort -u ct_stream.txt > src_ctstream.txt
```

- The stream carries wildcard SANs as `*.example.com`. Canonicalize them like any other source: Phase 2 strips the `*.` and keeps the remainder only when it is a valid label-suffix.
- CT sees names before DNS does. A stream hit is a candidate whose first seen is seconds old, and resolving it immediately often returns NXDOMAIN because the certificate is issued before the name is deployed. Record it and re-resolve it in the next pass instead of concluding it is dead; pending names are part of the handoff.
- The stream is global and high volume. Filter in the consumer and keep only matching lines; do not store the raw firehose in the task workspace.
- An absent stream hit proves nothing. The stream shows new issuance only, so a name issued before the watch started is invisible to it; the ladder's CT pull covers that side and the stream covers this window. Multiple logs and multiple watchers mean duplicate events for one certificate, so dedup by name after the window, never inside it.
- If the installed client does not emit this message shape, check one message before scripting the filter. A changed shape is a broken consumer, not an empty stream.

### 6. Resolver pool discipline

DNS brute force fails through the resolver pool far more often than through the wordlist, and it fails silently. A bulk tool writes a hit file, not an error file: a dead, throttled, filtering, or hijacking resolver simply stops contributing useful answers, and the result is a shorter list that looks like a real one. That is a false negative with no signal, and the fix is a control set, not a bigger wordlist.

Validate before spending the wordlist:

```bash
# Control set: confirmed names that must answer, plus names that must not
dnsx -l confirmed_seed.txt -a -resp-only -silent -duc | head -20 > control_good.txt
: > control_bogus.txt
for i in 1 2 3; do echo "zz$RANDOM$i.${APEX}" >> control_bogus.txt; done

while read -r R; do
  GOOD=$(dnsx -l control_good.txt -r "$R" -a -resp-only -silent -duc | wc -l)
  BOG=$(dnsx -l control_bogus.txt -r "$R" -a -resp-only -silent -duc | wc -l)
  printf '%s\tgood=%s\tbogus=%s\n' "$R" "$GOOD" "$BOG"
done < resolver_candidates.txt | tee resolver_control.tsv
```

Keep a resolver only when every good control answered and the bogus controls answered consistently with the measured wildcard signature. Drop it when it answers the good controls only partially, answers a bogus control with an address outside the signature (NXDOMAIN hijack or a parking page), returns SERVFAIL or REFUSED for the apex, or times out on the control set. The good controls are names already confirmed in Phase 4, never assumed names: an assumed control that does not exist invalidates the whole test.

Build the pool rather than scraping one: `dnsvalidator` against a public resolver list, or a published trusted list vetted with the control set. Poisoned and hijacking public resolvers manufacture wildcard hits, which is the top cause of fake subdomains in bulk enumeration; dead resolvers do the opposite and hide real ones.

Roles, and why these are different tools:

| Tool | Role | Why this one |
|---|---|---|
| massdns | Raw throughput against a resolver file | Fastest bulk resolver and it writes the full answer per name, so the wildcard signature and CNAME chains survive; it has no wildcard logic of its own |
| puredns | massdns wrapper with wildcard filtering | Cleans the wordlist, resolves, then validates hits against the wildcard signature in a second pass; its wildcard handling is the reason to prefer it over raw massdns |
| shuffledns | ProjectDiscovery massdns wrapper | Same resolver file, wildcard handling with `-wd`, and output that feeds the rest of the ProjectDiscovery pipeline |
| dnsx | Full record JSON and confirmation on small lists | The record set Phase 5 needs; not the bulk tool |

```bash
# Bulk, answer state preserved, wildcard filtering after the fact
massdns -r resolvers_validated.txt -t A -o S -w massdns_out.txt candidates.txt
# Wildcard-filtered brute, the default for a wordlist pass
puredns bruteforce wordlist.txt "$APEX" -r resolvers_validated.txt -w pure_out.txt
# Same job inside the ProjectDiscovery pipeline, wildcard flag explicit
shuffledns -d "$APEX" -w wordlist.txt -r resolvers_validated.txt -wd "wildcard.${APEX}" -o shuff_out.txt
```

Rate and false-positive control: keep concurrency and `-t` moderate because public resolvers are shared and rate-limit per source address; rotate across the validated pool; and keep a small trusted pool separate from the bulk pool for confirmation, because a resolver that answers under load is not a resolver that is trustworthy. Re-run the control set at the end of the pass: a pool healthy at the start can be throttled by the middle of a long wordlist, and the last third of the pass is then untrusted without saying so.

Why a bad pool produces false negatives, stated once: the bulk tool reports answers, not failures. Nothing in the output distinguishes "the name does not exist" from "no resolver answered me". The visible result is a shorter hit file, and the honest reading is "this pass is untrusted", not "these names do not exist". The control set is the only evidence that a negative is real.

### 7. Signed-zone walking, and the NSEC3 opt-out caveat

A DNSSEC-signed zone that refuses AXFR can still be walked. NSEC hands out plaintext owner names in the denial chain; NSEC3 hands out hashes of them, which is enumeration followed by cracking.

```bash
# Which one is the zone using? A random name gets a signed denial of the zone's kind
dig @<ns-ip> "zz$(head -c6 /dev/urandom | xxd -p).${APEX}" A +dnssec +norecurse
# Polite NSEC3 walk; a large zone is many queries against one authoritative server
n3map -3p -o "${APEX}.zone" --limit-rate 20/s <ns-ip> "$APEX"
# Hashed owner names become names
n3map-hashcatify "${APEX}.zone" "${APEX}.hashcat"
hashcat -m 8300 "${APEX}.hashcat" wordlist.txt
```

- NSEC3 opt-out is the caveat that matters: unsigned delegations are omitted from the chain, so a completed walk is still incomplete, and names under opt-out delegations never appear. Never report a finished walk as a complete zone.
- A hash is not a name. Without cracking, an NSEC3 record proves a delegation exists, not what it is called; keep the hash and the failed crack in the ledger rather than turning it into a candidate.
- Rate limit the walk (`--limit-rate 20/s` is a sane starting point). A large zone means a lot of queries against the organization's own nameserver, which is both a policy question and an availability one.
- A walk result is a candidate list, not a resolved one. It goes through Phase 4 and Phase 5 like any other source, and a name that only exists as a signed owner name is `candidate` until it answers.
- Per-nameserver AXFR and denial behaviour differ: a `REFUSED` or lame answer from one NS is a lead, not proof about the zone. Record which server was asked for every negative.
- The pivot graph for zone walking, delegation checks, and the tooling around them lives in `recon-asset-discovery`; this skill owns only the names the walk produces.

### 8. Stop criteria for both loops

The Phase 6 criteria still apply. These extend them, and each loop stops on the first that is true:

1. Fixed point: a full pass adds zero net-new confirmed names after the Phase 5 wildcard filter. For the learned-pattern loop, a pass that only re-confirms names already in the set is the same thing.
2. Round cap: at most three learned-pattern rounds and at most three response-guided batches, or the count `recon-plan` declares, whichever is smaller.
3. Budget: the loop's share of the DNS-query budget is spent.
4. Nothing left to vary: no rule slot has an unspent vocabulary item supported by two confirmed names, and the last batch added no token to the confirmed set. "The model might still learn" is not a criterion.

Ledger, required for both loops:

| Field | Why it is required |
|---|---|
| Loop name and pass or batch number | Makes a partial run legible and resumable |
| Rules or model version, and the seed set | The generation is reproducible only with these |
| Candidates generated, resolved, confirmed | Yield per round, so the next run skips a spent family |
| Wildcard signature in force per depth queried | The filter that decided every hit |
| Stop criterion hit, with the evidence line | Turns "we stopped" into a checkable claim |
| Unrun families and untouched slots | The deliverable includes what was not run |

An unrun family is part of the deliverable: write it into the closing fact with the reason, so the next run continues from it instead of rediscovering the same grammar.

## Service intel sources

`service_intel` gives the subdomain ladder additional passive sources without
exposing keys: `securitytrails` with a domain returns the apex record plus
subdomains, `shodan` with a domain returns its DNS records, `netlas` with
`domain:<apex>` returns indexed domains and responses, and `leakix` with a domain
returns exposed service events. Query each at most once per apex per run, feed the
names through the same canonicalization and cross-source dedup rule below, and
treat a quota error as "source unavailable" in the per-source accounting (not as
"no subdomains"). Do not loop on quota errors, and do not paste keys anywhere.

## Pipeline

1. Passive ladder, one file per source, then canonicalization. This is the baseline set.
2. Dedup the baseline against prior assets. Resolve the remainder; apply wildcard filtering and proof. Confirmed names enter the master list.
3. Classify confirmed names: CDN versus origin by IP range and headers (`cf-ray`, `Server: AkamaiGHost`, `via: 1.1 varnish`, `x-amz-cf-id`), environment bucket by naming convention (dev, staging, qa, demo, prod, internal, service, content, mail, identity).
4. Permute the confirmed names, resolve, prove, add net-new names. Repeat on net-new names only, under the stop criteria above.
5. Harvest SANs from every confirmed TLS host, add net-new names, and run one more resolution pass.
6. Run Phase 7: infer the naming grammar from the confirmed set, generate candidates from the rules only, then run the response-guided batches and the CORS oracle. Each loop stops at its fixed point or round cap with the ledger written (Phase 7.8).
7. Run the historical pass: resolve the inactive names, then probe the last-known address and vhost directly (Phase 7.3). Historical names stay out of the asset store.
8. Hand off, then run the record pass: counts per source, per environment, and the unrun work.

The Chaos pre-index (Phase 7.4) is pulled before step 1 and its diff is computed after step 2; the CT watch (Phase 7.5) is started as a background job before step 1 and collected before the handoff, so it covers the whole phase; the signed-zone walk (Phase 7.7) runs whenever Phase 1.3 shows a signed zone with no AXFR.

## Budgeted Termination

Stop when one of these is true, and write which one into the fact:

- Every passive source in the ladder has run once and is recorded as used or unavailable.
- Every wordlist tier has run against the apex and confirmed branches, and one full permutation-to-resolution pass added zero net-new canonical names.
- The `recon-plan` budget is spent: wall-clock, DNS-query cap, or per-source call cap. Record the wordlists, branches, and pass number that did not run.
- Both Phase 7 loops reached their fixed point (a pass adds zero net-new confirmed names after wildcard filtering) or their round cap, with the ledger from Phase 7.8 written.
- The historical pass, the pre-index diff, and the signed-zone walk each ran or are recorded as not run, with the reason and the provider or nameserver used.

Default caps until `recon-plan` declares a phase budget: one page per CT source per apex, five VT pages, one brute pass per branch per tier, and permutations bounded by the pass rule rather than by a raw candidate count. Phase 7 adds to that: three learned-pattern rounds, three response-guided batches, one historical pass, one signed-zone walk, and one CT watch per apex started at the top of the phase.

Do not stop because the list "looks big" or because two sources agree. Do not stop because a pass produced only a few names: the next pass is where the long tail and internal conventions sit. Do not keep running a source that failed twice: record it unavailable and spend the budget where it resolves.

## Handoff

- `insert_assets`: register only confirmed names. `type=subdomain` with `domain` (canonical name), `record_type` (A, AAAA, CNAME), and `record_value` (addresses or CNAME target). `type=ip` with `ip` and `bound_domains` for addresses that several confirmed hosts share. Later skills register the `service` and `endpoint` assets those hosts expose.
- `insert_assets` auto-scopes the exact host it is given. That is why a passive-only name, a wildcard echo, or a historical name must never be registered: it would widen the task's authorization boundary to a host that was never validated. Ambiguous names stay in the output record and in the fact.
- `record_fact`: one fact for the enumeration conclusion with the asset ids. Include the canonical count, which sources ran and which failed, the wildcard signature, the naming convention inferred, and the unrun remainder. Negative results belong here: "source X unavailable", "no wildcard on the apex", "permutation pass 2 added nothing".
- Do not write a private `subdomains.jsonl` and call the enumeration finished. The asset store is the inventory and facts are the notes; the output record below is evidence.

## Output Record

One JSONL record per canonical name, kept as the phase artifact:

```json
{"name":"api-internal.example.com","canonical":"api-internal.example.com","sources":["crtsh","otx","subfinder","permutation"],"first_seen":"2025-01-14","last_seen":"2026-04-02","record_types":["A","CNAME"],"ips":["203.0.113.45"],"cname_chain":["internal-lb.us-east-1.elb.amazonaws.com"],"wildcard_signature_match":false,"environment_guess":"internal","cdn_fronted":false,"state":"confirmed","http_probe":{"status":403,"title":null}}
```

`state` is one of `confirmed`, `candidate`, `historical`, `wildcard_echo`, `rejected`; only `confirmed` reaches `insert_assets`.

## Evidence Bar

| Claim | Minimum evidence |
|---|---|
| Name confirmed | Resolution from two independent resolvers, answer outside the wildcard signature, and the resolution command in the fact |
| Name is a real vhost, not wildcard | DNS signature plus distinct HTTP identity or explicit TLS SAN |
| Wildcard exists at this depth | Three bogus names answered with the same answer set and TTL, recorded |
| Source ran | The source file exists with its command line; zero-byte output plus a recorded error means unavailable, not empty |
| Source unavailable | The failing command plus its error or quota message |
| Name is net-new | It is absent from the pre-canonicalization dedup pull from `list_assets` |
| Permutation loop exhausted | The last pass produced zero net-new confirmed names, with the pass number recorded |

## Pitfalls

- Wildcard noise makes an unvalidated result file useless; validate every ambiguous hit before counting it.
- A wildcard at the apex does not clean child branches, and a clean apex does not prove a wildcard deeper down. Probe each depth.
- Stale passive data: an archived name may not resolve today. It remains a candidate, never a confirmed asset.
- Shared infrastructure: a random tenant name under a shared PaaS domain is not the target's subdomain. The strict-suffix rule keeps it only when it is under an in-scope apex; a `*.co.uk` style public suffix is not an apex unless the program says so.
- Wildcard certificates hide names, and private-CA SANs never reach CT logs; each direction needs the other.
- IDN names appear as `xn--` in DNS and as Unicode elsewhere; keep one form or dedup fails.
- Resolver cache and geo-DNS produce divergent answers; require multi-resolver consensus.
- CDN edge IPs make every host look identical; classify before scanning IPs.
- SPF `include:` can point out of scope; record those domains as related infrastructure and confirm scope before probing them.
- A `NOERROR` answer with no records is not a resolution; an empty answer set from a wildcard zone is the wildcard talking.
- `dnsx -d` requires a wordlist; use `-l` for a fixed name list and `-d ... -w ...` only for brute force. Mixing them silently resolves nothing.

## Composes With

- `recon-plan` - scope contract, budget, and the stop rule this phase spends.
- `recon-passive-intel` - engine dorking that produces host candidates; this skill consumes the extracted names.
- `recon-archive-intel` - archived hostnames and URLs, plus the `recon_run` archive sources.
- `recon-code-leaks` - hostnames and internal names from forges, pastes, and CI configs.
- `recon-vhost-fuzzing` - HTTP-layer validation of wildcard-ambiguous hits and vhosts with no DNS record.
- `recon-asset-discovery` - pivot graph, provider syntax, and origin-history tooling for the historical, pre-index, and signed-zone sources Phase 7 consumes.
- `recon-port-service-analysis` - confirmed names get port and service enumeration.
- `recon-asn-network-mapping` - resolved IPs seed ASN and CIDR expansion.
- `recon-cloud-storage` - CNAMEs to storage endpoints; the bucket is the real target.
- `recon-content-discovery`, `recon-information-disclosure` - path and disclosure enumeration on each confirmed host.
- `js-analysis` - bundles yield hostnames and API bases for the derived-seed pass.
- `subdomain-takeover` - dangling CNAME hits from active resolution.
- `fast-recon` - runs first on each confirmed host and can end the run early.

## Exit Criteria

- Every source in the ladder has a file or an explicit unavailable record, and per-source counts are written.
- Canonicalization ran through the script on all source files; the rejected count per source is explained.
- Dedup against prior assets ran before resolution; the net-new count is recorded.
- Every candidate has a state; only confirmed names are assets, each with a fact anchored to it.
- The wildcard signature is recorded per depth, and every ambiguous hit has a verdict from the DNS/HTTP/TLS matrix.
- The permutation loop stopped under a named criterion, with the pass count and unrun families recorded.
- Both Phase 7 loops stopped under a named criterion with the round ledger written; every historical name and signed-zone hit has a state and a source.
- The closing fact states the budget spent, the naming convention inferred, and what remains unrun.
