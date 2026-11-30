---
name: recon-asn-network-mapping
category: reconnaissance
description: "Map an organisation's network footprint by attribution rather than guessing: seed-IP attribution across two registries, org-name normalisation, ASN and prefix enumeration, address-space budgeting and sampling, PTR and certificate pivots, host-header discrimination, and the insert_assets/record_fact handoff with an explicit in-scope verdict."
depends_on: [recon-plan, recon-subdomains]
---

# ASN-Based Network Mapping

An organisation announces its self-hosted space in BGP. One known IP leads to an ASN, an ASN to a holder, the holder to sibling ASNs, and those to prefixes whose IPs are mostly routers, mail relays, and NAT - with a small number of unannounced public-facing applications that no subdomain list, no certificate-transparency query, and no scope page ever named. Those are the targets.

The walking is cheap and mechanical. The skill is attribution and scope: deciding whether an ASN actually belongs to the target, how much of the space the budget can genuinely cover, and which discovered hosts may legally be probed. A misattributed ASN turns into an out-of-scope scan; an unsampled /16 turns into a fabricated coverage claim.

## When to Use

- The target owns self-hosted infrastructure, or an in-scope resolved IP sits in a non-cloud range.
- The scope names a CIDR, an ASN, or "any asset owned by the company".
- Passive recon produced IPs but the organisation's full network is unknown.
- A CDN-fronted host needs an origin candidate, which more often sits in the org's own ASN than in a cloud range.
- Shadow IT, M&A leftovers, or deprecated infrastructure is suspected.
- A certificate, PTR record, or banner named an internal hostname whose owning network is unknown.

## Inputs and preconditions

| Input | Source | Required |
|---|---|---|
| At least one IP confirmed to belong to the target | `recon-subdomains`, `recon-port-service-analysis` | yes |
| Legal names: primary, parent, subsidiaries, prior names | program page, marketing, press, `program-intelligence` | yes |
| Scope rule for IPs and networks | program policy, `recon-plan` | yes |
| Budget: ASN count, prefix count, IP probe cap, wall-clock | `recon-plan` | yes |
| Prior walk facts for the same org | exploration graph | no, used for dedup |
| Optional provider keys for certificate or banner indexes | `recon-passive-intel` | no |

Precondition: an in-scope IP or an explicit "any asset owned by the company" clause. Without one, ASN walking produces unattributed ranges that cannot be probed. When scope says only hostnames, this skill produces candidates and facts, and probing waits for scope.

## Attribution and scope rules

Scope is an allowlist. Attribution never widens it:

- A range owned by the org is a lead until the program's scope includes IPs or "anything owned". A host found by ASN walking that the program did not authorize stays a fact in `detail`, never a probe target and never an asset registered with `insert_assets` (that call auto-scopes the exact host and silently widens the task boundary).
- Two independent sources must agree before an ASN is attributed: registry data (RDAP) and routing data (RIPE Stat / PeeringDB / HE) are independent. A name similarity alone is a lead, not attribution.
- Cloud-provider ASNs are not the org's network. An org hosting in AWS "owns" its instances, not the AWS ASN; switch to certificate, favicon, or banner pivots (`recon-passive-intel`) instead of walking the provider's millions of addresses.
- Leased and transferred ranges: when registry org and routing holder disagree, treat the range as not target-owned until the program or the certificate evidence says otherwise.
- Subsidiaries, acquired brands, and sister companies are out of scope unless the program lists them. Their ASNs are useful leads for a scope question to the program, not targets.

Rate and safety:

- PTR, certificate, and HTTP probes are traffic to the target even when they look passive. Confirm scope and rate first; `dnsx`-based PTR against public resolvers is resolver-facing, while `nmap`/`httpx`/`curl` probes hit the target.
- Rate ceilings: `dnsx -t 100` for PTR, `nmap -T4 --max-retries 1 --host-timeout 2m` per wave, `httpx -rl 50`, and never more than one wave per minute on a shared range.
- No exploitation and no authentication attempts from this skill. Certificate, PTR, and banner collection are read-only.

## The recording contract

1. `insert_assets` - one batch per attribution wave: `type: "ip"` with `ip`, `bound_domains`, `open_ports` when known; `type: "subdomain"` with `domain`, `record_type`, `record_value` for names confirmed by forward resolution; `type: "service"` for confirmed listeners. Never register a PTR-only name as a subdomain: reverse DNS alone is an operator claim.
2. `record_fact` - one fact per ASN walk: the seed IP, the attribution chain with both sources, every ASN accepted or rejected and why, prefixes with the IP count, the probe cap and sampling rule, hosts discovered with their verdict, and what was not probed. `confidence: observed` for an address seen answering, `inferred` for a name from a PTR or certificate alone.
3. `add_intent` - `asset_ids` of the hosts worth testing, `parent_ids` of the facts that justify them, `vuln_class`, `cost_units`. An unannounced admin host is an intent for `recon-information-disclosure`; an origin candidate is an intent for `recon-vhost-fuzzing` or `recon-port-service-analysis`.
4. Dedup: `anew` every ASN, prefix, IP, and hostname into its own ledger (`asns.txt`, `prefixes.txt`, `ips_seen.txt`, `names_seen.txt`) before the next phase. A second pass over the same org reuses the ledgers, does not re-query the same registry rows, and counts only net-new results.

Do not keep a private host file as the deliverable. The graph is the deliverable; the ledgers are working state. Workers do not see coverage - do not chase the number, finish the walk and write the fact.

## Pipeline at a glance

| Phase | Question | Gate to continue |
|---|---|---|
| 1. Attribute the seed | Which ASN and holder own the seed IP, per two sources? | Two independent sources agree, or the seed is dropped |
| 2. Normalise the org and find ASNs | Which ASNs does the whole org name set own? | At least one candidate passes the plausibility filter |
| 3. Enumerate prefixes | Which announced prefixes belong to each accepted ASN? | Prefixes resolve to the holder; cloud ASNs branch to pivots |
| 4. Budget and sample the space | How much of this can the budget actually cover? | The cap and sampling rule are written down |
| 5. PTR sweep | Which addresses have reverse DNS that names the org? | Forward-confirmed names found, or the range is dark |
| 6. Certificate pivot | Which certificates present target names or org identity? | SANs under the parent domain, or org subjects |
| 7. Host-header discrimination | Which IPs route by Host to a target application? | Differential response against a bogus-Host baseline |
| 8. Categorise, register, close | What did the walk discover, and what enters the graph? | Assets and facts written, remainder named |

## Phase 1 - Attribute the seed IP

Goal: establish the owning ASN and holder from two independent registry views, with the disagreement rule stated.

```bash
SEED=203.0.113.10
# Registry view 1: RDAP (the RIR's structured record)
curl -sL "https://rdap.org/ip/$SEED" \
  | jq '{handle, name, startAddress, endAddress, country, remarks: .remarks}' > rdap_seed.json

# Routing view: which prefix is announced and by which ASN
curl -s "https://stat.ripe.net/data/network-info/data.json?resource=$SEED" \
  | jq '{prefix: .data.prefix, asns: .data.asns}' > route_seed.json

# Holder and ASN name from routing data
curl -s "https://stat.ripe.net/data/as-overview/data.json?resource=AS64500" \
  | jq '{holder: .data.holder, announced: .data.announced}'
```

Gate: continue when the RDAP record and the routing view name the same ASN or an ASN held by the same organisation. Two disagreeing ASNs (lease boundary, recent transfer, anycast) are a stop for attribution: record both, treat the range as ambiguous, and do not walk it. If RDAP is unavailable, RIPE Stat `whois` (`https://stat.ripe.net/data/whois/data.json?resource=<ip>`) is the second registry view.

Failure modes: RDAP bootstrap redirects need `-L`; some RIRs return minimal records for legacy space, in which case the whois view is the fallback. An IP inside a cloud range attributes to the provider - record "cloud ASN, target not attributable at IP layer" and go to Phase 6/7 pivots.

Fallback: no network to `rdap.org` - query the RIR RDAP host directly (`rdap.arin.net`, `rdap.ripe.net`, `rdap.apnic.net`, `rdap.lacnic.net`, `rdap.afrinic.net`) by the seed's region; if no registry is reachable, the walk cannot start - record the blocker.

Artifact: `attribution_<seed>.json` (two sources, agreed ASN, holder, prefix).

### Announced, allocated, and assigned are three different claims

The walk depends on telling them apart, because each one answers a different question and only one of them permits attribution:

| Claim | Source | Meaning for this skill |
|---|---|---|
| Allocated | RDAP (`startAddress`/`endAddress`, handle, status) | the RIR assigned the block to a holder - ownership evidence |
| Announced | RIPE Stat `announced-prefixes`, HE, BGP | the block is routed now, by that ASN - liveness evidence |
| Assigned to a customer | RDAP remarks/entities, often absent | the block may be a lease; the holder may not be the user |

A block can be allocated to the org and announced by its upstream, allocated to an ISP and announced by a customer ASN, or allocated and not announced at all. The attribution bar is that both the allocated record and the announced ASN point at the same holder or its documented parent/subsidiary. When they diverge, the range is a lease/transit case: write both, treat it as not target-owned, and do not walk it.

## Phase 2 - Normalise the organisation and find ASNs

Goal: expand one legal name into every spelling and corporate identity the registries can search, then collect candidate ASNs.

Variant rules: strip suffixes (`Inc`, `LLC`, `Ltd`, `GmbH`, `BV`, `Pty Ltd`), add common ones (`Holdings`, `Group`, `Cloud Services`), handle punctuation and casing, add prior names from M&A and the parent/subsidiary pair. Write the variants down before querying, so the sweep is auditable.

```bash
ORG_VARIANTS=("Target" "Target Inc" "Target Holdings" "Target Group" "OldCo Inc")
> asn_candidates.tsv
for V in "${ORG_VARIANTS[@]}"; do
  Q=$(python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1]))' "$V")
  # PeeringDB org -> networks -> ASNs (documented API, no key for reads)
  ORG_ID=$(curl -s "https://www.peeringdb.com/api/org?name__contains=$Q" \
           | jq -r '.data[0].id // empty')
  [ -n "$ORG_ID" ] && curl -s "https://www.peeringdb.com/api/net?org_id=$ORG_ID" \
    | jq -r '.data[] | [.asn, .name, (.irr_as_set // "")] | @tsv' >> asn_candidates.tsv
  # RIPEstat resource suggestions for the same string. Verify the selector once on the
  # first response; a registry that changes its shape silently yields zero rows, which
  # is a source failure, not an absence of ASNs.
  curl -s "https://stat.ripe.net/data/searchcomplete/data.json?resource=$Q" \
    | jq -r '.data.categories[]?.suggestions[]? | select(.type=="asn") | [.value, .description] | @tsv' \
    >> asn_candidates.tsv
  sleep 1
done
sort -u asn_candidates.tsv | anew asns.txt
```

Cross-source: for each candidate, pull the ASN object from RDAP (`https://rdap.org/autnum/<asn>`) and the holder from RIPE Stat `as-overview`; drop candidates whose holder is unrelated. When a source is blocked or returns an HTML challenge, render it with `browser_session` and read the same table, or skip that source and say so.

Plausibility filter (write the decision, not just the result):

- Keep ASNs whose holder matches a variant, including subsidiaries and defunct brand names.
- Keep small/regional ASNs that a third-party index missed - they are often the unannounced infrastructure this skill exists to find.
- Drop ASNs whose holder is a hosting provider, ISP, or unrelated company; a lease is not ownership.
- Flag implausible country or name mismatches for a second check rather than silently dropping them.

Gate: continue when at least one ASN passes and is attributed to the org. Zero accepted ASNs from a full variant sweep means the seed is cloud- or ISP-hosted: record it and branch to Phase 6/7 with the seed's certificate/domain evidence.

Failure modes: PeeringDB `org` search matches the wrong company (its match is substring-based) - verify the org's website/ASN set before accepting. RDAP autnum records can be sparse; RIPE Stat `as-overview` is the more reliable holder source in RIPE space.

Fallback: no PeeringDB - RIPE Stat `searchcomplete` plus `as-overview` confirmation; no RIPE Stat - HE (`https://bgp.he.net/search?search%5Bsearch%5D=<variant>&commit=Search`, HTML) via `curl` then `browser_session` if challenged; a registry outage is a fact, not a zero result.

Artifact: `asns.tsv` (asn, name, holder, source pair, accept/reject reason).

## Phase 3 - Enumerate prefixes per accepted ASN

Goal: every announced prefix that belongs to each accepted ASN, cross-checked so a BGP-view gap is not read as no infrastructure.

```bash
> prefixes_raw.txt
while IFS=$'\t' read -r ASN NAME HOLDER; do
  curl -s "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS${ASN}" \
    | jq -r '.data.prefixes[].prefix' >> prefixes_raw.txt
  sleep 1
done < asns.txt
sort -u prefixes_raw.txt | anew prefixes.txt

# Cross-check the routing table view for the same ASN (HTML, parse the /net/ links)
curl -s "https://bgp.he.net/AS64500" -H 'User-Agent: Mozilla/5.0' \
  | grep -oE '/net/[0-9.]+/[0-9]+' | sed 's|/net/||' | sort -u > he_64500.txt
```

Clean and classify before counting:

- Drop RFC1918 and other bogon ranges (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `127/8`, `::1`, `fc00::/7`, `fe80::/10`) - they appear in some registry views as noise.
- Drop prefixes announced by an upstream or transit provider when the RDAP holder is not the org; a route can exist without ownership.
- Flag cloud, CDN, and anycast ranges as "not target-owned at IP layer" and route those assets to Phase 6/7 pivots instead of scanning.
- Keep small prefixes (`/24` and smaller) high on the priority list: dedicated servers and appliance management live there more often than in the big aggregates.

Gate: continue when at least one prefix is plausibly org-owned and routable. If every prefix is cloud/CDN, the ASN phase is done and the pivots carry the rest of the walk - record that verdict.

Failure modes: registry prefix lists lag routing; HE and RIPEstat disagree exactly where a transfer is in flight - prefer current routing data for liveness and RDAP for ownership, and write the disagreement into the fact. A huge announced-prefix set for a hosting ASN is the cloud-provider case, not an org case.

Fallback: no RIPEstat - RDAP `autnum` entities plus HE; if both are unavailable, no prefix list can be produced and the walk stops with a blocker fact.

Artifact: `prefixes.txt` (canonical, classified) and `prefix_ownership_<asn>.json`.

## Phase 4 - Budget and sample the address space

Goal: state honestly how much of the space will be looked at, before looking.

```bash
python3 - <<'PY'
import ipaddress
total4 = total6 = 0
rows = []
for line in open('prefixes.txt'):
    p = line.strip()
    if not p: continue
    n = ipaddress.ip_network(p, strict=False)
    rows.append((p, n.num_addresses, n.version))
    if n.version == 4: total4 += n.num_addresses
    else: total6 += n.num_addresses
print("prefixes", len(rows), "v4_addrs", total4, "v6_addrs", total6)
for p, c, v in sorted(rows, key=lambda r: (r[2], -r[1])):
    print(p, c, "v%d" % v)
PY
```

The budget rule, written into the fact before probing:

1. The plan declares the IP cap for active probes (from `recon-plan`). Do not exceed it.
2. If the space is larger than the cap, sample: the first `/24` of every IPv4 prefix (first `/64` for IPv6), plus every prefix that has PTR or certificate evidence, plus every prefix that a hostname probe already points at. Record which prefixes and how many addresses were sampled.
3. Address count is not coverage. A walk that sampled 2,000 of 400,000 addresses reports "sampled 2,000 under the stated rule", never "covered the network".
4. IPv6 is its own sample: operators forget dual-stack listeners, so take the same rule over the AAAA-bearing prefixes rather than treating v6 as optional.

Gate: continue when the sample is expressed as a concrete IP list with a count. A walk that proceeds without this is unscoped scanning.

Failure modes: a single `/8`-sized aggregate will blow any cap - sample and say so. A prefix that expands to more addresses than Python's int can print as a count is still just a count; do not enumerate it. A mistaken RFC1918 entry in the list is filtered in Phase 3, not here.

Artifact: `ips_sample.txt`, `sample_rule.txt` (rule, counts, exclusions) - the rule file is part of the evidence.

### IPv6 is a second walk, not a checkbox

An org with an IPv6 allocation has two networks with different firewall histories, and the v6 side is routinely less maintained. Run the same pipeline over the v6 prefixes, with these differences:

- Sampling: a `/64` is one subnet regardless of how many addresses it holds, so take the subnet's first address and a few addresses already named by DNS or certificates. Never enumerate a `/64`.
- PTR: IPv6 reverse zones are sparse and often delegated to a different operator; a dark v6 PTR set says nothing about the host.
- Certificates and HTTP work exactly as on v4, and v6-only listeners do appear on hosts whose AAAA records were added later than the service.
- Firewall asymmetry is the finding: a service filtered on v4 and reachable on v6 is the same application behind a weaker boundary. Record the pair.

### Anycast and shared addresses

An anycast prefix answers from many locations with the same address, and a CDN or public resolver's anycast address belongs to the provider, not to the customer whose traffic it serves. Detect before probing: the address appears in a known CDN/resolver range, different vantage points return different certificates or PTRs, or the PTR names the provider. Treat anycast addresses as infrastructure of the provider: record the attribution, do not walk them as target space.

## Phase 5 - PTR sweep and forward confirmation

Goal: turn sampled addresses into candidate hostnames, and confirm them rather than trusting reverse DNS.

```bash
dnsx -ptr -l ips_sample.txt -resp -silent -t 100 -o ptr_raw.txt

# One IP first: confirm the output shape before parsing the whole file
dnsx -ptr -resp -silent -l <(head -1 ips_sample.txt)

# Extract ip -> name pairs, then forward-confirm every name (adjust the delimiter to
# the shape the single-IP run showed; dnsx prints the queried ip and the answer)
awk -F' \\-> ' '{print $1"\t"$2}' ptr_raw.txt | sort -u > ptr_pairs.tsv
cut -f2 ptr_pairs.tsv | sort -u > ptr_names.txt
dnsx -a -resp -silent -t 100 -l ptr_names.txt -o fwd.txt
```

Forward confirmation is the verdict, not a formality: match each name's A/AAAA answer against the IP that produced the PTR. A name that resolves to the same address is a confirmed name; a name that resolves elsewhere is either stale or a shared name and stays a lead. A name that does not resolve at all is a dangling PTR - a lead for `subdomain-takeover`, never a subdomain asset.

In-scope subdomain if and only if forward DNS resolves to the sampled IP. A PTR name that fails forward confirmation is `inferred` at best: stale zones and wildcard PTR records are common. A name that resolves outside the in-scope apex is related infrastructure, not a target.

Gate: continue when at least one forward-confirmed name exists, or the range is dark by PTR and the certificate pivot is the next move.

Wildcard PTR detection, before the range's PTR data is believed:

```bash
python3 - <<'PY'
import ipaddress, socket
net = ipaddress.ip_network("<prefix>", strict=False)
for ip in (list(net.hosts())[:5] if net.num_addresses <= 65536 else []):
    try:
        print(ip, "->", socket.gethostbyaddr(str(ip))[0])
    except Exception:
        print(ip, "-> none")
PY
```

Five addresses returning one identical name mean a wildcard reverse zone: discard the range's PTR claims and rely on certificates. Five unrelated names mean the PTR data is worth parsing.

Failure modes: resolver throttling - lower `-t`, rotate resolvers with `-r`, split the list. Private-resolver answers - a corporate resolver can answer for private space; use public resolvers and record which were used. IPv6 PTR names are sparse; a dark v6 range is normal, not a negative about the network.

Fallback: no `dnsx` - `python3` `socket.gethostbyaddr` per sampled IP with a small thread pool, at a far lower rate; it is the same query with worse ergonomics, and the evidence bar stays "forward-confirmed".

Artifact: `ptr_pairs.tsv`, `fwd.txt`, `confirmed_names.txt`.

## Phase 6 - Certificate pivot

Goal: name hosts and organisations without DNS: every TLS listener presents a certificate, and the SAN list names sibling hosts while the subject names the org.

```bash
# Bulk SAN harvest for the sampled TLS addresses
nmap -n -Pn -sT -p 443 -iL ips_sample.txt --script ssl-cert \
     --script-timeout 20s --host-timeout 2m -oX certs.xml

# Name a single certificate when the SNI is known
nmap -n -Pn -sT -p 443 --script ssl-cert \
     --script-args tls.servername=<candidate.example> <ip>
```

Parse the XML for subject CN, SAN list, issuer, and validity; a target-issued certificate on an IP in a sampled range is the strongest single pivot in this skill:

- SANs under the in-scope apex are subdomain candidates - feed them to `recon-subdomains` (they enter as candidates, not assets, until forward-resolved).
- Subject/SAN naming an internal CA or org identity confirms attribution where RDAP was thin.
- A certificate issued for a completely different domain is a shared-host signal: the IP is not dedicated, and the vhost differential must decide what the target serves.
- A certificate with a recent `notBefore` date shows the host is in use now; an expired one is a lead with a liveness question.

Gate: continue when certificates name target-related names or the org identity. Zero certificates on 443 across the sample means the range is not serving TLS from this vantage - record it and rely on Phase 5/7.

Failure modes: wildcard certificates flatten every SAN to `*.example.com` - the absence of individual names proves nothing. An IP without SNI may return a default certificate that belongs to another tenant: always record which name (or bare IP) was used as SNI.

Fallback: no `nmap` - `httpx -l ips_sample.txt -ports 443 -tls-grab -json` and read the TLS fields it reports; if TLS grabbing is unavailable, the HTTP `Server` header and redirect target still give a host hint.

Artifact: `certs.xml`, `cert_findings.tsv` (ip, subject, sans, issuer, dates).

Turn the XML into the one row per IP that the rest of the walk uses:

```bash
python3 - certs.xml > cert_findings.tsv <<'PY'
import re, sys, xml.etree.ElementTree as ET
root = ET.parse(sys.argv[1]).getroot()
print("ip\tport\tcn\tsan\tissuer\tnot_before")
for host in root.iter("host"):
    ip = next((a.get("addr") for a in host.findall("address")), "")
    for port in host.iter("port"):
        for s in port.iter("script"):
            if s.get("id") != "ssl-cert":
                continue
            out = s.get("output", "")
            def grab(label):
                m = re.search(label + r":\s*(.+)", out)
                return m.group(1).strip() if m else "-"
            print(ip, port.get("portid"), grab("Subject"), grab("Subject Alternative Name"),
                  grab("Issuer"), grab("Not valid before"), sep="\t")
PY
```

Certificate evidence decides three different things, and they are not interchangeable:

| What the certificate names | Conclusion | Action |
|---|---|---|
| A name under the in-scope apex | the IP serves target-related TLS | candidate subdomain, verify forward DNS |
| The org's registered name in the subject | attribution corroboration for a thin RDAP record | strengthen the fact, not the scope |
| A different organisation or tenant | shared/dedicated-host ambiguity | vhost differential decides; do not attribute the host |
| An internal CA or private issuer | infrastructure the org controls, names never in CT | highest-value naming source in the walk |
| No certificate on 443 | not serving TLS from this vantage | PTR and HTTP passes carry the decision |

## Phase 7 - Host-header discrimination

Goal: distinguish IPs that serve a default page from IPs that route a target application by Host header, and hand the routing IPs to vhost work.

```bash
# Baseline: what the IP serves with no meaningful Host
curl -sk -o /dev/null -w "%{http_code} %{size_download} %{content_type}\n" "https://<ip>/"

# Candidate Host from cert SANs or confirmed names
curl -sk -o /dev/null -w "%{http_code} %{size_download} %{content_type}\n" \
     -H "Host: app.example.com" "https://<ip>/"

# Batch baseline across the sample
httpx -l ips_sample.txt -ports 80,443 -sc -cl -title -td -silent -o http_sample.tsv

# Nmap vhost screen against the confirmed hosts (built-in candidate list)
nmap -n -Pn -sT -p 80,443 --script http-vhosts \
     --script-args http-vhosts.domain=example.com -iL ips_sample.txt
```

A response that differs from the bogus-Host baseline in status, size, hash, title, or `Set-Cookie` means the IP routes vhosts; chain to `recon-vhost-fuzzing` with that IP and the baseline signature. A response identical to baseline means default vhost - the IP is a dead end for this candidate set.

Gate: continue when a differential exists; hand the IP set to `recon-vhost-fuzzing` and register nothing yet - the vhost skill decides which application is real.

Failure modes: CDN/edge IPs answer for thousands of names, so every Host looks valid; check `via`, `x-cache`, and `server` before believing a differential. A wildcard DNS or wildcard vhost on the origin means every Host answers - the differential must be measured against the wildcard's own signature, not against a single bogus name.

Fallback: no `httpx` - loop the `curl` baseline over the IP list; no `nmap` - use `ffuf` Host-header fuzzing from `recon-vhost-fuzzing` once the baseline exists.

Artifact: `http_sample.tsv`, `vhost_candidates.txt` (IP + candidate + delta signature).

## Phase 8 - Categorise, register, close

Goal: turn the walk into assets, facts, and intents the planner can dispatch.

Categorise each live host by what proves it, not by what the port suggests:

| Category | What proves it | Priority |
|---|---|---|
| Web application | HTTP answer with a target-name certificate or vhost differential | high |
| Internal SaaS / admin | product title or login page on a non-standard port | high |
| Bastion / jump | SSH identity plus bastion-like naming | high |
| VPN | TLS/VPN identity on 443 or 1194, or VPN certificate | high |
| Mail | MX relationship plus SMTP/IMAP identity | medium |
| Network device | vendor banner from SSH/SNMP/HTTPS | medium |
| Unknown responder | answers on 80/443 but no identity | feed to `recon-port-service-analysis` |

Write in this order:

1. `insert_assets` per wave: `ip` assets with `bound_domains` and `open_ports`; `subdomain` assets only for forward-confirmed names; `service` assets for confirmed listeners.
2. `record_fact` per ASN walk, with every accepted/rejected ASN, the sampling rule, hosts found (`discovered_via_subdomain: false` entries are the valuable ones), attribution evidence, and the unprobed remainder.
3. `add_intent` for each host worth work, anchored on the fact that found it. An unannounced admin app is `recon-information-disclosure`; an origin candidate is `recon-vhost-fuzzing`; a live host with unknown ports is `recon-port-service-analysis`; an out-of-scope discovery is an escalation intent with the reason.

Closing fact: ASNs walked and rejected, prefixes and addresses counted, addresses sampled, names confirmed, certificates harvested, hosts categorised, budget spent, and the exact remainder. If a second pass with the certificates' new org names would add ASNs, say so and stop - the next budget continues there.

Fact example for one ASN walk (real returned ids in place of the zeros):

```json
{
  "asset_ids": [0, 0, 0],
  "summary": "AS64500 walk found 14 live hosts in three announced prefixes, one of them an unannounced internal API",
  "detail": "Seed 203.0.113.10 -> RDAP holder TARGET-CORP, RIPE Stat network-info AS64500 (two sources agree). Org variants: Target, Target Inc, Target Holdings; PeeringDB + searchcomplete -> AS64500 accepted, AS64501 rejected (hosting provider). Announced prefixes 6, v4 addresses 4,096, v6 prefixes 2. Plan cap 2,000 IPs: sampled first /24 of each v4 prefix + both v6 /64 bases (1,538 addresses), remainder unprobed. PTR: 11 forward-confirmed names, 3 dangling leads for subdomain-takeover. Certificates: 4 SANs under target.example, 1 internal-CA cert naming api-int.target.example which does not resolve publicly and answers 200 on https://203.0.113.42 with Host: api-int.target.example. Scope: all hosts inside the program's IP clause; AS64502 (leased) excluded and escalated.",
  "evidence": "curl -s https://stat.ripe.net/data/network-info/data.json?resource=203.0.113.10 -> {\"prefix\":\"203.0.113.0/24\",\"asns\":[64500]}",
  "confidence": "observed"
}
```

Out-of-scope findings: record the host, the evidence, and the scope rule that excludes it in the fact detail, then open one escalation intent naming the host and asking whether it may be added. Do not register it as an asset and do not probe it further - `insert_assets` auto-scopes, so the registration itself would be the violation.

### Second pass: derive new seeds from what the first pass found

A pass is not repeated; it is extended. Build the next seed set from: certificate subject organisations, SAN strings that are not hostnames (brand or subsidiary names), PTR naming conventions that name a company, page titles and login brands on discovered hosts, and the `irr_as_set` values from PeeringDB. Run Phase 2 with those names, and only the new ASNs proceed to Phases 3-8. Stop when a full second pass adds no new ASN, prefix, or forward-confirmed name - that convergence is the real end of the walk, not the first ASN list.

## Verification and evidence bar

Attribution levels, and what each one permits:

| Level | Evidence | Permitted |
|---|---|---|
| Confirmed | Two independent sources agree on ASN and holder | Walk prefixes, probe in-scope IPs |
| Probable | One registry source plus a matching certificate subject or PTR convention | Walk prefixes; probe only IPs the scope rule covers |
| Lead | Name similarity, a single index hit, or a shared favicon | Fact only; do not probe |
| Rejected | Holder is a hosting provider/ISP, or sources disagree on the ASN | Record why; do not walk |

Host levels: an address that answered a protocol probe is `observed`; a PTR or certificate name alone is `inferred`; a name that did not forward-resolve is a lead. "The IP is in the org's ASN" is an ownership claim about the range, not about the host - the host still needs its own evidence.

## Budgeted stop rule

Stop, and write which rule fired:

- The IP probe cap is reached and the sample is covered - not "the network is covered".
- The prefix or ASN cap from the plan is spent; the unrun ASNs and prefixes are listed.
- Two full passes (second pass seeded with certificate-derived org names) add no new ASN, prefix, or forward-confirmed name.
- A hard blocker: scope denies IP probing, registries are unreachable, or the seed's attribution is ambiguous.

Do not stop because one ASN produced many prefixes; the small ASN is where the forgotten app lives. Do not stop because the first pass found nothing on PTR; certificates are the recovery. Do not keep walking a source that failed twice - mark it unavailable and spend the budget on a working one.

## Output record

One JSONL line per discovered host:

```json
{
  "asn": 64500,
  "asn_holder": "TARGET-CORP",
  "attribution_sources": ["rdap", "ripestat-network-info"],
  "prefix": "203.0.113.0/24",
  "ip": "203.0.113.42",
  "ptr": "app42.target.example",
  "forward_confirmed": true,
  "cert_cn": "api-internal.target.example",
  "cert_sans": ["api-internal.target.example", "api.target.example"],
  "http_title": "Target Internal API",
  "http_status": 200,
  "open_ports": [22, 443],
  "service_category": "web application",
  "in_subdomain_list": false,
  "scope_verdict": "in_scope",
  "evidence": "nmap ssl-cert on 203.0.113.42:443 returned CN=api-internal.target.example"
}
```

`in_subdomain_list: false` is the point of the walk: the host was reachable only by IP and by asking for it by name. Those are the entries worth the next budget.

## Pitfalls and anti-patterns

- Walking a cloud-provider ASN because an instance lives there. The provider owns the range; the org owns an instance inside it. Pivot by certificate, favicon, or banner instead.
- Attributing by name similarity. "Target Cloud" ASN may be an unrelated company; two independent sources or it is a lead.
- Treating a registry prefix as target-owned when the routing holder is an upstream or reseller. Ownership and announcement are different facts.
- Scanning from a PTR list because PTR names look internal. Forward-confirm first; stale zones are the norm.
- Reporting "covered the network" after sampling a fraction of it. State the sample rule and the sampled count; the remainder is coverage too.
- Assuming the certificate's SAN list is complete. Wildcard certificates hide the individual names; an empty SAN on a shared IP proves nothing.
- Trusting a single self-signed certificate on a random IP as the org's asset. It may be a tenant, a lab, or a decoy.
- Forgetting IPv6. A range can be dark on IPv4 and wide open on its AAAA path.
- Registering out-of-scope discoveries as assets "for later". `insert_assets` auto-scopes; that action is how a scan becomes a policy violation.
- Re-walking the same org from scratch on every run instead of using the ledgers. The second pass should start from the stored facts, not from the seed.
- Writing a private host list and calling the walk finished. If it is not an asset plus a fact, the planner cannot use it.

## Composes With

- `recon-subdomains` - supplies the seed IP and consumes forward-confirmed PTR and certificate names as new candidates.
- `recon-port-service-analysis` - scans the in-scope IPs this walk attributes; banners and certificates here feed its next wave.
- `recon-vhost-fuzzing` - receives IPs that answered differentially to a Host header, with the baseline signature.
- `recon-passive-intel` - certificate, favicon, and banner indexes that replace IP-layer attribution when the target is cloud-hosted.
- `recon-archive-intel` - historical hostnames on the org's ranges that current DNS no longer shows.
- `recon-information-disclosure` - unannounced admin and debug hosts found by the walk.
- `recon-cloud-storage` - org-name variants normalised here are the bucket-prefix candidates there.
- `surface-mapping` - where the categorised host list enters the asset graph.
- `program-intelligence` - scope questions raised by subsidiaries, leases, or out-of-scope discoveries.
- `browser_session` - rendering fallback for challenged registry or index pages.
- `recon-plan` - the budget, scope, and sampling contract this skill obeys.

## Exit criteria

1. The seed's ASN and holder are recorded with two sources, or the ambiguity and the stop are recorded.
2. Every org-name variant was searched, and every candidate ASN has an accept/reject decision with a reason.
3. Every accepted ASN's prefixes are listed, classified, and counted; cloud/CDN ranges are flagged, not scanned.
4. The sample rule and the sampled address count are written down; the unprobed remainder is named.
5. PTR, certificate, and Host-header passes each produced a recorded result - including "no names", "no certificates", "no differential".
6. Confirmed hosts are registered with `insert_assets`, concluded in facts with `asset_ids` and honest confidence, and every unexploited direction is an intent anchored on facts and assets.
7. The closing fact states what a second pass would still need. Anything less is a paused walk, not a finished one.
