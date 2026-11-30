# Frontier Pivots

The non-obvious pivots that beat the classic method, with the exact
command, what it yields, why it wins, and the false positive that makes
it dangerous. Ordered by expected payoff, not by novelty.

Marker legend: `[V]` the command or claim is stated in the research
files this skill was built from (`mind-recon.md`, `frontier-recon.md`,
`hacktricks-recon.md`, `obsidra-recon-coverage.md`); `[I]` composed by
inference from them, or a fallback substituted because the named binary
is not in the plate image.

In-image binaries: `httpx`, `subfinder`, `dnsx`, `puredns`, `alterx`,
`naabu`, `katana`, `ffuf`, `nuclei`, `masscan`, `nmap`, `gau`,
`waybackurls`, `unfurl`, `anew`, `gospider`, `amass`, `rg`, `jq`, `dig`,
`whois`, `playwright-cli`. Anything else is optional and marked.

## 1. PR-ref secret scan

```
git -C repo fetch origin '+refs/pull/*/head:refs/remotes/origin/pr/*'
git -C repo log --all -p -G 'AKIA|gh[pousr]_|AIza|BEGIN [A-Z ]+PRIVATE KEY'
```

Yields commits reachable only through PR refs: unmerged work, deleted
forks, history-rewritten secrets. A normal clone never fetches these
refs, so this is pure recall over every other secret check. `[V]`
hacktricks-recon R-GH.
False positive: none of substance; the noise is committed test fixtures
and example keys, which triage by class, not by pattern. `[V]`

## 2. Learned-pattern permutations

```
alterx -l subs.txt -patterns patterns.txt -silent | puredns resolve -r resolvers.txt --write learned.txt
```

Yields names that follow the organisation's own naming grammar, which no
dictionary contains. Beats dictionary brute because the pattern file is
derived from what the organisation actually shipped. `[V]` hint from
hacktricks-recon L3.14 (`regulator`); `[I]` substitution to `alterx`,
which is the in-image equivalent.
False positive: overfits a small seed set; keep the pattern file under
review and drop candidates that only differ by a trailing digit.

## 3. CORS bruteforce as a subdomain oracle

```
ffuf -u "https://$H/" -H "Origin: https://FUZZ.$D" -w tier1.txt \
  -mr "Access-Control-Allow-Origin" -ignore-body -s
```

Yields subdomains the application itself names in an allowlist, which is
a far better oracle than a wordlist hit: the header only reflects for a
valid origin. `[V]` hacktricks-recon L3.18.
False positive: an app that reflects any origin gives a hundred percent
hit rate; calibrate with a random origin first.

## 4. Origin-validation triad

```
curl -sk --resolve $D:443:$IP https://$D/ -D - -o /tmp/body
openssl s_client -connect $IP:443 -servername $D </dev/null | openssl x509 -noout -subject -ext subjectAltName
```

Then compare status, title, body hash and favicon hash against the live
site, and require the absence of edge markers such as `cf-ray` or
`x-cache`. This is what turns a guessed origin into a defensible
observation, and it kills the catch-all vhost false positive. `[V]`
hacktricks-recon CF, L4.10.
False positive: a catch-all vhost returns the same page for any Host;
compare against a control hostname to detect it. `[V]`

## 5. AWS prefix sweep with Host header

```
for r in $(curl -s https://ip-ranges.amazonaws.com/ip-ranges.json | jq -r '.prefixes[]|select(.service=="EC2")|.ip_prefix'); do
  prips "$r" | hakoriginfinder -h "$D"
done
```

Yields the origin when DNS history is empty and the target sits on AWS.
The cheaper variant is a port sweep over the same prefixes, then `httpx`
with `-header Host: $D`, then the triad in pivot 4. `[V]` hacktricks-recon
RCP-5; `[I]` `prips` and `hakoriginfinder` are not in the image, so the
fallback is `masscan` plus `httpx`.
False positive: mass scanning third-party infrastructure is both noisy
and often out of scope; require explicit authorization and match bodies.

## 6. S3 account-ID extraction

```
curl -s "https://$BUCKET.s3.amazonaws.com/?list-type=2" | head -c 2000
```

A public bucket is an asset; the account that owns it is the attribution.
The `s3:ResourceAccount` condition key can be probed one digit at a time
with any readable role, and `--expected-bucket-owner` confirms the guess
by returning AccessDenied for a wrong account. `[V]` hacktricks-recon
L5.8, L5.9; `[I]` `s3-account-search` is not in the image, so the
probe is a manual or operator step.
False positive: a 403 on listing does not clear a known object key, and
a bucket named like the brand can belong to a squatter. `[V]`

## 7. TLS mismatch origin unmasking

```
httpx -l hosts.txt -tls-grab -json | jq -r 'select(.tls.subject_cn!=.input)|"\(.input) \(.tls.subject_cn)"'
```

The wrong certificate bound to a CDN edge frequently names the real
backend hostname. Cheaper and quieter than DNS-history archaeology on
the same target. `[V]` mind-recon T23 (`tlsx -mismatched`); `[I]`
substitution to `httpx` because `tlsx` is undocumented.
False positive: shared edges serve default vhosts with generic certs;
only a mismatch naming the target's own namespace is a lead.

## 8. Certificate time clustering

```
curl -s "https://crt.sh/?q=%25.$D&output=json" | jq -r '.[]|"\(.not_before) \(.name_value)"' | sort
```

Renewal crontabs batch issuance, so domains managed by one server share
a `not_before` minute or hour. Groups sibling domains when favicon and
WHOIS both fail. `[V]` mind-recon T34, hacktricks-recon L2.7.
False positive: shared CAs and shared hosting issue thousands in one
batch; require a second signal before calling it the same estate.

## 9. Inactive and historical subdomains

```
service_intel {"provider":"securitytrails","target":"acme.com","limit":50}
```

Historical names whose backends often still listen are where forgotten
APIs live; that is the whole point, because they are not discoverable by
live-DNS queries. `[V]` mind-recon T14 (HACKBOT calls it the
highest-yield passive host source).
False positive: many are dead and gone; probe the recorded IP and vhost
directly rather than relying on the name resolving.

## 10. Vhost brute with auto-calibration

```
ffuf -u "http://$IP/" -H "Host: FUZZ.$D" -w tier1.txt -ac -s
```

Finds virtual hosts on a shared IP, including internal panels that no
DNS record exposes. `[V]` hacktricks-recon L3.17.
False positive: a wildcard or default vhost matches everything; `-ac`
and a baseline request are the entire technique, and depth belongs to
`recon-vhost-fuzzing`.

## 11. Authenticated re-crawl

```
playwright-cli open https://$D          # operator signs in
katana -list live.txt -headless -no-incognito \
  -cwu ws://127.0.0.1:9222/devtools/browser/<id> -jc -xhr -jsonl -o auth.jsonl
```

Converts one session into the whole authenticated surface, the largest
surface expansion per unit effort available. `[V]` hacktricks-recon L7.9.
False positive: a crawl run without the session cookie silently returns
the anonymous surface; verify a known-authenticated URL is in the output.

## 12. urlscan freshness and clustering

```
service_intel {"provider":"urlscan","target":"page.domain:\"$D\" AND page.domainAgeDays:<7","limit":50}
```

Hunts the newest thing rather than the biggest thing, which is the
inversion that matters on a crowded program. Structural fields
(`dom.hash`, `text.hash`, `content.inputNames`) then cluster ten thousand
endpoints into a dozen real applications. `[V]` frontier-recon 10 and 11.
False positive: off-domain redirects and stale marketing pages enter the
result set; `page.redirected:off-domain` is a filter, not a finding.

## 13. Tracker, reverse DMARC and CSP allowlists

```
dig +short _dmarc.$D TXT
curl -sSI "https://$H/" | grep -i '^content-security-policy'
```

Shared measurement IDs, a shared DMARC `rua` and a CSP `connect-src`
list all name sister properties that share no certificate and no DNS
record. `[V]` hacktricks-recon L2.1, L2.10, frontier-recon 17 and 24.
False positive: agencies embed their own IDs on every client site, and
`p=none` domains with no `rua` carry no fingerprint; require a second
signal.

## 14. MCP server discovery and tool enumeration

```
curl -s -X POST "https://mcp.$D/mcp" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}'
```

A successful `result.serverInfo` is an unauthenticated server; `tools/list`
then enumerates the tool surface, which is the actual attack surface.
Authentication is optional in the specification, so handshake success is
itself the finding. `[V]` frontier-recon 7 and 8.
False positive: more than a thousand look-alike honeypots were counted
in one scan, with identical session ids and no data on initialize; no
MCP-specific exploitation had appeared in the wild at research time. `[V]`

## 15. Postman workspace dependency expansion

```
GET https://www.postman.com/_api/workspace/<id>
GET https://www.postman.com/_api/collection/<id>?populate=true
```

Search never returns collections attached to a workspace, and
`populate=true` is the difference between a skeleton and replayable
requests; a resolvable `{{token}}` whose value is not a placeholder is
itself the finding. `[V]` mind-recon T64 and T65.
False positive: search misses workspace-attached collections entirely,
so an empty result is not absence; scope-check every harvested host.

## 16. Supabase PostgREST schema and RLS differential

```
curl -s "https://$PROJECT.supabase.co/rest/v1/" | head -c 2000
curl -s "https://$PROJECT.supabase.co/rest/v1/<table>?select=*" -H "apikey: $ANON"
```

The PostgREST root self-describes every exposed table through OpenAPI,
and comparing the anon key against a bearer token isolates role
behaviour; missing row-level security is the bug class. `[V]`
mind-recon T61.
False positive: the anon key is designed to be public; exposure is
missing RLS, not the key, and a 200 with an empty array proves nothing.

## 17. Firebase child-path probe

```
curl -s "https://$DB.firebaseio.com/<known_path>.json"
```

Permission is inherited down the tree, so a denied `/.json` does not
clear a readable child, and an allowed parent `.read` grants every
descendant. `[V]` hacktricks-recon L5.10.
False positive: a null response is not exposure, and `/.json` returning
Permission denied says nothing about children.

## 18. Favicon mmh3 with hardening

```
curl -s "https://$H/favicon.ico" -o fav.ico   # then compute mmh3 over base64 of the body
service_intel {"provider":"fofa","target":"icon_hash=\"<mmh3>\"","limit":50}
```

Finds infrastructure that shares no DNS name with the target. The classic
one-liner pipes `md5sum`, which is not what the engines index, so most
hunters silently get zero results. `[V]` mind-recon T18, KOB-SUB:7.
False positive: reused product icons, hash collisions, deliberate
spoofing, and CDN or anycast fronts invisible to hash databases; probe
beyond `/favicon.ico` and require a second signal. `[V]`

## 19. GetFederationInformation domain enumeration

```
POST https://autodiscover-s.outlook.com/autodiscover/autodiscover.svc
SOAPAction: http://schemas.microsoft.com/exchange/2010/Autodiscover/GetFederationInformation
Body: <Request><Domains><Domain>acme.com</Domain></Domains></Request>
```

Returns every verified and federated domain in a Microsoft 365 tenant
from an unauthenticated call, which closes the cloud-only versus hybrid
tenant blind spot in one request. `[V]` mind-recon T07.
False positive: cloud-only tenants answer with a short or empty list;
an empty answer is not proof of a single domain.

## 20. Lame delegation and Sitting Ducks

Read the delegation from the parent, then query each delegated server
for an authoritative SOA; a non-authoritative answer is the signal.

```
dig @"${pns%.}" "$ZONE" NS +norecurse +noall +authority
dig @"${ns%.}" "$ZONE" SOA +norecurse +noall +comments +answer
```

Finds takeover classes that CNAME checkers structurally miss. `[V]`
hacktricks-recon RCP-1.
False positive: REFUSED, SERVFAIL or a missing `aa` flag is a lead, not
proof that the provider will let the zone be claimed; creating the zone
can disrupt production DNS.

## 21. NSEC3 walk, and why it is still incomplete

```
nmap -sU -p53 --script dns-nsec3-enum --script-args dns-nsec3-enum.domains=$D $NS
```

Turns a signed, no-AXFR dead end into a partial zone. `[V]`
hacktricks-recon RCP-4.
False positive: NSEC3 Opt-Out omits unsigned delegations, so even a
complete walk is not a complete zone; a missing name is not absence.

## 22. Cloudflare alternate hostnames

```
curl -s "https://$WORKER.$ACCOUNT.workers.dev/"
curl -s "https://$PROJECT.pages.dev/"
```

Same application under hostname-specific controls that were only tuned
for the vanity domain, which is a free WAF and Access bypass when the
names leak in JS, CSP or CI logs. `[V]` hacktricks-recon L4.13.
False positive: these are not origin IPs; the target is still behind the
edge, so only the app layer is reachable this way.

## 23. Origin bypass through the CDN's own trust

Point your own account at the discovered origin and let traffic arrive
from the CDN's network, or reuse a leaked backend URL as a Host header
against the origin directly. `[V]` hacktricks-recon L4.12 and RCP-5.
False positive: a global certificate proves only that traffic came from
the CDN network, not from the victim's zone; per-hostname configurations
defeat it. The authorization surface here is wide; treat it as a
reportable design issue only with scope cover.

## 24. AI-assisted triage, and what it does not do

Verified uses: asset labelling of already-discovered hosts, natural
language query construction, and MCP wrappers that give an agent provider
access. None of these discover assets. `[V]` frontier-recon 4 and 23.
Hype to discount: AI-generated templates are unverified by construction,
and no read source shows a language model outperforming a deterministic
pipeline at enumeration. `[I]` from the same section.

## Dead or degraded, do not build on them

| Technique | Status |
|---|---|
| CloudFlair origin discovery | dead as a workflow: the free Censys API it needs was removed in 2024 `[V]` |
| Censys legacy Search query syntax and virtual hosts | retired for CenQL and web properties `[V]` |
| hosted `certstream.calidog.io` demo feed | unreliable by the replacement author's own note `[V]` |
| S3 email-grantee ACL account enumeration | discontinued 2025-10-01, now HTTP 405 `[V]` |
| Assetnote blog as a pipeline reference | acquired in 2025, pages now marketing `[V]` |
| BGPView | reported shut down November 2025, not verifiable from here `[I]` |
| SecurityTrails free API | reported paid-only, secondary source only `[I]` |
| crt.sh as a pipeline dependency | rate limited; fine for interactive pivots `[I]` |
| `tlsx` and `asnmap` as documented binaries | doc pages 404, absent from the docs index, status unresolved `[V]` |
| wildcard brute force as primary enumeration | declining marginal value against CT and passive corpora `[I]` |
| full Google dork database sweeps | blocks quickly; take about ten dorks `[V]` |

## Rules that make these pivots usable

- A pivot result is a lead until a live check; the archive, provider row,
  CT entry and screenshot are all leads.
- Two independent signals before an attribution, one before a registration.
- The false-positive column is not optional: every pivot here has a
  failure mode that produced a wrong asset at least once in the sources.
- Record the pivot, the count and the date; a pivot whose result cannot be
  replayed is not evidence.
