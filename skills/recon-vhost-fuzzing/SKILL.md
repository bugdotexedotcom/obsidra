---
name: recon-vhost-fuzzing
category: reconnaissance
description: "Virtual-host fuzzing treated as a differential experiment: per-IP baseline and wildcard signature, candidate generation, Host/SNI/HTTP2 probing, catch-all and decoy discrimination, a confirmation bar for a real hidden app, and the insert_assets/record_fact handoff with budgeted convergence stops."
depends_on: [recon-plan, recon-port-service-analysis]
---

# Virtual-Host Fuzzing

One IP and one port can serve dozens of applications, each selected by `Host:` in HTTP/1.1, `:authority` in HTTP/2, or SNI in TLS. Applications with no public DNS record - staging sites, internal tools, partner portals, employee dashboards, retired-but-listening services - are reachable only by asking for them by name.

The technique is a differential experiment: fix an IP and port, measure the response to a name that cannot exist, then measure candidate names against that baseline. Everything else - candidate lists, encodings, protocol tricks - is instrumentation. The failure modes are equally mechanical: an unstable baseline, a catch-all vhost that answers everything, a CDN edge that flattens every name, or a differential that is just the server's normalizer. This skill is the experiment design and the confirmation bar.

## When to Use

- A port scan identified HTTP(S) listeners on IPs that may serve more than one application.
- Subdomain enumeration found names that resolve to shared or default-vhost addresses.
- An origin IP candidate exists for a CDN-fronted host and needs a Host-header test.
- A certificate SAN or internal comment named a host that does not resolve publicly.
- An IP answers on 80/443, routes by Host, and a known name gets a different page than the bare IP.

Not for: generic content discovery inside one application (`recon-content-discovery`), port discovery (`recon-port-service-analysis`), or request smuggling (the duplicate-Host trick here is read-only and never paired with desync probes).

## Inputs and preconditions

| Input | Source | Required |
|---|---|---|
| IP x port matrix of confirmed HTTP listeners | `recon-port-service-analysis`, `naabu`, `nmap` | yes |
| Candidate names: confirmed subdomains, permutations, certificate SANs | `recon-subdomains` | yes |
| Known CDN/edge IP ranges or headers | ASN and passive intel facts | no, but decides skips |
| Declared budget: candidates per IP, wall-clock, request cap | `recon-plan` | yes |
| Prior vhost facts for these IPs | exploration graph | no, used for dedup |

Precondition: a stable response from the target. If the IP does not answer at all, or the listener is a CDN edge, vhost fuzzing is the wrong tool - fix the target selection first.

## Scope, rate, and safety rules

- Only IPs the scope names may be probed. A vhost name learned from a certificate or a comment does not make its IP in-scope; it makes it a lead.
- The Host header is your input, not a request to another tenant: do not follow redirects to hosts outside scope, and do not "confirm" a vhost by logging into it or exercising its features from this skill.
- Rate: `ffuf -rate 100 -t 10` per IP, `curl`/`python3` batches at 10-20 requests/second; halve if latency or 429s rise. One IP at a time.
- The bypass tricks below are normalization tests. Never combine `Host`/absolute-URI tricks with `Transfer-Encoding`, `Content-Length`, or pipelining probes - that is request smuggling, a different class with different authorization.
- Approval or scope denial on a candidate IP ends that IP: record the denial, do not retry through another hostname.

## The recording contract

1. `insert_assets` - after confirmation only. A hidden vhost is registered as the IP asset (`type: "ip"` with `bound_domains: ["<vhost>"]`) plus, when the name forward-resolves, a `type: "subdomain"` asset; when the app is confirmed, `type: "service"` with the URL and `page_title`/`technologies`. If the name does not resolve, the service `url` cannot be expressed as a hostname - record the IP + Host pair in the fact and keep the endpoint work for the confirmed URL path.
2. `record_fact` - one per IP: the baseline signature, candidate count probed, confirmed vhosts with their evidence, rejected clusters with why (catch-all, default page, CDN echo), protocol/SNI results, budget spent. `confidence: observed` only for a confirmed application response, `inferred` for a differential without content identity.
3. `add_intent` - `asset_ids` of the confirmed host, `parent_ids` of the fact, `vuln_class` for the follow-up (`info-disclosure`, `auth-bypass`, or the app's class), `cost_units`.
4. Dedup: `anew` candidates into `vhost_tried_<ip>_<port>.txt` before a run; `anew` confirmed names into `vhost_confirmed.txt`. A second pass over the same IP reuses the tried list and probes only new candidates.
5. Do not keep a private discoveries file. The asset store is the inventory; facts are the notes. Workers do not see coverage - do not chase it.

## Pipeline at a glance

| Phase | Question | Gate |
|---|---|---|
| 1. Build the matrix | Which IP x port x scheme x protocol targets exist, and which are CDN edges? | Listeners confirmed, edges excluded |
| 2. Baseline | What does this endpoint say to a name that cannot exist? | Three probes agree; otherwise the endpoint is unusable |
| 3. Candidates | Which names are worth the budget? | A deduped, prioritized, capped list exists |
| 4. Differential sweep | Which candidates produce a response that differs from baseline? | Non-baseline clusters found |
| 5. Protocol and SNI variants | Does the answer change by protocol or SNI? | A stable difference, or the variant closed |
| 6. Confirmation | Is this a real application or a catch-all/decoy? | Content identity and controls pass |
| 7. Register and hand off | What enters the graph, what continues elsewhere? | Assets and facts written, remainder named |

## Phase 1 - Build the matrix

Goal: one row per probe target, with CDN edges removed before any fuzzing.

```bash
# Confirmed HTTP listeners from the port scan, one row per ip:port:scheme
awk -F'\t' '$2==80{print $1"\thttp"} $2==443||$2==8443{print $1"\thttps"}' listeners.tsv \
  | sort -u > matrix.tsv

# Edge check per IP: provider headers or known ranges
while IFS=$'\t' read -r ip scheme; do
  curl -skI --max-time 8 "$scheme://$ip/" | grep -iE '^(server|via|x-cache|cf-ray|x-amz-cf-id|x-served-by):'
done < matrix.tsv | sort | uniq -c | sort -rn | head
```

Skip an IP when the response identifies a CDN edge (Cloudflare, Akamai, Fastly, CloudFront, or similar): edge IPs serve thousands of tenants and a Host differential on them describes the CDN, not the target. Record "edge, origin unknown" and pivot to origin discovery (ASN and certificate facts). Keep shared-hosting IPs only when the scope explicitly covers the shared address, and note the co-tenancy risk.

Gate: continue when at least one non-edge IP/port/scheme row exists. Each row needs the listener's protocol support: HTTP/1.1 always, HTTP/2 when `curl -sk -o /dev/null -w '%{http_version}\n' --http2 "https://<ip>/"` reports 2, HTTP/3 only when `curl -V` lists HTTP3 support and the port answers QUIC.

Failure modes: a load balancer that rejects direct IP requests (returns 421 or resets) still belongs in the matrix - the Host differential is exactly what tests it, and the "cannot route to IP" answer is the baseline. A port that speaks TLS on 80 or plaintext on 443 must be labelled by what it does, not by its number.

Fallback: no `curl` - `python3` with `http.client` for HTTP and `ssl` for probes; no port scan data - run one `nmap -n -Pn -sT -p80,443,8080,8443 --open -oG` pass per IP first and record it as the matrix source.

Artifact: `matrix.tsv` (ip, port, scheme, protocol, edge verdict).

Edge headers and what they settle:

| Header | Provider | Decision |
|---|---|---|
| `cf-ray`, `server: cloudflare` | Cloudflare | edge; exclude, find origin |
| `x-akamai-transformed`, `server: AkamaiGHost` | Akamai | edge; exclude, find origin |
| `x-served-by`, `x-cache: HIT`, `via: 1.1 varnish` | Fastly / Varnish | edge or cache layer; test once for origin behaviour, then exclude |
| `x-amz-cf-id`, `x-amz-cf-pop` | CloudFront | edge; exclude |
| `x-fastly-request-id` | Fastly | edge; exclude |
| `server: nginx` with no provider headers | unknown | keep in the matrix - this is the intended target class |

An IP that is an edge for one name can be an origin for another when the org runs both; make the edge decision per IP x name pair when the evidence is ambiguous, and record it.

Shared addresses: a dedicated-looking IP may still host other tenants. When a candidate vhost answers with a completely unrelated application, record the co-tenancy and do not test that application - it belongs to someone else. The in-scope app is the one whose content, certificate, or redirect names the target.

Re-run policy: a second pass covers the untried candidates and any new candidate source. It never repeats a candidate already recorded as baseline-identical unless the endpoint's baseline changed. Store the tried list; the second pass's value is the new names, not the old ones.

## Phase 2 - Baseline and wildcard signature

Goal: measure the response to a name that cannot exist, repeatedly, so signal is measured against this endpoint's own noise.

```bash
IP=203.0.113.10; PORT=443
for i in 1 2 3; do
  curl -sk -o /tmp/b$i -D /tmp/h$i \
    -w "%{http_code} %{size_download} %{content_type} %{redirect_url}\n" \
    -H "Host: nx-$RANDOM-$RANDOM.invalid" "https://$IP:$PORT/" --max-time 10
  python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest()[:12])' /tmp/b$i
done | tee baseline_${IP}_${PORT}.txt
```

Record for the baseline: status, body size, body hash (12 hex of SHA-256), `Content-Type`, `Server` and any framework headers, cookies set, redirect `Location`, and TLS certificate fingerprint when TLS. Baseline each scheme separately and each port separately - one IP can run different apps on 80, 443, and 8080.

Gate: continue when the three probes agree in status and body hash. If they disagree, the endpoint has a randomized or per-request page (a nonce, a timestamp, an ad block): re-baseline with five probes, take the shared signature, and record the variability in the fact. If no shared signature exists, mark the endpoint unusable for vhost work and skip it - clustering on noise produces false positives.

Failure modes: cached baseline - add `?cb=<random>` and `Cache-Control: no-cache` to every probe, including the baseline. A redirect to an HTTPS URL when probing HTTP is the scheme baseline, not a vhost signal. A "Host not allowed" 400 from the load balancer is a baseline answer: what matters is whether a candidate changes it.

Fallback: no `curl` - `python3` requests loop writing the same fields; the signature definition does not change.

Artifact: `baseline_<ip>_<port>_<scheme>.json` in the field list above.

## Phase 3 - Candidate generation

Goal: a prioritized, deduplicated candidate list sized to the budget, not the internet.

Priority order (stop when the budget's candidate cap is reached, lowest priority first cut):

1. Confirmed subdomains and their certificate SANs - these exist by evidence.
2. Names from internal comments, JS bundles, and archive captures (`js-analysis`, `recon-archive-intel` facts).
3. Org-convention permutations of confirmed names (`dev-`, `-staging`, `-int`, `api-`, region and version tokens). Generate with `recon-subdomains`' permutation primitives rather than re-inventing.
4. Generic internal-app tokens with the org's top-level domain: an org running `app.target.example` probably also has `jenkins.target.example`, `jira.target.example`, `vault.target.example` as vhosts even with no DNS.
5. Cloud-native names tied to the IP's provider (an ELB DNS name, an app-service hostname) when the IP is in a cloud range.

A compact reusable token core, appended to the org domain:

```text
admin auth sso login console panel manage mgmt internal intranet staff partner vendor
api api-internal api-staging api-dev api-v2 graphql backend
ci jenkins gitlab gitea registry harbor nexus artifactory
jira confluence wiki sonar sentry grafana kibana prometheus vault consul nomad etcd
dev develop staging stg test qa uat preprod prelive preview demo sandbox legacy beta
ops sre infra platform status monitor files upload backup
```

```bash
# Build, dedup, and cap the list before one probe is sent
cat names_confirmed.txt names_js.txt names_archive.txt > base.txt
while read -r d; do sed "s/^/$d./" org_tokens.txt; done < apexes.txt >> base.txt
sort -u base.txt | anew vhost_tried_<ip>_<port>.txt > candidates_new.txt
head -n "$CAND_CAP" candidates_new.txt > candidates.txt
wc -l candidates.txt
```

Mine the sources that already produced names instead of re-querying them:

```bash
# Hosts named in archived URLs for the apex (URLs are the source; the tool is not the point)
gau --providers wayback "$APEX" 2>/dev/null | unfurl domains | sed "s/^[^.]*\\.//" | sort -u > names_archive.txt

# SANs from the certificate pass, one name per line, subdomain labels only
python3 -c 'import sys
for line in sys.stdin:
    for tok in line.split():
        if "DNS:" in tok: print(tok.split("DNS:")[1].rstrip(","))' < cert_findings.tsv \
  | grep -F ".$APEX" | sort -u > names_cert.txt
```

Gate: continue when the capped list is non-empty and deduped against prior attempts. Record the cap and the number of candidates not tried; "the list was too long" is not a reason to silently drop the rest.

Failure modes: permutations that are too generic produce thousands of candidates with no relation to the org - cap and record. A candidate that is a known public hostname is not a hidden vhost; exclude names that already resolve in public DNS unless the point is to test the origin IP directly.

Fallback: no permutation tooling - build the token list by hand from observed names (the token core above is the seed); no archive or JS facts - work with confirmed subdomains and the generic core.

Artifact: `candidates.txt`, `vhost_tried_<ip>_<port>.txt`, `candidates_untried.txt`.

## Phase 4 - Differential sweep

Goal: find candidates whose response differs from the endpoint's baseline in a way the baseline does not explain.

```bash
# ffuf: send candidates as Host against the IP, match broadly, filter baseline size
ffuf -u "https://$IP:$PORT/" -H "Host: FUZZ" -w candidates.txt \
     -mc 200,201,204,301,302,307,308,400,401,403,405,421,500 \
     -fs "$BASELINE_SIZE" -rate 100 -t 10 -of json -o "ffuf_${IP}_${PORT}.json"

# Precise delta for the interesting rows: record hash, headers, cookies, redirect
while read -r name; do
  curl -sk -o /tmp/v -D /tmp/vh -w "$name %{http_code} %{size_download} %{content_type} %{redirect_url}\n" \
       -H "Host: $name" "https://$IP:$PORT/?cb=$RANDOM" --max-time 10
  python3 -c 'import hashlib;print(hashlib.sha256(open("/tmp/v","rb").read()).hexdigest()[:12])'
  grep -iE '^(server|x-powered-by|set-cookie|location):' /tmp/vh | tr -d '\r'
done < candidates.txt > "delta_${IP}_${PORT}.txt"
```

Cluster the results by (status, size band, hash, cookie presence, redirect target). Four clusters mean three decisions:

- Candidates matching baseline exactly: not configured here; done.
- Candidates sharing a non-baseline signature: one application under several aliases, or a wildcard vhost. Confirm by content identity (Phase 6), not by count.
- A singleton with a unique signature: a distinct application; confirm it first.
- A candidate with baseline status but wildly different latency: caching or a real backend behind a cache; treat as suspicious, then confirm with a second warm fetch.

Read the answer class before the content - the status often names the cause:

| Answer | Likely cause | Decision |
|---|---|---|
| 421 Misdirected Request | HTTP/2 authority rejected, or a TLS-only vhost reached over the wrong name | retry over HTTP/1.1 and with the SNI set; if 421 persists, the name is not provisioned here |
| 400 Bad Request on a candidate | the front end rejects the Host as malformed, or no vhost matches and the default server refuses | compare with the bogus-Host baseline; identical 400 means no discriminator |
| Connection closed with no HTTP response | TLS handshake failed for that SNI, or the vhost exists but expects TLS | check the SNI differential: a cert for the name proves provisioning |
| 404 with a different body | a per-vhost 404 page - the app exists and its router did not match `/` | try one or two conventional paths (`/login`, `/api`, `/favicon.ico`) before calling it an app |
| 403 for every candidate including bogus | WAF or deny-by-rule on Host | no vhost signal; record the rule, stop the endpoint |
| Same 200 for candidate and bogus | wildcard/catch-all vhost | find a path where they diverge, or record "wildcard, no discriminator" |
| 301 to a hostname | the vhost redirects to its canonical name - the redirect target is the name | verify the target inside scope, then register the canonical name |

Gate: continue to Phase 5/6 for every non-baseline cluster. If every candidate matches baseline, record "no vhost differential on this endpoint" and stop the endpoint - that is a real negative, not a failure.

Failure modes: size-filtered `ffuf` hides a different page with the same byte count; the delta pass catches those. CDN or WAF normalized `Host` makes every candidate look like baseline: check `via`/`cf-ray` before concluding. Server-side caching by Host makes the first request to a real vhost slow: a latency outlier is a lead, not evidence.

Fallback: no `ffuf` - `python3` thread pool with `http.client`, writing the same delta fields; no `curl` - same `python3`; `httpx` with `-H "Host: <name>"` batches host probes when a list of names is already narrowed.

The dependency-free differential pass, for when `ffuf` is missing or its filtering is too coarse:

```bash
python3 - "$IP" "$PORT" "$SCHEME" "$BASELINE_SHA" < candidates.txt <<'PY'
import concurrent.futures as cf, hashlib, http.client, ssl, sys
ip, port, scheme, base = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def probe(name):
    try:
        c = (http.client.HTTPSConnection(ip, port, timeout=8, context=ctx)
             if scheme == "https" else http.client.HTTPConnection(ip, port, timeout=8))
        c.request("GET", "/?cb=" + name.replace(".", ""), headers={"Host": name, "Cache-Control": "no-cache"})
        r = c.getresponse(); body = r.read(65536)
        h = hashlib.sha256(body).hexdigest()[:12]
        return name, r.status, len(body), h, r.getheader("Server", ""), r.getheader("Location", "")
    except Exception as e:
        return name, "ERR", 0, "-", type(e).__name__, ""
names = [n.strip() for n in sys.stdin if n.strip()]
with cf.ThreadPoolExecutor(max_workers=8) as ex:
    for row in ex.map(probe, names):
        mark = "BASE" if row[3] == base else "DIFF"
        print(mark, *row, sep="\t")
PY
```

Sort the output by the DIFF marker; the baseline-hash match is the only filter that matters, and the added triple of status, size, and headers is what clustering runs on.

Artifact: `ffuf_<ip>_<port>.json`, `delta_<ip>_<port>.txt`, `clusters_<ip>_<port>.tsv`.

## Phase 5 - Protocol and SNI variants

Goal: catch vhosts that only exist at a different protocol layer, where HTTP Host fuzzing cannot see them.

SNI differential - the server chooses certificate and often backend by SNI, so compare handshakes before comparing pages:

```bash
python3 - "$IP" "$PORT" < candidates.txt <<'PY'
import socket, ssl, sys, hashlib
ip, port = sys.argv[1], int(sys.argv[2])
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def der(name):
    with socket.create_connection((ip, port), 5) as s:
        with ctx.wrap_socket(s, server_hostname=name) as t:
            return hashlib.sha256(t.getpeercert(binary_form=True)).hexdigest()[:12]
base = der("nx-%d.invalid" % 0)
for name in (n.strip() for n in sys.stdin if n.strip()):
    try:
        h = der(name)
        print(name, "SAME" if h == base else "DIFF", h)
    except Exception as e:
        print(name, "ERR", type(e).__name__)
PY
```

A differing DER hash means a different certificate chain: the SNI is provisioned, even if HTTP returns the default page. Name the certificate with `nmap -n -Pn -sT -p<port> --script ssl-cert --script-args tls.servername=<candidate> <ip>`. A wildcard certificate returns the same chain for every name under it: no SNI signal, and the absence proves nothing.

HTTP/2 and HTTP/3: in HTTP/2 the vhost is selected by the `:authority` pseudo-header, which `curl` derives from the URL. Sending `-H "Host: candidate"` against an IP URL is the reliable form; `curl -sk --http2 -H "Host: <candidate>" "https://<ip>/"` and compare the status, size, hash, and `server` header against the HTTP/1.1 answer for the same candidate. A server with strict authority validation may answer 421 on HTTP/1.1 and 200 on HTTP/2 for the same name, or the reverse; that difference is the finding. Use HTTP/3 only where `curl -V` reports HTTP3 and the port answers QUIC; otherwise record it as untested rather than absent. Prevent HTTP/2 connection coalescing from hiding results: one connection per candidate, and never reuse a connection across candidate names.

Gate: continue to Phase 6 for any SNI or protocol difference. If all SNI hashes are identical under a wildcard certificate and HTTP/2 matches HTTP/1.1, record the variant pass as negative and rely on HTTP Host results.

Failure modes: certificate DER can differ for a renewal between connections on load-balanced servers - fetch the same candidate twice before calling a difference real. A TLS error for one SNI can be the server rejecting unknown names rather than an absence of provisioning; the error class matters.

Fallback: no `python3 ssl` - `nmap -p<port> --script ssl-cert --script-args tls.servername=<name>` per candidate is slower but authoritative; `browser_session` cannot reliably set SNI per connection, so do not use it for this phase.

Artifact: `sni_<ip>_<port>.jsonl`, `protocols_<ip>_<port>.txt`.

## Phase 6 - Confirmation: real vhost or noise

Goal: decide whether a differential is an application, and only then register it.

A differential is a lead. Confirmation requires all of:

1. **Reproducible.** Two fetches with different cache-busters return the same signature, on two different paths (`/` and a path that returns a stable page).
2. **Controlled.** A bogus Host of the same shape does not produce the candidate's response; if it does, the endpoint is a catch-all/wildcard vhost and the differential is the wildcard page.
3. **Content identity.** The response is an application, not a generic default page: a title, framework headers, a login form, an API error shape, or a favicon hash that differs from the baseline.
4. **Not shared-default.** The page does not say "default site", "welcome to nginx", "IIS Windows Server", or another platform placeholder that would be identical for any tenant.
5. **Corroborated where possible.** A TLS certificate naming the candidate, or an SNI difference for the same name, or DNS evidence that the name belongs to the org.
6. **Not a decoy.** The host does not answer with a perfect default configuration on an otherwise hardened IP, does not reflect the requested Host/UA back in the body, and does not exist only under the candidate name you guessed most obviously.

The catch-all test is the one that matters most:

```bash
name=$(head -1 candidates_confirmed.txt)
for h in "$name" "nx-$RANDOM.invalid" "definitely-not-$RANDOM.example"; do
  curl -sk -o /dev/null -w "$h %{http_code} %{size_download} %{redirect_url}\n" -H "Host: $h" "https://$IP/"
done
```

If the bogus names return the candidate's signature, you have found a wildcard vhost, not an application. To find what the wildcard hides, compare wildcard-answer against wildcard-answer with different Host lengths and paths; a real application usually diverges on at least one path. If it never diverges, record "wildcard vhost, no discriminator" and stop.

Register only confirmed apps: IP asset with `bound_domains`, subdomain asset when forward-confirmed, service asset with the URL when the name resolves. The fact records the Host sent, the baseline it beat, the controls that passed, and the evidence line (`curl -H "Host: ..." ... -> 200 12,340 application/json`).

Gate: register and hand off on pass; record as cluster/reject otherwise. A confirmed vhost with no DNS record is the highest-value outcome: it is surface the program did not know was reachable.

Failure modes: the differential is a WAF block page for "suspicious Host" - compare the candidate's body against the WAF page for a known-bad Host. The name resolves elsewhere (public DNS points at a different IP): the vhost may exist here but the public hostname is the same app - record the alias instead of claiming hidden surface.

Fallback: `browser_session` renders the confirmed URL with `--resolve`-style routing only if the browser can be pointed at the IP with Host override; otherwise use the `curl` evidence and let the follow-up skill render. `curl --resolve <name>:<port>:<IP> https://<name>/` is the correct way to exercise the confirmed vhost by name without DNS.

Artifact: `confirmed_<ip>_<port>.json` (name, evidence, controls passed, cert corroboration).

Worked confirmation, end to end: `ffuf` against `203.0.113.10:443` returns 41 candidates with the baseline 404 and one, `payments-int.example.com`, with a 200 of 12,340 bytes. The delta pass shows a distinct title, `Payments Admin`, and a `Set-Cookie` the baseline never sets. The bogus-Host control with `nx-9999.invalid` returns the 404, so this is not a wildcard vhost. A cache-busted refetch returns the same hash. The SNI differential shows the same certificate hash for the candidate and the baseline, so the routing is HTTP-layer only. Verdict: confirmed hidden application. Register the IP with `bound_domains: ["payments-int.example.com"]` (the name does not resolve, so no subdomain asset and no name-based service URL), record one fact `observed` with the Host sent, the baseline it beat, and the control result, and open an intent for `recon-information-disclosure` against the IP + Host pair. Do not probe the payments app's paths from this skill.

Fact shape for the IP (ids are the real returned values; zeros are placeholders):

```json
{
  "intent_id": 0,
  "asset_ids": [0, 0],
  "summary": "payments-int.example.com is a hidden Payments Admin application on 203.0.113.10:443",
  "detail": "Baseline Host nx-*.invalid -> 404/146 bytes/nginx. candidate Host payments-int.example.com -> 200/12,340 bytes, title 'Payments Admin', Set-Cookie session=..., sha12 31aa4c0d9e21. Bogus-Host control returns 404; cache-busted second fetch identical; SNI certificate identical to baseline (routing is HTTP-layer). No public DNS for the name. 41 of 4,000 candidates probed in this pass; remainder in vhost_tried.",
  "evidence": "curl -sk -H 'Host: payments-int.example.com' https://203.0.113.10/ -> 200 12340 text/html title=Payments Admin",
  "confidence": "observed"
}
```

Scope check before registering a hidden app: the IP was in-scope and probed legitimately, so the discovered name is in-scope surface for this task. If the confirmation had come from an out-of-scope IP, the result is a fact plus an escalation intent, not an asset - a hidden app is not a scope exception.

## Bypass tricks (normalization tests, not vhosts by themselves)

Each trick asks whether the front end and the back end disagree about what the Host is. A trick "works" only if the same trick with a bogus name does not - otherwise you are measuring the normalizer.

| Trick | Probe | Honest control |
|---|---|---|
| Port suffix | `Host: name:8080`, `Host: name:443` | bogus name with the same port suffix |
| Trailing dot | `Host: name.` | bogus name with a trailing dot |
| Case | `Host: NAME`, `Host: Name` | bogus name in the same case |
| Whitespace | `Host:  name`, `Host:\tname` | bogus name with the same whitespace |
| Encoded dot | `Host: name%2Eexample` | bogus name encoded the same way |
| Absolute URI | `GET http://name/path HTTP/1.1` with `Host: name` | absolute URI with a bogus name |
| Forwarded host headers | `X-Forwarded-Host`, `X-Original-Host`, `X-Host`, `Forwarded: host=` | the same headers with a bogus name |
| Duplicate Host headers | two `Host:` lines in one request (raw socket) | bogus name duplicated the same way |

Rules: send these only after the plain Host differential failed; read-only; never pair with framing/desync probes. A success is a routing claim to be confirmed with Phase 6, not a finding. If the upstream renders the forwarded host in links or redirects, that is host-header injection territory (`host-header-injection`, `waf-bypass`) - hand it off, do not exploit it here.

## Rate, backoff, and sizing the candidate cap

The candidate cap is budget arithmetic, not a fixed number: cap = the plan's remaining wall-clock budget divided by the measured time per candidate on this endpoint (the first 50 probes give the number). A candidate costs one request; a confirmed candidate costs three or four. If the cap is smaller than the priority-ordered list, cut from the bottom of the list and record the cut line.

Backoff symptoms and the response:

| Symptom | Cause | Response |
|---|---|---|
| Rising latency, then timeouts | the endpoint or a WAF is throttling | halve the rate, raise the timeout, resume from the unprobed tail |
| Uniform 429 for every candidate | explicit rate limit | stop the endpoint, record the limit, retry next budget at a lower rate |
| Every candidate suddenly baseline | IP or Host banned by the WAF | stop; the answers after the ban are not measurements |
| Connection resets mid-pass | stateful firewall or IDS | reduce concurrency to 1-2, add jitter, retry the failed tail once |

Do not "power through" a throttled endpoint: the results after the throttle are neither negative nor positive, and the pass has to be repeated anyway.

## Budgeted stop rule

Stop, and write which rule fired:

- The candidate cap for the IP x port is spent; the untried remainder is recorded.
- A full pass with a new candidate set adds no new non-baseline cluster, twice in a row (convergence), where "new" means a cluster not already confirmed or rejected.
- The matrix is covered: every non-edge IP x port x scheme row has a baseline and a differential pass, or a recorded reason it did not.
- A hard blocker: scope denial, endpoint unusable baseline, or the wall-clock budget is spent.

Do not stop because the first candidate set found nothing - candidate quality, not candidate volume, is what changes with the next set. Do not stop after the first confirmed vhost: the aliases of that app and the other apps behind the same IP are independent. Do not keep fuzzing a CDN edge or an endpoint whose baseline never stabilized; that is budget spent on noise.

## Output record

```json
{
  "ip": "203.0.113.10",
  "port": 443,
  "scheme": "https",
  "protocol": "http/1.1",
  "baseline": {"status": 404, "size": 146, "sha12": "9f2c1a77b0de", "server": "nginx"},
  "vhost": "payments-internal.example.com",
  "response": {"status": 200, "size": 12340, "sha12": "31aa4c0d9e21", "title": "Payments Admin"},
  "sni_cert_sha12": "77b1c0a3e4f8",
  "dns_resolves": false,
  "controls": {"cache_busted_refetch": true, "bogus_host_same": false, "content_identity": true, "shared_default": false},
  "verdict": "confirmed_hidden_app",
  "handoff": "recon-information-disclosure"
}
```

## Pitfalls and anti-patterns

- Fuzzing a CDN edge IP. Every Host answers; none of it describes the target.
- Skipping the baseline, or baselining once per target instead of per IP x port x scheme.
- Trusting a differential without the bogus-Host control. Wildcard vhosts and default pages reproduce every candidate.
- Treating `Content-Length` differences alone as signal. A different page with the same size exists; hash and title decide.
- Confusing "the name resolves publicly" with "the vhost is hidden". An alias is still useful, but it is not unannounced surface.
- Registering every candidate that answered before Phase 6. The asset store then fills with wildcard pages and the planner dispatches work on noise.
- Pairing Host tricks with framing probes. Read-only differential work is not request smuggling.
- Ignoring SNI because HTTP Host worked. Some vhosts are provisioned at TLS only; the certificate hash is the cheaper test.
- Running 50k candidates "to be thorough". The budget cap is the control; the untried list is the deliverable.
- Forgetting HTTP/2. A vhost can route per `:authority` while returning baseline on HTTP/1.1.
- Rerunning the same candidates because the tried list was not kept. Use `anew`.

## Composes With

- `recon-port-service-analysis` - supplies the IP x port matrix and removes non-HTTP and edge listeners.
- `recon-asn-network-mapping` - supplies origin-candidate IPs and certificate SANs for candidates.
- `recon-subdomains` - supplies confirmed names and the permutation primitives for candidate generation.
- `js-analysis`, `recon-archive-intel` - internal hostnames and historical names that seed candidates.
- `recon-information-disclosure` - the first depth pass on a confirmed hidden app.
- `recon-content-discovery` - paths and parameters inside the confirmed application.
- `host-header-injection`, `waf-bypass` - when a Host or forwarded-host differential is a routing/injection primitive rather than a vhost.
- `subdomain-takeover` - when a confirmed name has a dangling CNAME rather than a live app.
- `surface-mapping` - the discovery half of the same asset-and-fact contract.
- `browser_session` - rendering fallback for a confirmed app that needs JavaScript.
- `recon-plan` - budget, rate, and stop authority.

## Exit criteria

1. Every non-edge HTTP listener has a recorded baseline with its signature, or a recorded reason it was excluded.
2. Every endpoint has a differential pass, a cluster analysis, and either confirmed vhosts or a recorded negative.
3. Every confirmed vhost passed the four confirmation controls and has evidence naming the Host sent and the response that proved it.
4. Every confirmed app is registered (`insert_assets`) with honest DNS and ownership labels, and concluded in a fact with `asset_ids`.
5. Cluster rejects and wildcard-vhost findings are facts too, so a re-run does not repeat the same candidates.
6. The closing fact states candidates tried, untried remainder, budget spent, protocol variants untested, and the handoff skill per confirmed app.
7. No private result file is the deliverable. If it is not an asset and a fact, the next worker cannot use it.
