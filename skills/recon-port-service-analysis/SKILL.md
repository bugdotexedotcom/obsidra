---
name: recon-port-service-analysis
category: reconnaissance
description: "Decide what every open port serves, whether the exposure is proven, and what to register. Two-pass CONNECT scanning via naabu and nmap, UDP probe fallback, service identity by protocol response, per-service exposure verification, exposure-proof bar, and the insert_assets/record_fact handoff with budgeted stops."
depends_on: [recon-plan]
---

# Port and Service Analysis

An open port is a claim, not a deliverable. "22 = ssh, 80 = http, 443 = https" is the starting line. The work this skill owns is deciding what each listener actually is, whether the unauthenticated exposure is real, and what enters the asset store. The mechanics of fast port discovery live in the `naabu` playbook and the syntax of service detection in the `nmap` playbook; this skill decides coverage, identity confidence, exposure verdicts, and handoffs.

## When to Use

- An in-scope IP, CIDR, or host list exists and no port coverage has been recorded.
- A previous scan reported ports but no service identity or exposure verdict.
- A web host is CDN-fronted and an origin IP candidate needs independent checking.
- `recon-asn-network-mapping` produced new IPs that are not yet scanned.
- A host answered on a non-standard port and the listener family is unknown.
- Before class testing against a self-hosted service: the class skill needs the exact service and version.

## Inputs and preconditions

| Input | Source | Required |
|---|---|---|
| In-scope IPs or CIDRs, one scope unit at a time | `list_assets`, `add_task_scope`, `recon-asn-network-mapping` | yes |
| Hostname-to-IP map for probe labeling | `recon-subdomains`, `dnsx` | no |
| Declared scan budget (IPs, ports, wall-clock) | `recon-plan` | yes |
| Rate ceiling and any program no-scan/top-port restriction | program policy, `recon-plan` | yes |
| Prior scan facts for the same IPs | exploration graph | no, used to avoid rescans |

Precondition: no unresolved scope question. An asset that is only a lead (out-of-scope subsidiary, third-party CDN, shared host) is a fact, not a scan target. When in doubt, do not scan.

Shared and third-party infrastructure is the trap here: a cloud IP can host several tenants, a shared-hosting address serves unrelated customers, and a CDN edge IP serves everyone. Scanning the address is only legitimate for the address the program named; when the program names a hostname, resolve it and scan the resolved address under the hostname's scope, and mark the result "shared address" so nobody treats a neighbour's service as the target's.

## Scope, rate, and approval rules

- Scan only addresses the task's allowlist names. A new IP found inside a scan does not become in-scope by being interesting; register it as out-of-scope in the fact detail and escalate.
- CONNECT scans only in this image: `naabu -scan-type c`, `nmap -sT`. SYN/FIN/idle scans and `masscan` need raw sockets; use them only where the environment grants that privilege, and never as the default.
- Same for UDP: `nmap -sU` needs raw sockets. Without them, use protocol payload probes from `python3` (below) and record UDP coverage as partial.
- Rate: start `naabu -rate 300 -c 25`; `nmap -T4 --max-retries 2 --host-timeout 3m`; `masscan --rate 1000` only for wide ranges that the plan approved. Halve on packet loss, filtered responses, or 429-grade blocking.
- Never run NSE categories `intrusive`, `dos`, or `exploit`. The `vuln` category is allowed for screening; a hit is a hypothesis, never a finding.
- Approval or scope denial ends the probe for that asset: record the blocked fact with the exact denial and move on. Do not use a second tool to route around a denial.
- No writes to a target: no `CONFIG SET`, no file upload, no cluster exec, no unauthenticated record creation, even where the service would accept it.

## The recording contract

1. `insert_assets` - one batch per scan wave. A non-HTTP listener is `type: "service"` with `service_name` and `port` plus at least one of `ip`/`domain`; an HTTP(S) listener is `type: "service"` with `url`, `status_code`, `technologies`; the IP itself is `type: "ip"` with `open_ports` (port plus service name). One batch may mix types. `technologies` appends, so a later pass can enrich.
2. `record_fact` - one fact per IP (or per small subnet at scale) with `asset_ids`: ports found, services identified, which were verified exposed, what was unproven, and the command plus one proving output line as `evidence`. `confidence: observed` only for a direct protocol response, `inferred` for a banner guess or a filtered UDP result.
3. `add_intent` - a direction this skill will not exploit: `asset_ids` of the service, `parent_ids` of the fact(s) that justify it, `vuln_class` and `cost_units`. An open admin panel is an intent for `auth-bypass`; an unauthenticated Elasticsearch is an intent for `elasticsearch-exposure`.
4. Dedup: keep `scanned_<scope>.txt` and `anew` every new (ip, port) pair into it before probing. Re-scans need a stated reason (new port set, new protocol, prior failure). Do not rescan a port that already has an exposure verdict unless the service version changed.

Do not keep a private results file as the deliverable. The asset store is the inventory; facts are the notes. Workers do not see coverage - do not chase a coverage number; finish the matrix, write the fact, name the remainder.

## Pipeline at a glance

| Phase | Question | Gate to continue |
|---|---|---|
| 1. Plan | Which IPs, ports, protocols, budget, rate? | Scope and budget written down |
| 2. Fast discovery | Which common TCP ports answer? | Any open port, or escalate on a suspiciously empty result |
| 3. Full TCP coverage | Which non-standard ports answer? | Fast pass found non-standard ports, high-value host, or budget allows |
| 4. UDP | Which datagram services answer? | Raw sockets or python3 payload probe available |
| 5. Identity | What serves each open port, with what version? | A direct protocol response names product or version |
| 6. Exposure verification | Is unauthenticated access real, and to what? | A protocol-level action returned protected data |
| 7. Register and close | What enters the graph? | Assets and facts written, remainder named |

Stop a phase when its gate is false and record why; a skipped phase is coverage only if the reason is written.

## Phase 1 - Plan the scan

Goal: fix the matrix, the budget, and the rate before one packet leaves.

```bash
# One scope unit per file; dedup against prior scans
sort -u scope_ips.txt | anew scanned_<scope>.txt > fresh_ips.txt
wc -l fresh_ips.txt                      # the budget question, answered in lines
for t in naabu nmap curl jq python3; do
  command -v "$t" >/dev/null 2>&1 || echo "TOOL_MISSING: $t"
done
```

State in one place: IP count, pass set (fast/full/UDP), per-IP time box, total request ceiling, and what will not be scanned. Escalation rule: fast pass only while `IPs x 100` is inside the request budget; full sweep only for a named high-value host or after a non-standard port appears.

Gate: continue when scope is unambiguous and a per-IP time box exists. If the IP count exceeds the plan's asset ceiling, sample deliberately and record the sampling rule and the unprobed count - a declared sample is honest coverage, a silent one is not.

Failure modes: masscan/nmap raw-socket error -> CONNECT fallback; DNS name not resolving -> scan by IP and label with the hostname in the asset, not the reverse; target behind a CDN -> the scan hits edge infrastructure, so record "CDN edge, origin unknown" and pivot to origin discovery instead of scanning the edge range.

Fallback: when scanning is forbidden, blocked, or impossible, the phase still has a result - pull the banner-index view instead of packets. `recon-passive-intel` covers the engine syntax (Shodan/Censys/FOFA/ZoomEye/Quake); query by the exact in-scope IP or hostname, record which index answered and when, and label every port `inferred` until one in-scope request confirms it, if the program permits even that. A passive port list is a lead, not coverage - do not register services from it. If `naabu` and `nmap` are both absent, the same passive view plus `python3` TCP connects on the plan's port list is the whole phase.

Artifact: `scan_plan_<scope>.json` (IPs, ports, phases, rate, budget, sampling rule).

## Phase 2 - Fast discovery

Goal: find the listeners worth spending identity work on.

```bash
naabu -list fresh_ips.txt -top-ports 1000 -scan-type c -Pn -rate 300 -c 25 \
      -timeout 1500 -retries 2 -verify -silent -j -o naabu_<scope>.jsonl
```

`-verify` re-probes a hit; a single-answer port is tentative until a second probe confirms it. Parse the result into (ip, port) pairs, register the IP assets, and hand HTTP-ish ports to HTTP probing.

Gate: continue when at least one port answered, or when the fast pass is entirely empty and a second look with a lower rate is justified (empty results at high rate are a tooling symptom, not a target verdict). Escalate to Phase 3 when any non-standard port appears, more than a handful of ports answer, or the plan names the host as high-value.

Failure modes: zero results on hosts known to be alive -> rate too high or firewall drops; halve the rate, raise `-timeout`, retry once. Missing naabu `.config` on first run -> run once against a benign in-scope host with output enabled.

Fallback: no `naabu` -> `nmap -n -Pn -sT --top-ports 1000 -T4 --max-retries 1 --host-timeout 3m --open -oG`; no nmap either -> a bounded `python3` connect scan over the plan's port list at 10 connections/second, with the same second-confirmation rule.

Artifact: `naabu_<scope>.jsonl` plus `tcp_fast_<scope>.tsv` (ip, port, verify_count).

## Phase 3 - Full TCP coverage

Goal: cover the ports that a top-N profile misses, only where the plan says the cost is worth it.

```bash
# Single high-value host, bounded; nmap rejects or throttles cleanly
nmap -n -Pn -sT -p- -T4 --min-rate 500 --max-retries 2 --host-timeout 20m \
     --open -oA full_<ip> <ip>

# Wide range where raw sockets are available and the plan approved it
masscan -p1-65535 --rate 1000 -oL masscan_<scope>.txt <cidr>
# then confirm every masscan hit with nmap -sT -sV on the confirmed ports only

# No raw sockets, wide range: shard naabu over the port set in plan-sized chunks
naabu -list fresh_ips.txt -p 1-65535 -scan-type c -Pn -rate 300 -c 25 \
      -timeout 1500 -retries 2 -verify -silent -j -o naabu_full_<scope>.jsonl
```

Gate: register only ports confirmed by a second connection. Stop the full sweep when the time box is spent, even if the range is not finished; record the covered fraction and the remainder. Escalate to Phase 5 for every confirmed port.

Failure modes: full scans that look "all closed" on a live host usually mean rate limits or a stateful firewall dropping half-open connections - lower the rate before concluding. `-p-` against a sensitive host can take hours: the per-host time box is the control. Duplicate hits from masscan -> dedup with `anew` before nmap confirmation.

Fallback: no raw sockets -> the sharded `naabu` command in this phase (CONNECT); no `naabu` -> `nmap -sT -p` in port chunks sized to the time box, or the `python3` connect scan over the same chunks; a range too large for any of them -> sample per the plan and record the unprobed remainder.

Artifact: `full_<ip>.gnmap` or `naabu_full_<scope>.jsonl`; `tcp_all_<scope>.tsv`.

### Reading scan states

| Answer | Meaning | Decision |
|---|---|---|
| TCP RST | closed | done; a later SYN/ACK on the same port is a change worth recording |
| SYN/ACK then close | open or a scanner trap | confirm with a second connection and read the banner |
| No answer, filtered | firewall drops silently | not closed; raise retries once, then record `filtered` |
| ICMP unreachable | host/port unreachable route | often a network policy, not a target fact; note the vantage |
| `open|filtered` (UDP) | no response either way | unproven; never count as open |

Compare against prior state on every re-scan: a port that closed since the last wave is a firewall or lifecycle change (record it), and a port that opened is either new deployment or a compromised host (record it and hand the change to the planner). A scan whose every port differs from the last one is more likely a rate/vantage artifact than a changed target - re-run the control before concluding.

## Phase 4 - UDP coverage

Goal: cover the datagram services where the worst misconfigurations live (DNS recursion, SNMP communities, NTP monlist, memcached, IKE, IPMI) - and be honest about how weak the coverage is.

```bash
# Only with raw-socket privilege; noisy and slow by nature
nmap -sU -Pn --top-ports 100 -T4 --max-retries 3 --host-timeout 5m -oA udp_<ip> <ip>
nmap -sU -Pn -p 53,123,161,500,623,1900,5353,11211 -T3 --max-retries 3 \
     --script-timeout 60s -oA udp_high_<ip> <ip>
```

Without raw sockets, probe the high-value ports with real payloads from `python3`, where a response proves the service:

```bash
python3 - <<'PY'
import socket
TARGET = "<in-scope-ip>"
probes = {
    (TARGET, 53): bytes.fromhex("abcd0100000100000000000003777777076578616d706c6503636f6d0000010001"),  # A www.example.com
    (TARGET, 123): b"\x1b" + b"\0"*47,                              # NTP client request
    (TARGET, 161): bytes.fromhex("302602010004067075626c6963a019020101020100020100300e300c06082b060102010101000500"),  # SNMPv1 GET sysDescr.0, community public
    (TARGET, 11211): b"stats\r\n",
}
for (host, port), payload in probes.items():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
    try:
        s.sendto(payload, (host, port)); data, _ = s.recvfrom(4096)
        print(f"{host}:{port}/udp answered {len(data)} bytes: {data[:24].hex()}")
    except socket.timeout:
        print(f"{host}:{port}/udp no answer (unproven)")
PY
```

Gate: `open` from nmap or an answered payload is evidence; `open|filtered` is not. Continue when the high-value ports are answered or conclusively timed out; record `open|filtered` as unknown, not closed.

Failure modes: 1-second default timeouts produce false negatives - raise retries and per-port timeout. ICMP port-unreachable messages are filtered by most networks, so "no answer" never means "closed".

Fallback: no raw sockets (`nmap -sU` fails) -> the `python3` payload probes above for the ports that have a known request shape, plus `nmap -sV` on the TCP ports of the same host; no payload knowledge for a port -> record it as "UDP unproven: no probe shape", which is an honest gap, not a closed port.

Artifact: `udp_<ip>.gnmap` plus `udp_probes_<ip>.jsonl` (port, payload shape, answer, verdict).

## Phase 5 - Identity: what serves the port

Goal: name the product and version from a protocol-level response, not from a port number.

```bash
# Confirmed ports only; version intensity 7, default scripts bounded
nmap -n -Pn -sT -p <ports> -sV --version-intensity 7 -sC \
     --script-timeout 30s --host-timeout 3m -oA svc_<ip> <ip>

# TLS listeners: certificate + protocol/cipher state
nmap -n -Pn -sT -p <tls-ports> --script ssl-cert,ssl-enum-ciphers,tls-alpn \
     --script-timeout 60s -oA tls_<ip> <ip>

# Non-TLS banner: read the first bytes directly when nmap's guess is ambiguous
python3 -c 'import socket,sys; s=socket.create_connection((sys.argv[1],int(sys.argv[2])),5); s.settimeout(3); print(repr(s.recv(256)))' <ip> <port>
```

Identity confidence is a decision, not a guess:

| Evidence | Confidence | Consequence |
|---|---|---|
| Protocol response names product and version (SSH banner, SMTP EHLO, certificate, HTTP `Server`) | observed | version string enters the fact; CVE correlation may start |
| `nmap -sV` match with no protocol corroboration | inferred | record as a candidate version; the exposure check may correct it |
| Port number only | none | never record a version; the next probe decides |
| TLS cert alone | observed for identity of the certificate | the service behind it may differ; corroborate with a protocol response |

Gate: continue to Phase 6 for every port whose identity is observed or strongly inferred. Skip Phase 6 when the port is closed from the host's own vantage, or when a second connection returns nothing and the first was a stray packet - record that as a scan artifact.

Failure modes: custom banners defeat `-sV`; one direct read is cheap and often enough. Wrapped protocols (TLS on a non-standard port) miss the expected probe; add `--version-all` or `-sV --script ssl-cert` on that port. Intermediates (load balancers, protocol proxies) answer for the backend: identity is then the intermediary's, and the backend is a separate lead.

Fallback: no `nmap` -> `python3` socket banner read for line protocols, `curl -skI` for HTTP, and `curl -s -o /dev/null -w "%{http_version}"` for HTTP/2 support; a TLS listener with no cert tool -> `python3 ssl` handshake and DER hash (as in `recon-vhost-fuzzing`), recording the hash rather than the names.

### Port number is not identity

Port conventions are hints, and hints invert on purpose-built hosts. The rule: the port chooses the probe, the response chooses the service.

| Observed | Wrong conclusion | What the response must show |
|---|---|---|
| SSH banner on 443 | "443 is HTTPS" | line protocol, so the TLS probe must fall back to a raw read |
| HTTP answer on 22 | "firewall misroutes" | an HTTP `Server` header proves the listener is HTTP, whatever the port |
| TLS handshake on 8080 | "8080 is HTTP admin" | certificate + `:authority` routing decides; chain to vhost work |
| MySQL banner on 3307 | "not MySQL" | protocol greeting packet proves it; the version is in the handshake |
| `open` on 3389 with no RDP response | "RDP is there" | an RDP negotiation answer, or the port stays unproven |
| `-sV` says "unknown" | "nothing useful" | read the first bytes and decide; unknown is a result, not a dead end |

Practical consequence: never skip a port because "that is not a service port", and never hand a port to a class skill because of its number. The identity evidence in the asset and fact is what routes the follow-up.

## NSE output discipline

NSE is a probe library, not an oracle. Read its output in three bands:

- **Positive with data** - a listing, a version string, a banner, a `rootDSE` dump: observed evidence, usable in a fact.
- **Negative with an explanation** - `ERROR: Script execution failed`, `could not connect`: a tooling result, not "service absent". Retry once with a longer `--script-timeout` before writing it down.
- **Hit from a `vuln` script** - `VULNERABLE`, CVE id, or a check like `ms-sql-empty-password` reporting success: a hypothesis. `advisory-evaluation` decides applicability and a second direct probe decides whether the check is real. Never file it as a finding from script output.

Scripts that overstate, and the control that settles each:

| Script | What it actually proves | Control |
|---|---|---|
| `smb-vuln-ms17-010` | the SMB dialect answers a crafted packet | patch level check + advisory, never "exploitable" |
| `ssl-heartbleed` / `ssl-ccs-injection` | the peer responded in a shape the script reads as vulnerable | one direct TLS handshake with/without the extension |
| `mysql-empty-password` / `ms-sql-empty-password` | an auth attempt succeeded | re-run once; confirm the account is not a honeypot account; do not run queries |
| `snmp-brute` | a community string is accepted | a second `snmp-info` GET with the same string |
| `http-enum` / `http-backup-finder` | candidate paths answered | path-level verification belongs to `recon-information-disclosure` |

Artifact: `svc_<ip>.gnmap` / `tls_<ip>.gnmap`, plus one `services_<scope>.jsonl` line per port.

## Phase 6 - Exposure verification by service family

Goal: turn an identified service into an exposure verdict - reachable, unauthenticated, and returning data or functionality - with the least intrusive probe that proves it.

Each row is a family, the probe, and the proof that makes it `observed` rather than `inferred`. Use the first probe that answers; do not run a family's whole list when one proof already settled it.

| Family (ports) | Probe | Proof of exposure | Handoff |
|---|---|---|---|
| SSH (22, 2222) | `nmap -p<port> --script ssh2-enum-algos,ssh-hostkey,ssh-auth-methods <ip>` | auth methods list; host key reuse across IPs | `broken-authentication` |
| FTP (21, 990) | `nmap --script ftp-anon,ftp-syst <ip>`; `python3` ftplib `login('anonymous','x')` + `retrlines('LIST')` | anonymous login returns a directory listing | `information-disclosure` |
| SMTP (25, 465, 587) | `nmap --script smtp-commands,smtp-open-relay,smtp-enum-users <ip>` | accepted relay, or VRFY/enumeration output | `email-security` |
| DNS (53) | `nmap -sU -p53 --script dns-recursion,dns-zone-transfer,dns-nsid <ip>` | AXFR records, or recursion answer for an external name | `information-disclosure`, `dns-cache-poisoning` |
| SMB/RPC (139, 445, 111) | `nmap --script smb-os-discovery,smb-protocols,smb-security-mode,smb-enum-shares <ip>`; `--script rpcinfo` | share listing, OS build, `signing not required`, RPC program list | `information-disclosure` |
| NFS (2049) | `nmap --script nfs-showmount,nfs-ls <ip>` | exported path list | `information-disclosure` |
| LDAP (389, 636, 3268) | `nmap --script ldap-rootdse <ip>` | rootDSE / naming contexts returned anonymously | `ldap`, `ldap-injection` |
| SNMP/NTP/IPMI (161, 123, 623) | `nmap --script snmp-info,snmp-sysdescr,snmp-brute <ip>`; `--script ntp-info,ntp-monlist`; `--script ipmi-version,ipmi-cipher-zero` | sysDescr with a community string; monlist IP list; IPMI version/cipher 0 | `information-disclosure` |
| SQL (1433, 3306, 5432, 1521) | `nmap --script ms-sql-info,ms-sql-empty-password,ms-sql-ntlm-info,mysql-info,mysql-empty-password,mysql-databases,pgsql-brute,oracle-sid-brute <ip>` | NTLM/domain info leak; empty password accepted by the script | `sql-injection`, `information-disclosure` |
| Redis/Memcached (6379, 6380, 11211) | `python3` RESP: connect, send `INFO\r\n`, read; `nmap --script memcached-info` | `INFO` output returned without AUTH; `stats` answered | `redis-memcached-exposure` |
| MongoDB/Elasticsearch (27017, 9200) | `nmap --script mongodb-info,mongodb-databases`; `curl -s http://<ip>:9200/_cat/indices?v` | database list or index list returned anonymously | `information-disclosure`, `elasticsearch-exposure` |
| Kafka/RabbitMQ (9092, 15672) | `nmap -p9092 -sV`; `curl -s http://<ip>:15672/api/overview` | broker/management API answered unauthenticated | `message-broker-exposure` |
| Kubernetes/registry/etcd/Consul (6443, 10250, 5000, 2379, 8500) | `curl -sk https://<ip>:6443/api`; `curl -s http://<ip>:5000/v2/_catalog`; `curl -s http://<ip>:2379/version`; `curl -s http://<ip>:8500/v1/agent/self` | API server answers unauthenticated; catalog lists repositories; version JSON returns | `kubernetes-misconfiguration`, `docker`, `information-disclosure` |
| Remote desktop (3389, 5900) | `nmap --script rdp-enum-encryption,rdp-ntlm-info <ip>`; `--script vnc-info,vnc-title` | NLA-disabled/NetBIOS leak; VNC title with no auth prompt | `broken-authentication`, `information-disclosure` |
| Web admin apps (3000, 5601, 8080, 8081, 8983, 50070) | `curl -s -o /dev/null -w "%{http_code} %{size_download}" <url>` then `httpx -u <url> -sc -cl -title -td` | admin page or API answered without a login redirect | `recon-information-disclosure`, `default-credentials` |

Rules for this phase:

- One proof per family is enough. Do not run every script in a row after the first proof.
- A 401/403/302-to-login is a control, not an exposure: register the service, open an intent for `auth-bypass`, and do not call it open.
- An empty-password hit from an NSE script is observed evidence but a single script's word; re-run that one probe once and record both results before writing the fact.
- Never run a write action to prove access. Read-only enumeration is the ceiling; exploitation belongs to the class skill and the program's rules.
- Version strings found here are facts for `advisory-evaluation`; an unpatched-looking version is not a vulnerability.

Gate: continue to the next family while the current one is proven or conclusively closed; stop the IP when its exposed services are all verified or its budget share is spent. A port that stays `inferred` after one verification attempt is recorded as such - not upgraded by optimism.

Failure modes: the service is behind a protocol proxy and every probe answers for the proxy; record the intermediary. Rate-limited NSE scripts return partial output - retry the single script once with `--script-timeout 60s`. A firewall accepts then resets, producing a banner-shaped error page - check the transport error before believing a proof.

Fallback: no nmap -> `curl` for HTTP-shaped services and `python3` sockets for line protocols (SSH, SMTP, FTP, Redis, Memcached); `httpx -sc -cl -title -td` batches web admin checks; `browser_session` only for an admin UI that needs rendering, and treat what it shows as the same unauthenticated-access evidence.

Artifact: `exposure_<scope>.jsonl` with `ip, port, family, probe, proof_class, verdict (exposed|controlled|unproven), evidence_line`.

Two decisions that set the tone of a wave:

- A host shows 22, 443, 8080, and 9200. `https://<ip>:9200` returns the Elasticsearch cluster name and `_cat/indices` lists four indices. Verdict: exposed, data-bearing - register the service asset with `url` and `technologies`, one fact `observed` naming the index count (not customer data), an intent for `elasticsearch-exposure` with the service asset id. Do not dump documents to prove it; the listing is already the proof the class skill needs.
- The same host's 8080 answers `401` with a `Jenkins` security realm. Verdict: controlled. Register the service, record the 401 and the `Server`/`X-Jenkins` headers as `inferred` identity, open one intent for `default-credentials` (or `auth-bypass` if the program allows credential testing) and move on. Probing default passwords without an intent is exactly the step that gets a run blocked.

### Read-only proof recipes for the highest-yield families

Shortest path from "port answers" to an observed exposure verdict, with no writes. Run the family's first recipe; stop when the proof lands.

Redis (needs no client binary - the protocol is plain text):

```bash
python3 - <<'PY'
import socket
s = socket.create_connection(("<ip>", 6379), 5); s.settimeout(3)
s.sendall(b"INFO server\r\n"); print(s.recv(4096).decode(errors="replace")[:600])
s.sendall(b"KEYS *\r\n");      print(s.recv(4096).decode(errors="replace")[:400])
PY
```

Proof: a `# Server` section and a `redis_version:` line returned before any `AUTH`; a key list is stronger but only the count matters for the verdict. If the reply is `NOAUTH`, the service is controlled - record that, not an exposure.

Memcached:

```bash
python3 -c 'import socket; s=socket.create_connection(("<ip>",11211),5); s.sendall(b"stats\r\n"); print(s.recv(8192).decode(errors="replace")[:600])'
```

Proof: `STAT version`, `STAT curr_items`, `STAT cmd_get` returned without auth.

Elasticsearch:

```bash
curl -s "http://<ip>:9200/" | jq '{cluster_name, version: .version.number}'
curl -s "http://<ip>:9200/_cat/indices?h=index,docs.count,store.size" | head -20
```

Proof: cluster name plus index rows without credentials. Record the index names and counts; do not read documents.

Docker registry:

```bash
curl -s "http://<ip>:5000/v2/_catalog" | jq .
curl -s "http://<ip>:5000/v2/<repo>/tags/list" | jq .
```

Proof: `{"repositories": [...]}` or a tag list without a token. Pulling an image is a scope and authorization question - do not do it from this skill.

Kubernetes API and kubelet:

```bash
curl -sk "https://<ip>:6443/version" | jq '{gitVersion, platform}'
curl -sk "https://<ip>:6443/api/v1/namespaces" -o /dev/null -w "%{http_code}\n"
curl -sk "https://<ip>:10250/pods" -o /dev/null -w "%{http_code}\n"
```

Proof: unauthenticated `/version` is information disclosure; a `200` on `/api` or `/pods` is a control-plane exposure - hand to `kubernetes-misconfiguration` and do not exec, read secrets, or create objects.

SMB anonymous:

```bash
nmap -n -Pn -sT -p 139,445 --script smb-os-discovery,smb-security-mode,smb-enum-shares <ip>
```

Proof: OS build, `signing not required`, or a share listing returned for the anonymous session. Reading a share's contents is class work, not this skill.

Etcd and Consul:

```bash
curl -s "http://<ip>:2379/version" | jq .
curl -s "http://<ip>:8500/v1/agent/self" | jq '{Config: .Config.Datacenter, Member: .Member.Name}'
```

Proof: version or agent self returned anonymously. A key listing (`/v2/keys/?recursive=true`) is stronger, and still only a read.

### Other listeners worth one probe each

Coverage of the long tail is one request per port, not a project. The probe column is the minimum that produces a verdict; a response that is a login page or an auth error closes the port as controlled.

| Listener (ports) | Probe | Verdict criterion |
|---|---|---|
| CouchDB (5984) | `curl -s http://<ip>:5984/_all_dbs` | database name array, or `{"error":"unauthorized"}` (controlled) |
| Zookeeper (2181) | `python3 -c 'import socket;s=socket.create_connection(("<ip>",2181),5);s.sendall(b"stat\r\n");print(s.recv(1024))'` | `Zookeeper version` / client list text |
| Cassandra (9042) | `nmap -p9042 -sV <ip>` | CQL native protocol banner |
| Kafka (9092) | `nmap -p9092 -sV <ip>` | broker version or a protocol error naming a broker |
| RabbitMQ management (15672) | `curl -s http://<ip>:15672/api/overview` | management JSON without auth |
| Solr (8983) | `curl -s "http://<ip>:8983/solr/admin/cores?action=STATUS"` | core list without auth |
| InfluxDB (8086) | `curl -s "http://<ip>:8086/query?q=SHOW+DATABASES"` | database list |
| Hadoop NameNode/ResourceManager (50070, 8088) | `curl -s http://<ip>:50070/jmx?qry=Hadoop:service=NameNode,name=NameNodeInfo` | JMX JSON without auth |
| Spark (4040, 8080) | `curl -s http://<ip>:4040/api/v1/applications` | application JSON |
| JMX/RMI (1099) | `nmap -p1099 --script rmi-dumpregistry <ip>` | registry bound names |
| Tomcat manager (8080) | `curl -s -o /dev/null -w "%{http_code}" http://<ip>:8080/manager/html` | 401 is controlled; 200 is an exposed manager |
| Jenkins (8080, 50000) | `curl -s -o /dev/null -w "%{http_code}" http://<ip>:8080/script` | 200 on `/script` is console exposure |

Every one of these is a read. A 200 on a management endpoint is an intent for the corresponding class skill, and the fact records the endpoint, the status, and the two output lines - not the content.

## Vantage and false negatives

Every scan sees the target from one network position, and the position decides what exists:

- Cloud egress, residential egress, and a VPN landing point see different rule sets. A host with all ports filtered from one vantage may be wide open from another; record the vantage with every negative.
- ICMP filtering is the default in cloud networks: "host down" from the fast pass is a firewall answer, not a host answer. `-Pn` and a TCP probe decide.
- Geo and ASN filters are real: a range that answers only from certain countries is a separate scan decision, and one that a program forbids if the program restricts origins.
- A CDN edge answers for the target's name but is not the origin: its open ports describe the CDN, not the target. Mark it and pivot to origin discovery rather than expanding the edge.
- An egress proxy in front of the tool's own traffic can turn a refused connection into a successful-looking banner. Run one control connection to a known-closed port on the same host and require it to fail differently from the target port.

## Phase 7 - Register, hand off, close

Goal: leave the graph so the next worker can act without rescanning.

Write, in this order:

1. `insert_assets` per wave:
   - `type: "ip"` with `ip`, `open_ports` (`[{port, service}]`), and `bound_domains` when the hostname is known;
   - `type: "service"` for each confirmed listener: HTTP with `url` + `status_code` + `technologies`, non-HTTP with `service_name` + `port` + the `ip` field;
   - never register a port as a service asset without two confirmations.

2. `record_fact` per IP with all its `asset_ids`: the port set, identities with their confidence, exposure verdicts with the proof, UDP coverage mode, and the commands that produced it.

3. `add_intent` for every verified exposure this wave will not exploit, and for every controlled service worth an auth attempt. `asset_ids` is the service asset, `parent_ids` the fact that proved it.

Host aggregation: one host usually yields several assets (ip, services, endpoints). The fact is per host, the assets are per listener; do not write one fact per port or one asset for "the host's services".

Gate: close the wave when assets and facts are written and the remainder is named. A wave that scanned and wrote nothing is failed coverage, not a completed phase.

Failure modes: `insert_assets` matching errors (an `ip` given as a host name, a `service` without `url` or without `service_name`+`port`) are the common returns to fix rather than retry blindly; an asset batch with partial errors must be re-driven for the failed rows only. Auto-scope means an out-of-scope IP inserted by mistake widens the task boundary - re-check scope before the batch, not after.

Fallback: if the asset store is unavailable, write the fact with the full detail and the intent to register; do not invent an alternative store.

Artifact: the asset batch response ids and fact ids, copied into the closing fact.

Fact shape for a wave (ids are the real returned values; the zeros are placeholders):

```json
{
  "asset_ids": [0, 0, 0],
  "summary": "203.0.113.10 exposes SSH, HTTPS, and an unauthenticated Elasticsearch on 9200",
  "detail": "naabu top-1000 + nmap -sT -sV on confirmed ports. 22 OpenSSH 9.6 (auth methods publickey,password); 443 nginx 1.24 serving app.example.com; 9200 Elasticsearch 7.17.9 with cluster_name=prod-search and 4 indices (counts only, no documents read). UDP not scanned: raw sockets unavailable. Control: unknown path on 9200 returns 404, so the listing is not a captive proxy page.",
  "evidence": "curl -s http://203.0.113.10:9200/_cat/indices | head -2 -> green open logs-2026.11 ...",
  "confidence": "observed"
}
```

The detail is the reviewer's map: scan mode, identity evidence, exposure proof, controls, and what was not covered. The summary is one sentence, never a port list.

## Budget math (measure, do not estimate)

The per-IP time box is calibrated on the first host of the wave, not guessed:

```bash
time naabu -host <ip> -top-ports 1000 -scan-type c -Pn -rate 300 -c 25 -verify -silent
time nmap -n -Pn -sT -p <confirmed> -sV -sC --script-timeout 30s --host-timeout 3m <ip>
```

Take the measured seconds, multiply by the number of IPs, and compare with the remaining plan budget. If it does not fit, cut the matrix, not the safety margin: drop the full TCP sweep first (the fast pass plus high-value UDP covers most findings), and sample the IPs at the plan's ceiling. Record measured seconds per phase so the next wave can size itself. A scan that "took longer than expected" and overran the budget is a planning failure, not a target property.


1. The port answered twice (scan confirmation plus one direct connection).
2. The service identity came from a protocol response, not from the port number.
3. The exposure proof is a non-destructive action that returned protected data or functionality without credentials - a listing, a status document with internals, a version/info API, an anonymous bind. "Connection succeeded" and "port open" are not exposure.
4. A control request that should fail does fail: login redirects where the proof path did not, unknown credentials are rejected, a bogus endpoint 404s. Without the control, a captive proxy can mimic every proof.
5. The evidence line contains the command and the two output lines that show the data. The full output stays in the work directory.
6. Severity is a property of what was returned (customer data, credentials, cluster control), never of the port number or the banner. An exposed Redis with an empty database is not the same finding as one holding sessions.

If any of the six is missing, the verdict is `unproven` and the fact says which one is missing.

## Budgeted stop rule

Stop, and write which rule fired:

- The declared IP ceiling is reached and the top-ranked hosts are covered.
- The per-IP time box is spent for every IP in the wave.
- A phase is conclusively closed for the scope: full TCP covered, or deliberately sampled with the remainder written.
- A hard blocker: scope denial, host offline, raw-socket privilege unavailable for a phase the plan required.

Do not stop because a scan "looks quiet": empty results at high rate are a tooling symptom. Do not stop because one exposed service was found: the host matrix is the unit, and the next port is how one exposed service becomes a chain. Do not rescan a covered matrix to feel complete - spend the remainder on identity and exposure for ports that still have none.

## Output record

One JSONL line per (ip, port, protocol):

```json
{
  "ip": "203.0.113.10",
  "hostname": "app.example.com",
  "port": 6379,
  "protocol": "tcp",
  "state": "open",
  "service": "redis",
  "version": "7.0.11",
  "identity_evidence": "INFO returned banner redis_version:7.0.11",
  "exposure": "exposed",
  "proof": "INFO and CONFIG GET * answered without AUTH; KEYS * listed 1,204 keys",
  "control": "bogus command returned an error, so the response is not a captive proxy",
  "handoff": "redis-memcached-exposure",
  "scanned_at": "2026-11-24T00:00:00Z"
}
```

## Pitfalls and anti-patterns

- Calling an open port a finding. The vulnerability is the data or action, not the listener.
- Reporting `nmap -sV` output as a version proof. One protocol response corroborates it or the version stays inferred.
- Scanning the whole CIDR at maximum rate "because it is faster", then treating the filtered results as closed ports.
- Trusting `open|filtered` as open. It is an absence of evidence.
- Running `vuln`/`exploit` NSE categories on production without authorization, then reporting script output as a confirmed CVE.
- Treating a 401/403/redirect-to-login admin panel as exposed. That is a control and an intent for `auth-bypass`.
- Using a write primitive (Redis `CONFIG SET`, Docker registry push, cluster exec) to prove access. Read-only proof is enough; exploitation is a separate authorized step.
- Forgetting NAT: different open ports on one public IP may be different backends. Identity per port, not per IP.
- Forgetting IPv6: a host with AAAA records is a second, often less hardened network path.
- Assuming a banner is honest. Honeypots and decoys present perfect default banners; the control request and data plausibility decide.
- Rescanning a matrix that already has verdicts instead of spending the budget on ports with no identity.
- Pasting NSE/vuln script output into a fact as "evidence" without the command and the checked result; scanners are wrong often enough that a reviewer needs the actual exchange.

## Composes With

- `recon-asn-network-mapping` - supplies IPs from org-owned prefixes; this skill returns banners, certificates, and PTR leads that feed its next pass.
- `recon-subdomains` - hostnames label the IPs and confirm which listeners belong to the target.
- `naabu` and `nmap` - own the scan mechanics, rate discipline, and flag syntax this pipeline invokes.
- `recon-vhost-fuzzing` - every HTTP listener is a vhost-fuzz target; non-HTTP services are not.
- `recon-information-disclosure` - admin and debug web ports are disclosure targets; the exposure verdict from this skill seeds it.
- `httpx` - batches HTTP service identity across confirmed ports.
- `advisory-evaluation` - decides whether an observed version matters; this skill never does.
- Exposure class skills - `elasticsearch-exposure`, `redis-memcached-exposure`, `message-broker-exposure`, `information-disclosure`, `auth-bypass`, `default-credentials` - consume the verified proof and asset ids.
- `surface-mapping` - the discovery half of the same asset-and-fact contract.
- `browser_session` - rendering fallback for admin UIs.
- `recon-plan` - budget, rate, and scope decisions this pipeline obeys.

## Exit criteria

1. Every in-scope IP in the wave has a recorded scan status: covered, sampled (with the rule), or not run (with the reason).
2. Every open port has a service identity entry and a confidence label.
3. Every identified service has an exposure verdict - exposed, controlled, or unproven - with a proof or a stated missing proof.
4. Every service asset is registered via `insert_assets`, every wave conclusion is a fact with `asset_ids`, and every unexploited direction is an intent anchored on facts and assets.
5. UDP coverage is described honestly: raw-socket scan, python3 payload probes, or not run.
6. The closing fact names ports found, services identified, exposures proven, budget spent, IPs not scanned, and the handoff skill per exposure. If any of those is missing, the phase is paused, not complete.
