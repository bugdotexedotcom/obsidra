---
name: naabu
category: tooling
aliases: ["naabu-cli", "port-scanning"]
description: "Naabu port-scanning playbook: scope-safe CONNECT scanning, rate control, verification, result recording, and when to prefer nmap"
depends_on: [recon-port-service-analysis]
---

# Naabu CLI Playbook

Naabu is the fast port-discovery pass in the recon pipeline: given a host list,
enumerate open TCP ports at a controlled rate, verify each hit, and hand the
confirmed (host, port) pairs to service fingerprinting. In this platform the
tool runs through Bash inside a worker intent; every scan is scope-gated by
the task's declared hosts before the command is built.

Official docs:
- https://docs.projectdiscovery.io/opensource/naabu/usage
- https://docs.projectdiscovery.io/opensource/naabu/running
- https://github.com/projectdiscovery/naabu

## Before Any Scan: Scope and Posture

1. **Scope gate.** Every host on the command line must be inside the task's
   declared scope (`list_assets`/`list_untested_assets` state). A host you
   "just found" enters scope through `insert_assets`/`add_task_scope` first,
   never directly onto a command line.
2. **CONNECT, not SYN.** The default SYN scan needs raw sockets (root/CAP_NET_RAW).
   The container runs unprivileged: use `-scan-type c` (CONNECT) everywhere.
   nmap equivalents (`-sT`) follow the same rule.
3. **Rate ceiling.** Start `-rate 300` with `-c 25`; raise only when the target's
   own traffic and any rate-limit finding allow it. The egress proxy pool
   (`OBSIDRA_HTTP_PROXIES`) applies to HTTP tooling, not to naabu's raw TCP
   connections — plan accordingly for slow/lossy links.
4. **First-run setup.** Naabu downloads its `.config` on first use; run once
   against a benign in-scope host, and keep `-silent` for the pipeline runs.

## Canonical Commands

Discovery sweep (top ports):
```
naabu -list hosts.txt -top-ports 1000 -scan-type c -Pn -rate 300 -c 25 \
      -timeout 1500 -retries 2 -verify -silent -j -o naabu.jsonl
```

Targeted service check (known application ports):
```
naabu -list hosts.txt -p 21,22,25,80,110,135,139,443,445,1433,1521,3306,3389,5432,6379,8080,8443,9200,27017 \
      -scan-type c -rate 300 -c 25 -verify -silent
```

Full-range on a single high-value host (bounded):
```
naabu -host <host> -p - -scan-type c -Pn -rate 300 -c 25 -timeout 1500 \
      -retries 2 -verify -exclude-ports 25 -silent -j -o <host>-full.jsonl
```
Full-range is a decision, not a default: justify it in the intent notes
(appliance/CTF host, missing external firewall) and keep the rate ceiling.

## Flag Reference

| Flag | Meaning | Platform guidance |
|---|---|---|
| `-host` / `-list` | single host / file of hosts | file built from in-scope assets only |
| `-p` / `-top-ports` | explicit ports (ranges ok) / profile | prefer explicit lists for targeted checks; `1000` for discovery |
| `-scan-type c` (or `connect`) | full TCP CONNECT scan | **required** in-container (no raw sockets) |
| `-Pn` | skip host discovery | default posture: ICMP is blocked/meaningless in most clouds |
| `-rate` | packets per second | ceiling 300 to start; a discovered rate-limit finding may lower it |
| `-c` | concurrent workers | 25; raise only with evidence the target tolerates it |
| `-timeout` | per-probe ms | 1500; raise for high-latency links |
| `-retries` | retries | 2 (handles transient drops without doubling load) |
| `-verify` | re-probe open ports once | always on: kills SYN-backscatter/ false positives |
| `-exclude-ports` | skip ports | exclude 25 unless SMTP is in scope |
| `-proxy socks5://...` | connect through SOCKS5 | use when the task's egress pool is SOCKS5 |
| `-j` / `-o` | JSON output / file | JSON into the task work dir; the run notes reference it |
| `-silent` | results only | keeps tool output parseable |
| `-health-check`, `-version` | self-check | run once when the binary misbehaves before blaming the network |

## Reading the Output

Each JSONL line: `host`, `ip`, `port`, and (with `-verify`) confidence that the
port answered twice. Process into:

1. **Asset records** — `insert_assets` for new (host, port) service entries.
2. **Fact records** — `record_fact` for posture-relevant observations
   (unexpected management port, secondary HTTP port, database exposure).
3. **The fingerprint queue** — every open HTTP-ish port (80, 443, 8000-8443,
   8080-8081, 9000+) goes to HTTP probing; everything else to
   `recon-port-service-analysis` for banner grabs (nmap `-sV` on the confirmed
   ports only — never rescan the full range).

## Verification and Quality

- `-verify` double-checks opens; treat a single-answer port as "tentative" and
   confirm with a direct connection before recording.
- False negatives are the real risk on rate-limited targets: if a sweep returns
   suspiciously few opens, re-run the missing hosts at half the rate rather
   than assuming closed.
- Compare against known-good state: an asset that previously had 443 open and
   now shows nothing is a finding (firewall change) or a scan failure
   (re-run before concluding).
- Cross-check one or two opens with `nmap -sT -p <port>` when naabu behaves
   oddly; both are CONNECT scanners in this environment.

## Recording and Evidence

The scan command line, the hosts file, and the JSONL output live in the task
work directory. Findings carry the pointer: "naabu run <file>, line N" plus the
verify evidence. Port-scan results themselves are recon state — not findings —
unless the open port is itself the exposure (unauthenticated database port,
management interface on a public host), which then routes through
`recon-port-service-analysis` to a finding with the banner/response bound as
evidence.

## Failure Modes

| Symptom | Cause | Fix |
|---|---|---|
| `permission denied` on raw socket | SYN scan without privileges | `-scan-type c` |
| Everything closed, even known services | rate too high / filters | halve `-rate`, raise `-timeout`, add `-retries 2` |
| Duplicate hosts in output | hosts file dupes | `sort -u` the input |
| Hangs on one host | no timeout posture | `-timeout 1500` and `-Pn` |
| No output at all | missing `.config` on first run | run once against a benign in-scope host with output enabled |

## When to Prefer nmap

nmap is installed alongside: use naabu for the fast sweep (it is the rate-
controlled enumerator), then nmap `-sT -sV -p <confirmed ports>` for service/
version fingerprints on the small confirmed set. Never nmap-scan ranges that
naabu has not already narrowed; and the same CONNECT-only, in-scope-only,
rate-ceiling rules apply to both.

## Related Skills

- `recon-port-service-analysis` (what the open port actually serves)
- `nmap` (fingerprinting the confirmed set)
- `recon-subdomains` (feeding the hosts list)
- `surface-mapping` (where the sweep sits in the pipeline)
