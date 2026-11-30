# Public write-up mechanism corpus, consolidated (2026-11-26)

**Status:** the merged corpus and its counts. This document adds three files to the repository
and touches nothing else: `WRITEUP-CORPUS.jsonl` (machine records),
`WRITEUP-CORPUS-stats.json` (counts and editorial assignments), and this document.
No skill, chainskel, skillcheck or server file was edited.

**What it is:** one deduplicated, mechanism-first corpus of 121 records extracted from 103
public source URLs. A record is not a bookmark: it states the assumption that broke, the
discovery path, the attack chain, the evidence the source actually shows, transfer conditions,
false-positive traps and the decision rules the write-up supports. Three extraction passes
built the inputs; this pass merged them, fixed the schema, assigned stable identifiers and
counted what is actually there.

**Honesty markers.** `[V]` marks a fact checked directly in the input data or the repository
at merge time. `[I]` marks editorial synthesis: the class groups, mechanism families, value
ranking and gap judgments are this pass's taxonomy, recorded in the stats JSON for review.
All frequencies are corpus counts, not real-world base rates.

---

## 1. What the corpus is

The inputs are three JSONL corpora and their Markdown companions, all extracted on or before
2026-11-26 from public write-ups:

| Corpus | Scope | Extraction stance |
|---|---|---|
| `given` | 5 source URLs: four Synack `Exploits Explained` posts (one of them the Mitel MiCollab post, used as corroboration for the blocked CDM piece) and one Cyber Defense Magazine post, 2026-08-05 to 2026-11-24. | Mechanism-level split: the four Synack posts and the CDM post are broken into 19 records, one per distinct mechanism, statement or evidence technique. |
| `synack` | 70 posts from the Synack `Exploits Explained` sitemap, 2015-10-08 to 2026-11-24. | One record per post; a post may carry several mechanisms in its prose. |
| `vendor` | 32 research posts from 18 publisher domains, 2021-05-10 to 2026-11-10, weighted to 2024-2026. | One record per post, each naming the assumption, the test the source gives and the chain. |

The merged file keeps every source field, adds `corpus` and a new stable `id`, and renames the
original extractor id to `source_id`. IDs are `<corpus>-<NNN>` in source-file order
(`given-001..given-019`, `synack-001..synack-070`, `vendor-001..vendor-032`). Field sets
differed between passes, so the JSONL uses one union schema: absent string fields are `null`,
absent list fields are `[]`. The JSONL is UTF-8 and preserves source text verbatim, including
curly quotes; this document is deliberately ASCII.

Value of the file as a test corpus: every record carries the mechanism, the chain and the
evidence standard, so it can be used to generate hypothesis tests, compare a target against
known broken assumptions, or audit a finding's proof. It is not a list of vulnerabilities and
not a payload dump.

## 2. Source breakdown

| Corpus | Files | Records | Unique URLs | Domains | Date range | Verified / inferred |
|---|---|---:|---:|---:|---|---:|
| `given` | `given-posts.jsonl`, `given-posts.md` | 19 | 5 | 2 | 2026-08-05 to 2026-11-24 | 14 / 5 |
| `synack` | `synack-corpus.jsonl`, `synack-corpus.md` | 70 | 70 | 1 | 2015-10-08 to 2026-11-24 | 64 / 6 |
| `vendor` | `vendor-blogs.jsonl`, `vendor-blogs.md` | 32 | 32 | 18 | 2021-05-10 to 2026-11-10 | 32 / 0 |
| **merged** | 3 JSONL + 3 MD companions | **121** | **103** | **20** | 2015-10-08 to 2026-11-24 | 110 / 11 |

[V] The inputs contained 121 records. The merge removed 0
records: zero exact `(source_url, mechanism)` collisions, case-insensitive and trimmed.
The two ready corpora were validated first; `vendor-blogs.jsonl` appeared during the polling window
and was polled until its size was stable (75,898 bytes; 32 records, matching the 32-row source
ledger in `vendor-blogs.md`), then included. Nothing else was missing from the input set.

[V] The URL count is not `5 + 70 + 32`: four Synack URLs appear in both `given` and `synack`,
because one pass split the post into mechanism records and the other kept one record per post.
The four URLs carry 18 records in total: blind RCE over DNS (5), DOM XSS filter bypass (5),
postMessage ATO to RCE (6), Mitel CN command injection (2). They are not duplicates under the
stated rule - the mechanism texts differ - so they are retained. The practical consequence is
that record-level counts over-weight those four posts; the per-family table therefore also
reports distinct source URLs.

[V] One publisher dominates: 84 records sit on `www.synack.com` (70 `synack` + 14 `given`),
and 5 records sit on `www.cyberdefensemagazine.com`. The remaining 32 records are spread over
18 vendor and research domains. Unique domains: 20 across the merged corpus.

## 3. Mechanism-frequency table

One primary mechanism family per record [I]. The family names are this pass's grouping of the
records' stated broken assumptions; the JSONL keeps the extractor's original `mechanism` text
verbatim. Per-corpus multi-label mechanism tables exist in `synack-corpus.md` and
`vendor-blogs.md` and count differently by design. Distinct URLs are a record-count sanity
check, not a second frequency.

| # | Mechanism family | Records | Share | given | synack | vendor | Distinct URLs |
|---:|---|---:|---:|---:|---:|---:|---:|
| 1 | code, command or template interpretation | 12 | 9.9% | 4 | 7 | 1 | 10 |
| 2 | client-side sink or browser-channel trust | 11 | 9.1% | 2 | 7 | 2 | 9 |
| 3 | authorization predicate or identity-claim defect | 9 | 7.4% | 0 | 5 | 4 | 9 |
| 4 | parser or canonicalization differential | 8 | 6.6% | 0 | 4 | 4 | 8 |
| 5 | AI or LLM instruction-boundary failure | 8 | 6.6% | 1 | 7 | 0 | 8 |
| 6 | enforcement-path divergence | 7 | 5.8% | 1 | 2 | 4 | 7 |
| 7 | filter or sanitizer asymmetry | 7 | 5.8% | 3 | 2 | 2 | 5 |
| 8 | blind oracle and exfiltration engineering | 7 | 5.8% | 3 | 2 | 2 | 5 |
| 9 | outbound request forgery | 6 | 5.0% | 0 | 5 | 1 | 6 |
| 10 | process, triage and news/meta | 6 | 5.0% | 0 | 3 | 3 | 6 |
| 11 | secret and credential exposure | 5 | 4.1% | 0 | 5 | 0 | 5 |
| 12 | identity-flow or session abuse | 5 | 4.1% | 1 | 2 | 2 | 5 |
| 13 | query-language injection | 4 | 3.3% | 0 | 2 | 2 | 4 |
| 14 | reconnaissance and artifact mining | 4 | 3.3% | 3 | 1 | 0 | 3 |
| 15 | object-graph merge and deserialization | 3 | 2.5% | 0 | 2 | 1 | 3 |
| 16 | race and check-then-act | 3 | 2.5% | 0 | 2 | 1 | 3 |
| 17 | supply-chain and signing scope | 3 | 2.5% | 0 | 2 | 1 | 3 |
| 18 | memory corruption | 2 | 1.7% | 0 | 1 | 1 | 2 |
| 19 | cyber-physical protocol abuse | 2 | 1.7% | 0 | 2 | 0 | 2 |
| 20 | missing output encoding at a non-input sink | 2 | 1.7% | 0 | 2 | 0 | 2 |
| 21 | business-logic invariant | 2 | 1.7% | 0 | 2 | 0 | 2 |
| 22 | file-path handling abuse | 2 | 1.7% | 0 | 1 | 1 | 2 |
| 23 | resource exhaustion | 1 | 0.8% | 0 | 1 | 0 | 1 |
| 24 | validation-side-effect or error-path execution | 1 | 0.8% | 1 | 0 | 0 | 1 |
| 25 | client or OS mitigation bypass | 1 | 0.8% | 0 | 1 | 0 | 1 |

[V] The top three are code/command/template interpretation (12),
client-side sink or browser-channel trust (11), and
authorization predicate or identity-claim defect (9).
That ordering is shaped by the `given` corpus splitting single posts into several records and by
the `vendor` corpus choosing research posts for their mechanism novelty [I]. It is not a
statement about which bug classes are most common in the wild.

## 4. Class-frequency table

Class groups are this pass's normalization of the extractors' class strings [I]; the originals
remain in `class` (`synack` also has `vuln_class` and `class_group`). Counts sum to 121.

| # | Class group | Records | Share | given | synack | vendor |
|---:|---|---:|---:|---:|---:|---:|
| 1 | XSS and client-side sinks | 19 | 15.7% | 5 | 11 | 3 |
| 2 | code execution and object injection | 14 | 11.6% | 4 | 9 | 1 |
| 3 | authentication and session | 13 | 10.7% | 1 | 8 | 4 |
| 4 | evidence practice, side channels and meta | 12 | 9.9% | 4 | 3 | 5 |
| 5 | access control and authorization | 10 | 8.3% | 0 | 5 | 5 |
| 6 | AI and LLM systems | 8 | 6.6% | 1 | 7 | 0 |
| 7 | identity protocols, CSRF and UI redressing | 6 | 5.0% | 0 | 1 | 5 |
| 8 | SQL, NoSQL and ORM injection | 6 | 5.0% | 0 | 4 | 2 |
| 9 | information and secret exposure, supply chain | 6 | 5.0% | 0 | 5 | 1 |
| 10 | SSRF and outbound request handling | 5 | 4.1% | 0 | 4 | 1 |
| 11 | file handling and XML parsing | 5 | 4.1% | 0 | 4 | 1 |
| 12 | reconnaissance and surface inventory | 5 | 4.1% | 4 | 1 | 0 |
| 13 | cyber-physical and client platform | 5 | 4.1% | 0 | 4 | 1 |
| 14 | race conditions and business logic | 4 | 3.3% | 0 | 3 | 1 |
| 15 | web cache and HTTP parsing | 2 | 1.7% | 0 | 0 | 2 |
| 16 | denial of service and resource exhaustion | 1 | 0.8% | 0 | 1 | 0 |

[V] Largest groups: XSS and client-side sinks (19),
code execution and object injection (14),
authentication and session (13),
evidence practice, side channels and meta (12),
access control (10), and
AI/LLM (8). Smallest: DoS and resource exhaustion
(1), web cache and HTTP parsing
(2).

## 5. The 20 highest-value mechanisms

Selection is editorial [I]. Score: +2 for `verified`, +1 for 2025-or-later, +1 for
2026-07-or-later, +1 for a payload or test artifact, +1 for a chain of three or more hops,
+1 for recurrence of the mechanism family (four or more records); maximum 7. Process, news and
meta records (mechanism family MF18) are excluded because they carry no exploit mechanism.
The published list caps each class group at two records and each source URL at one, so it
covers classes rather than repeating the most recent publisher. The top-20 scores and the
assignment of every record are in `WRITEUP-CORPUS-stats.json`.

1. **How a Single Prompt Bypassed Amazon Bedrock's Content Moderation** - 2026-07-15 - Output moderation checked language, not exploit chains: a compliance-audit prompt made Bedrock enumerate bucket objects, and the Lambda returned base64 file samples.
   `synack-054` (synack/EE-bedrock-prompt-injection-s3) - https://www.synack.com/exploits-explained/prompt-injection-cloud-hosted-llm/
2. **Stored HTML Injection -> Domain Account Takeover (NTLM relay)** - 2026-07-28 - A stored meta-refresh or img injection forces a domain browser to an attacker host; a DNS A record for the NetBIOS name catches the forced NTLM authentication for relay.
   `synack-055` (synack/EE-html-injection-ntlm) - https://www.synack.com/exploits-explained/stored-html-injection-domain-account-takeover/
3. **The Common Name Was a Command: Unauthenticated Root on Mitel MiCollab** - 2026-08-05 - The appliance fetches an attacker-chosen URL for TLS; the attacker is the TLS server, and the certificate common name reaches a shell before validation rejects the request.
   `given-019` (given/corroboration-01-cert-cn-injection-rejection) - https://www.synack.com/exploits-explained/common-name-command-unauthenticated-root-mitel-micollab/
4. **State divergence enables unauthorized access** - 2026-08-25 - An authorization predicate compared the caller balance with a cached supply field that stays zero for non-fixed-supply tokens, so the check passed for every caller.
   `vendor-013` (vendor/V13) - https://blog.trailofbits.com/2026/08/25/state-divergence-enables-unauthorized-access/
5. **A GUID is not a credential: unauthenticated RCE in Veeam Service Provider Console** - 2026-08-26 - Agent identity is read from the client-certificate subject and checked against a process-global login table an attacker can populate; a GUID is accepted as a credential.
   `vendor-016` (vendor/V16) - https://bishopfox.com/blog/a-guid-is-not-a-credential-unauthenticated-rce-in-veeam-service-provider-console
6. **Stored XSS in Email Fields: How a Plus Sign Became a Full Attack Vector** - 2026-08-27 - RFC 5322 plus-subaddressing makes user+subaddress a valid, storable string; the invitation page rendered it unencoded.
   `synack-057` (synack/EE-email-plus-stored-xss) - https://www.synack.com/exploits-explained/stored-xss-email-fields/
7. **Turning Blind Error-Based SQL Injection into Exploitable Boolean One - Part 4: Oracle** - 2026-09-01 - Oracle DECODE returns the type of its first result; mixing numeric and string branches converts a blind error into a boolean oracle.
   `synack-058` (synack/EE-oracle-decode-oracle) - https://www.synack.com/exploits-explained/turning-blind-error-based-sql-injection-into-exploitable-boolean-one-part-4-oracle/
8. **Hidden Database Access in Your AI Stack** - 2026-09-08 - An intent-based chatbot filter judged how a prompt read, not its syntax, so a normal-looking business request carried database access.
   `synack-059` (synack/EE-ai-intent-filter-describe) - https://www.synack.com/exploits-explained/hidden-database-access-ai-chatbot/
9. **CVE-2026-82329: unauthenticated admin access in JFrog Artifactory via an empty cluster join key** - 2026-09-11 - On a default install the cluster join-key config is an empty string rather than absent; the empty key id and signing secret are derivable, so anyone can sign a join request and get admin.
   `vendor-017` (vendor/V17) - https://bishopfox.com/blog/cve-2026-82329-unauthenticated-administrative-access-in-jfrog-artifactory-via-an-empty-cluster-join-key
10. **SAML: a fractal of bad design** - 2026-09-21 - SAML signatures validate a canonicalized subtree while C14N is a second parser; comments, namespaces, CDATA and re-serialization create signed-content confusion.
   `vendor-012` (vendor/V12) - https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/
11. **No Output, No Problem: Proving Blind RCE Over DNS on a Door-Control System** - 2026-09-29 - The ReaderNo parameter of card_scan.php is concatenated into a system command, and the endpoint answers only with reflected JSON, so proof must be engineered.
   `given-006` (given/synack-blindrce-01-shell-metachar-in-param) - https://www.synack.com/exploits-explained/blind-rce-dns-exfil-door-control-system/
12. **Finding two authorization bypasses in etcd through a vulnerability research LLM-assisted pipeline** - 2026-10-06 - Authorization is enforced on one listener or range path and not its twin; two etcd bypasses share the same enforcement-path divergence.
   `vendor-029` (vendor/V29) - https://www.nccgroup.com/research/finding-two-authorization-bypasses-in-etcd-through-a-vulnerability-research-llm-assisted-pipeline/
13. **A "postMessage" Odyssey: Account Takeover to RCE** - 2026-11-24 - The current UI is not the attack surface: the Wayback CDX API with collapse=urlkey is a free historical route table for retired endpoints.
   `given-015` (given/synack-postmsg-02-wayback-cdx-dead-route-discovery) - https://www.synack.com/exploits-explained/postmessage-account-takeover-rce/
14. **Cross-site WebSocket hijacking exploitation in 2025** - 2025-04-17 - WebSocket handshakes are outside the Same Origin Policy; without Origin validation a hostile page opens an authenticated socket.
   `vendor-024` (vendor/V24) - https://blog.includesecurity.com/2025/04/cross-site-websocket-hijacking-exploitation-in-2025/
15. **A novel technique for SQL injection in PDO's prepared statements (DownUnderCTF 'legendary')** - 2025-07-21 - PDO emulates prepares with its own re2c scanner; a NULL byte in an identifier position makes the scanner backtrack, turning a value into syntax.
   `vendor-027` (vendor/V27) - https://www.slcyber.io/research/a-novel-technique-for-sql-injection-in-pdos-prepared-statements
16. **Pointer leaks through pointer-keyed data structures** - 2025-09-26 - Pointer-keyed hash structures leak which bucket a secret pointer-keyed key lands in, converting insertion timing into a pointer disclosure.
   `vendor-014` (vendor/V14) - https://googleprojectzero.blogspot.com/2025/09/pointer-leaks-through-pointer-keyed.html
17. **How Neo found an SSRF in Faraday: scheme-relative URL overrides the base host** - 2026-03-03 - A trusted base URL joined with an attacker path that starts with two slashes is a scheme-relative URL whose authority replaces the base host.
   `vendor-025` (vendor/V25) - https://projectdiscovery.io/blog/how-neo-found-an-ssrf-vulnerability-in-faraday-and-why-it-matters-for-every-team-that-ships-code
18. **When the Boot Files Talk: Open TFTP Directory Handed Attackers the Keys to the Kingdom** - 2026-04-09 - An unauthenticated autoindex /tftpboot/ tree exposed provisioning artifacts, and the firmware in them carried the keys to the estate.
   `synack-046` (synack/EE-open-tftpboot-firmware) - https://www.synack.com/exploits-explained/when-the-boot-files-talk-how-an-open-tftp-directory-handed-attackers-the-keys-to-the-kingdom/
19. **Microservices Attack Vectors in Modern Web Applications** - 2026-04-24 - A fetch-and-return PDF endpoint proxied a URL to an internal service, and downstream services trusted upstream JWTs.
   `synack-047` (synack/EE-microservices-trust) - https://www.synack.com/exploits-explained/microservices-attack-vectors-in-modern-web-applications/
20. **Using AI to Test CAN/UDS: When MCP Meets Cars** - 2026-09-22 - UDS SecurityAccess on an ECU derived the key as the bitwise complement of the seed (seed XOR 0xFF), so any observed seed yields a valid key.
   `synack-061` (synack/EE-ai-agent-canuds-seedkey) - https://www.synack.com/exploits-explained/ai-agent-can-uds-mcp-automotive-pentesting/

## 6. What is new since 2024

[V] Date distribution across the merged corpus (year: records): 2015:1, 2016:1, 2017:1, 2018:1, 2019:1, 2020:2, 2021:2, 2022:11, 2023:9, 2024:18, 2025:14, 2026:60.
[V] 92 of 121 records are dated 2024 or later; 74 are dated 2025 or later. Per corpus: given 19, synack 42, vendor 31.
This is partly corpus construction: the vendor corpus was scoped to 2024-2026, the given corpus
is from 2026, and the Synack pass read the 2026 tail as it was published. It is not a neutral
sample of the last two years.

What actually moved, with record evidence [V]:

- **AI/LLM as a class.** All 8 AI/LLM records are 2024 or later: chatbot SQL dumps, LLM-mediated SQL injection, jailbreak and guardrail bypass, an intent-based filter bypass, Bedrock
  prompt injection with output-only moderation, and the AI-support-mailbox agent used as an
  unprompted clicker in an ATO chain. Every one is in 2024-2026; there are zero pre-2024 records.
- **Authorization logic over cryptographic bypass.** The post-2024 records include a stale
  authorization predicate (state divergence), a self-asserted identity from a certificate subject,
  an empty-string default join key, a protocol flag whose removal disables validation, an ALB rule
  shadow, parallel listeners in etcd, and a middleware-skip header. The recurring assumption is
  that the same policy is enforced on every path, not that a primitive is weak.
- **Parser and canonicalization differentials remain fertile.** Email atom parsing, web cache
  deception, cache poisoning, SAML C14N, plus the 2026 email plus-subaddress XSS: different
  components parse the same bytes and disagree about what was validated or cached.
- **Blind-to-readable oracle engineering as a first-class contribution.** Timing proportionality,
  conditional payload oracles, DNS exfiltration, Oracle DECODE type coercion and PostgreSQL
  ORDER BY planner errors are framed as evidence construction, not as side notes.
- **Edge and enterprise appliance disclosures.** A 2025-2026 cluster of pre-auth appliance
  findings: Veeam, JFrog, Check Point IKEv1, F5 BIG-IP, Atlassian traversal, load-balancer rule
  shadow, Next.js middleware skip. Several are advisory-grade: CVE, affected versions and the
  code defect, with mechanism-level rather than end-to-end exploit detail.
- **Research-process change.** One record is an LLM-assisted vulnerability-research pipeline
  (NCC Group, etcd), one is a triage-economics argument about the falling cost of validation
  (ProjectDiscovery), and two are annual technique indexes. These are process evidence, not bugs.

The vendor records keep their extractor's own novelty label: 14 `new`, 11 `applied`, 7
`classic` [V]. The 7 classics are retained on purpose: UUID-as-capability (2021), SAML C14N,
cookie tossing, CSWSH, the F5 pre-auth heap overflow, the database-transaction race, and the
GitHub Actions CI code injection.

## 7. Evidence and report patterns

| Corpus | Records | Verified | Inferred | Artifact present | Chain >=2 | Chain >=4 | Mean chain |
|---|---:|---:|---:|---:|---:|---:|---:|
| `given` | 19 | 14 | 5 | 16 | 19 | 16 | 4.11 |
| `synack` | 70 | 64 | 6 | 66 | 69 | 66 | 5.06 |
| `vendor` | 32 | 32 | 0 | 32 | 32 | 32 | 4.25 |
| **merged** | 121 | 110 | 11 | 114 | 120 | 114 | 4.7 |

[V] 110 of 121 records are `verified` in the extractor's sense: the source shows the request,
payload, code or observed outcome. Confidence is the source's, not independent re-testing;
nothing in this corpus was executed against a live target by this pass.

[V] Seven records carry no payload or test artifact: three `given` records on the
Cloudflare-blocked Cyber Defense Magazine post (`given-001`, `given-002`, `given-005`) and four
`synack` records that are news, marketing or advisory posts (`EE-lapsus-supply-chain`,
`EE-spring4shell-news`, `EE-zero-day-stats-news`, `EE-react-next-rce-advisory`). All seven are
marked accordingly in their records; the blind-RCE post is not one of them, because its
evidence is timing/DNS rather than a payload string.

Keyword evidence signals across the records [V]: 75 records describe a request or payload in text,
27 quote code or output verbatim, 14 contain screenshot, figure or image language, 15 involve DNS
or out-of-band callbacks, 11 involve timing, 19 cite a CVE or advisory, 12 quote source code,
and 4 mention a video PoC. Keyword counts are approximate and include cross-references.

Report patterns the corpus makes visible [V]/[I]:

- Proof is built, not observed: timing is amplified and checked for proportionality; the
  payload itself asks the platform question (conditional sleep) instead of inferring the OS;
  DNS is used when there is no response channel; error texts and type coercion are refined
  into boolean oracles.
- Impact is usually a chain, not a single bug: 120 of 121 records have a chain of at least two
  hops, 114 have four or more, and the typical chain runs reachability -> exploit primitive ->
  privilege or data boundary -> post-exploitation proof.
- The strongest records state their own false-positive trap: a parameter named like a CSRF
  token that is not validated, a 200 response with no cache header not proving no cache, a
  reflected value not proving an oracle, a crash not proving code execution.
- Redaction is normal in the highest-severity write-ups: target hosts, endpoints and sometimes
  payloads are replaced with simplified examples. Mechanism fidelity is good; byte fidelity is
  not always available.

## 8. Class and skill gaps the corpus proves

### 8.1 Gaps in the Obsidra skill library, from corpus evidence

Repository state checked 2026-11-26: 398 skill directories, each with a `SKILL.md` [V].
A corpus mechanism with no owning skill is a gap; `grep` evidence is against those directories.

| Gap | Corpus evidence | Repository state and nearest owner |
|---|---|---|
| Automotive / CAN / UDS | `EE-automotive-surface`, `EE-ai-agent-canuds-seedkey` | No skill contains automotive, CAN bus, UDS or SecurityAccess; nearest generic owners `binary-client-reversing`, `client-protocol-reversing`. |
| AS2 / EDI partner protocol | `EE-crushftp-race-command-surface` | No AS2 skill; nearest generic owner `race-conditions`. |
| q/kdb+ HTTP gateway | `EE-kdb-http-rce` | No q/kdb+ skill; nearest generic owners `rce`, `recon-port-service-analysis`. |
| macOS Gatekeeper / App Translocation | `EE-untranslocating-apps` | No macOS skill and no mention of App Translocation; `ios-testing` and `electron-desktop-security` do not cover it. |
| JMX / RMI MBean abuse | `EE-java-rmi-jmx-mbean` | No JMX/RMI owner; JMX is mentioned inside `spring-boot`, `message-broker-exposure`, `insecure-deserialization`; `jndi-injection` is adjacent. |
| Ruby class pollution | `V23` | No skill contains the phrase class pollution; `prototype-pollution` mentions a Ruby attr_accessor analog but has no recursive-merge or class-pollution procedure, so V23 has no owner. |
| Load-balancer rule shadow / target groups | `V21` | `aws` and `aws-cloudfront` cover CloudFront-to-ALB paths; neither covers ALB listener-rule priority or target-group-to-backend audit. |
| etcd authorization and parallel listeners | `V29` | Kubernetes skills exist; no etcd authorization owner. |
| X.509 certificate-field injection into a shell | `corroboration-01-cert-cn-injection-rejection`, `EE-mitel-cn-command-injection` | `command-injection` and `ssrf` are generic owners; no certificate-field or TLS-peer-as-payload skill. |
| Edge-appliance pre-auth memory corruption | `V19` | `exploit-development` mentions heap overflow generically; no appliance-edge, header-length-parsing or Authorization-header owner. |

Covered (no gap): web cache deception (`web-cache-deception`), cache poisoning
(`cache-poisoning`), request desync (four skills), SAML (`saml-security`), CSWSH
(`websocket-security`), postMessage (`postmessage-security`), timing side channels
(`timing-side-channels`), blind evidence (`blind-evidence-and-exfil`, `oast-out-of-band`),
retired endpoints (`retired-endpoint-drift`, `legacy-surface-hunt`), archive intelligence
(`recon-archive-intel`), AI/agent abuse (multiple `ai-*`, `agent-tool-abuse`), GraphQL (six
skills). The gap is not a missing class name for these; it is depth, which this corpus cannot
measure.

### 8.2 Classes the corpus does not cover

Absence here is a corpus gap, not evidence that a class is dead. [V] across all 121 records:

- No record is classed as request smuggling or HTTP desync: zero records, although the
  repository has `http-request-smuggling`, `http-desync-and-cache`, `http2-desync` and
  `http3-stream-smuggling`. The Synack companion document states the same absence for its 70.
- No record is classed as GraphQL, CORS, host-header, CRLF, LDAP injection, XPath, SSI,
  smart-contract or SS7. Incidental keyword mentions exist (a 'payload smuggling' phrase in a
  PDF-renderer post, a 'smuggling' mention in the 2024 technique index, and GraphQL named as
  one amplification primitive in a timing post), but no record is classed as one of these.
- Cloud IAM is thin: one Bedrock/S3 record and no IMDS, STS or role-trust record, despite
  `cloud-credential-path`, `iam-privilege-escalation` and provider skills.
- Mobile is thin: one macOS client record; no Android, iOS or WebView mechanism record, despite
  the `mobile-*` skills. Android appears only as a route-oracle artifact in `cdm-02`.
- Hardware and physical access are represented by two automotive records (one taxonomy, one
  simulator-backed seed-key finding); there are no real frames or device dumps.
- The corpus is web-heavy: of 121 records, 84 sit on one publisher, and only three first-hand
  records cover server or host internals outside the web app (RDP/TSMF, epmd, q/kdb+), plus the
  macOS client and automotive records.

### 8.3 What the corpus proves about evidence practice

Every record carries `transfer_conditions`, `fp_traps` and `decision_rules`, and 114 of 121
carry a source-backed artifact. The common failure the records warn about is not a missing
payload but a proof that shows a difference without showing attacker control, or a crash
without showing code execution. A finding in any of the gap classes above inherits that
evidence debt; the corpus gives the warning and the shape of the proof, not the missing skill.

## 9. Limits

**Access failures.** One of the five `given` sources, the Cyber Defense Magazine post, sits
behind a Cloudflare interstitial that returned HTTP 403 to 15 retrieval routes: direct fetch,
Wayback availability API and CDX (429), search-engine caches, proxies, WordPress REST API and
sitemaps, feeds, Google Translate and CORS readers. No Wayback snapshot exists. The article text
was recovered as verified verbatim excerpts from the MIND index plus a syndicated version; all
five records built on it are marked inferred. In the vendor pass, MDSec returned HTTP 522 and
was excluded rather than described second-hand; NCC Group and Searchlight/Assetnote listing
pages are JavaScript-rendered, so article URLs were recovered via sitemaps and a protected
reader and fetched directly. Synack index pages are client-side paginated with identical
content, so the sitemap was the only reliable enumeration.

**Single-publisher and single-operator skew.** 84 of 121 records sit on www.synack.com, and 70
of those are one publisher's accepted submissions. The Synack companion states that one author
accounts for the whole blind-SQLi series, both response-tampering posts and the rounding find,
and that the publisher corpus contains no rejected or false-positive reports. The `given` corpus
is worse: 19 records from 5 URLs, and 18 of those records cover 4 posts that also have post-level
records in `synack`. Mechanism counts therefore partly count publishing behaviour and editorial
splitting, not field frequency. Read the family table as coverage, never as a base rate.

**Over-weighting research-style write-ups.** The vendor corpus is curated 2024-2026 research
with a novelty label; 14 of 32 are labelled `new` and 11 `applied`. Research posts select for
novel mechanisms, not for the bugs most hunters actually report. Two of the 32 are annual
top-10 indexes, and one `synack` record duplicates another publication of the same 2FA research,
inflating the authentication family by one. The Synack companion counts 8 of its 70 posts as
carrying no extractable mechanism (marketing, news, advisory and taxonomy essays); six of those
records are inferred and four have empty payload arrays here.

**Dedupe rule and its edge.** The required key (source URL plus mechanism, case-insensitive,
trimmed) found zero collisions because the three passes paraphrased the same facts differently.
The collapse only fires on literal copies, and none exist. Same-source, different-
mechanism coverage is retained by design; if a post-level count is needed, use the 103 unique
URLs, noting that five URLs each carry more than one record and two different URLs cover the
same 2FA research. The richer-record rule
was implemented with a deterministic tie-break and never triggered.

**Extraction and provenance limits.** Payload arrays are what the text contains; screenshots
were not OCR'd, so some posts carry reconstructions of what the image shows rather than literal
captures. High-severity posts redact hosts, endpoints and payloads. The Synack pass read 44
posts in full and reused a prior extraction for 26, re-verifying only title, date and sitemap
membership. Confidence and severity are the source's; nothing was re-tested. Bounty and severity
figures were deliberately not carried into this document.

**Date and schema skew.** 60 of 121 records are dated 2026, 92 are 2024 or later, and 29 are
2023 or earlier. The distribution is shaped by scoping (vendor 2024-2026, given 2026) and by
publishing standards improving over time, so any year-over-year comparison is partly a
comparison of extraction quality. Three vendor dates are month-level; they are compared as
string prefixes. Field sets differ between passes (the JSONL normalizes them, with `null`/`[]`
where a pass had nothing), so a field's presence is not evidence about a source.

**Vendor file timing.** `vendor-blogs.jsonl` appeared during the merge window rather than before
it. It was polled repeatedly until size and content were stable, its 32 records match the
32-row ledger in `vendor-blogs.md`, and it was then merged. If its miner wrote anything after
that window it is not in this corpus.

## 10. Reading list

The 30 sources below are the ones worth opening first if the goal is technique transfer rather
than corpus completeness. IDs refer to the record sets; URLs are the public sources. Titles are
the record titles, normalized to ASCII.

- `vendor-002` (2024-08-07) - Splitting the email atom: exploiting parsers to bypass access controls - https://portswigger.net/research/splitting-the-email-atom
- `vendor-013` (2026-08-25) - State divergence enables unauthorized access - https://blog.trailofbits.com/2026/08/25/state-divergence-enables-unauthorized-access/
- `vendor-016` (2026-08-26) - A GUID is not a credential: unauthenticated RCE in Veeam Service Provider Console - https://bishopfox.com/blog/a-guid-is-not-a-credential-unauthenticated-rce-in-veeam-service-provider-console
- `vendor-017` (2026-09-11) - CVE-2026-82329: unauthenticated admin access in JFrog Artifactory via an empty cluster join key - https://bishopfox.com/blog/cve-2026-82329-unauthenticated-administrative-access-in-jfrog-artifactory-via-an-empty-cluster-join-key
- `vendor-019` (2026-09-23) - F5 BIG-IP unauthenticated heap overflow to RCE in the Authorization header (CVE-2026-94127) - https://labs.watchtowr.com/is-this-a-joke-in-the-auth-header-f5-big-ip-unauth-heap-overflow-to-rce-cve-2026-94127/
- `vendor-021` (2026-05-25) - Navigating lax load balancers: when an intersection gets you inside - https://blog.doyensec.com/2026/05/25/cloudsectidbits-elbaph-alb.html
- `vendor-012` (2026-09-21) - SAML: a fractal of bad design - https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/
- `vendor-025` (2026-03-03) - How Neo found an SSRF in Faraday: scheme-relative URL overrides the base host - https://projectdiscovery.io/blog/how-neo-found-an-ssrf-vulnerability-in-faraday-and-why-it-matters-for-every-team-that-ships-code
- `vendor-001` (2024-08-08) - Gotta cache 'em all: bending the rules of web cache exploitation - https://portswigger.net/research/gotta-cache-em-all
- `vendor-003` (2024-08-07) - Listen to the whispers: web timing attacks that actually work - https://portswigger.net/research/listen-to-the-whispers-web-timing-attacks-that-actually-work
- `vendor-006` (2024-11-17) - Exploring the DOMPurify library: bypasses and fixes (mXSS) - https://mizu.re/post/exploring-the-dompurify-library-bypasses-and-fixes
- `vendor-009` (2024-02-04) - ChatGPT account takeover: wildcard web cache deception - https://nokline.github.io/bugbounty/2024/02/04/ChatGPT-ATO.html
- `vendor-010` (2024-11-22) - OAuth non-happy path to ATO - https://blog.voorivex.team/oauth-non-happy-path-to-ato
- `vendor-011` (2024-11-26) - Hijacking OAuth flows via cookie tossing - https://snyk.io/articles/hijacking-oauth-flows-via-cookie-tossing/
- `vendor-022` (2024-07-11) - A race to the bottom: database transactions undermining your AppSec - https://blog.doyensec.com/2024/07/11/database-race-conditions.html
- `vendor-023` (2024-10-02) - Class pollution in Ruby: a deep dive into exploiting recursive merges - https://blog.doyensec.com/2024/10/02/class-pollution-ruby.html
- `vendor-027` (2025-07-21) - A novel technique for SQL injection in PDO's prepared statements (DownUnderCTF 'legendary') - https://www.slcyber.io/research/a-novel-technique-for-sql-injection-in-pdos-prepared-statements
- `vendor-030` (2021-05-10) - Toxic tokens: using UUIDs for authorization is dangerous (even if cryptographically random) - https://www.nccgroup.com/research/toxic-tokens-using-uuids-for-authorization-is-dangerous-even-if-they-re-cryptographically-random/
- `vendor-031` (2025-08-11) - GHSL-2025-104: arbitrary command execution within the CI environment in Weaviate - https://securitylab.github.com/advisories/GHSL-2025-104_weaviate/
- `vendor-032` (2025-04) - Intigriti 04-25 HackDonalds: Next.js middleware bypass to XXE (CryptoCat) - https://cryptocat.me/blog/ctf/monthly/intigriti/hackdonalds
- `synack-062` (2026-09-29) - No Output, No Problem: Proving Blind RCE Over DNS on a Door-Control System (CVE-2019-7256/CVE-2022-31499) - https://www.synack.com/exploits-explained/blind-rce-dns-exfil-door-control-system/
- `synack-069` (2026-11-17) - Using Strange Filters (DOM XSS via filter/WAF bypass) - https://www.synack.com/exploits-explained/dom-xss-filter-bypass/
- `synack-070` (2026-11-24) - postMessage Account Takeover -> RCE - https://www.synack.com/exploits-explained/postmessage-account-takeover-rce/
- `synack-058` (2026-09-01) - Turning Blind Error-Based SQL Injection into Exploitable Boolean One - Part 4: Oracle - https://www.synack.com/exploits-explained/turning-blind-error-based-sql-injection-into-exploitable-boolean-one-part-4-oracle/
- `synack-057` (2026-08-27) - Stored XSS in Email Fields: How a Plus Sign Became a Full Attack Vector - https://www.synack.com/exploits-explained/stored-xss-email-fields/
- `synack-067` (2026-11-03) - When Milliseconds Move Money: Exploiting a Race Condition in a Financial Transfer Workflow - https://www.synack.com/exploits-explained/race-condition-financial-transfer/
- `synack-054` (2026-07-15) - How a Single Prompt Bypassed Amazon Bedrock's Content Moderation - https://www.synack.com/exploits-explained/prompt-injection-cloud-hosted-llm/
- `synack-017` (2022-09-28) - Five Unusual Authentication Bypass Techniques - https://www.synack.com/exploits-explained/exploits-explained-5-unusual-authentication-bypass-techniques/
- `given-001` (2026-11-16) - The App Was Deprecated. The Endpoint Wasn't. - https://www.cyberdefensemagazine.com/the-app-was-deprecated-the-endpoint-wasnt/
- `given-019` (2026-08-05) - The Common Name Was a Command: Unauthenticated Root on Mitel MiCollab - https://www.synack.com/exploits-explained/common-name-command-unauthenticated-root-mitel-micollab/

The Cyber Defense Magazine entry above is the blocked source: title and URL are confirmed, the
body is partial and its records are inferred. Read the Mitel post instead for the corroborated
primary research.

---

## Appendix A - merge method and verification

[V] Inputs: `given-posts.jsonl` (72,086 bytes, 19 records), `synack-corpus.jsonl` (262,497
bytes, 70), `vendor-blogs.jsonl` (75,898 bytes, 32). Merged in that order. Dedupe key:
`source_url` + `mechanism`, both stripped and case-folded. Richness metric: total character
volume of non-empty fields; ties broken by `verified` over `inferred`, then input order. Record
count: 121; dedupe removals: 0; per-corpus counters: 19/70/32.

[V] Editorial assignments: 16 class groups and 25 mechanism families, exactly one of each per
record; both assignments sum to 121 and are stored per record id in the stats JSON
(`class_assignment`, `mechanism_assignment`).

[V] Verification run after writing the three files: every JSONL line parsed with `json.loads`
(121/121 valid, 0 failures); class counts sum to 121; the stats JSON parses; this document's
bytes are 100 percent ASCII with zero non-ASCII characters; the document contains no dollar
sign or currency figure. The three paths below are the only files written by this pass; no
skill, chainskel, skillcheck or server file was written or edited by this pass.

Files added by this pass:

- `WRITEUP-CORPUS.jsonl` - 121 records, one JSON object per line, UTF-8.
- `WRITEUP-CORPUS-stats.json` - totals, per-corpus and per-class counts, per-family counts,
  record assignments, dedupe detail, near-duplicate coverage, top-20 scores, evidence and
  recency statistics.
- `PUBLIC-WRITEUP-CORPUS-2026-11-26.md` - this document.

The three companion Markdown files in the input set (`given-posts.md`, `synack-corpus.md`,
`vendor-blogs.md`) remain the provenance records for their passes and are not duplicated here.
