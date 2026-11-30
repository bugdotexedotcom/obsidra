# Skill restructure plan: recon, program intel, surface/coverage

Status: EXECUTED 2026-11-24. Three deep audits (`deep-intel`, `deep-surface`,
`deep-recon`) produced the target set below; merged skills were drafted, the
retirements applied, references repaired, `chainskel` regenerated, and
`MinSkills` lowered to 375. Final library: 378 skills (reconnaissance 15,
methodology 60).

## Constraints that shape the merge

- The engine's coverage model is **asset-based**: denominator = assets in the task
  scope/anchors, "tested" = assets anchored to a fact node, reported per asset type
  only. Workers never see coverage (`agent/worker.go` deletes it); only the planner
  does (`agent/tools.go:713-730`). Skills that teach "endpoint × class × auth
  coverage" must be rewritten to this truth, not preserved.
- Surface data only reaches an intent through: `insert_assets` (endpoint assets) →
  `record_fact` (asset_ids) → `add_intent` (asset_ids + parent fact/finding ids).
  A skill that writes a private `discoveries.jsonl` feeds nothing.
- Ratchets: `skillcheck.MinSkills` (390 today), `chainskel` library floor (371),
  generated `chainskel/library_gen.go`. Retired names must be removed from
  `depends_on`, cross-references, `chainskel.go` class map, and the generated index.
- No unsourced numbers, dollar figures, fabricated tools, or invented skill names
  survive the merge. Known fakes: `disclosed-report` CLI, `passive_subdomains.py`,
  `recon_attack_surface_mapping`, `wordpress-plugin-security`, `$…K pattern` labels.

## Program intel: 9 + 1 → 4

| Final | From | Deepening |
|---|---|---|
| `program-intelligence` | program-intelligence, reward-prioritization, bounty-feedback-loop, immunefi-hunting (strategy/impact parts) | read the program's own payout table (programs module), unknown payout = null; scope-change diffing as a hunt trigger; rejection → next-intent feedback loop |
| `disclosure-research` (new) | public-disclosure-mining, bug-bounty-corpus-statistics, researcher-source-index, web-hack-list-index | real pipeline (WebSearch/WebFetch → corpus file → normalize), capped hypothesis queue with statuses and evidence pointers, provenance grades |
| `disclosure-to-variant` | kept | variant cap, real `chain-building` reference |
| `research-provenance` | kept | sole grading authority |

Retired: `reward-prioritization`, `bounty-feedback-loop`,
`public-disclosure-mining`, `bug-bounty-corpus-statistics`, `web-hack-list-index`,
`researcher-source-index`, `immunefi-hunting` (protocol profiles → `web3-onchain-recon`).

## Surface / coverage: 12 → 8

| Final | From | Deepening |
|---|---|---|
| `surface-mapping` (new, worker) | surface-discovery-pipeline, traffic-to-surface, attack-surface-mapping, target-mapping, deep-recon-loops | insert_assets/record_fact handoff contract; normalization + dedup; parity; CDN-vs-origin |
| `coverage-and-stops` (new, planner) | coverage-matrix, traffic-to-surface metrics, negative-testing handoff rules, deep-recon-loops convergence | asset-based coverage model with three cell states, lane budget, falsifiable stop rules, honest limits |
| `trust-boundary-mapping` | kept | trim duplicate chain table, emit facts |
| `negative-testing` | kept | drop fabricated report IDs |
| `upload-handler-enumeration` | kept | drop fabricated IDs; class scope |
| `threat-modeling` | kept | frame only; tail → references |
| `oss-forensics` | kept | rewrite to the platform's real tools |
| `differential-archaeology` | kept | — |

Retired: `surface-discovery-pipeline`, `traffic-to-surface`,
`attack-surface-mapping`, `target-mapping`, `deep-recon-loops`, `coverage-matrix`
(renamed to `coverage-and-stops`).

## Recon: 54 → 15

Keep (10): `recon-archive-intel`, `recon-asn-network-mapping`,
`recon-port-service-analysis` (trim scan strategy → `nmap`/`naabu` skills),
`recon-vhost-fuzzing`, `recon-content-discovery`, `api-recon`, `js-analysis`,
`js-runtime-audit`, `recon-information-disclosure`, `fast-recon`.

New (5): `recon-plan` (scope/phase model, budgeted stops, handoff),
`recon-passive-intel` (engine-agnostic dorking: Google/Yandex/Shodan/Censys/FOFA/
ZoomEye/favicon), `recon-code-leaks` (forges, code indexes, pastes, Postman),
`recon-cloud-storage`, `recon-subdomains` (passive + brute + permutations + CT/SAN,
one canonicalization/dedup section).

Retired (39): the compact dorking twins (`google-dorking`, `shodan-dorking`,
`wayback-cdx-dorking`, `github-dorking`, `gitlab-bitbucket-dorking`,
`code-search-dorking`, `pastebin-dorking`, `postman-workspace-dorking`,
`fofa-zoomeye-dorking`, `dorking-orchestration`), `deep-subdomain-enum`,
`recon-subdomain-active-brute`, `recon-subdomain-permutations`,
`recon-yandex-dorking`, `recon-shodan-dorking`, `recon-google-dorking`,
`recon-passive-subdomain`, `ssl-tls-certificate-analysis`,
`wayback`-family duplicates, discovery duplicates (`recon-wordlists`,
`custom-content-discovery`, `endpoint-enum-script`, `parameter-discovery`,
`url-crawl`), API duplicates (`api-endpoint-discovery`, `api-fingerprinting`),
JS duplicates (`recon-deep-js-analysis`, `js-deobfuscation`,
`js-surface-completeness`), mapping duplicates (`bbrecon-methodology`,
`deep-recon-bb`, `target-mapping`, `attack-surface-mapping`), `waf-detection`
(fingerprint merged into ASN/intel; bypass stays in `waf-bypass`),
`error-message-archaeology` (signature tables → `recon-information-disclosure`),
`favicon-hash-fingerprinting` (→ `recon-passive-intel`), `linked-source-triage`,
`web-reader-fallback`, and the three proof skills `git-exposure`,
`backup-file-exposure`, `source-map-exposure` (retag to `vulnerabilities`, not
deleted, so the class map keeps them).

Must be deepest: `recon-plan` (exclusions, budget, handoff), `js-analysis` (dedup +
exit gate; 21 skills reference it), `fast-recon` (termination + dedup),
`recon-subdomains` (one canonicalisation rule across sources).

## Integration order

1. Draft merges (in progress). Keep old directories until drafts are reviewed.
2. Delete retired dirs; move the three proof skills to `vulnerabilities/`.
3. Repair references: `depends_on`, backticked names, `chainskel.go` class map
   (`storage-bucket`, `tls-misconfig`), `chainskel/library_gen.go` regeneration.
4. Adjust `skillcheck.MinSkills` to the final count (planned ~380) and add the new
   canonical names to the routing probes only if the probe text genuinely matches.
5. `go test ./skillcheck ./chainskel ./agent`; rescan for dead references;
   commit on a branch and merge `--no-ff`.

## Executed outcome

- Program intel: 9 skills + researcher-source-index -> 4 `program-intelligence`,
  `disclosure-research` (new), `disclosure-to-variant`, `research-provenance`.
- Surface/coverage: 12 -> 8, adding `surface-mapping` and `coverage-and-stops`
  (asset-based coverage, falsifiable stops) and retiring the five duplicates.
- Recon: 54 -> 15 recon skills, adding `recon-plan`, `recon-passive-intel`,
  `recon-code-leaks`, `recon-cloud-storage`, `recon-subdomains`; three proof
  skills (`git-exposure`, `backup-file-exposure`, `source-map-exposure`) moved to
  `vulnerabilities` rather than deleted.
- 51 directories retired; 378 skills remain; `rewrite names, depends_on and
  chainskel class map` applied, index regenerated, `MinSkills` 390 -> 375.

## Verification of the executed state

- `go test ./skillcheck ./chainskel ./agent` -> all ok at 378 skills.
- Scan: zero references to any retired skill name in the surviving library, zero
  dead cross references, all `depends_on` resolve.
- Spot-checked merged content: payout rows -> expected value with null-unknown,
  scope-change triggers, real disclosure pipeline (`web_search`/`WebFetch`/jq/
  `record_fact`), `insert_assets`/`record_fact`/`add_intent` handoff contract,
  asset-based coverage with three cell states, js dedup + exit gate.

## Deepening pass (2026-11-24)

All 27 surviving skills in the three sets were upgraded to decision-grade depth:
phases now carry goal, real commands, a decision gate, failure modes, fallbacks,
artifact and recording contract; each skill gained a budgeted stop rule, an
evidence bar, pitfalls and exit criteria; fabricated report ids, unsourced
yields/payouts and invented tools/skills were removed. 7,698 -> 10,440 lines
(+2,742, 1.4x); `recon-information-disclosure` was restructured down from 1,125 to
686 lines while gaining the proof/gating material.

Platform-fit is now an executable check, not an opinion:
`python3 scripts/skill_platform_audit.py <skill...>` audits shipped paths, markdown
links, host-tool names (inventory parsed from the Go source plus the registered
tool set) and flags fabricated report ids/payout figures. Scoped run over the 27
skills: hard=0 warn=0. Full-library run still reports pre-existing findings in
unrelated skills (method names and older corpus ids), recorded as follow-up.

`chainskel/library_gen.go` regenerated; `go test ./skillcheck ./chainskel ./agent`
passes at 378 skills.
