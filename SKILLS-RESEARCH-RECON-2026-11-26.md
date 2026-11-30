# Skill research pass: reconnaissance and attack-surface depth (2026-11-26)

This pass answered two questions the library could not: what the whole external
discovery system is (not the lanes), and what turns discovered assets into a
closable model. It mined HackTricks, the MIND knowledge base and frontier tooling
sources, audited the existing recon corpus, and then added three deep skills, two
reference packs and two lane upgrades.

## Sources

| Source | What it gave | Access |
|---|---|---|
| HackTricks external-recon methodology page (45 KB) and its sub-pages | acquisition and ASN expansion, reverse-whois loops, trackers, favicon mmh3, copyright/unique strings, CRT time correlation, DMARC pivots, passive takeover, subdomain ladder and permutations, vhost and CORS brute, bucket naming, screenshots, cloud assets, leaks, the recapitulation order | GitHub raw markdown; the site itself not needed |
| HackTricks related pages: uncovered Cloudflare, domain/subdomain takeover, pentesting methodology, TLS/certificates | origin discovery candidate sources, validation triad, Cloudflare-through-Cloudflare, takeover classes | GitHub raw markdown |
| MIND knowledge base: "Subdomain enumeration and attack-surface mapping (recon depth)", HACKBOT source catalog, NagliRecon, THE-127 tool corpus, the recon reference collections | 80 techniques with commands, 12 pivot chains, the completeness model (the unit of completeness is an input, not a URL), the coverage ledger, budgets and stop doctrine, honest tool grading | `kb_search` and `kb_read` |
| Frontier sources: ProjectDiscovery docs (uncover, httpx, katana, nuclei, cloud API), Censys platform changes, urlscan field reference, Netlas, Bitsight MCP exposure research, csprecon, certstream-server-go, Searchlight/Assetnote | cross-engine CPE queries, keyless Shodan InternetDB, chaos corpus, PD associated-domains and origin-exposure endpoints, urlscan freshness and structural fields, simhash and vision clustering, MCP server discovery, deprecated or degraded techniques | primary docs where reachable; vendor claims marked |
| Existing-library coverage audit (`/tmp/research/obsidra-recon-coverage.md`) | 70 scored items across 22 skills: 33 DEEP, 21 PARTIAL, 16 MISSING, plus stale claims | read-only audit of this repo |

HackTricks documents no provider query syntax anywhere in its tree, and MIND
documents only the engine names for FOFA, ZoomEye, Quake and Netlas. That is why
the pivot cookbook reference below is a genuine addition rather than a summary.

## Deliverables

| Path | Category | Lines | Bytes |
|---|---|---|---|
| `skills/recon-asset-discovery/SKILL.md` | reconnaissance | 373 | 18195 |
| `skills/recon-asset-discovery/references/pivot-cookbook.md` | - | - | 13237 |
| `skills/recon-asset-discovery/references/frontier-pivots.md` | - | - | 15423 |
| `skills/attack-surface-analysis/SKILL.md` | methodology | 415 | 23053 |
| `skills/attack-surface-analysis/references/input-inventory.md` | - | - | 28534 |
| `skills/attack-surface-analysis/references/route-and-contract-harvesting.md` | - | - | 22089 |
| `skills/origin-ip-discovery/SKILL.md` | reconnaissance | 335 | 29861 |
| `skills/recon-subdomains/SKILL.md` (upgraded) | reconnaissance | - | 57349 |
| `skills/recon-passive-intel/SKILL.md` (upgraded) | reconnaissance | - | 49858 |

What each adds that the corpus did not have:

- **recon-asset-discovery** is the derivation graph and closure test. Its unit is
  a pivot, not a tool run: organisation to acquisition to ASN to prefix to PTR to
  certificate to host to app to contract. It carries the fixed-point closure test
  per node type, the coverage ledger, the honest-tool rule, the lane-ownership
  table that hands each procedure to the existing skill, and the frontier pivots
  that mainstream lists omit.
- **attack-surface-analysis** is the model layer: canonical contract identity and
  semantic dedup, the input inventory with dispositions (the completeness
  guarantee, including synthetic no-input endpoint rows), the authority matrix,
  flows and state machines, technology-to-class mapping, prioritisation, the
  coverage ledger and intent generation.
- **origin-ip-discovery** owns the CDN-origin lane that five skills referenced but
  none specified: ranked candidate generation, the Host plus SNI validation triad,
  the differential that makes it a finding, Cloudflare-through-Cloudflare,
  workers.dev and pages.dev alternatives, dead ends, and hard authorization gates
  for cloud-range scanning.
- **recon-subdomains** gained Phase 7: learned pattern inference (regulator
  style), response-guided brute (subzuf style) with a wildcard-safe guard, inactive
  and historical names as a first-class source, chaos corpus diffing, CT streaming,
  resolver-pool control sets, NSEC3 walking with the opt-out caveat, and extended
  stop criteria plus a ledger.
- **recon-passive-intel** gained sharing-signal pivots: tracker and analytics IDs,
  copyright and unique strings, reverse DMARC and mail infrastructure, CSP-derived
  domains, certificate organisation fields, and the two-signal ownership rule.

## Wiring

- `chainskel/chainskel.go`: three classes under the `recon-asset` family,
  `asset-discovery`, `surface-analysis`, `origin-exposure`, each with chain, verify
  and pivot steps and mapped to its skill; 13 new aliases (asset discovery,
  external recon, reconnaissance, subdomain enumeration, surface mapping, attack
  surface mapping, input inventory, origin ip, origin server, real ip, cdn origin,
  cloudflare bypass, origin discovery). Guides 110 to 113, library regenerated to
  388 entries.
- `server/planner_skill_scope.go`: `recon-asset-discovery`, `origin-ip-discovery`
  and `attack-surface-analysis` added to the planner's visible set for fresh
  installs.
- `skillcheck`: `MinSkills` 385 to 388; four routing probes added (whole external
  asset discovery, API input and authorization mapping, real origin behind
  Cloudflare, learned subdomain patterns).
- Cross-links: `recon-plan` and `fast-recon` point at the discovery system,
  `surface-mapping` at the model layer, and `cloudflare`, `akamai` and `fastly` at
  the origin-discovery procedure.

## Stale claims fixed

The coverage audit found four statements that were true when written and are not
true now. All are fixed:

1. `js-analysis` said `js_pipeline` cannot analyze local files. It now has
   `source=run` with `paths` (up to 200 files from the intent working directory),
   so the skill documents the run selection and stops calling the local channel the
   only way to analyze a downloaded bundle.
2. `recon-passive-intel` gave `curl` recipes reading `SHODAN_API_KEY` and
   `FOFA_KEY`. Provider credentials are instance settings consumed by the
   `service_intel` host tool and stripped from agent shells, so those recipes could
   never authenticate. The skill now names the tool, the seven reachable providers
   and the honest fallback for Censys, ZoomEye and Quake.
3. `recon-passive-intel` and `recon-code-leaks` said to "drive the UI through
   browser_session". `browser_session` can navigate and fill but not click or
   submit; the UI fallbacks now read a pre-filled URL with `browser_session` and
   hand interaction to `playwright-cli`.
4. `recon-subdomains` description now names learned pattern inference so search
   finds it for that task.

## Verification (executed)

```
$ go build ./...                                     # exit 0
$ go test ./skillcheck ./chainskel ./agent           # all pass
$ python3 chainskel/gen/gen_library.py               # regenerated 388 entries
$ python3 scripts/skill_platform_audit.py recon-asset-discovery attack-surface-analysis \
      origin-ip-discovery recon-subdomains recon-passive-intel js-analysis recon-code-leaks
hard=0 warn=0
```

Library metrics after the pass:

- 388 skills, 388 with a category; category index 1461 characters.
- Search recall at top 3: 28 of 28 probes (100 percent).
- Aliases: 427 declared, 96 percent at rank 1, 100 percent within top 3.
- 219 dependency references, all resolving; 29 `.md` references, 0 dead.
- Typographic-dash backlog unchanged at 200 of 388 files; every new and edited
  file contains zero en dash, em dash or minus sign.

## Limits

- The commands are copied from the sources with their flags intact; they were not
  executed against a live target in this pass.
- FOFA, ZoomEye, Quake and Netlas native syntax is partly from public
  documentation rather than the MIND base, and marked as such in the cookbook.
- MCP exposure counts and AI asset-triage claims come from vendor research and are
  presented as vendor claims, not as independent measurements.
- Cloud-range scanning is written but hard-gated: the skill states that it needs
  written authorization and that most programs exclude it.
- No live platform execution was run; verification is repo tests, audit, search
  recall and the coverage audit. Enabling the new skills per agent and watching
  `skill_usage` is the next measurement, as in the previous pass.

## Next

The methodology layer is the next pass: business logic and workflow abuse,
invariant discovery, chain synthesis, hunting decision logic, and deriving a
testable technique from a public write-up.
