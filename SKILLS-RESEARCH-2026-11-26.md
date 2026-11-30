# Skill research pass: four write-ups to deeper hunting procedures (2026-11-26)

This pass read four public write-ups and turned the transferable mechanics into
skills the library did not already carry, plus the routing and discovery wiring
that makes a skill reachable from `attack_chain_guide` and `skill_search`.

The rule used throughout: a write-up is evidence of a technique, not a finding.
Nothing in the new skills presents a CVE match, an archived capture, or a model's
reconstruction as proof.

## Sources and access

| # | Source | Accessed by | Note |
|---|---|---|---|
| 1 | Cyber Defense Magazine, "The App Was Deprecated, the Endpoint Wasn't" | not directly | Cloudflare 403 for `web_fetch` and the protected reader; the syndicated ghost-API piece below plus the title and theme were used |
| 1b | HackRead, "Why Your Deprecated Endpoints Are an Attacker's Best Friend: The Rise of Ghost APIs" | `mcp__mind__read_url`, 200 | defines ghost APIs (deprecated but never enforced off), the pre-MFA legacy surface, Optus 2022 as the reference case, and the defensive inversion (traffic analysis, scream testing, identity-based enforcement) |
| 2 | Synack, "No Output, No Problem: Proving Blind RCE Over DNS on a Door-Control System" | `mcp__mind__read_url`, 200 | Nortek Linear eMerge E3 `card_scan.php`, `ReaderNo`, sleep differentials, conditional `uname` probe, `whoami` exfiltrated in a DNS label |
| 3 | Synack, "DOM XSS, Bypassing Strange Filters" | `mcp__mind__read_url`, 200 | store-finder `successUrl`, domain-substring redirect check, WAF shape match, tagged-template invocation, three filters peeled one at a time |
| 4 | Synack, "A postMessage Odyssey: Account Takeover to RCE" | `mcp__mind__read_url`, 200 | retired `feeder175.html`, `localStorage` posted to `window.opener` with `"*"`, one-file PoC, replay to admin console, Remote Diagnostics as root |

## What transferred, and where it went

| Write-up mechanic | General form | New or updated |
|---|---|---|
| Deprecated endpoint still serves; policy says dead, server says live | Retired surface has its own lifecycle lanes (archives, builds, API generations, client routes, docs, parallel hosts) and its own auth model | `legacy-surface-hunt` (new, playbooks) |
| New path enforces MFA/tenancy, old one predates it | Control parity matrix, paired requests, one missing control is the finding | `retired-endpoint-drift` (new, methodology) |
| Silent endpoint; sleep tracks input; conditional probe; DNS label carries `whoami` | Blind proof protocol then out-of-band data path, using the platform collaborator | `blind-evidence-and-exfil` (new, methodology) |
| Domain-substring filter, then WAF shape, then tag template | Isolate the layer by bisection, invert that layer's assumption, prove execution in the victim origin | `filter-layer-isolation` (new, methodology) |
| Retired page dumps storage to any opener; replay; maintenance feature to root | Opener-trust bug class, victim model, ATO to RCE chain, hardening-to-test mapping | `postmessage-security` (upgraded, vulnerabilities) |

## Why these are additive, not duplicates

The library already had strong coverage of adjacent ground; each new skill states
what it does not own and links it:

- `recon-archive-intel`: archive mechanics, paging, dedup, verification queue. The
  new playbook bounds the sweep by product generation and hands the pair on.
- `api-security` and `boundary-spec-violation`: version-swap and deprecated-method
  tables. `retired-endpoint-drift` adds the parity matrix, identity set, credential
  forms and the report sentence ("current enforces X, retired returns Y").
- `command-injection` and `interactsh`: shell grammar and third-party interactsh
  operation. `blind-evidence-and-exfil` adds the differential proof protocol, the
  platform collaborator contract (`oob_create`/`oob_hits`, DNS labels, the
  quarantine gate) and the exfil encoding rules.
- `open-redirect`, `waf-bypass`, `block-bypass-strategies`, `xss`: payload and
  encoding breadth. `filter-layer-isolation` adds the layer inventory, the
  one-element-at-a-time bisection, the invert table, and the proof bar for
  redirect-to-execution chains.
- `postmessage-security` already covered origin bypass and OAuth code theft. The new
  sections cover the inverse direction (a retired page leaks its own origin's
  storage to any opener), the victim model including automation, the replay-to-RCE
  chain and its authorization limits.

## Files

| Path | Category | Lines | Bytes |
|---|---|---|---|
| `skills/legacy-surface-hunt/SKILL.md` | playbooks | 209 | 11279 |
| `skills/retired-endpoint-drift/SKILL.md` | methodology | 194 | 10982 |
| `skills/blind-evidence-and-exfil/SKILL.md` | methodology | 176 | 10964 |
| `skills/filter-layer-isolation/SKILL.md` | methodology | 217 | 10951 |
| `skills/postmessage-security/SKILL.md` (upgraded) | vulnerabilities | 493 | 45129 |

Library counts moved from 381 to 385 skills: methodology 62 to 65, playbooks 5 to 6.

## Wiring (the part that makes a skill reachable)

1. `chainskel/chainskel.go`: two new classes with chain, verify and pivot steps.
   - `retired-endpoint` (family `recon-asset`), mapped to
     `legacy-surface-hunt`, `retired-endpoint-drift`.
   - `blind-injection` (family `injection`), mapped to
     `blind-evidence-and-exfil`, `command-injection`.
   - Aliases resolve the words a hunter types: ghost api, shadow api, deprecated
     endpoint, retired endpoint, old api version, blind injection, blind rce, oob,
     out-of-band, dns exfil.
   - Existing mappings sharpened: `xss` and `open-redirect` now escalate to
     `filter-layer-isolation`, `cmdi` to `blind-evidence-and-exfil`,
     `account-takeover` to `postmessage-security`.
   - Guides moved from 108 to 110. `chainskel/library_gen.go` regenerated with
     `python3 chainskel/gen/gen_library.py` (385 entries).
2. `skillcheck`: `MinSkills` ratcheted 375 to 385; six routing probes added so a
   task phrased the way a hunter phrases it finds the new skill.
3. Cross-links in existing skills so the new procedure is found from the class
   skill that usual leads there: blind section of `command-injection`, filter-bypass
   section of `xss`, client-side vectors of `open-redirect`.
4. `postmessage-security` description extended with the storage-oracle words so the
   opener-disclosure task finds it by search.

The chain works like this: the worker prompt says to call `attack_chain_guide` with
the class, the guide returns `Use skill: <dir>`, the worker loads it with `Skill`
and follows its Testing, Validation and False Positives sections. That is why the
class mapping matters more than the file itself.

## Enablement (runtime, not code)

Skill visibility is opt-in per agent, so a new directory loads but stays inert
until an operator enables it. To make the four new skills usable on a running
instance, enable each one for the agents that should see it:

```bash
TOKEN=...   # console JWT
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8787/api/agents | jq '.agents[] | {id, key}'
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"agent_id":"<worker id>","skill_name":"blind-evidence-and-exfil","visible":true}' \
     http://127.0.0.1:8787/api/visibility/skill/toggle
```

Repeat for `legacy-surface-hunt`, `retired-endpoint-drift`,
`filter-layer-isolation` (worker), and optionally for the planner where decision
support helps. The startup log lists any skill that is on disk but enabled for no
agent.

## Verification (executed)

```
$ go build ./...                                   # exit 0
$ go test ./skillcheck ./chainskel ./agent          # all pass
$ python3 chainskel/gen/gen_library.py              # regenerated 385 entries
$ python3 scripts/skill_platform_audit.py legacy-surface-hunt retired-endpoint-drift
hard=0 warn=0
$ python3 scripts/skill_platform_audit.py blind-evidence-and-exfil filter-layer-isolation
hard=0 warn=0
$ python3 scripts/skill_platform_audit.py postmessage-security
hard=0 warn=23    # all 23 are pre-existing payout-figure cells; zero added
```

`skillcheck` measurements after the pass:

- 385 skills, 385 with a category; category index 1475 characters (ceiling 4000).
- Search recall at top 3: 24 of 24 probes (100 percent), including the six new ones.
- Aliases: 414 declared, 96 percent resolve at rank 1, 100 percent within top 3.
- Typographic-dash backlog unchanged at 200 of 385 files; all five touched/new
  skill files contain zero en dash, em dash or minus sign.
- 205 dependency references across 385 skills, all resolving to a real directory.

Application checks (subagent reasoning runs, baseline versus skill loaded):

| Scenario | Baseline without the skill | With the skill |
|---|---|---|
| Silent command-injection endpoint | planned third-party interactsh/oast host, no platform collaborator, no citation rule | `oob_create` then `oob_hits`, differential medians with two controls, token cited verbatim for the quarantine gate, `configured=false` fallback to timing, negative recorded with `record_fact` |
| Thin-UI SaaS, one low-priv account | external toolchain list, no registration or handoff, no identity matrix | era-bounded sweep with `recon_run`/CDX, soft-404 baseline, `insert_assets`/`record_fact` handoff, parity matrix with declared gap when only one tenant exists, stop rules |

## Limits and things not verified

- The CDM article itself was not readable from this host; the ghost-API content is
  from the syndicated piece and the title, and the skills say so by never citing a
  figure from it.
- The Bash, cmd and PowerShell exfil one-liners are standard but were not executed
  against a live shell; the collaborator contract they use was read from
  `server/oob.go`, `server/oob_dns.go`, `agent/tools_oob.go` and `db/oob.go`.
- The research's reverse shell, under-two-second admin takeover and backend secrets
  are published impact evidence. The postMessage skill asks for one token, one
  replay and one non-destructive command, and explicitly refuses to reproduce the
  rest.
- Social engineering and automation targeting are gated on written program
  authorization in the skill; the default test is the operator's own account.
- No live platform execution was run in this pass: verification is repo tests,
  audit, search recall, and application reasoning runs. Enabling the skills on the
  instance and observing `skill_usage` rows is the next measurement.

## Next research candidates

- Change monitoring and origin/domain portfolio (still open from the gap plan) as a
  retired-surface lane rather than a separate workflow.
- API schema lanes: OpenAPI diff between generations, GraphQL schema history, gRPC
  descriptor versions, mapped to `retired-endpoint-drift`.
- Blind interaction beyond HTTP: JNDI, external DTD, UNC paths against the DNS
  listener, added to `blind-evidence-and-exfil` when a target class needs it.
- Mobile build archaeology (store version history, split APK base URLs) as its own
  lane once `recon-mobile-apps` adoption is measured.
