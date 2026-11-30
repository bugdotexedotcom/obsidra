# Skill research pass: frontier classes from the 2025-2026 write-up corpus (2026-11-26)

This pass mined 26 public write-ups, vendor research posts and reports plus the
MIND base, then audited the class corpus. The audit was blunt: 41 scored class
files came out DEEP 1, PARTIAL 19, SHALLOW 21, and several shipped dead or
impossible instructions. The three deepest gaps were HTTP desync and cache,
AI/agent/MCP abuse, and the cloud credential path from SSRF.

## Sources

| Source | What it gave |
|---|---|
| 26 public write-ups and research posts (PortSwigger Research and the 2024/2025 Top-10 lists, Project Zero, Assetnote/Searchlight, watchTowr, Doyensec, NCC, GitHub Security Lab, ProjectDiscovery, HackerOne/YesWeHack/Intigriti) | the mechanism census: parser differentials (10/26), blind-to-readable oracle engineering (8), request-framing desync (7), ORM leaks (6), edge cache poisoning (5), side channels (5), AI tool poisoning (5), CRLF splitting (4), response-queue poisoning (4), OAuth flow manipulation (4), Expect abuse (3), query-DSL type coercion (3) |
| MIND knowledge base: 12 documents read whole or in deep slices | 119 mechanisms across AI/agent/MCP (42), desync and cache (27), cloud identity/SSRF (16), OAuth/OIDC/CI-CD (34), including dangling-byte response-queue poisoning, H2 downgrade-only gadgets, funky chunk families, MCP metadata-as-payload, pre-session OAuth discovery, IMDS decision trees and CI trust diffs |
| Class-corpus audit | 41 files scored: 1 DEEP, 19 PARTIAL, 21 SHALLOW; TE.0 absent from all 395 skills; the AI category was two 1.4 KB stubs; 4 classes had no real owner; five high-impact defects |

## Deliverables

| Path | Category | Lines | Bytes |
|---|---|---|---|
| `skills/agent-tool-abuse/SKILL.md` | ai | 300 | 19992 |
| `skills/agent-tool-abuse/references/agent-and-mcp-mechanics.md` | - | 271 | 18981 |
| `skills/agent-tool-abuse/references/prompt-to-tool-ladder.md` | - | 257 | 15917 |
| `skills/http-desync-and-cache/SKILL.md` | methodology | 325 | 20994 |
| `skills/http-desync-and-cache/references/framing-algebra.md` | - | 320 | 12970 |
| `skills/http-desync-and-cache/references/cache-interplay-and-safety.md` | - | 211 | 13002 |
| `skills/cloud-credential-path/SKILL.md` | methodology | 280 | 19439 |
| `skills/cloud-credential-path/references/metadata-and-token-walk.md` | - | 245 | 17301 |
| `skills/cloud-credential-path/references/no-cli-execution.md` | - | 235 | 12198 |

- **agent-tool-abuse** owns the four-identity execution model, the four-hop
  prompt-to-tool ladder with a server-side observation at each hop, MCP discovery
  and auth gaps, metadata-as-payload, agent-browser egress channels, the
  excessive-agency gate, sandbox boundaries and the over-reach evidence bar. It
  cites the other AI skills instead of restating them.
- **http-desync-and-cache** owns the parser-pair decision tree, the framing algebra
  from CL.TE through TE.0, 0.CL, Expect abuse, double desync, CRLF-powered,
  trailers, funky chunks and HTTP/2 downgrade, response-queue poisoning as its own
  class, cache interplay, in-image execution with python sockets and node http2,
  and blast-radius safety that treats a shared connection as production.
- **cloud-credential-path** owns the per-provider metadata decision table as it
  exists today, IMDSv2 as a decision, token-to-role, the post-assumption walk with
  a negative control, CI and hybrid identity paths, no-CLI execution with python
  urllib, and the hop-transcript evidence bar.

## Repairs

- ssrf: removed the dead GCP v1beta1 advice (shut down in 2020) and replaced it
  with the current header requirement, reachable bypass families and a pointer to
  the new metadata walk.
- auth-bypass: de-duplicated the corrupted body (three Final Checklists, two Limits,
  a 59 percent repetition loop) while keeping every unique claim.
- cache-poisoning: resolved the self-contradiction about cache busters toward the
  safe rule and added the Param Miner fallback.
- http-request-smuggling: corrected the false "smuggling to SSRF via Host" row to
  real desync outcomes.
- SAML owner shadowing: removed the "saml" alias from saml-security so the deeper
  decision-table file is reachable, and pointed saml/ at it.
- Added in-image tooling fallbacks for authentication-jwt, llm-ai-security and
  cicd-security, fixed the broken tool reference in ci-oidc-trust, and added
  supersede pointers from the shallow owners (mcp-misconfig, agent-sandbox-escape,
  http2-desync, cloud-identity-chain, llm-ai-security).

## Wiring and verification

- chainskel: request-smuggling and cache-poisoning escalate to
  http-desync-and-cache; cloud-metadata to cloud-credential-path; mcp-misconfig,
  agent-sandbox-escape and llm-tool-abuse to agent-tool-abuse; library regenerated
  to 398 entries.
- skillcheck: MinSkills 395 to 398, three routing probes added; the agent-tool-abuse
  description needed YAML quoting before it loaded, caught by the load test.
- Final state: `go build ./...` OK; `go test ./skillcheck ./chainskel` pass;
  audit on the three new skills `hard=0 warn=0`; 398 skills, search recall 38/38
  (100 percent), aliases 456 (95 percent rank 1, 100 percent top 3), 268 dependency
  references and 65 `.md` references all resolving; no new dashes or non-ASCII.

## Limits

- The census over-weights PortSwigger-adjacent mechanism-first research; frequency
  ordering is mechanism richness, not report volume.
- Several H2/desync and metadata behaviours are written as tests to re-verify, not
  as asserted facts, because the primary sources are older than the current stack.
- HackerOne hacktivity stayed inaccessible to the research token, so disclosed-report
  evidence is thinner than vendor research.
- No live target was used; the worked examples are constructed and labelled.

## Next

Adoption and calibration, as in the previous passes: enable the new skills per
agent, measure skill_usage, and re-verify the desync/metadata claims against one
real target before trusting the tables as current.
