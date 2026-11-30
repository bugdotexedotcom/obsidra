# Corpus-derived skills (2026-11-26)

This pass built the four skills the 121-record public write-up corpus named as gaps,
with every procedure traceable to corpus records and their source URLs. It is the
first pass whose skills are derived from the corpus rather than from a class list.

## The four skills

| Skill | Category | Lines | Bytes | Corpus basis |
|---|---|---|---|---|
| `skills/parser-differential-kit/SKILL.md` | methodology | 320 | 28604 | 30 records (16 vendor, 10 Synack, 4 given) |
| `skills/blind-oracle-harness/SKILL.md` | methodology | 340 | 26675 | 27 records |
| `skills/authorization-semantics-review/SKILL.md` | methodology | 320 | 24473 | 18 records |
| `skills/class-evidence-gate/SKILL.md` | methodology | 307 | 28615 | 121 records read, 87 cited |

References: component-pair-matrix (288 lines), normalization-families (229),
oracle-taxonomy (300), extraction-loops (260), authorization-predicates (262),
evidence-matrix (319).

What each owns, and why the corpus justified it:

- **parser-differential-kit** owns the component-pair matrix (browser, CDN/edge,
  WAF, proxy, app server, framework, ORM, email, XML, archive), the one-variable
  differential probe, duplicate-name and duplicate-key slots, the nine
  normalization families, and the E0-E5 proof ladder where E4 (second-position
  server-side effect) is the report gate. Parser differentials were the most
  recurrent mechanism family in the corpus (9 of 32 vendor sources, 8 of 70
  Synack posts).
- **blind-oracle-harness** owns the oracle ladder (timing, error, status,
  length, ETag, order, OOB, cache state), calibration against a stability
  threshold, the extraction loops (binary search, prefix search, truncation,
  encoding), the false-positive controls and the minimum-datum stopping rule.
  Blind-to-readable oracle engineering was the second most recurrent family.
- **authorization-semantics-review** owns eight invariants and eight passes:
  default-state pass, asserted identity and role, derivable defaults and prefix
  grants, client-supplied ownership, route shadowing, sibling enforcement
  divergence, verb and content-type asymmetry, and stale representations, plus
  the A/B negative-control discipline.
- **class-evidence-gate** owns the per-class evidence matrix for ten classes, the
  disproof-first gate, evidence grades, the rejection patterns the corpus shows,
  and the fields a finding must carry. It is the gate the other three hand into.

## Wiring

- chainskel: `blind-injection` now escalates to blind-oracle-harness,
  `auth-bypass` to authorization-semantics-review, `url-parser-confusion` and
  `request-smuggling` to parser-differential-kit; library regenerated to 402
  entries.
- skillcheck: MinSkills 398 to 402; four routing probes added.
- Cross-links appended to url-parser-confusion, blind-evidence-and-exfil,
  auth-bypass, idor, triage-validity and proof-of-impact so the deeper method is
  reachable from the class skill that leads there.
- Traceability: each new skill ends with a Corpus basis section listing record
  ids and source URLs; the evidence gate cites 87 of the 121 records.

## Verification

```
$ go build ./...                                   # exit 0
$ go test ./skillcheck ./chainskel                 # pass
$ python3 chainskel/gen/gen_library.py             # regenerated 402 entries
$ python3 scripts/skill_platform_audit.py parser-differential-kit \
      blind-oracle-harness authorization-semantics-review class-evidence-gate
hard=0 warn=0
```

- 402 skills, all categorized; search recall 42/42 (100 percent); aliases 468
  (96 percent rank 1, 100 percent top 3); 297 dependency and 75 `.md` references
  all resolving; dash backlog unchanged.
- One integration bug was caught and fixed during the pass: the first draft of
  class-evidence-gate outranked browser-session on the browser probe; the author
  retuned aliases and both probes now pass.

## Limits

- The corpus over-weights research-style write-ups, so the ranking reflects
  mechanism richness, not report volume.
- The Cyber Defense Magazine source remains blocked; its five records are
  inferred from indexed chunks and the syndication.
- The new skills are design-time procedures: no live target was used, and the
  evidence gate's matrix is drawn from published evidence, not from this
  install's own outcomes.

## Next

Adoption and calibration: enable the four skills per agent, watch skill_usage,
and refit the evidence matrix against this install's own triaged findings. The
corpus itself should keep growing; a second mining pass can add the classes the
corpus is thin on (request smuggling and GraphQL are under-represented relative
to their real-world volume).
