# Skill research pass: reversing, client protocols and asset prioritization (2026-11-26)

This pass added the two capabilities the library could not express before:
turning a shipped app or binary back into a testable surface, and deciding
which of the discovered assets deserves the next unit of budget. It also ran a
runtime-capability audit that found more than a dozen skills instructing workers
to run tools this image does not contain.

## Sources

| Source | What it gave |
|---|---|
| HackTricks: 55 mobile, reversing and protocol pages (Android, iOS, native libraries, Frida tutorials, React Native, Flutter, Electron, extensions, gRPC-Web, WebSocket) | 142 technique rows, a 24-row tool matrix, and the current gotchas: Frida 17 removed the built-in Java/ObjC bridges, `adb root` is dead on production builds, Chrome 136+ needs a separate user-data dir, iOS 17 moved developer services behind CoreDevice |
| MIND knowledge base: 15 documents read whole or by section | 99 procedures across seven lanes, the iOS container-pull-first rule, the jadx plus ripgrep tri-state sweep, source-map recovery, objection and apk-mitm unpinning, Flutter TLS vectors, mTLS TrustManager-only replacement, and honest grading of ofjaaah's tools (JSSandBox is the only one with real deobfuscation value; several advertised flags are reserved, not implemented) |
| External: 26 primary sources including OWASP MASTG, three PortSwigger Top-10 lists, Frida docs, webcrack, REstringer, jsluice, GoReSym, reFlutter, hermes-dec, ILSpy, and 2026 write-ups on native crypto and bot attack chains | the highest-yield methods: hook the crypto output rather than the algorithm, AST extraction instead of regex, tamper one field at a time to learn the signed set, identify primitives by output-size arithmetic, rebuild the signer byte-exact, and use the running client as a signing oracle when the signer is a VM |
| Prioritization: 12 MIND documents plus 24 external sources | the four-layer gate-then-score model, saturation thresholds with their provenance (one 565-report run, 43 percent duplicates), crown-jewel tiers, Accept times RevShare class ranking, round EV with p25/p50/p75 bands, duplicate-risk grades, and the eight honesty traps |
| Runtime-capability audit of this repo and image | 45 scored items: 10 DEEP, 27 PARTIAL, 8 MISSING; the image is static-only for reversing (jadx, apktool, aapt, androguard, binutils, JRE, node, python, rg; no frida, adb, ghidra, radare2, protoc, grpcurl, .NET toolchain, Go toolchain) and has no local mobile device |

## Deliverables

| Path | Category | Lines | Bytes |
|---|---|---|---|
| `skills/mobile-app-reversing/SKILL.md` | mobile | 339 | 19016 |
| `skills/mobile-app-reversing/references/mobile-static-and-dynamic.md` | - | 313 | 18198 |
| `skills/mobile-app-reversing/references/mobile-frameworks-and-protocols.md` | - | 279 | 14165 |
| `skills/client-protocol-reversing/SKILL.md` | methodology | 319 | 18968 |
| `skills/client-protocol-reversing/references/js-deobfuscation.md` | - | 283 | 14213 |
| `skills/client-protocol-reversing/references/signing-and-crypto.md` | - | 271 | 15129 |
| `skills/binary-client-reversing/SKILL.md` | methodology | 250 | 14925 |
| `skills/binary-client-reversing/references/binary-triage.md` | - | 210 | 15342 |
| `skills/asset-prioritization/SKILL.md` | methodology | 348 | 19963 |
| `skills/asset-prioritization/references/scoring-inputs.md` | - | 253 | 20192 |
| `skills/asset-prioritization/references/class-priors.md` | - | 261 | 17031 |

Design decisions that make these deeper than a checklist:

- **mobile-app-reversing** splits the work into Mode S, which runs entirely on the
  shipped static toolchain, and Mode D, which needs a device lease plus frida or
  adb. Every dynamic step carries a prerequisite and a fallback; when the device or
  the hook tool is absent the skill records a blocked verdict instead of pretending.
  It covers split-APK assembly, framework reversing (React Native and Hermes,
  Flutter, Unity il2cpp, Cordova, Xamarin), pinning as a protocol gate, the
  app-versus-web differential, and proving an extracted endpoint is usable without
  the app identity. One shared reversing-artefact record carries the handoff.
- **client-protocol-reversing** owns the signing recovery loop: capture one valid
  pair, locate the attachment point and walk back to the signer, name the primitive
  from output shape, rebuild it byte-exact, then tamper one field at a time to learn
  the signed set. It adds PoW cost and abandon gates, anti-bot classification with
  the four-variant validation test, schema-less protobuf, gRPC-Web and WebSocket
  decoding, and the flag-to-server-enforcement test. Tool gaps carry `npx` or
  operator-install fallbacks and a recorded blocked state.
- **binary-client-reversing** is a minutes-to-decide triage: identify the kind,
  recover build facts (Go buildinfo without the Go toolchain via a python parser,
  .NET deps, JAR manifests, Electron asar), sweep strings and constants, extract the
  protocol, and stop when a fingerprint is the honest deliverable or HTTP mapping is
  cheaper. Recovered dependency versions are leads for advisory evaluation, never
  findings by themselves.
- **asset-prioritization** is a four-layer gate-then-score pipeline: program gate
  with fail-closed outcomes, cell score `A_final = (BV * Re * X * Fr) / C_eff * (1 - D)`,
  class ranking `Accept * RevShare * Fit * (1 - SatClass)`, and intent selection with
  a complete ranked-plan record. EV is reported as p25/p50/p75 and explicitly never
  as calibrated; the class priors and saturation thresholds state their one-operator
  provenance and the recalibration procedure.

## Repairs

The runtime audit found thirteen skills telling a worker to run tools that do not
exist in the image. All were fixed surgically:

- decompilers: removed the repeated "jadx not in the image" contradiction and the
  downgrade-to-1.5.0 install path; .NET is now an honest blocked verdict with a
  strings/metadata fallback.
- ios-testing, mobile-runtime-instrumentation, android-dast-sast, mobile-local-storage:
  added capability banners and Mode S/Mode D labelling, replaced `strings target.apk`
  (which reads a ZIP) with dex extraction, gated every adb/frida step, and gave the
  shipped fallbacks.
- grpc, grpc-vulnerabilities: grpcurl and protoc marked operator-install with the
  schema-less decode fallback; one pre-existing hard audit failure fixed.
- browser-extension-security: added the .crx header-strip and unzip method.
- mitmproxy: binary not installed, so the shipped alternative (browser_session HAR
  import and traffic tools) is now the default path.
- "class prior" was used in four skills and defined nowhere; each now defines it,
  cites the owner, and states the fail-closed default.
- The dangling credential-validation citation was closed by adding a
  credential-liveness procedure to source-secret-detection (classify
  public-by-design versus server-authoritative, read-only probe per service family,
  start and stop rules, evidence, blocked verdict) and repointing eight citations
  at it.
- Plan-level corrections from the application run: TABLE_ONLY programs become an
  explicit reduced-confidence basis instead of a silent fail, the cheap-versus-
  expensive threshold for SATURATION_UNKNOWN is defined, the default report-reject
  prior is stated, and the pivot rule is explicitly subordinate to STOP and ABORT.

## Wiring

- `chainskel/chainskel.go`: `mobile-deeplink` and `mobile-storage` now escalate to
  `mobile-app-reversing`, and `browser-extension` to `client-protocol-reversing`.
- `server/planner_skill_scope.go`: `asset-prioritization` added to the planner's
  visible set, as the capability audit required; the three reversing skills stay
  worker-only.
- `skillcheck`: `MinSkills` 391 to 395 and four routing probes (reverse an APK for
  hidden endpoints, recover request-signing code from a minified bundle, triage a Go
  binary, rank an asset by expected value).
- Fifteen existing skills cross-linked to the new owners so the deeper procedure is
  found from the class or lane skill that leads there.

## Verification (executed)

```
$ go build ./...                                   # exit 0
$ go test ./skillcheck ./chainskel ./agent         # all pass
$ python3 chainskel/gen/gen_library.py             # regenerated 395 entries
$ python3 scripts/skill_platform_audit.py mobile-app-reversing client-protocol-reversing \
      binary-client-reversing asset-prioritization
hard=0 warn=0
```

Library metrics after the pass:

- 395 skills, all categorized (methodology 72, reconnaissance 18, mobile now carries
  its own reversing skill); chainskel guides 113.
- Search recall at top 3: 35 of 35 probes (100 percent).
- Aliases: 457 declared, 95 percent at rank 1, 100 percent within top 3.
- 257 dependency references and 54 `.md` references, all resolving.
- Typographic-dash backlog unchanged at 200 of 395 files; the eleven new files and
  every added line contain zero en dash, em dash, minus or non-ASCII character.

Application check (same scenario with and without the skills):

| Scenario | Without the skills | With the skills |
|---|---|---|
| Android app plus signed API on this image | would have tried frida and adb first and stalled | twelve Mode S commands in order, no-device fallback, blocked verdicts for the dynamic remainder, staging host from resources plus config, signer loop with byte-exact rebuild and the signed-set differential, anti-bot wall recorded instead of bypassed |
| Ranking three programs and their assets | gut ranking with invented payout amounts | gates failed closed on the private program and the tableless one, five cells scored with unknown terms named, EV p25/p50/p75 from allowed inputs only, complete ranked-plan record with refused inputs recorded |

## Limits

- No dynamic mobile or iOS execution was possible: the image has no frida, adb or
  local device, so every Mode D procedure is documented but unexecuted here, and the
  skill says so at each step.
- Several reversing tools (blutter, hbctool, wasm2wat, asar, ILSpy, GoReSym) are
  operator-install; the skills give the fallback and the blocked verdict, not a
  claim that the image can run them.
- The prioritization priors come from single-operator corpora; the skill labels them
  as starting priors and defines recalibration from this install's own outcomes.
  EV bands are an ordering device, never a forecast.
- HackerOne hacktivity was inaccessible to the research token, so disclosed-report
  evidence is thinner than the vendor and research sources.
- Worked examples in the new skills are constructed and labelled as such.

## Next

Adoption measurement comes first: enable the four skills per agent, then watch
`skill_usage` and worker traces. After that the useful work is calibration (refit
the class priors once this install has twenty outcomes per bucket), a device-fleet
decision for the mobile lane, and one real artifact run to validate the triage
procedure end to end.
