---
name: differential-archaeology
category: methodology
description: Reconstruct a security fix from history, compare pre-fix and post-fix behavior in a lab, and sweep sibling deployments for the same gap - with patch-diff-only evidence graded, never called exploitability
depends_on: [oss-forensics, variant-hunting]
---

# Differential Archaeology

A patch is a map of a bug. When a maintainer adds an ownership check, a bounds clamp, or a state guard, the diff shows exactly what was missing, and the previous release shows whether your target still has it. This is more reliable than guessing from a version string, and faster than re-deriving the bug from scratch.

The discipline that makes it useful is the one that keeps it honest: a patch proves a defect existed in source, not that your target is exploitable. Reach the gates in this skill before any claim of impact.

Use it on open-source targets, appliances with publishable firmware, and products with changelogs or public commit history. Stay inside the program's scope; destructive tests belong in a lab copy, never in production.

## When to Use

- You have source or a public repository for the target or one of its dependencies.
- A changelog says "security fix", "harden", "validate", "prevent", or "address" without detail.
- A CVE, GHSA, or vendor advisory links a patch commit.
- You suspect a fix shipped to one environment or sibling but not another.
- You need a variant: the same bug in another call site, parser, product, or client.
- `oss-forensics` reconstructed what happened in history and the next question is whether the target is affected.

## Black-Box Fallback

Without source or readable binaries, you cannot reconstruct the patch. Mark this skill `not_applicable` and use `variant-hunting` with public changelogs and release behavior, plus `advisory-evaluation` to test the advisory's preconditions against the target.

## Sources

| Source | What it gives | Trap |
|---|---|---|
| Git history / PR | fix diff, tests, review discussion, linked issue | a squashed merge hides the intermediate states and backports |
| Changelog / release notes | version boundaries and the security claim | marketing wording ("hardened") may not be a security fix |
| Fixed tests | expected behavior and the edge case the old code missed | a regression test can pass without testing the security property |
| Patch diff | the missing check or bound; often reveals sibling call sites | a partial fix looks complete in one hunk |
| Package registries / tarballs | old and new artifacts, publish times, hashes | version label may not match the artifact contents |
| Distro / vendor patch sets | backports that keep the upstream version number | the version string says old; the code is patched |
| Firmware / appliance images | build ids and patch levels to compare | a build id may name a branch, not the shipped commit |
| Advisory / CVE mapping | affected range and references | one CVE can map to several commits, and a fix can cover one CVE of a class |
| Client bundles / static assets | pre-fix client logic still deployed | the server may be fixed while the client is not |
| Lockfiles / SBOM | the exact version and artifact the target ships | the manifest range is not the resolved version |

## Step 1: Locate the Fix

Find the commit or PR that claims to fix the issue. Read the message, diff, and tests together. Search in more than one way, because commit messages lie by omission:

```bash
git log --all --oneline --grep='security\|harden\|validate\|sanitize\|CVE\|GHSA' -i
git log -S '<the added check or token>' --all -p -- path/
git log -G '<regex for the check>' --all --oneline
git log --all --oneline -- path/to/affected/file
git diff <old-tag>..<new-tag> -- path/  # narrow a noisy release diff
```

Then classify what you found before using it:

- **Security fix**: adds or restores an enforcement decision, test named after the issue, changelog says security, advisory references the commit.
- **Hardening**: changes an already-enforced path; real but may not be reachable as a vulnerability.
- **Refactor or dependency bump**: the security effect is indirect; the actual fix may be in the dependency's commit.
- **Incomplete fix**: the commit fixes the reported PoC but leaves the class open elsewhere. That gap is your variant, and it is often the stronger finding.

Record the fix set, not a single commit: security fixes are frequently split into the check, the test, and a second endpoint, and later commits in the series matter. Find every commit between the last vulnerable release and the fixing release that touches the same function or test.

## Step 2: State the Pre-Fix Invariant

Write the bug in one sentence, naming the attacker-controlled input, the missing check, and the consequence:

> Before the fix, `parse_chunk()` trusted a length field and copied `n` bytes without checking `n <= remaining`, so a malformed chunk could read past the buffer.

Test your sentence against the diff: does the new code enforce exactly that sentence? If not, you have described a symptom. A fix can add a bound at a call site when the real defect is an integer truncation two functions earlier; the invariant then belongs at the truncation, and the call-site check is mitigation.

For a validation fix, state what the validator was supposed to accept and reject, and which input class it now catches. For an authorization fix, state the principal and object relation that is now enforced. For a state fix, state the transition that is now gated.

## Step 3: Reconstruct the Pre-Fix Code

Check out the parent commit or download the prior release and confirm the vulnerable hunk is present; check the fixed tree and confirm the hunk changed. Use worktrees so both trees stay side by side:

```bash
git worktree add ../pre  <parent-sha>
git worktree add ../post <fix-sha>
git log -1 --format='%H %aI %s' <parent-sha> <fix-sha>
```

If the target is a compiled appliance or a shipped binary, you may not need the source to test the boundary: compare the firmware versions, release notes, and behavior. Use `decompilers` when you must read a binary to confirm the check is absent or present.

Set the dependency boundary: a fix can require a newer dependency; the vulnerable behavior then depends on both versions. Pin the lockfile for each build so "old" and "fixed" mean the same code you are testing.

## Step 4: Build the Lab Differential

Run the old and fixed versions side by side with the same input, same config, same identity, and same dependency path:

- Old: demonstrates the bug (crash, extra data, authorization bypass, state change).
- Fixed: rejects, clamps, or normalizes the input.
- Negative control: a well-formed input returns the expected result on both versions.

Capture the comparison as a matrix, not a memory:

| Dimension | Old | Fixed | Control |
|---|---|---|---|
| status / exception | | | |
| body or output hash | | | |
| response headers | | | |
| side effect (file, row, log, state) | | | |
| timing (only if the bug is a race or oracle) | | | |

Build rules:

- Same toolchain, compiler flags, architecture, and dependency versions for both builds; record the exact commands and artifact hashes.
- For memory bugs, build with AddressSanitizer (`-fsanitize=address`) or run under valgrind. Instrumentation changes layout and timing: a crash that appears only under a sanitizer is a finding about that build, not yet about the target's build.
- Repeat the input; record how many runs reproduced and how many did not. A one-in-ten crash is not the same finding as a deterministic one.
- If the old version cannot be built (missing toolchain, unavailable dependency), say so and downgrade the proof. Do not substitute a patch read for a behavior result and call it demonstrated.

## Step 5: Test the Target

Fingerprint the target's build and compare behavior with the lab pair.

- Use at least two independent signals: a version header or build id, a static asset or binary hash, a behavior unique to a version, and the patch state inferred from responses. `advisory-evaluation` has the full fingerprint procedure.
- Choose the minimum input that distinguishes old from fixed. That input is usually not the full exploit: it is a benign witness that the check is absent.
- If the target behaves like the old version, you have a candidate, not a confirmation; the gates in Step 6 decide.
- If it behaves like the fixed version, kill the hypothesis or look for a backport gap: same version, different build, disabled feature, or a client that still assumes old behavior.
- Do not send crashes, memory-corruption triggers, large payloads, or state-corrupting input to production. A safe witness that shows the difference is enough at this stage; run the destructive proof in a lab.

Record target identity (host, build, time in UTC), the exact request, and the full response, so the claim can be re-run.

## Step 6: Gates - Patch Diff Is Not Exploitability

A patch diff proves the bug existed somewhere. It does not prove the target contains it, reaches it, or is harmed by it. Pass these gates in order; a failed gate ends the claim at that level.

| Gate | Question | Pass evidence | Fail disposition |
|---|---|---|---|
| G1 | Is the fix identified and its pre-fix code understood? | commit or release diff, pre-fix invariant, parent tree confirmed | no claim |
| G2 | Does the target build contain the pre-fix code? | source version or binary hash matching the pre-fix tree, backport ruled out | `patched` or `needs_lab` |
| G3 | Is the vulnerable path reachable with attacker-controlled input? | endpoint, parameter, and request shape that reach the function; auth state known | `unreachable` |
| G4 | Is a mitigating control absent on the target? | config, feature flag, disabled module, or hardened build verified absent | `mitigated` |
| G5 | Is the behavioral difference observed on the target or a faithful lab? | old/fixed differential plus target witness, or target response matching old | lower proof grade; no impact claim |
| G6 | Is impact demonstrated without destructive effect? | data read, auth decision changed, crash in lab, or state change observed | report as code-level only |

Proof grades, to be stated in the report and never rounded up:

- **A - target behavior and impact**: G1-G6 on the target, with a benign witness and a demonstrated consequence.
- **B - lab differential plus target match**: G1-G6 in a lab, with fingerprint evidence that the target is the same build; impact inferred from the lab and labeled.
- **C - patch diff and code presence only**: G1-G2, no behavior. A code-level finding that must not claim exploitability.

Rules:

- A version string alone is not G2; backports and custom builds break version matching.
- A failed exploit attempt is not proof of safety and not proof of vulnerability; it is an unresolved gate.
- The same input must be used on old, fixed, and target, or the differential proves nothing.
- When only C-grade evidence exists, the report says so; do not borrow the advisory's impact prose.

## Step 7: Sweep Siblings

A fix often leaves one path unpatched, and that variant is usually a stronger finding than the original CVE.

- **Call sites**: `git grep` the fixed function or the check's distinctive token across the repository; every caller that still lacks the guard is a candidate.
- **Copied code**: search for distinctive strings, error messages, and patterns in other modules and forks; copy-paste is the normal source of missed variants.
- **Branches and tags**: `git tag --contains <fix-sha>` and release branches show which versions carry the fix; a maintained branch without it is a gap.
- **Packages and distros**: the vendor or distro build may carry an older code base with the same defect even when the version looks patched.
- **Deployments**: environments, appliances, SaaS versus self-hosted, mobile and desktop clients, and SDKs each version independently.
- **Client assets**: an old JavaScript bundle served from a CDN can still implement pre-fix client logic after the server is fixed.

Record every sibling with its fingerprint and its scope status. A sibling outside the program's scope is recorded, not tested; hand it to the program as an observation. Cap the sweep with the `variant-hunting` stop rule: list the candidates, test the highest-value few, and stop when two consecutive siblings add no new evidence.

## Evidence Bar

| Claim | Minimum evidence |
|---|---|
| The fix exists and what it changed | commit or release diff URL and SHA, the security-relevant hunk, parent tree |
| The pre-fix invariant is correct | one sentence that the diff enforces, and the code location of the defect |
| The target contains the pre-fix code | build fingerprint plus source or binary evidence; backport check |
| The path is reachable | endpoint and input that reach the function, with auth state |
| Behavior differs old vs fixed | same input, same config, old and fixed outputs; negative control |
| The target behaves like the old version | target request/response and the matching lab result, or equivalent witness |
| Impact is real | demonstrated effect, safe to reproduce, attributable to this defect |
| Siblings are affected | per-sibling fingerprint and scope status |

Store artifact hashes and timestamps with every claim. A screenshot without a timestamp and a host is a lead, not evidence.

## Pitfalls

| Pitfall | Why it misleads | Correction |
|---|---|---|
| Fix is hardening, not a bug fix | The diff adds defense but no input was ever mishandled | Check whether a reachable input changed behavior before the fix |
| Fix treats the symptom | The call-site check hides an earlier truncation or type confusion | Re-derive the invariant from the data flow, not the hunk |
| Fix is incomplete | The reported PoC is closed, the class remains | Sweep call sites and sibling parsers before closing |
| Backport with the same version | Version string says vulnerable, code is patched | Compare code or behavior, not the version |
| Target is fixed but client is not | A client still trusts the old server behavior | Test the client path separately |
| Lab build differs from the target | Vendor patches, flags, or dependency versions change behavior | Reconstruct the target build from its own artifacts |
| Sanitizer-only crash | Instrumentation changes layout and reveals a bug the shipped build does not hit | Report as a lab finding; test the target build safely |
| Timing difference called cause | Noise looks like a signal | Repeat, control, and use a stable witness |
| Version string spoofed | Banners and `Server` headers are configurable | Confirm with a second, behavioral signal |
| Fix reverted later | The fix exists in history but not in the target release | Check the release tree, not only the fix commit |
| Advisory maps to several fixes | One CVE may cover multiple commits or a whole class | Read the advisory's references and the fix series |
| Out-of-scope sibling tested | Authorization violation, not a stronger finding | Record and hand off; never send traffic |

## Output Contract

Record the reconstruction as facts and the target result as a finding only at grade A or B.

Per fix:

```
fix:              <SHA and tag>, parent <SHA>, fix series <SHAs>
pre_fix_invariant: <input + missing check + consequence>
security_hunk:    <file:function and the added check>
backport_status:  <upstream/distro/vendor branches that carry or miss it>
```

Per target or sibling:

```
fingerprint:      <two independent signals>
gates:            G1..G6 pass/fail with the evidence for each
proof_grade:      A / B / C
behavior:         <old vs fixed vs target, same input>
impact:           <demonstrated effect, or "code-level only">
scope:            <in scope / out of scope recorded>
safe_test:        <true when production traffic was non-destructive>
disposition:      confirmed / needs_lab / patched / mitigated / unreachable / not_applicable / duplicate
```

`record_fact` one conclusion per row with the evidence line and `confidence`; attach `asset_ids` when the target endpoint is registered. `report_finding` only when the gates and impact justify grade A or B, with the raw request/response in `traffic_refs` and the fix reference in the description. A grade C result is a fact, not a finding.

Hand off by question:

- `oss-forensics` for who changed what and when, deleted history, and actor attribution.
- `advisory-evaluation` for the CVE's affected range, preconditions, and a second opinion on applicability.
- `variant-hunting` for the systematic sibling dimensions and the stop rule.
- `exploit-development` when a trigger is confirmed and weaponization is in scope.
- `exploit-maturity` when deciding whether a working trigger is reliable enough to report.
- `decompilers` when the vulnerable check must be confirmed in a binary.

## Exit Criteria

- The fix set is identified and linked, and the pre-fix invariant names input, missing check, and consequence.
- The pre-fix tree contains the vulnerable hunk; the fixed tree contains the fix.
- The lab differential ran with the same input on old and fixed, with a negative control, and hashes are recorded.
- Every gate has a pass or fail with evidence; the proof grade is stated and not rounded up.
- The target's behavior was tested non-destructively with a witness input; no claim rests on a version string.
- Siblings are swept, capped, and scope-tagged.
- Findings exist only at grade A or B; everything else is a fact with the open question stated.
