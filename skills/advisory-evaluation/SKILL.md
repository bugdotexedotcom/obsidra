---
name: advisory-evaluation
category: methodology
description: Decide whether a CVE or disclosure applies to this target using fingerprint, patch, reachability, preconditions, and proof rather than version-string matching
depends_on: [program-intelligence, exploitability-validation]
---

# Advisory Evaluation

A CVE is a claim about a code path, not about a hostname. "We run nginx 1.24" does not mean the target is vulnerable; "the patch is missing and the vulnerable parser is reachable with attacker-controlled input" might. This skill records the evidence needed to move from advisory → hypothesis → finding, or to kill it.

Use it whenever a scanner, changelog, social post, or dependency file names a CVE and someone wants to report it.

## When to Use

- A version banner, lockfile, SBOM, scanner, or public disclosure names a CVE.
- A patch or changelog mentions a security fix and you want to know what it fixed.
- A target uses a library/firmware/appliance with a recent advisory.
- You need to decide whether a known CVE is in scope, reachable, and worth testing.

## Record Shape

| Field | Required evidence |
| --- | --- |
| `id` | CVE/GHSA/OSV/advisory ID, plus a URL to the primary source |
| `source_quality` | Vendor advisory, NVD, maintainer patch, researcher post, scanner output; grade A–D per `research-provenance` |
| `component` | Product/module and exact version/build/revision |
| `fingerprint` | How you identified that version: header, file hash, package metadata, build ID, error string |
| `affected_range` | The advisory's stated range and whether the observed version is inside it |
| `patch` | Commit/version that fixes it; what the diff changes |
| `reachability` | The endpoint/feature/input that reaches the vulnerable code; auth required? |
| `preconditions` | Config, module enabled, feature flag, platform, privileges, user interaction |
| `exploit-maturity` | PoC public? weaponized? Requires local access? (Do not equate "PoC exists" with "target exploitable") |
| `mitigations` | WAF rule, disabled module, sandbox, config, network boundary; tested or assumed? |
| `proof` | The smallest request/input that demonstrates the vulnerable behavior on this target or a faithful lab copy |
| `impact` | What the attacker gains, with the evidence; not the advisory's worst-case prose |
| `siblings` | Other versions/deployments/components with the same code path that were not patched |
| `disposition` | `confirmed`, `not_applicable`, `unreachable`, `patched`, `mitigated`, `needs_lab`, `duplicate` |

## Workflow

### 1. Grade the source

Prefer the maintainer's advisory and the patch commit. NVD is an index, not proof; scanner output is a lead, not a finding. Record the date you checked, because advisories are revised.

### 2. Fingerprint the deployed component

Use at least two independent signals where possible:

- Response header or error string.
- Static asset hash/file name.
- Package lock/SBOM/build metadata.
- Behavior unique to a version (a route, parser quirk, default file).
- For appliances/firmware: management UI build ID, firmware image hash, release notes.

A version string can be spoofed or backported. If the vendor backports patches without changing the version, version matching alone is wrong; compare the patch's code behavior instead.

### 3. Check the affected range and patch

Read the advisory's range and the fix commit. Identify the exact function/parser that changed. If the target version is outside the range, stop unless you have evidence of a backport gap. If inside, ask whether the vulnerable function is reachable.

### 4. Prove reachability

Reachability is the difference between a scanner ticket and a finding:

- Is the module/feature enabled?
- Does an unauthenticated or low-privilege user control the input?
- Is the vulnerable parser actually used for that input, or is there a safe wrapper?
- Does a WAF/gateway normalize or block the payload before the component sees it?
- Is the component behind a network boundary you cannot cross?

Record the exact request and the code path it reaches. A crash or error is not automatically the CVE's impact; verify the behavior the advisory describes.

### 5. Reproduce safely

Use a lab copy of the exact version when possible. On production, use the minimum non-destructive input and stop at the first proof. Never run a public exploit blindly; read it and adapt only the necessary request. If the PoC requires destructive actions, do not run it on production.

### 6. Test the mitigation

If a WAF, config, or sandbox is claimed, test the bypass or the blocked path. "WAF enabled" is not a mitigation until you show the payload is blocked and an alternate encoding does not bypass it.

### 7. Sweep siblings

The same vulnerable component often appears in other deployments, versions, or sub-products. Use the fingerprint (asset hash, header, build ID) to find siblings. Record them even if out of scope; do not test out-of-scope assets.

### 8. Disposition

- `confirmed` — vulnerable behavior reproduced on the target with the stated impact.
- `patched` — the fix is present (behavior or patch diff), even if the version string is old.
- `unreachable` — code path/feature/module is not reachable from your position.
- `mitigated` — a control blocks the exploit; record the test.
- `needs_lab` — cannot test safely on production; preserve the hypothesis and the lab plan.
- `not_applicable` — wrong component/range/preconditions.
- `duplicate` — already reported/known; link the prior report.

## Output

```json
{
  "advisory": "CVE-YYYY-XXXXX",
  "source_quality": "A (maintainer advisory + patch commit)",
  "component": "example-parser 2.3.1",
  "fingerprint": "header X-Parser: 2.3.1; asset hash matches release tarball",
  "affected_range": "< 2.3.4",
  "patch": "commit abc123 changes bounds check in parse_chunk()",
  "reachability": "POST /import with multipart chunk; unauth",
  "preconditions": "import feature enabled; default true",
  "mitigations": "WAF blocks '..' but alternate encoding not tested",
  "proof": "malformed chunk returns heap bytes in error body",
  "impact": "adjacent memory disclosure in worker; no RCE demonstrated",
  "siblings": ["api-2.example", "worker-3.example"],
  "disposition": "confirmed",
  "evidence": "runs/2026-10-18/probes/014.json"
}
```

## Rules

- **No CVE-only reports.** A version banner plus an advisory is a lead; the report needs reachability and a demonstrated consequence.
- **No scanner-only reports.** A scanner's "vulnerable" label is not evidence; reproduce or kill.
- **No copy-pasted impact.** The advisory's worst case may require local access, a feature that is off, or a configuration the target does not have. Write only what you proved.
- **No exploitation of third parties.** Stay within scope; a sibling asset that is out of scope is recorded, not tested.
- **Date the check.** Advisories and patches change; record when you verified.

## Exit Criteria

- Every open advisory has a fingerprint and a reachability verdict.
- Every `confirmed` advisory has a request/response or lab reproduction and a one-sentence impact.
- Every `patched`/`mitigated` verdict names the fix/control and the test that showed it.
- Siblings are recorded with scope status; none are tested out of scope.
- No report relies on a version string alone.
