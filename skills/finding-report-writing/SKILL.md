---
name: finding-report-writing
category: methodology
description: Per-finding report contract - impact-first titles, proven-claim language, platform templates (H1/Bugcrowd/Intigriti/Immunefi), CVSS 3.1 and 4.0, severity, downgrade counters, pre-submit checklist
depends_on: [triage-validity, evidence-templates]
---

# Finding Report Writing

One finding, one report, one claim per sentence. A triager reads sentence one and
decides whether to keep reading. Write for that person.

Adapted for Obsidra from the public `report-writing` skill by @shuvonsec
(https://skillvault.md/shuvonsec/claude-bug-bounty/report-writing). The structure
follows the same evidence-first discipline as this library; it is not a template
for padding a weak finding.

## When to Use

- A candidate has a `confirmed` review and is being promoted to a finding
- Before `list_findings` plus the report gate, because that path requires a
  report file that passes the close-gate format check
- Before pasting the report into HackerOne, Bugcrowd, Intigriti, or Immunefi

Do not use it to make an unproven candidate sound stronger. If the evidence does
not support a sentence, delete the sentence.

## The One Rule

> Never write "could potentially", "may allow", "might allow", "could be used to",
> "potentially", or any other hedge. Either the behaviour was observed or it was
> not.

| Banned | Write instead |
| --- | --- |
| "could potentially allow an attacker to read records" | "An attacker can read any record by changing the `record_id` parameter" |
| "may lead to account takeover" | "The reset token is returned in the response body, so any unauthenticated caller can set a new password" |
| "if an attacker obtains credentials, compromise is possible" | Delete it, or show the request that obtained them |

The HackerOne submission API (`create_vulnerability_report`) rejects hedged
`title`/`impact` text, and `report_format.check` marks a report with hedge
phrases incomplete, so the finding cannot pass the close gate. The full checklist
lives in `triage-validity`; this skill is the prose contract.

## Title Formula

```
[Bug class] in [exact endpoint or feature] allows [actor] to [proven impact] [scope]
```

Good:

- `IDOR in /api/v2/records/{id} allows any authenticated user to read another tenant's record`
- `Missing authorization on POST /api/admin/users allows an unauthenticated caller to create an admin account`
- `Stored XSS in the profile bio field executes in the admin review panel`
- `SSRF through the image-import URL parameter reaches the cloud metadata endpoint`

Bad (no endpoint, no impact, or no actor): `IDOR vulnerability found`,
`Broken access control`, `XSS in user input`, `Security issue in API`.

Keep the title under ~120 characters. Do not put a CVE or CWE id in it.

## Report Body

The close gate checks headings. Use exactly these, in this order:

1. `## Summary` - one paragraph: endpoint, method, parameter, required access,
   data or action reached, and how it was confirmed.
2. `## Severity and CVSS` - severity word plus the CVSS vector; score optional.
3. `## Affected Asset` - host, route, component, or repository path. One asset.
4. `## Technical Details` - the control that failed and why. No tutorial on the
   bug class; the triager knows what IDOR is.
5. `## Steps to Reproduce` - numbered, exact, copy-pasteable.
6. `## Impact` - what was proven to be reachable, for whom, at what scale.
7. `## Remediation` - one to three sentences with the concrete check or fix.
8. `## Evidence` - request/response pairs, artifact paths, hashes.

Keep the body under roughly 600 words unless the mechanism genuinely needs more.
One finding is one endpoint plus one parameter. Two routes are two reports;
the submission API splits comma-joined routes for this reason.

### Steps to Reproduce Contract

- Name the accounts and their roles: `attacker@test.example` (standard user),
  `victim@test.example` (second tenant). Never "user A" with no identity.
- Give the exact request line, host, and the headers that matter. Replace tokens
  with placeholders, never live secrets.
- Show the response that proves the bug, trimmed to the relevant fields.
- State expected versus actual: `Expected: 403` / `Actual: 200 with victim record`.
- A triager with no prior context must reproduce it from a fresh session. If a
  step needs a precondition (seed data, a second browser, a feature flag), say so
  and say how it was obtained.

### Impact Contract

- Quantify only what the PoC demonstrates: number of records returned, fields
  exposed, actions performed, tenants crossed.
- Never extrapolate to "all users" or a total record count unless the enumeration
  was actually run and stopped at a self-imposed limit.
- Separate confirmed reach from plausible reach. "Read one other tenant's record"
  is confirmed; "read every tenant's records" needs the loop and the count.
- Business framing is one sentence, not a paragraph of speculation.

## CVSS 3.1 Quick Picks

Vector order: `AV/AC/PR/UI/S/C/I/A`.

| Condition | Metric |
| --- | --- |
| Reachable over the internet | `AV:N` |
| Repeatable request, no race or timing | `AC:L` |
| No account needed | `PR:N` |
| Free account needed | `PR:L` |
| Admin account needed | `PR:H` |
| Victim takes no action | `UI:N` |
| Stays inside the application | `S:U` |
| Crosses into browser, OS, or another trust zone | `S:C` |
| Full record or secret disclosure | `C:H` |
| Limited fields disclosed | `C:L` |
| Any record writable | `I:H` |
| Service down for others | `A:H` |

Typical class scores, as a sanity check only - always score the demonstrated
case, not the class average:

| Pattern | Typical | Severity |
| --- | --- | --- |
| Read another tenant's non-sensitive record | 6.5 | Medium |
| Read or write another tenant's sensitive record | 7.5 | High |
| Authentication bypass to admin | 9.8 | Critical |
| Stored XSS seen by an admin | 5.4-8.8 | Medium-High |
| Injection with data extraction | 8.6 | High |
| SSRF to cloud metadata with credentials returned | 9.1 | Critical |
| Race that duplicates value | 7.5 | High |

If the program uses CVSS 4.0, include the full `CVSS:4.0/AV:...` string from the
FIRST calculator. Do not hand-assemble it. Obsidra's report tool takes the 3.1
XML breakdown; put the 4.0 string in the severity section when the program asks
for it.

## Severity Decision Guide

- **Critical** - full account takeover without interaction, remote code
  execution, injection that reads or writes the whole data store, auth bypass to
  admin, SSRF to metadata with credentials returned.
- **High** - mass sensitive-data exposure, user-to-admin escalation, SSRF that
  returns internal data, stored XSS for all users of a sensitive feature,
  unlimited value creation.
- **Medium** - one tenant's non-critical record, XSS that needs victim action on
  a low-sensitivity page, CSRF on an important but reversible action, OTP rate
  limit bypass with demonstrated effort.
- **Low** - non-sensitive information disclosure, clickjacking with a working
  PoC on a sensitive action, permissive CORS on non-sensitive data.

Self-check, each yes raises severity: other users' sensitive data exposed
(+1); takeover or escalation (+2); zero victim interaction (+1); every user
affected (+1); externally reachable (+baseline High).

## Downgrade Counters

| Program says | Answer with |
| --- | --- |
| "Requires authentication" | "A free account is enough; no role or permission beyond signup" |
| "Limited impact" | "The response returned N records with these fields; here is the enumeration cap I used" |
| "Already known" | "I searched disclosed reports and the changelog; here is the report id if you have one" |
| "By design" | "Point me at the documentation that states this behaviour is intended" |
| "Low CVSS" | "CVSS does not capture that the loop extracts N records per minute; the PoC shows it" |
| "Not exploitable" | "Here is the exact response returning another tenant's record to the attacker session" |

## Pre-Submit Checklist

- [ ] Title follows the formula, names the endpoint, and states the proven impact
- [ ] First sentence states the impact in plain language
- [ ] One endpoint, one method, one parameter
- [ ] Steps include exact requests, labeled accounts, and the proving response
- [ ] Expected versus actual is explicit
- [ ] Impact is bounded by what the PoC actually returned
- [ ] No hedge phrase anywhere: run the checklist from `triage-validity`
- [ ] Severity matches the demonstrated impact, not the hoped-for chain
- [ ] Remediation is specific and short
- [ ] Evidence paths and digests are recorded, and the files still exist
- [ ] Secrets, tokens, and personal data are redacted from pasted output
- [ ] Report is reproducible from a fresh session by someone with no context

## Platform Shapes

The body above maps to each platform; only the wrapper changes.

- **HackerOne** - Summary, Vulnerability Details (type, CVSS, endpoint), Steps to
  Reproduce, Impact, Recommended Fix, Supporting Materials.
- **Bugcrowd** - VRT category and priority, Description, Steps, Proof of Concept,
  Expected vs Actual, Severity Justification, Remediation.
- **Intigriti** - `[Class]: [impact] in [endpoint]`, Description, Steps, Impact,
  CVSS 3.1, Remediation, Attachments. Video PoC is valued for multi-step bugs.
- **Immunefi** - root cause with the vulnerable function and code, Foundry or
  other runnable PoC, quantified economic impact and attack cost, fix diff.

## Persistence

Every finding leaves a report on disk. `create_vulnerability_report` stores the
structured finding and the run writes `vulnerabilities/<report-id>.md` with the
headings above. Pass that path to `list_findings` plus the report gate together with
the evidence digest; the close gate re-reads the file, checks the sections and
hedge phrases, and refuses a finding whose report does not match its candidate id
or evidence hash. Append the pre-submit checklist and any downgrade counters to
the same finding folder rather than leaving them in terminal scrollback.
