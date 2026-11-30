---
name: blackbox-web-no-credentials
category: methodology
description: Run a fully black-box web assessment when there is no source, no credentials, and no reliable proxy history
depends_on: [black-box-dynamic-orchestration, surface-mapping, auth-matrix-systematic]
---

# Black-Box Web With No Credentials

Most black-box guides assume three things you may not have: source code, a proxy history, and two test accounts. This skill is the fallback path. It keeps the assessment honest when the only inputs are a URL and permission to test, and it records the coverage ceiling instead of pretending a single anonymous session can prove multi-principal impact.

Use it with `black-box-dynamic-orchestration` as the master flow; this skill replaces the collection/identity assumptions, not the class skills.

## When to Use

- The target is a live web app/API and you have no repository, build artifacts, or internal docs.
- You have no credentials, or registration is closed/invite-only.
- You have no proxy history (Caido/Burp unavailable), only browser traffic and direct HTTP.
- You need to decide what can still be proven, and what must be reported as an untested ceiling.

## Phase 0: Write the Constraints Down

Record this before testing:

```json
{
  "source": "none",
  "credentials": ["anonymous"],
  "registration": "closed|open|invite-only|unknown",
  "proxy_history": "none|browser-only|HAR|Caido",
  "browser": "available|text-only",
  "rate_limit": "from program rules",
  "out_of_scope": ["..."],
  "coverage_ceiling": "single-principal, unauth surface"
}
```

The ceiling is a deliverable. "No multi-principal proof" is a limitation of the engagement, not a finding and not a reason to invent impact.

## Collection Without a Proxy

Build a URL/parameter corpus from what you can observe:

1. **Browser**: load the app, walk every visible route, open menus/modals, submit harmless forms, export the network log (HAR or browser devtools). Capture XHR/fetch requests, not just documents.
2. **Crawler**: `katana -u https://target -jc -d 3 -o urls.txt` (or the host's browser crawler). Keep it bounded and rate-limited.
3. **HTTP probe**: `httpx -l urls.txt -status-code -title -tech-detect -o http.txt` to separate live pages from dead links.
4. **Content discovery**: `ffuf` against a small, target-specific wordlist; stop on 429/503 and respect the program's request budget.
5. **JS**: collect script URLs and inline JS, then run `js_pipeline` once — it performs the whole pass (export → extract → chunk → scan) in one synchronous call. Use `{"source":"traffic"}` to export and analyze what was captured, or `{"source":"manifest","files":[ids]}` to re-analyze files already registered for the task. There are no per-stage actions to call.
6. **Direct HTTP**: use Bash `curl` through the recording proxy for payload-faithful probes when the proxy is unavailable. Record every request in the surface ledger; direct HTTP does not create a proxy history for you.

Do not run broad fuzzing against production without checking the program's rules and rate limits.

## Surface Ledger

Every discovered request goes into one table. This is the substitute for proxy history.

| Field | Example |
| --- | --- |
| `id` | `S-014` |
| `method` | `POST` |
| `template` | `/api/orgs/{org_id}/members` |
| `concrete` | `/api/orgs/42/members` |
| `params` | `org_id:path:int`, `role:body:enum` |
| `auth` | `anonymous`, `user-a`, `user-b` |
| `source` | `browser`, `katana`, `js`, `ffuf`, `manual` |
| `response` | `200`, length, content-type, body hash |
| `notes` | state-changing, admin, upload, GraphQL, WebSocket |

Deduplicate by method + path template + param names, not by concrete ID. Keep one concrete exemplar per template for replay.

## Identity Ladder

Try these in order, and stop at the first level you can legitimately reach:

1. **Anonymous** — always test; many high-impact bugs are pre-auth.
2. **Self-registration** — create one account if the program allows it.
3. **Second account** — create a second, separate account. This is the minimum for IDOR/BOLA/tenant tests.
4. **Invite/org** — use an invite flow to create a second principal inside the same tenant.
5. **API key/token** — only if the program provides a test key or the app issues one to your account.
6. **Support/admin** — only if the program explicitly provides a test admin; never attempt to obtain one.

If you cannot get a second principal, say so. Then prioritize classes that do not require cross-user proof:

- authentication/session flaws on your own account,
- public information disclosure,
- SSRF/OAST from public inputs,
- injection in public forms/search,
- open redirect, CORS, cache poisoning, host-header issues,
- business-logic errors observable with one account (e.g., negative quantity),
- default/weak configuration with a non-destructive read.

Do not report "missing authorization" from a single account; you have not tested the other principal.

## Session Handoff: Browser to HTTP

SSO/MFA flows often live in the browser, while payload work is easier over direct HTTP.

1. Complete login in the browser.
2. Export the cookie jar and the required CSRF/anti-forgery header from the browser devtools or a HAR.
3. Store them in a local, gitignored file; never paste live cookies into a report.
4. Send one authenticated `GET /me` (or equivalent) through Bash `curl` through the recording proxy to prove the handoff works.
5. Re-authenticate on 401/403 or when the CSRF token rotates; do not reuse an expired session.
6. Keep separate jars for user A and user B; never mix them in one request.

For MFA/passkey flows, test what you can with your own account; do not attempt to bypass another user's second factor.

## Coverage Accounting

Track three numbers and put them in the report:

- **Endpoint coverage**: discovered templates vs templates visited at least once.
- **Class coverage**: classes with at least one concrete test vs classes skipped because they need source/credentials.
- **Principal coverage**: anonymous / user A / user B / admin, and which classes each unlocks.

A finding is stronger when all three are explicit. A "no findings" report with 12 discovered endpoints and anonymous-only coverage is not the same as one with 300 endpoints and two principals.

## Source-Only Skills: Use the Fallback

| Source-only skill | Black-box fallback |
| --- | --- |
| `invariant-extraction` | `blackbox-invariant-discovery` + `business-logic-mapper` |
| `differential-archaeology` | `variant-hunting` + public changelog/patch behavior |
| `source-secret-detection` | `js_pipeline` scan + JS/source-map review |
| `source-aware-sast` | `js-analysis` + error/stack-trace review |
| `oss-forensics` | `advisory-evaluation` + public repo history |
| `code-understanding` | `js-analysis` + `surface-mapping` |

Mark the source-only skill as `not_applicable` in the run, not as a failed test.

## Stop Rules

- Stop when the request budget or rate limit is reached; do not retry through a WAF.
- Stop a class when the only path to proof requires another user's data or a destructive action.
- Stop a surface when three distinct probes return the same generic error and no new parameter/route is learned.
- Record the ceiling and move to a class that can be proven with the available principals.

## Exit Criteria

- Constraints and coverage ceiling are written down.
- Every discovered request is in the surface ledger with source and auth state.
- At least one authenticated handoff is proven, or the assessment is explicitly anonymous-only.
- Every tested class has a concrete request/response and a negative control.
- Source-only skills are marked `not_applicable`, not silently skipped.
- No finding claims multi-principal impact without a second principal.
