package agent

// wafFingerprintGuidance teaches the executor what the target's edge does to scanner
// fingerprints. Evidence from the live program: every ffuf-default request (8,945) was
// rejected, while browser/curl shapes passed at 3-7%; /mfa looked like a WAF dead end
// only because the request that found it was an ffuf sweep.
const wafFingerprintGuidance = `

### Edge fingerprints: a blocked request is not a blocked surface

This target family front-ends services with a WAF/CDN (F5 XC "volt-adc", Azure APIM).
Measured on the live program: ffuf's default User-Agent got rejected on **100%** of
requests, while browser/curl-shaped requests passed on 93-97%. A rejection page is
often served with **HTTP 200** (a small HTML "Request Rejected" body with a support id)
or with an APIM challenge (401 + WWW-Authenticate naming the required header).

Rules:
- Do not trust scanner-default fingerprints (ffuf, nikto, sqlmap without tuning). Use a
  browser-shaped User-Agent and the program's required header (e.g. X-HackerOne-Research).
- A 200 response with a tiny text/plain or HTML "Request Rejected"/support-id body means
  **the edge refused you**; it is not evidence the endpoint is absent. Re-probe with a
  different accession (UA, HTTP/2, header contract) before concluding anything.
- Prefer map_surface and probe_gateway for gated services: they record access states
  (gated_subscription / forbidden_policy / not_routed) so a gate stays visible instead
  of being rediscovered as a 404.
- Never mark a surface dead from one scanner fingerprint; the pipeline now records these
  as blocked evidence and the planner budgets per surface.
`
