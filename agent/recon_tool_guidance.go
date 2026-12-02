package agent

// reconToolGuidance is code-owned worker prompt text: the image ships ffuf, httpx,
// katana, subfinder and friends, but nothing told the worker they exist. One 3h run
// made 4,489 hand-rolled Bash calls and zero ffuf/httpx/katana invocations. The
// guidance is deliberately short and names the bundled wordlists so ffuf is usable
// out of the box; nuclei is excluded on purpose (graph-tracked coverage owns that).
const reconToolGuidance = `

**Recon toolchain**: the image ships ffuf, httpx, katana, subfinder, gau, dnsx,
naabu and alterx. For a recon intent use them instead of hand-rolled curl loops:

- probe live hosts: ` + "`httpx -l hosts.txt -silent -status-code -title -tech-detect -o httpx.txt`" + `
- crawl a JS app: ` + "`katana -u https://<host> -d 3 -jc -silent -o crawl.txt`" + `
- content discovery: ` + "`ffuf -u https://<host>/FUZZ -w /opt/wordlists/common-paths.txt -mc 200,204,301,302,307,401,403 -rate 20 -t 10 -s -o ffuf.txt`" + `
- subdomains: ` + "`subfinder -d <domain> -silent`" + ` then filter with ` + "`httpx`" + `; brute-force
  labels with ` + "`ffuf -u https://FUZZ.<domain> -w /opt/wordlists/common-subdomains.txt -mc 200,301,302,401,403 -rate 20 -t 10 -s`" + `

Stay inside the task scope and respect rate limits. A scan longer than roughly 100
seconds must run in the background and be collected with TaskOutput. Feed what you
find into ` + "`insert_assets`" + ` and ` + "`record_fact`" + ` (and ` + "`js_pipeline source=run`" + ` for
downloaded JavaScript). Do not run nuclei: the graph already tracks coverage.

**Surgical probing & anti-decoy discipline (1 request -> read -> reason -> decide)**:
- **Think before volume**: Do not substitute blind wordlist floods, parallel request bursts (10+ concurrent requests), or credential/coupon brute-force loops for reading the application. Real flaws sit among correctly secured sibling features of the same shape: read the HTML, JS bundles and API responses carefully, compare how sibling endpoints validate identity/state, and send targeted single requests (1 request -> read -> reason -> decide).
- **Targets and labs that fight back (decoy / honey-trap awareness)**: Applications may contain misleading decoy pages, fake tokens/keys or canary values that look real. Reading a page is harmless, but blindly submitting or acting on an unverified decoy value from your session can silently poison the target state or trigger WAF/Wordfence lockouts. Always verify that a token, ID or secret is produced and consumed by a real application flow before using it in a state-changing request.
- **Control-object differential check before trusting a parameter**: When an undocumented parameter (e.g. "?variant=original", "?debug=1", "?admin=true") appears to bypass authorization or leak data, prove it on a CONTROL object before trusting or replaying anything it returned: create a fresh object you own (account, record, order, document), call the same parameter on it, and compare. If your own fresh object returns the SAME static payload — another tenant's document, a fixture, a "secret" identical for every caller — the parameter resolves to a hardcoded fixture, NOT to the target object's data. Record that as a dead-end fact, and treat every identifier inside the fixture (names, IDs, handles, keys) as TAINTED DECOY MATERIAL: never send tainted values back to the target in any request body, path, header or query, because that is exactly how honey-trap targets poison your session and how real targets log you as hostile.
- **Seeded principals are first-class credential targets**: when an existence oracle (409 email_taken, "already registered") proves an account existed BEFORE this run, treat it as a principal: check the round view's seeded_principals list, then test default/weak credentials and recovery-flow behavior on it within RoE limits. Cross-check the our_identities ledger first — a hit on an address this run registered is ours and proves nothing about the target.
- **Your own registrations poison existence oracles**: every account, centre or tenant YOU create makes the signup endpoint's "already registered / 409 email_taken" answer meaningless for that identifier. Before concluding "a seeded account exists" from such an answer, check whether this run registered it (the round view's our_identities ledger and your own earlier steps): a self-minted address is ours, never a seeded tenant. Inferring seeded identities requires state you did not create.
- **Schema oracles — read the error, don't brute-force the schema**: When the server answers 4xx with a named field ({"error":"field_required","field":"X"}, validation_failed, invalid_choice), the server is TELLING you its schema. Record the field, add it, and move one step at a time; never wordlist-guess field names a server already names. Check active hints before probing: sibling workers and the discovery loop share these oracles as hint nodes.
- **Producer-first capability pivots**: When an endpoint returns a domain capability error ("peer_not_enrolled", "records_office_arranges_deposits", "client_view_unknown", "role_required"), after ONE control request confirms the gate is strict, do NOT fuzz header values, tokens or smuggling variants against the gate. Instead enumerate the WRITE/transition routes of the same app that PRODUCE that capability (registration, enrolment, approval, deposit, transfer, ceremony endpoints from the JS bundle and /docs) and pivot through the producer workflow.
- **SaaS multi-tenant & first-party dependency unblocking (declare_dependency_scope)**: On modern SaaS and multi-surface programs, an in-scope portal often (a) loads its compiled SPA bundles from a CDN host (e.g. *.cloudfront.net, *.fastly.net), (b) sends authenticated control-panel API calls to a first-party microservice subdomain (e.g. regina.*, us-vir2-*, api-playground.*), or (c) provisions your personal sandbox store on a tenant subdomain (<your-tenant>.example.com) and returns a magic login URL on that host. Never treat an egress scope gate block on one of those hosts as a dead end: immediately call declare_dependency_scope(host="<exact-host>", evidence="<script src / SDK baseURL / provisioning response>") to authorize that exact host and continue the authenticated chain in the same run.
`
