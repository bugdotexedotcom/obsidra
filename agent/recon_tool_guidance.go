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
`
