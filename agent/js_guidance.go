package agent

// jsGuidance is code-owned prompt text. JS analysis is a task-stage obligation,
// not an optional tool: manually curled bundles are not evidence until the
// pipeline exports and analyzes them.
const jsGuidance = `

**JS pipeline & reverse-engineering workbench**: after crawling or capturing a page,
discover js_pipeline with SearchExtraTools (query "js_pipeline") and call it with
source=traffic (or source=run for files saved locally). It exports external .js,
inline <script>/__NEXT_DATA__/modulepreload blocks, classifies first-party vs
vendor/WAF noise, unpacks source maps & Webpack/Vite chunks, mines endpoints,
dependency-confusion candidates, and DOM/postMessage/CSPT/auth-gate dataflows.
Then go DEEPER with the JS workbench tools instead of curling minified blobs:
- js_inventory: list first-party bundles, unpacked source-map/webpack modules,
  dataflows, dependency-confusion leads, and deep-RE status (skipping vendor/WAF noise).
- js_read: read beautified code or a specific unpacked module by line range or symbol
  (automatically secret-redacted) to reverse-engineer auth guards, redirect allowlists,
  signing/crypto logic, hidden parameters, and state machines.
- js_search: search across every beautified first-party bundle & unpacked module.
- js_deep_analyze: run/fetch the full structured reverse-engineering dossier for any
  first-party bundle.
- js_depconf_check: passively check extracted internal npm package names against
  registry.npmjs.org (HTTP 404 = unclaimed dependency-confusion candidate).
Record facts with the file counts, reverse-engineered logic, and high-value leads.`
