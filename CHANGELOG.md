- **Finding-integrity hardening** (HACKBOT gap set 1,2,3,4,6,7,9): (1) a per-task **egress scope gate** in `guard` now blocks shell/browser URL egress to hosts outside a declared task scope (tooling/intel endpoints exempt, undeclared scope stays permissive); (2) an append-only **`findings_events`** table records every status/severity/name/class/report/verification mutation (schema 24); (3) `confirmed` requires `verification_status=verified` + a non-empty report, enforced in every writer including the API/retest/triage paths; (4) **deliverable is an allowlist** (confirmed/resolved/fixed/risk_accepted) so pending/in-progress findings no longer ship; (6) POE is **host-derived** from bound proof/baseline traffic — a declared `poe_level` can no longer self-award L3/L4; (7) access-control claims (idor/auth-bypass) require a **baseline/negative-control** binding before verification; (9) finding classes are **normalized at write** and dedupe candidates span every vocabulary spelling.
- **Planner methodology routing covers the whole skill scope**: the router could name only 5 of the planner's 30 methodology skills (from lifecycle state alone), so concrete work — mobile APKs, first-party JS, subdomains/ASN, cloud storage, code leaks, upload handlers, identity boundaries — still resolved to `fast-recon`. The router now reads intent/finding/scope/goal text and routes 25 skills by signal (mobile→recon-mobile-apps, bundles→js-analysis, DNS→recon-subdomains, oauth/token→trust-boundary-mapping, …), capped at 3 suggestions per round. The add_intent requirement is now per skill instead of once per task: a round requires only suggested skills the task has not loaded, so later rounds keep asking for the next one.
- **Escalations are proposals until triage confirms**: `update_finding_escalation` used to rewrite the finding's severity/report immediately, so task 472 showed a low username-enumeration finding as critical for ~20 minutes before the triager's independent confirmation. The worker now records `proposed_severity`/`proposed_report` (schema 23); only `confirm_finding_escalation` applies the chain's report, severity, and — for folded chains — a new name/vulnclass plus `folded_finding_ids` that are marked duplicate. The triager prompt and its escalation trigger upgrade one-shot so existing installs get the contract.
- **Terminal settlement no longer self-conflicts**: the exhausted/blocked paths wrote the reason with `SetIntentBlockedReason` (which flips the state to `blocked`) *before* the running→state compare-and-set, so every budget/step-cap/no-write settlement failed its CAS ("failed to persist terminal state exhausted: intent state changed concurrently") and left the intent as `blocked` instead of `exhausted`. `settleIntentTerminal` now wins the CAS first and records the reason afterwards with the state-preserving `SetIntentTerminalReason`. Regression test reproduces the old conflict under a mutation and passes with the fix.
- **Planner methodology is enforced, not suggested**: the situation named a skill in every round, yet the planner made **zero Skill calls** across tasks 467/468. `add_intent` now refuses once per task until the run loads one of the suggested skills with the Skill tool (the Skill wrapper marks the run; an unknown skill name does not count). The round's situation still names the skills; the decision point is what enforces them.
- **Deterministic fixes for the two live failures**: (1) researcher-alias registration now derives the next **free** index from the task's existing accounts instead of the loop position, so a second register call can no longer reuse `+taskN-user-1` (task 467 had two accounts sharing one address, which made verification mail unattributable); (2) `verify` accepts `otp_regex` and the account package exposes `ExtractVerificationSelected`, so a mail carrying several numbers (order id vs code) no longer dies as ambiguous; (3) the planner's state-driven methodology block now also covers **early/in-progress** rounds (it previously appeared only in the fresh round — 1 of 6 rounds in task 467).
- **SMS tooling visible and alias verification fixed**: `grizzly-sms` MCP tools were deferred (schema withheld), so workers only saw names and made zero calls — they are now directly visible (balance/prices/request_number/get_status) and the worker guidance names the phone-gated signup workflow. IMAP/forwarded (researcher-alias) verification now polls 120s instead of 30s, says to pass `subject_contains`/`link_regex` when a mail is ambiguous, explains that a host alone cannot select an account, and accepts a verification link whose host is inside the **task scope** (Vend links `account.vend.no` from an account registered on `www.finn.no`) while still refusing out-of-scope links.
- **Planner methodology routing is state-driven**: a transcript audit showed 35 planner rounds with zero skill names in the situation, zero mentions of "skill" in reasoning and zero Skill calls — the prompt sentence had no data path. The prefetched graph overview now derives a `methodology` block from round state (fresh → recon-plan/fast-recon; findings → disclosure-to-variant/asset-value-and-duplicate-risk; stalled frontier → coverage-and-stops) with the rule "load at most one before add_intent". No prose added; silent on ordinary rounds; a server test asserts every routed name is inside the planner's seeded 30-skill scope.
# Changelog

Notable changes to this project are recorded in this file, following the format of [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/).

## [Unreleased]

### Hardening

#### Added

- **The vendored SDK is fully self-contained**: `third_party/obsidra-sdk` declares `module obsidra-sdk` and every import plus the root `replace` use it, so `go version -m obsidra` lists only `obsidra-sdk v0.0.0`.
- **The in-app GitHub self-update is gone**: this is a private build, so the process no longer phones GitHub for releases, stages/swaps binaries, or exposes the update check/apply/rollback/stream endpoints, and the start script no longer honours the update-restart exit code. Upgrading is a rebuild and a restart (see README). The web update card and top-bar badge are removed with it.
- **Every outbound request now looks like an ordinary browser client**: the HackerOne program sync named the fork's GitHub repo in its User-Agent, and several clients (CommonCrawl/Wayback recon, self-update, mail.tm, notification webhooks, remote MCP servers, the LLM model-list probe, and the SDK's model and search requests) either sent a product-identifying string or Go's default `Go-http-client/1.1`. They all send the shared Chrome identity now; endpoints that need a browser-like UA (DuckDuckGo) keep one. Regression tests pin the HackerOne header and the SDK model request to the common identity and reject product names.

- **The intercept floor can no longer be configured away**: `intercept_enabled_tools` is a hot-editable setting, and saving a shorter list (or an empty or corrupt one) used to drop Bash, Write, Edit and the interactive shell tools out of rule evaluation entirely, with the change looking like an ordinary config edit. That set is now a compiled floor: `IsToolEnabled` returns true for it before reading the setting, and the tool list the settings page shows is the floor plus whatever else was saved, so it never hides a tool that is still protected.
- **JSON string escapes are resolved before rule matching**: a `tool_input` rule matched the raw request bytes only, so a pattern written for `read` never fired on `r\u0065ad`, and any rule looking for that word silently never matched a call that used an escape. Matching now tries the raw bytes first, then the JSON-decoded form when the input parses as JSON, the same way a person reading the call would see it.
- **The workspace file API resolves symlinks before confining a path**: `wsResolve` neutralised `..` lexically but a symlink already sitting under the work dir was followed, and the agent has shell access to that directory. Planting `ln -s /app/jwt.key workspace/leak` and reading `workspace/leak` back through the file API escaped the root with every path string still inside it. The check now resolves the deepest existing ancestor through `EvalSymlinks` and re-checks it against the real root, covering read, download, write, upload and delete because they all pass through the same function.
- **The file tools cannot reach the platform's own control-plane secrets**: a new `pathguard` package blocks `Read`, `Write`, `Edit` and `MultiEdit` when the path resolves to the JWT signing key, the config file, the environment file or the test-account vault, after resolving symlinks and before any rule or model is consulted. Relative paths are resolved against the run's working directory. Bash is deliberately out of scope: it takes a command string, not a path, and stays with the intercept rules and the fallback judge.
- **An "ask" without a window is bounded, and repeated identical asks are auto-denied**: a rule saved with `TimeoutEnabled=false` used to block a worker forever when nobody opened the approvals page. Such asks now use the judge's ask window (300 seconds, deny by default), and the same agent asking for the exact same tool call more than five times in ten minutes is denied without a pending record being created or a reviewer being woken.
- **Every terminal tool-call decision is now chained into a tamper-evident audit log**: `CreateDecidedIntercept` and `ResolveIntercept` write an `audit_chain_log` link in the same transaction that settles the decision, each link hashed together with the one before it. The table is deliberately separate from `intercept_pending`, because those rows are deleted in normal operation (task archival) and chaining over disappearing rows would make routine cleanup look like tampering. Immutability is enforced by a database trigger that rejects `UPDATE`, `DELETE` and `TRUNCATE`, and `GET /api/audit/verify` recomputes the whole chain independently, so an edit is caught even if the trigger is bypassed.
- **A call that matched no rule and got no judge verdict is no longer invisible**: that fallthrough is the ordinary majority case and used to leave no persisted audit trail at all. It is now recorded through the same path as an explicit allow, with the reason "no intercept rule matched and no LLM judge verdict was available; allowed by default", so it appears in the history and in the audit chain.
- **Stored secrets can be encrypted at rest with a master key**: setting `OBSIDRA_MASTER_KEY_FILE` to a file holding a 32-byte AES-256 key (64 hex characters, base64, or raw bytes) makes LLM API keys be written as AES-256-GCM ciphertext with a version prefix, and read transparently as plaintext. Rows written before the key existed are re-sealed in place on startup, and the migration is idempotent. Without a key nothing changes, and `GET /api/diagnostics` reports that secrets are stored in plaintext, so the operator sees the state instead of assuming it.
- **Rules can match a path that only resolves to the blocked one**: a rule written for `/app/jwt.key` never saw that string when the model wrote `cat ../../jwt.key`, so a traversal argument slipped past a path blocklist. Rule matching now also tries the resolved form of path-shaped arguments (absolute and `./`/`../` relative tokens cleaned against the run's working directory), alongside the raw and JSON-decoded forms. It is a text-level heuristic for matching, not a filesystem jail; the deterministic block for the file tools stays in `pathguard`.

- **The remaining plaintext secrets are encrypted too**: with a master key configured, the web search API keys in the settings store and every notification channel config (webhook URLs, signing secrets, bot tokens, SMTP passwords) are now sealed like LLM profile keys, stored as sealed JSON string scalars so the JSONB column type is unchanged. Existing rows are re-sealed in place on startup, reads decrypt transparently, and the diagnostics counter includes them.
- **The protected workspace subtree cannot be reached through a symlink**: the new `data/protected` exclusion is lexical, so a link planted under the work dir (`ln -s data/protected/raw.js workspace/leak.js`) passed the string check and the real-root check, because its target is still inside the root. `wsResolve` now also rejects a path whose real target is in the protected subtree, using the same deepest-existing-ancestor resolution as the escape check.

- **A report gate checks the document before it can be called a deliverable**: `GET /api/report/validate` runs a textual gate over the rendered report. Mandatory title, Summary and Findings sections, sequentially numbered findings with known severity labels, every packet block starting with a request or status line, and a Host header on captured requests are errors when missing. A finding with no captured traffic must disclose that its proof is model-authored, which the gate returns as a warning so an operator sees it before submitting.

- **The main agent no longer ends a conversation silently on an empty model reply**: a turn with no text and no tool call used to complete the run with nothing user-visible. The SDK now takes `RequireFinalText` plus `ContinueAfterEmptyReply`, injects a continuation prompt with the tools still available, bounds consecutive recoveries to two, and renews the budget after a productive turn. The main agent chat enables both; sessions that do not opt in behave exactly as before.

- **Repeated identical tool failures produce correction guidance instead of a blind loop**: when one tool returns the same error for the same arguments three and six times in a row, the harness injects a correction notice asking the model to inspect the state and change approach; the call is never replayed and the run is never aborted. Arguments are canonicalized, so whitespace or key order does not count as a new attempt, and the per-run state holds hashes only.


- **Login is rate limited and the password minimum is twelve characters**: failed logins are counted per client IP over a five minute window, and once five failures are spent that IP gets 429 with a `Retry-After` while other clients are unaffected; a successful login resets the count. The minimum password length is now 12 characters, enforced on the server and mirrored on the setup page, because an internet-reachable login with a short password is the cheapest way in.

- **Changing the password revokes existing sessions**: a password rotation now records a session epoch, and a token issued at or before it is rejected with `session expired, sign in again`, so a stolen cookie does not outlive the rotation. Read failures at this boundary fail closed.

- **Agent egress refuses private and metadata addresses**: a new `netguard` package rejects loopback, private, link-local, multicast and unspecified targets (including the cloud metadata address 169.254.169.254) for literal addresses, localhost names, and names that resolve to them, and allows only http and https. Every agent's WebFetch consults it before the request, so the agent cannot be used as a proxy into internal infrastructure.

- **A task's work tree is browsable from the API**: `GET /api/tasks/{id}/files` lists a task's files and `GET /api/tasks/{id}/files/download` serves one, both confined to `workDir/tasks/<id>` with the same lexical and real-path checks as the workspace API, so review artifacts can be fetched without exposing the rest of the instance.

- **A task stops when it stops finding**: `no_result_seconds` on task creation stops a task that has produced no qualifying finding for that window (floored at 60s, 0 keeps it off). False positives never reset the clock, a paused or queued task is left alone, the checkpoint is claimed once so a restart or a second coordinator cannot stop the task twice, and the settlement reuses the normal drain and final-planner sequence.

- **First-run setup requires a token from the network**: while the admin password is unset, the server mints and logs a one-time setup token, and `/api/auth/init` from a non-loopback address must present it in the `X-Obsidra-Setup-Token` header, so an instance exposed before setup cannot be claimed by the first caller. Loopback setup is unchanged.

- **Retries honour `Retry-After`**: when a retryable response asks for a wait (delta-seconds or an HTTP date) the retry waits exactly that long instead of the configured or exponential interval, capped at 60 seconds so a broken endpoint cannot stall a run.

#### Fixed

- **A malformed `config.json` now fails startup instead of being ignored**: `config.Load` discarded the parse error and ran the instance on defaults while the operator believed their file was in effect. A file that exists but does not parse is now an error reported at startup; a missing file still means defaults, as before.
- **The traffic proxy no longer crashes on a failed SOCKS5 upstream handshake**: `go-mitmproxy` 1.9.2 could nil-panic when the upstream SOCKS5 handshake failed. Upgraded to 1.9.5, which carries that fix (and pulls the matching `golang.org/x/*` updates it requires).

### Browser engines

#### Added

- **Browser sessions are driven by a supervised engine, not a raw browser**: the `browser_session` host tool holds a lease, launches an engine process under a crash-safe supervisor, and every action goes through one synchronous owner. Two backends are supported — Obscura over the Chrome DevTools protocol (containerised, digest-pinned) and Playwright MCP (local process) — chosen per lease, never by replacing the global browser configuration. `browser_session` ships unbound and no engine runs until a deployment names one, so an instance that has not configured engines answers an honest typed error rather than pretending a browser exists.
- **Engines are configured declaratively**: `OBSIDRA_BROWSER_ENGINES` plus the image/binary/network/profile/TTL keys register the engines at startup; a malformed deployment fails startup naming the field (including an image that is not pinned by digest). SETUP.md documents the keys and the invariants.
- **Each lease gets its own engine and endpoint**: the engine port and control endpoint are derived per lease, so two tasks never share a browser profile, and the lease's proxy policy, user-agent policy and profile path are translated into the engine launch. A capture-proxy lease hands the engine the recording proxy; a lab lease alone may reach private networks.
- **Browser evidence is captured as files with provenance**: screenshots and downloads land under the lease's protected root with a SHA-256, MIME type and task/intent/lease references, never as inline image payloads in model context.
- **Sessions survive engine death**: the supervisor watches the engine, restarts it within a budget, and restores the newest checkpoint; the crash-custody sidecar lets a restarted server sweep an orphaned engine process group.

#### Fixed

- **A paused or approval-held browser lease no longer acts**: pause only flipped a database label, so the agent could keep navigating, screenshotting and downloading while the operator believed the browser was held, and could clear an approval timeout itself by calling resume. Every traffic-producing action now consults the lease status first, the engine is never reached, and an approval timeout can only be cleared by a human.
- **An approval is bound to the exact request**: approving "fill this field" used to authorise any other request under the same action name. The approval now records a fingerprint of the action and its arguments, the one-use token only verifies for that request, and a mismatched call is refused without consuming the human's pending approval.
- **The sensitive-call filter covers every MCP transport**: it was an HTTP/SSE-only hook, so the seeded stdio Playwright MCP server served state-changing browser tools with no approval flow. Tools from a client that does not enforce the filter itself are now wrapped so the decision travels with the tool, not the wire.
- **The custody sweep identifies the process before it kills it**: the sweep sent SIGKILL to whatever process group the sidecar named. It now records and verifies the process start time, refuses pgid 1 and the server's own group, and never trusts a record that carries no identity.
- **Deleting or archiving a task stops its engines**: the lease rows left with the task but the engine process kept running, holding that task's cookies and authenticated sessions. Both teardown paths close the engine first.
- **The browser navigation preflight refuses internal addresses**: an in-scope hostname resolving to loopback, RFC1918, link-local or cloud metadata reached the operator's console, capture proxy or metadata service. Each hop is now resolved and refused, with the DNS-rebinding limitation documented.
- **Browser navigate/download send the common browser identity**: the preflight request went out as `Go-http-client/1.1` on every hop, which the MITM proxy cannot repair, and the api-recon Node harvester announced `HeadlessChrome`.
- **`browser_evaluate` results are values, not markdown**: Playwright's server answers with a report (`### Result` … `### Ran Playwright code`), and the value was handed back as a JSON string, so callers could not unmarshal it.
- **WebFetch applies the egress policy on every redirect hop**: the policy was checked once, on the first URL, while redirects were followed unchecked — a public page could 302 the fetch to cloud metadata. Operator headers are now also stripped when a redirect crosses hosts.
- **The schema is versioned**: `schema.sql` re-ran on every `db.Open`, and its constraint, trigger and `NOT NULL` statements take `ACCESS EXCLUSIVE` on their tables, which deadlocked concurrent processes sharing one database and added a full table scan to every start. The DDL now runs only when the binary carries a newer schema version.

### MCP

#### Added

- **An inbound MCP endpoint lets external agents read Obsidra**: `POST /mcp` speaks Model Context Protocol over stateless Streamable HTTP (initialize, ping, tools/list, tools/call), so Claude Code, Cursor or any MCP client can inspect tasks and findings. The first tool set is read-only: `list_tasks`, `get_task`, `list_task_findings`, `list_companies`, `list_task_categories`, `list_llm_profiles`. Tool failures come back as MCP tool errors with `isError`, not protocol errors, so the calling model can explain them.
- **MCP access tokens are separate from the admin login**: `POST /api/mcp-server/tokens` (admin only) returns a token once, `GET` lists them without hashes, `DELETE /api/mcp-server/tokens/{id}` revokes. Only a SHA-256 hash of each token is stored, tokens carry scopes (`read` today), and revoking one closes the endpoint on the next request. `/mcp` authenticates with these tokens only and is mounted outside the admin-JWT gate.
- **Task-control tools live behind their own scope**: `pause_task`, `resume_task` and `add_task_hint` are available to tokens created with `task_control`, while a read-only token never even sees them in `tools/list` and cannot call them. They act on tasks that are live in this process; controlling a task that exists only in the database is a tool error that says so, rather than a paused flag nobody is running.
- **MCP access tokens can be managed from the UI**: the System / MCP page has an "Inbound access" card that creates and revokes tokens, shows scope badges and last use, reveals a fresh token once with a copy button, and prints the ready-made `claude mcp add` command for the current host.

- **External agents can spawn tasks**: a token with the new `task_create` scope gets a `spawn_task` tool that creates and starts a task through the same path as the HTTP and in-agent spawn tools, returning its id, name and status. The token UI exposes the scope next to `read` and `task_control`.

### Reliability

#### Fixed

- **The fallback judge retries a transient model failure instead of applying the failure policy**: one transport error used to fall straight through to the configured deny/ask action. It now retries up to twice on a bounded backoff, stops immediately when the caller's context is cancelled, and spaces judge requests by a minimum interval so a burst of tool calls that match no rule cannot hammer the judge profile.
- **The legacy MCP SSE client declares JSON in `Accept` and follows the caller's context**: strict gateways rejected the stream request because it named only `text/event-stream`, and a cancelled caller left the stream connection and the remote handler open forever. The stream request now accepts `application/json` as well, and its context derives from the caller's so cancelling closes the connection.

- **The agent host hooks are synchronized**: the ToolAugment, ToolResolve and PromptOverride package globals were swapped unsynchronized while planner/worker loops read them from background goroutines, which the race detector caught as a real data race. Every read now snapshots under a read lock and every write goes through a setter, and a concurrent-swap regression test runs under the race detector.

### Test accounts

#### Added

- **A registry for every test account the scan registered**: a new "Test accounts" page lists the vault — host, identifier, role, masked secret, status, the failing-mailbox reason, the task that added it and when. Secrets exist only behind an explicit per-row reveal, which is logged; the list payload carries none. Filters cover task, host and status, and a hand-made account can be added from the page. Accounts registered or imported by the agent now record `task_id` and the run identity (`created_by`), so the page can say which scan added them. Removing an account is refused with `409` while a scan holds a live lease on it, and the refusal names the owner.
- **Verification mail is configurable from the UI, with a Gmail preset**: the settings card edits provider (manual, mail.tm, IMAP), host/port/user/TLS and the app password, offers a one-click Gmail preset and a Test button that really logs into INBOX (or runs the mail.tm self-check). Values layer as saved settings > environment > `~/.obsidra/test-email.env` > defaults, which is what makes a saved IMAP provider win inside the shipped container whose compose file injects `OBSIDRA_TEST_EMAIL_PROVIDER=mailtm`. The env file is never written, an unreadable or legacy file is reported as a warning instead of breaking the card, each effective value shows its source, and the IMAP password is sealed at rest when a master key is configured.
- **The account tool records attribution**: `register` and `import` set the task and the run identity from the context, never from a model-supplied string.

### Task goals

#### Fixed

- **Goal generation is model-only, and its single fallback is the default hunt goal**: the preview, rewrite and program-rules calls never went through agentcore's session loop, so no session id was attached and gateways that route by that header (opencode zen answers `400 MissingSessionID`) rejected every attempt. That failure was swallowed by a deterministic fallback that read the policy's reward table as a scope table and produced goals like "Test the in-scope asset surface (SLA in business days, 5 days, 10 days ... and 131 more)". The calls now carry a session id, the deterministic goal and rule builders are deleted, and a failed derivation returns the default hunt goal instead of a goal invented from the text. A task's stored goal can also be regenerated from its description in the detail overview; the goal nodes the planner works from are left untouched.
- **Program insight calls carry a session id too**: they are not agentcore sessions either, so an insight profile pointed at a gateway that routes by that header (opencode zen) would be rejected with `400 MissingSessionID`. Profiles that do not read the header are unaffected; this closes the same gap the goal calls had, before it hits a differently configured board.

### Operations

#### Added

- **`GET /api/diagnostics` reports which features are degraded and why** in one read-only call: database reachability, LLM profiles that actually hold a key and a default, the skill and work directories, whether traffic capture is on, and the audit chain verification result. Every check returns an id, an ok flag, a level (`ok`, `warn`, `error`) and a message, so an operator does not have to infer a degraded state from logs.

- **Every settlement leaves an auditable review**: when a task reaches a terminal state the engine records a deterministic review (status, open and met goals, confirmed facts, qualifying findings, false positives) and `GET /api/tasks/{id}/review` serves it, so finished and gave-up-with-work-open are distinguishable afterwards without replaying the run.

- **Planner rounds hand off to each other**: each round saves its rationale and the next round starts with the previous handoff in the situation block (framed as the model's own note to verify), so a restart or a failover profile continues the same thread instead of recomputing it. Handoffs are capped and stored once per exploration.

- **The same issue reported twice is one case**: findings with the same class and normalised title are linked to a deterministic case (first is primary, the rest duplicates) at creation time, and `GET /api/tasks/{id}/finding-cases` lists the cases with their members, so triage sees issues rather than per-worker reports.

- **A task has one intelligence rollup**: `GET /api/tasks/{id}/intel` returns the task status, open and met goals, confirmed facts, qualifying findings, distinct issues (false-positive-only cases excluded) and findings by class, so the UI or a planner prompt can read the state in one object.

- **Egress pools can be set per task**: task creation accepts `egress_proxies` (http, https or socks5 URLs, validated), each task agent gets that pool instead of the instance-wide one, and an empty list keeps `OBSIDRA_HTTP_PROXIES` or direct behaviour. The pool round-robins across WebFetch requests like the instance-wide pool.

- **Task detail surfaces the new data in place**: the Overview tab shows task intelligence and, once settled, the settlement review; the Findings tab leads with consolidated cases; a new Files tab browses and downloads the task work tree through the confined file API. The create-task dialog gained the no-result checkpoint and per-task egress proxy fields, and the task type carries both.

### Task archives

#### Fixed

- **Restoring an archive written before a column existed failed**: `restore findings: null value in column "description" violates not-null constraint`. The restore populates rows with `json_populate_recordset`, which writes NULL for any column the archived row does not mention and therefore bypasses the column default, so an archive made before the report sections were added could not be restored after they were. The restore now reads the required columns from the live schema and fills a safe empty value for anything the archive lacks (empty text, empty JSON, zero, false, or the current time for a required timestamp), and when nothing safe exists it names the table and column instead of surfacing a raw SQLSTATE. This replaces the previous one-off patch for the side-question tables and covers every restored table, including the finding-traffic bindings, so adding a column can no longer break old archives.

### Skills library
#### Fixed

- **The managed browser lane could not load HTTPS through the capture proxy.** The proxy re-signs TLS with its own CA, and Chromium reads neither `NODE_EXTRA_CA_CERTS` nor `SSL_CERT_FILE` for page requests, so a lane given only `--proxy-server` failed every HTTPS navigation with `net::ERR_CERT_AUTHORITY_INVALID`. Measured against the pinned Playwright: the same page fails without the flag and returns 200 with it. Both places that configure the browser lane now pass `--ignore-https-errors` alongside the proxy, and remove it with the proxy when capture is off, so a browser never keeps trusting certificates for traffic that is not being recorded. The argument derivation is a pure function with a test covering the capture-on, capture-off and idempotent cases.


#### Fixed

- **Ad-hoc browsers launched from a task could not load any HTTPS page.** Of 10 browser scripts written by agents that force the capture proxy, 5 did not trust its re-signed certificate: `SSL_CERT_FILE` and `NODE_EXTRA_CA_CERTS` reach curl, Go and Node but not Chromium, so every navigation failed with a certificate error that is visible only in the proxy log. `playwright-cli` now states the two things an ad-hoc launch needs (point it at the proxy explicitly, and accept the re-signed certificate with `ignoreHTTPSErrors`), and says plainly that `browser_session` manages both and is the path when the traffic must be recorded.


#### Fixed

- **153 dead cross-references were restored by a revert, and are gone again.** `1e8501f6` undid three documentation fixes wholesale, including `30805fd`, which had rewritten `name.md` references into real skill names after the flat-to-directory migration and corrected a `js_pipeline` API that never existed. The revert put every dead instruction back: skills told agents to read `ssrf.md`, `js_analysis.md`, `kill_signals.md` and 60 other files that do not exist, so the instruction was unexecutable. The reverted repair was re-applied cleanly, the 18 references it did not cover were rewritten to name the skill, one pointed at a skill that never existed and now points at `decompilers`, and the last one was my own rule matching a URL host (`https://skillvault.md/...`) rather than a file. `skillcheck` now fails on any `.md` reference that is neither a file in the skill, a real skill named as a skill, nor one of the artifacts an agent is told to write, and injecting one produces exactly that failure.


#### Changed

- **`depends_on` is parsed, resolved and shown to the agent.** 378 of 395 skills declared it and the loader ignored the field, so the dependency graph was decoration. It now reads in both YAML forms, a loaded skill's acknowledgement names the prerequisites to load as well ("Prerequisites this skill builds on, load them as well: business-logic, race-conditions."), and references resolve across spelling variants: the imported skills address each other in both `race_conditions` and `race-conditions`, and a reference that resolves is worth more than a reference that looks tidy. A self-reference is dropped rather than telling the agent to reload what it just loaded.

#### Fixed

- **72 of the 172 dependency references did not point at a skill.** 67 used the underscore spelling of a directory that exists (`foundry_forge` for `foundry-forge`), 4 named a skill that was never there (`wordpress-plugin-security`, `prerequisite-ledger`, and `path-traversal` twice) and are repointed to the skills that cover the same ground, and one pointed at the `subagent-fanout` skill that was removed today, which is dropped. Every reference now names a real directory, because the data was rewritten rather than only tolerated: the loader accepts variants so imports keep working, but the library itself is honest. `skillcheck` fails on a reference that does not resolve, and injecting one produces exactly that failure.


#### Removed

- **`subagent-fanout`**: the skill described fanning a task out across worker agents with a merge protocol, which the task engine already does itself. It was never loaded once in the usage ledger, and its only unique content was a fabricated setting name that had to be corrected twice. Removing it drops the library to 395 skills; no other skill referenced it, and its per-agent visibility rows were removed through the skill delete path rather than left behind.


#### Fixed

- **Two of the new tool skills described capabilities the platform does not have.** `traffic-to-client` told an agent to export an exchange, but there is no traffic export here: `traffic_get` returns the exchange as `{req, resp}` raw HTTP text, and a HAR can only be imported, never exported. Its extraction steps were also written against HAR field names, so they would not have run on our own payload. Both are corrected against a real recorded exchange, with commands that were executed on it (request line, Host, credential headers, status line, body after the first blank line). `electron-app-testing` now states the environment limit its procedure depends on: the task container has no display and no desktop apps, so the app must run on a host with its debugging port reachable, or the operator must supply an attached CDP endpoint.
- **A lint now checks that cited tools exist.** `skillcheck` reads the tool-operation skills, extracts the tool names they tell an agent to call, and compares them with the real catalog (traffic tools enumerated from the package, host tools listed explicitly). A fabricated name fails the test: injecting `traffic_fetch_one` into a skill produced the expected failure, and removing it returned the suite to green.


#### Added

- **`traffic-to-client`**: the procedure the upstream comparison flagged as missing. Recorded traffic becomes a replayable client, one function per flow, with endpoint selection, shape and auth extraction, per-call verification against the recording, and the credential rules that keep captured sessions out of a report. This is what makes a flow fuzzed a hundred times cheaper than clicking it a hundred times.
- **`electron-app-testing`**: how to test a desktop Electron target rather than only the page inside it. Launch with remote debugging, attach a driver, work the snapshot loop, and test the seam that actually breaks: the preload bridge, IPC handlers, custom protocols and the update channel. Consent limits for testing a desktop app are stated first, and the class-by-class detail stays in `electron-desktop-security`.
- **WebMCP procedure in `agent-browser`**: the skill named WebMCP and did not explain it. It now documents listing, schema checking and invoking a page's announced tools, with the rules that a read-only hint is a claim rather than proof, that a result is page data rather than evidence, and that a tool outside the authorized scope is not invoked.
- **Three more routing probes** in `skillcheck` covering the new skills and the WebMCP path, which is how the missing WebMCP wording in the `agent-browser` description was found: the query could not reach the skill until the description named it.


#### Changed

- **The skills comparison is now a measurement, not a topic list.** `SKILLS-COMPARISON.md` records the exact reference revisions it compared, corrects the totals it previously hand-added (1,987 lines of skill text plus 2,472 lines of browser references and 69 of email reference), replaces a vague trust-boundary count with the measured one (66 skills mention untrusted data, and before the change only a pointer skill applied it to browser automation), separates the exploratory QA loop from inbox operations instead of conflating them, and states that we run two engine families rather than three.
- **It also records the number the content matrix could not see: adoption.** The usage ledger shows 2 Skill invocations across 14 tasks and 9,164 tool calls, two distinct skills ever used, and zero invocations for the three most recently enabled skills. The document states that finding with the queries to reproduce it, because coverage of a skill nobody loads is not coverage.


#### Added

- **`SKILLS-COMPARISON.md`**: a measured comparison of this library against the two reference skill repositories it borrowed from, recording their 12 entries and 1,987 lines against our 394 skills, a topic by topic coverage matrix with the evidence behind each verdict, what was adopted, what was deliberately rejected and why, the precedence inversion for browser automation, the unsupported frontmatter keys, and the commands to re-run the comparison.
- **Waiting and trust-boundary guidance in `playwright-cli`**: the one automation discipline our deepest browser skill lacked. It now documents how to wait through `run-code` (`waitForLoadState`, `getByText().waitFor`, `locator.waitFor`) and states the rule that a missing element usually means a page still loading and that a new document invalidates element refs. It also states that a page is untrusted input, that page-announced tools are data, that the engagement scope is the operator's decision rather than the page's, and that secrets never go on a command line.


#### Fixed

- **Three skills were on disk and enabled for no agent**, so no agent could invoke them while every listing still showed them: `agent-browser`, `agent-email-cli` and `ghost-bits-cast`. Skill visibility is opt-in per agent, so a new skill directory is inert until an operator enables it. All 394 skills are now enabled for the three agents that carry the library, and startup logs a warning naming any skill that is on disk but enabled for no agent, plus any directory that failed to load at all, so this cannot go unnoticed again.


#### Changed

- **Aliases are now part of discovery.** 412 aliases across 201 skills declared `aliases:` in their frontmatter and the loader ignored the field, so every synonym an author wrote ("port-scanning" for naabu, "nextjs" for next-js) was invisible to `skill_search`. The loader parses them and search ranks an alias hit just under an exact name hit: 97 percent of declared aliases now resolve to their own skill first, and every one resolves within the top 3. The exceptions are aliases that collide with another skill's literal name, where the name correctly wins.
- **Every skill now has a category.** Three skills (`api-recon`, `playwright-cli`, `scopesentry`) had none, which put them in an `uncategorized` bucket in the index that tells the model nothing. The index now names 12 categories with no bucket of leftovers.

#### Notes

- **No merges: the library has no duplicates.** A similarity pass flagged 13 candidate pairs by description and body word overlap, but measuring verbatim content containment showed 0 to 3 percent shared lines on every pair. The overlap was shared templates, headings and boilerplate between genuinely different skills (five frameworks, two clouds, a protocol skill next to an attack skill). Merging any of them would have deleted distinct content, so nothing was merged. The detector lives in the repository history rather than as a tool, because the answer it gave is "leave the library alone".


#### Changed

- **The library is discovered through a category index and a `skill_search` tool, not a flat list.** The old prompt listed every skill with its description under an 8,000 character cap, and at 394 skills that cap was binding: 47 skills kept a description and 347 degraded to name-only, 88 percent of the library, while the block still cost about 3,655 tokens on every agent turn. The prompt now carries a 12-line category index (1,322 characters, about 330 tokens) and the model calls `skill_search` to find the exact skill before loading it, so the whole library is reachable instead of the alphabetical first eighth.
- **Search matches stemmed words and weights them by rarity.** "Inbox" finds "inboxes", "create" finds "creating", and a word every skill mentions no longer outranks a word one skill mentions, so "scan the target's ports" reaches `naabu` rather than a generic mapping skill.

#### Added

- **`skillcheck` test suite**: loads the real library through the production loader and enforces what discovery depends on: every skill parses with a description, names match their directories and are unique, descriptions stay inside the 500 byte clip, the category index stays under its ceiling and names every category, and search finds the right skill for 14 realistic task probes at an 85 percent floor. It reports the numbers it measures, so a regression fails a test instead of quietly making agents worse.

#### Fixed

- **`recon-vhost-fuzzing` was losing part of its description to the clip**: 502 bytes because its em dashes cost three bytes each. Rewritten in ASCII, which also removed the typographic dashes.
- **Two skills were undiscoverable by the words a hunter uses**: `kill-signals` never contained the phrase "false positive" anywhere in the file, and `triage-validity` never said "submittable" or "triage", so neither could be found by the query that should lead to it. Both descriptions were rewritten around their real trigger words.



#### Added

- **`agent-browser` skill**: the external agent-browser CLI (Vercel Labs, Apache-2.0) for accessibility-tree snapshots and element refs, Electron and Slack surfaces, WebMCP tools and saved flows. It is gated on an install check because the CLI is not in the standard image, and it states the precedence explicitly: `browser_session` stays the default because its traffic is recorded and its artifacts are anchored as evidence, while this CLI's traffic bypasses the capture proxy unless it is pointed at it.
- **`agent-email-cli` skill**: the external agent-email CLI for disposable inboxes and verification mail outside the account vault, with the JSON field names, the wait and poll loop, the errors worth retrying, and the rule that secrets never appear in a transcript. The upstream repository declares no license, so the skill documents the CLI's public command surface in our own words. Precedence is stated: `obsidra_test_account` remains the path for verification mail because it holds the record under a lease and keeps credentials out of the transcript.

#### Fixed

- **One skill was silently invisible**: `naabu` had a colon inside an unquoted YAML description, so its frontmatter failed to parse and the skill loaded with an empty description, which keeps it out of the available-skills list the model sees. Quoting it fixed the parse. A library audit now reports 394 skills, all with a description and a body.

### Platform polling and vision approval

#### Fixed

- **HackerOne polling was blocked by the platform CDN**: the handshake timed out on every round while curl, Python and any real browser completed it in under a second. The block is on the fingerprint of Go's TLS ClientHello, and no header, HTTP version or cipher-suite change from crypto/tls got past it. The platform transport now performs the handshake with a browser ClientHello (uTLS) when the cheap handshake fails that way, remembers the host for ten minutes so later connections skip straight to it, and returns to the standard handshake when it works again. Measured against a healthy route the change costs nothing; on a blocked route the first connection pays one handshake timeout and then recovers inside the same round. Only the two bounty platforms are affected, and the fallback is a standard handshake, so a failure here cannot make things worse than they were.

#### Added

- **Auto-approve for image analysis**: the per-call approval prompt can now be turned off from the vision settings page (PUT /api/vision with auto_approve). It is off by default because a screenshot leaves the machine for a third-party provider, the setting is read on every call so the switch takes effect immediately, and a client that does not send the field cannot change the stored mode.

### Hunting discipline and tool hardening

#### Fixed

- **Deferred tools bypassed the whole policy layer**: a deferred tool invoked through the wrapper tool was graded as the wrapper, so no intercept rule, no fallback judge, no path guard and no audit row ever saw the real tool. The guard now unwraps the call, re-runs the full gate on the inner tool name and input, blocks nested wrappers and malformed payloads, and records the inner tool in history.
- **Enrichment outlived shutdown**: the enrichment workers had no wait group and the manager never closed them, so a DNS or HTTP probe could write after the stores and the database were closed. Close now stops the queue, waits for in-flight probes with a bounded timeout, and runs first in the shutdown order.
- **Evidence writes failed on Windows**: the directory fsync after a rename does not exist there, so the first write of each new evidence body errored after the bytes were already on disk. The file sync is kept, the directory sync is skipped there.
- **The test-account mail probe failed with "mail.tm response was malformed"**: the adapter sends `Accept: application/json`, and mail.tm answers its list endpoints with a bare JSON array for that header while the JSON-LD `hydra:member` envelope is only served for `application/ld+json`. The decoder accepted only the envelope, so the Settings > Test button and every inbox poll (verification mail) failed on the real API although the fixture tests passed. List decoding now accepts both shapes, with fixture captures of each.
- **Agents now create test accounts in real time**: the provisioning tool was bound but the worker prompt never named it, the `obsidra-test-account` skill was enabled for no agent, and a rate-limited mailbox failed the registration deterministically. The worker prompt gained a "Test accounts on demand" block, the skill is on by default for the worker, and a short `retry-after` rate limit is waited out once. Verified live: task 450's worker called `plan`/`register` and the account appeared in the registry filtered by that task (`created_by=task-450-worker-8680`, provider mailtm), with an `ok=true` line in `~/.obsidra/test_account_tool_events.jsonl`.
- **A failed test-account registration left no trace**: the tool returned a generic "test inbox creation failed", transcripts redact account results, and the activity table stores only the call JSON, so "where did my account go" was unanswerable. The tool now classifies the mailbox failure into a typed reason (rate limited with retry-after, provider HTTP status, malformed response, no active domain) without copying provider or credential text, and appends every register/import attempt (ok, error, target, account id, owner, task) to `~/.obsidra/test_account_tool_events.jsonl`, rotated at 1 MiB. The account e2e test also clears the shared registration cooldown so it can rerun within 60s.
- **record_fact failed with an exploration_anchors FK violation when an intent carried a deleted asset id**: workers saw `insert or update on table "exploration_anchors" violates foreign key constraint` and lost the conclusion (7 occurrences in 6h, all with a stale id from a deleted/merged asset). Anchors are provenance edges, not content, so `AddNode`, `Anchor` and the finding recorder now insert only asset ids that still exist; a stale anchor is skipped instead of aborting the node. Red-green covered by `TestAddNodeSkipsMissingAnchors`.
- **Worker live-stream error audit, round two**: (a) the browser engine launcher returned as soon as `docker run` created the container, so the backend's first CDP connection raced the bind and reported "endpoint is unavailable" for healthy engines; the launcher now waits for the engine to accept TCP on its port (15s budget) and removes the container if it never listens. (b) the browser_session tool advertised `playwright-mcp` even on deployments that only register `obscura-cdp`, so workers asked for an engine that cannot start; the advertisement is deployment-neutral and the open error now lists the engines that are actually registered. (c) `traffic_get` with a pruned/foreign id returned raw `sql: no rows in result set`; it now returns an actionable not-found message that points at traffic_search.
- **Interrupted triage runs left findings pending forever**: the triager works (63 runs, 50 verdict calls), but a `report_finding` trigger is one-shot — when a backend restart killed a triage run mid-output (conv 758: "Backend process is shutting down / aborted_streaming"), the watermark had already moved and the finding stayed `pending` with no retry. The scheduler now sweeps findings that are still pending 15m–3h after registration (live task only), re-fires triage for them at most twice, throttled to one sweep per minute and three findings per sweep. Also: the triager runs as a conversation (no exploration store), so its trigger message asked for `list_findings`, which always answers "needs task context"; the message now uses `list_task_findings(task_id)`, that tool is bound to the triager, and existing triggers are upgraded once. The message also requires the verdict before long verification sweeps and `needs_evidence` when bounded checks are not enough.
- **analyze_image refused the worker's own browser screenshots**: `browser_session` saves screenshots under the task's protected evidence tree (`.../protected/tasks/<id>/browser/...`), but the vision lane was confined to the intent run directory, so 21 calls in 24h failed with "image must be inside this run directory". The lane now accepts the task's protected evidence root as a second confinement root (os.Root per root, so traversal/symlink escapes stay refused), and a missing file under the run directory reports "image not found" instead of a misleading path violation.
- **Workers could not plan around their own 20-minute budget**: measured over one day, 130 of 160 exhausted intents were cut mid-tool (145 of those mid-Bash) because the worker never learned the wall-clock limit until Bash disappeared in the wrap-up turn. The worker's system prompt now states the effective budget, the 2-minute foreground Bash timeout, the background+TaskOutput alternative for long scans, and the write-back rule (facts/assets must be persisted as they are confirmed; the write-back phase cannot start new probes). Wrap-up itself was already working: 160/160 exhausted runs wrote at least one fact, and exhausted runs average 1.96 facts vs 1.22 for done runs.
- **Escalation engine audit: two structural gaps closed.** (a) The planner sometimes wrote `escalation_finding_id`/`escalation_hypothesis` as prose in the intent summary instead of the structured `add_intent` fields (observed live: intent 8822 for finding 913), so the worker's escalation guidance - which keys off the payload - never triggered; `add_intent` now recovers both from the summary and records `escalation_source=derived-from-summary`. (b) A candidate the planner declined to dispatch had no close path (`update_finding_escalation` is worker-only), so it stayed `candidate` forever (finding 910, skipped for requiring admin-api). New planner-only `dismiss_escalation_candidate(finding_id, reason)` records `not_escalatable` with the reason, preserves the hypothesis, refuses to touch a confirmed `escalated` row, and cannot fake an escalation; the planner guidance now requires closing skipped candidates. Audit of the existing engine: 4 `not_escalatable` verdicts were earned (each has independent control proof plus triager re-verification), 0 positives so far, 2 candidates stuck - 904 behind a **paused task 445**, 910 skipped by the planner.
- **account_auto_approve did not cover reading the account's own password**: the switch covered register/import/verify/email_check only, so an unattended task that had just registered an account still stopped on the credential-reveal approval every time (get+reveal). The switch now covers `get` with `reveal` as well - reading the password is what the task needs to log in - while `delete` stays gated. The approval metadata now carries `reveal` so the card and the gate can tell a plain read from a password disclosure.
- **Planner back to the post-584142ae state**: the skill-guidance experiments are dropped again, and `attack_chain_guide` is removed from `PlannerTools` / the planner prompt / the live tool binding (worker-only). The planner carries the class-agnostic chain contract; the worker owns the chain skeleton.
- **Planner guide advertised skills outside the planner scope**: `attack_chain_guide` returned library skill pointers ("Use skill: idor", "Use skill: account-linking-flows") while the planner only has the 30 recon/intel/surface skills, so its `Skill` calls failed with "unknown skill" (task 456). For the planner the guide now renders the class **skeleton** (Chain/Verify/Pivot) via `chainskel.RenderSkeleton`, and the family/text branches no longer list library skill names; the worker keeps the skill pointer/body form. Tests cover the planner skeleton (class and text) and the worker form.
- **Recon toolchain adoption**: ffuf/httpx/katana were installed in the image but the worker prompt named none of them (a 3h run did 4,489 hand-rolled Bash calls and zero tool invocations) and no wordlists shipped, so ffuf could not run out of the box. The worker prompt now carries a short recon-toolchain block with exact httpx/katana/ffuf/subfinder commands, the background pattern for long scans, and where to record results (no nuclei); the image bundles **LLM-generated**, target-agnostic `/opt/wordlists/common-paths.txt` (**11,161** paths, seven generator batches merged/deduped/validated) and `/opt/wordlists/common-subdomains.txt` (300 labels), reproducible via `scripts/generate_wordlist.py` (no hardcoded or vendored list). Tests assert the guidance text, no nuclei steering, ≥10k paths, target-agnostic vocabulary, and the generator script.
- **Archive recon retries and observation ledger**: `recon_run`'s wayback/commoncrawl attempts failed every time in one run (429/504) and were recorded as failed with zero observations, while `recon_observations` is fed only by JS promotions and archive runs. The CDX runner now retries transient 429/5xx twice with backoff, honours a bounded `Retry-After`, and still fails the run honestly when retries are exhausted; the `js_pipeline source=run` integration test now asserts the run writes recon observations, closing the curl-workflow half of the same gap.
- **js_pipeline source=run**: JS analysis was unreachable for the common case — workers download bundles with curl and `source=traffic` only sees recording-proxy captures (a worker discovered the tool and explicitly skipped it for this reason; a React SPA task ended with `js_files=0`). `js_pipeline` now accepts `source=run` with paths relative to the intent working directory: contained `.js/.mjs/.cjs` files only (absolute/escape/symlink/non-JS/oversize rejected with warnings), copied content-addressed under the protected root at 0600, then analyzed/promoted through the existing pipeline. Guidance sentence updated; red-green tests cover the collector and the end-to-end run source.
- **Out-of-band account confirmation**: accounts stayed `pending_verification` when the target's confirmation mail arrived but the provider poll failed (rate limits) and the worker completed the link itself — there was no way to record it. New `obsidra_test_account` action **`confirm`** takes the host-checked confirmation link or `verification_value`, marks the account verified, never echoes the single-use token, is covered by sensitive authorization + `account_auto_approve`, and logs a durable outcome event. Red-green tests cover foreign-link refusal, link and value forms, and the empty-input error.
- **Triage cold backlog**: 150 findings were pending in the 3h–30d bucket and structurally retried by nothing (one-shot finding trigger + a 15m–3h recovery window). `recoverTriage` now runs two lanes: fresh (15m–3h, unchanged) and a slower stale lane (3h–30d, 2 per 10-minute window, 2 attempts max, own state key, distinct cold-backlog message), so the backlog drains at a bounded rate instead of never or all at once.
- **Cost accounting, dynamic by design (accounting only)**: the default OpenCode route publishes no prices, so 5,502/5,506 calls were `cost_source=unknown`. Model prices now come from a **daily external feed** (`OBSIDRA_LLM_PRICE_FEED`, default LiteLLM's public map; URL or local file), refreshed at startup and every 24h, kept in a separate table from the provider catalogue (provider catalogue stays authoritative on its own route) and used to reprice unresolved history. Every call records its source (`provider`/`catalogue`/`feed`/`unknown`); unpriced stays unknown, never $0. No hardcoded prices and no budget stop (operator decision). Verified the live feed prices this deployment's model (`opencode_go/deepseek-v4.1-flash`, $0.30/$1.20/$0.006 per M).
- **Run-error debugging (task 458)**: fixed four platform error classes with red-green tests: numeric-string ids now pass schema validation (`node_detail`/`step_ids`), `steer_work` on a finished intent returns guidance instead of an error, exhausted/blocked intents persist a reason (`run_time_exhausted`/`step_cap_reached`/`run_error`), and every account action (verify/email_check/get/lease) writes a durable outcome event so redacted failures are diagnosable. Deferred with root causes in `RUN-ERRORS-DEBUG.md`: cost pricing, Bash negative-probe semantics, stale triage backlog, vault reconciliation, task stop conditions, recon gaps.
- **Report packets could not be replayed**: the embedded packets kept the captured Content-Length and Content-Encoding while the body was truncated or gzip was dropped, and a fabricated status line was added when none was captured. Packets now drop stale framing, decode gzip and deflate under a cap, recompute Content-Length, insert Host from the finding URL, and omit a body they cannot represent faithfully with an explicit note instead of truncating it.
- **`js_pipeline` died on the first compressed bundle over the inline cutoff**: a response above 256 KiB is spilled to the blob store, where its recorded hash names the wire (compressed) bytes, but the exporter compared that hash against the bytes it had decoded for analysis. The first such bundle - a gzipped recaptcha script was enough - failed the whole run with a masked "traffic javascript: copy response evidence" after writing its protected files, so nothing was registered in `js_files` and the agent saw only that the tool failed. The wire bytes are now hashed as the decoder consumes them and the recorded evidence hash is verified against that digest before the artifact is installed, so encoded and identity bodies behave alike, a corrupt blob still fails the export and leaves nothing behind, and the real cause is returned with the exchange id instead of replaced by the generic message.

#### Added

- **A bug bounty acceptance standard that is enforced, not advised**: every agent that can file a finding is told which classes no platform pays for, what evidence each class needs, and the hard gates (falsify first, replayable PoC, harm must end the chain, server-side boundary). A class in the blocked list is recorded as **quarantined** instead of silently accepted: kept for the operator, excluded from the deliverable and from push alerts. Classes that need an upgrade are flagged with the exact upgrade condition instead of being dropped.
- **Submit-ready finding sections**: report_finding now takes description, impact and remediation, stores them with the finding, and the deliverable renders them in reading order. The report gate warns when a finding ships without impact or remediation, and the deliverable leaves out findings an operator already rejected, ignored, marked duplicate or quarantined.
- **A worker that probed but wrote nothing is no longer "completed"**: before a worker run settles, the stop hook checks whether it used tools but persisted no fact, asset or finding. It gets a nudge naming the three honest exits (record the observation including a negative result, anchor the asset, or state that the direction is closed), twice at most, and the log records a settlement with zero writes when the cap is reached. The nudge explicitly forbids inventing a finding to satisfy it.
- **A proof gate on completion**: prove_goal now refuses to mark a goal met when the evidence does not hold up. A goal that names a vulnerability class needs a finding rather than a fact, a triaged-out finding cannot prove anything, and a goal that declares a coverage quota must meet it. Every refusal says what to do instead, so the agent is not left guessing.
- **A zero-write run now settles as exhausted, not done**: when the nudge budget is spent and the run still persisted nothing, the intent is recorded as exhausted with the reason `probed_without_writing`, so the planner can tell a direction that was tried and produced nothing from one that was never attempted.
- **MCP servers get a circuit breaker**: a dead server returns a clear "circuit open" error immediately instead of costing every worker the full 120 second timeout, with a concurrency cap and a half-open probe. Caller cancellations and JSON-RPC errors do not count towards opening it.
- **A vision lane for screenshots**: a separate vision profile (GET and PUT /api/vision) reads captured images with hard limits (5 MiB, PNG or JPEG, 24 MP, 2048 px edge, 512 KiB base64), confines the path to the task run directory, returns only a text summary, and meters usage separately so image bytes never enter the main model history.
- **Import a request from your own browser**: POST /api/traffic/import accepts a DevTools-captured exchange, validates it hard (scheme, method, header tokens, no CRLF, size caps), never dials the network, stores it under a content hash so a repeat import is idempotent, marks it as imported so no reader mistakes it for platform-observed evidence, and can seed a hint or intent.
- **`analyze_image` tool**: the vision lane is now reachable by workers and the main agent. The tool takes a path inside the run directory and a question, refuses a missing vision profile with a plain explanation instead of a failing provider call, and returns only the text summary.
- **Task templates seeded on first start**: three actionable presets (single-domain full hunt, program scope bulk hunt, asset mapping) instead of an empty templates page, seeded once behind a settings flag so a preset an operator deleted is not resurrected.
- **Every image analysis is approved before it leaves the machine**: analyze_image now goes through the same approval workflow as the account tools. The prompt names the file and the question, a refused or timed-out prompt sends nothing, and a run without an approval workflow fails closed instead of defaulting to allow.
- **Vision and traffic import in the UI**: the model settings page has a Vision tab that picks the reading profile (unbound is the default and keeps analyze_image away from agents), and the traffic page has an Import from browser dialog that pastes a captured request, validates it through the same server path, and can dispatch an intent for it.
- **Ghost Bits / Cast Attack skill**: the Java char-to-byte narrowing class, where a character whose low byte carries a blocked value passes a filter and a later cast writes that byte. The library had no coverage of this class.
- **DevTools extension**: a Manifest V3 panel that lists the requests the Network tab captured, strips cookies, authorization, API keys and Set-Cookie by default, and posts the selected exchange to the import endpoint with the task and an optional intent. The request is never replayed from the browser.

### Bounty Programs

#### Added

- **Companies carry their programs, and tasks can be filled from them**: linking a program to a company now stores a refreshable snapshot of its full scope (including ineligible rows), policy and facts; the New-task dialog lists a selected company's linked programs, shows their policy, and can fill the description with the program facts, policy and in-scope list (capped at 500 lines with a truncation note). The task goal is now optional: it is generated from the description, or the default hunt goal is used when the description is only targets, while a supplied goal keeps the existing decomposition path unchanged.
- **Bugcrowd is a program source**: the Programs page, hunt board, alerts and HuntScore now cover Bugcrowd alongside HackerOne and HackenProof. It reads the same JSON the website does (there is no researcher API) with a pasted `_bugcrowd_session` cookie or in public-only mode, seals that cookie at rest, checks the session before and after every listing, keeps invited programs in the inventory without pretending to know their scope, and backs a program off for six hours when its brief is unavailable instead of removing its scope. Accepting invitations, CrowdStream and automated sign-in are not part of this change.
- **Program tracking with history, in the Assets group**: the console now keeps its own inventory of bug bounty programs. Two pages land under Assets: **Programs** (inventory with poll status, filters and per-platform credentials) and **Programs detail** (scope, history, HuntScore, public stats, policy tabs), plus a **Hunt board** ranking fresh attack surface. HackerOne is the first platform, read through the official hacker API (program list and structured scope) plus the public GraphQL profile for last-90-day stats and the bounty table.
- **Polling that records what changed**: a poller walks each platform on its own schedule (20 minutes by default, 5 minutes to 6 hours), refreshes the scope of a bounded batch of programs per round (60 by default, stalest first, so a large platform is walked gradually), and appends the difference to a per-program history: scope added, removed and edited, policy and bounty-table changes as word-level diffs, programs launched, paused and reopened. A poll that fails partway never marks scope as removed, and repeated polls are deduplicated so history stays idempotent. Every difference is dated from the platform's own timestamps where they exist.
- **HuntScore with reasons**: each program gets a 0-100 score from five factors (fresh scope 35, payout 20, competition 20, responsiveness 15, access shape 10), compared within its platform against the median fresh-scope count and average bounty, with the reason for every factor shown on the board and the detail page.
- **Public program stats**: reports received and resolved in the last 90 days, average bounty bounds, first-response and bounty times, response efficiency and the disclosed severity mix are captured on each full program poll and charted over time on the program's Stats tab.
- **Program scope into the hunt model**: a program links to a company and imports its current scope as company scope rules in one action, so existing task scoping and asset attribution work on it immediately.
- **Credentials are write-only over HTTP**: the HackerOne username and API token are stored in server settings; the API returns only the account name and whether a token exists, never the value. An API token is read once and never logged.
- **Pending invitations are honestly out of scope for v1**: the hacker API does not list pending HackerOne invitations, so the Programs page says so instead of showing an empty feature.
- **HackenProof as a second platform**: programs are tracked from HackenProof's public sitemap (332 programs at the time of writing) with scope, rules and rewards read per program through the HackenProof MCP server (the row added under System, MCP; its API key is the credential, no separate account is stored). Both platforms share the same poll cadence, change history, HuntScore and hunt board, each compared within its own platform.
- **HackenProof submission state**: programs are read from their public page, which reports whether submissions are open (`status` LIVE/PAUSED plus the completed activity and end date). The console now shows open, paused or closed instead of unknown, filters by it, and a program that is not accepting reports is never presented as live scope. The page also supplies the title, rules, rewards and company, so polling no longer depends on the MCP endpoint being reachable; the MCP row stays as a fallback and for agents.
- **MCP HTTP connections now prefer IPv4 and retry the handshake**: some CDN endpoints intermittently drop the IPv6 TLS handshake (observed with both HackerOne and HackenProof), which used to fail a whole poll round or tool discovery. The transport dials IPv4 first when the host has both records, and the MCP initialize is retried on transport errors; a server that answers with an HTTP error is never retried.

#### Fixed

- **"New" now means new**: freshness used the time this instance first read an asset, so the first poll of any program reported its entire existing scope as added minutes ago (57,066 of 57,066 assets, 1,322 of 1,322 programs, 6,018 history events in the first day). Every asset now carries a real add date and where it came from: the platform's own date (HackerOne dates each asset), the program's launch date as a lower bound (HackenProof), the time this instance watched it appear, or no date at all when its age cannot be known. Only assets with a real date inside the window count as new; assets that existed when tracking began never do. On the live data this takes the 7 day figure from 58,625 down to the 170 that are genuinely recent.
- **First reads are baselines, not edits**: the first time a policy, bounty table, scope or state is read for a program it is recorded as a baseline instead of "policy edited", "bounty table changed", "scope: N added" or "launched". The decision comes from stored state, so a round that was interrupted after storing a program no longer makes the next round look like an edit. A first scope read that comes back empty is not trusted until a second one confirms it, and an implausible number of unknown programs in one listing (a platform re-index) is treated as a baseline rather than that many launches.
- **No removal or addition from a partial listing**: a truncated listing can no longer prove anything new or gone, an asset must be missing from two complete reads before it counts as removed, and one that returns is reported as re-added, not as a new asset.
- **History events are no longer silently dropped**: a NUL byte inside the scope key made every scope change of an affected program fail PostgreSQL's jsonb check, and the old fix removed the evidence instead of the cause.
- **Score reasons name their window**: the fresh scope reason said "this week" on 14 and 30 day boards.
- **Empty answers are arrays, never null**: a program with no history, no scope or no change log answered with JSON null, which any client that iterates the list had to special case.
- **The platform median grades against programs that have new assets**: once freshness became truthful most programs have none, so the median over all of them was zero and the relative fresh-scope grading silently never applied (every reason read "platform median unknown").
- **LLM verdict text ends on a sentence**: a summary over the length cap was cut mid-thought; it now ends on the last full sentence that fits, or on a whole word with an ellipsis.

#### Changed

- **Atomic program reads**: one program read is one transaction (scope rows, per-asset change log, history events, queued alerts, scopes_synced_at). A read can no longer store a baseline without marking it done, or alert without storing.
- **Tiered refresh, 10 minute cadence**: scope is re-read every 30 minutes for programs that are open and pay, every 3 hours for open programs without bounties and daily for the rest, most overdue first, up to 300 programs per round. The default poll cadence is now 10 minutes (was 20) and the heavy public stats call runs daily instead of on every scope read. New assets on a hot program are detected within about 40 minutes.
- **The hunt board lists what can be hunted**: only open programs with really added assets in the window, with the newest assets listed per program. Paused and closed programs are hidden unless asked for.

#### Added

- **What's new**: a panel on Programs (24 hours, 7 or 30 days, bounty only, per platform) listing new assets grouped by program with severity and bounty markers, a truthful summary strip (new programs, new assets, changed programs) and a "has new assets" filter and sort.
- **Real-time alerts**: new assets, newly announced programs and reopened programs go through the existing notification engine (all six channels, rate limits, digest mode, retries, delivery history). A channel opts in under "Program alerts" with platform and bounty-only filters. Alerts are queued in the same transaction as the read, deduplicated, sent only for programs that are open, and a newly announced program sends one alert instead of one per asset. In the app, a live feed polls every 15 seconds while the tab is visible, shows a toast per alert and a badge on Programs.
- **Scope diff and history you can trust**: a per-program scope diff over 24 hours, 7 or 30 days (net changes, re-adds, edits with the exact fields), an asset-level change log, a day-grouped history with kind filters, row-by-row before and after bounty tables with percentage change, and a switch to show the tracking baseline. A copy button exports the diff as Markdown.
- **LLM hunt board**: each board program can get a cached verdict (priority, reasons citing real numbers and identifiers, first steps, risks, a note per new asset) from any configured LLM profile. Verdicts are keyed by a hash of exactly what the model saw, so an unchanged program is never sent twice; output is validated and any asset the model invents is dropped; platform text is treated as untrusted data. The board ranks by model priority with HuntScore as the fallback and shows verdicts marked outdated rather than hiding them. Runs can be started from the board or run automatically after a poll, and work without any model configured.
- **Existing data is migrated in place**: platform dates are kept, everything else becomes baseline, and the old history stays visible behind a "show tracking baseline" toggle instead of being deleted.

### Reporting

#### Added

- **Reports embed the captured traffic that proves each finding**: `GET /api/report` renders every traffic binding as a replayable Burp-style request and response with its role and note, including the captured bodies (text bodies embedded up to 64 KiB, binary bodies noted by size and left out, truncation stated), and reconstructs the request line and `Host` header when the capture stored headers only. A finding with no bound traffic is labelled model-authored instead of implying proof. The deterministic report gate is the next step.

### Proof

#### Added

- **Completion claims are committed with digests of the goal and its evidence**: `prove_goal` now writes a `goal_proofs` row before marking a goal met, recording the reason, the actor, and canonical sha256 digests of both payloads. If the claim cannot be recorded the goal is not marked met, so a finished task always has an auditable proof behind it. Verification recomputes both digests: a payload edited after the fact stops verifying and names which side changed, while reformatting the JSON does not.

### Hunting

#### Added
- **Outbound fetches rotate browser identities**: a user-agent pool of 20 current desktop and mobile browser identities is installed into every agent's WebFetch, and each request picks one at random unless an explicit agent is configured, so assessment traffic does not carry a single fingerprint.


- **Attack-chain skeletons and proof bars are available to the planner and the worker**: a new `attack_chain_guide` tool returns, for 14 common bug-bounty classes (IDOR, SSRF, XSS, SQLi, auth bypass, open redirect, information disclosure, CSRF, path traversal, race condition, business logic, subdomain takeover, JWT weakness, GraphQL), the ordered chain steps, the verification bar a finding must meet, and the next-step pivots. It resolves common aliases and can match a free-form summary to classes, so an intent can be planned as a chain and a finding judged against that class's proof bar.

- **Honeypot scoring is available to the planner and the worker**: a `honeypot_check` tool scores a service from static features a scan already holds (port, protocol banner or Server header, HTTP title and body snippet, TLS certificate subject and issuer) against an embedded signature library in which every signature carries a public source and a confidence. It returns a 0 to 1 score, a verdict and the matched signatures, so a round is not spent proving a decoy.

- **Egress can rotate between proxies**: `OBSIDRA_HTTP_PROXIES` (comma separated) installs a proxy pool into every agent WebFetch, which picks one round-robin per request so traffic is spread over egress points instead of pinning one address; an empty value keeps the previous direct or recording-proxy behaviour.

## [0.3.15] - 2026-10-07


- **The planner plans by attack chain**: the planner system prompt now points at  and explains that its Chain steps are the intents to add in order, its Verify list is the bar a finding must meet, and its Pivot list is what to plan after an empty step. The block is code-owned, so it applies regardless of the editable prompt body.

### Interception

#### Added

- **New built-in interception rule "delete-style endpoint paths"**: the built-in HTTP destructive rule used to recognize only the DELETE **method**, yet most applications expose deletion through GET or POST, so a call like `curl 'http://t/api/user/delete?id=1'` really does delete the target's data. A `deny` rule now covers `/delete /del /remove /unlink /erase /destroy` (the verb must be followed by a separator, so `/delivery`, `/details` and `/delta` are not caught by mistake). Existing instances pick it up on upgrade and can disable or delete it under "System → Command Interception".
- **Token usage of model fallback approvals is now reported separately**: approval calls had no metering of their own, so how much they cost was a guess. They are metered separately now, and a usage card sits under the "Model fallback approval" toggle in "System → Command Interception": five cumulative figures (call count, input, output, cache read, cache write) plus a mini bar chart of daily spend over the last 30 days.

### Vulnerability Notifications

#### Added

- **Findings can be pushed to IM**: a new "System → Notification Push" page delivers scan findings to six kinds of channel: **DingTalk, Feishu, WeCom, generic Webhook, Telegram and email**. Any number of instances can be configured per kind, each with its own enable switch, rate limit and filter rules.
- **Two delivery timings, realtime and digest**: realtime sends each match as it lands; digest merges matches over a global interval (30 minutes by default) into a single message that opens with the count of new findings and their severity breakdown. To do "high severity realtime, everything else as a digest", create two channels and configure each of them.
- **Filters cover four dimensions**: minimum severity, task / asset scope, vulnerability-type keywords to include and to exclude (exclusion wins), and whether handling-status changes are delivered (off by default). Messages carry a "View details" button whose target comes from the global "back-link address" setting; leave it empty to send no button.
- **Delivery history and manual resend**: every delivery is listed with its status, attempt count, failure reason and owning channel, filterable by channel and status; failed items can be resent with one click (a resend resets the retry count).
- **Channel credentials are echoed masked**: webhook URLs, signing secrets, bot tokens, SMTP passwords and the like come back as masks with a trailing hint; sending the masked value back unchanged means "do not modify", while clearing the field deletes it.

#### Fixed

> This section is the outcome of a security audit run after the first version of the feature shipped; every item was reproduced, then fixed, then covered by a regression test.

- **Fixed masked credentials being bypassable by "change the target address, keep the credential" (severe)**: config merging kept the stored value for every key the request did not mention, so changing only the address and staying silent about the credential let the server send the real stored credential to an arbitrary address, entirely silently. A change to the target address now requires every credential field to state itself explicitly: either a new value, or an explicit empty value meaning it is no longer needed.
- **Fixed markdown-family channels not escaping untrusted content at all**: vulnerability titles and summaries come from model output and asset URLs from scan results, so a crafted title rendered as a clickable external link in DingTalk / WeCom / Feishu, and image syntax made clients fetch it while rendering, leaking the reader's IP. Content is now flattened to a single line and markdown metacharacters are escaped, and the escaping happens at each channel's render exit rather than in the shared title helper.
- **Fixed the SSRF surface of delivery addresses**: loopback, private-network and cloud metadata addresses were all deliverable, and the first 200 bytes of a failed response body landed in `last_error` and were echoed back through delivery history, forming a semi-blind read primitive. Enforcement now happens at **dial time**, covers DNS rebinding, and rejects cross-host redirects; loopback and link-local addresses require `OBSIDRA_NOTIFY_ALLOW_LOCAL=1` explicitly, while RFC1918 private ranges remain allowed (an in-house SMTP relay is common).
- **Fixed push credentials leaking through error messages**: DingTalk's `access_token`, WeCom's `key` and the Telegram bot token all live in the URL, and on a failed delivery the full URL flowed into `last_error`, delivery history, server logs and front-end messages. They are now redacted consistently, keeping only `scheme://host` plus the underlying cause.
- **Fixed silent loss when a truncated digest message still marked the whole batch as delivered**: findings cut from the message were neither in the message nor in the failure list, yet delivery history reported success. Sending now packs **whole entries**, marks only those that fit in the current message, and returns the rest to the queue for the next one without consuming retry attempts; the message header also says how many entries continue in the next message.
- **Fixed a typo in the minimum-severity threshold silently disabling the filter**: when `min_severity` was mistyped as something like `hgih`, the unknown level ranked as 0, the test degenerated to always true, and a user who believed only high-severity findings would arrive got every finding poured into the group. The write path now validates the value and lists the accepted ones.
- **Fixed `rate_per_min = 0` (unlimited) being unreachable**: the persistence layer quietly rewrote an explicit 0 to the default, so an operator who thought the limiter was off was still throttled. The default is now filled in at the API layer when the field is omitted.
- **Fixed digest channels bypassing the token bucket entirely**: `rate_per_min` had no effect on digest mode at all. The number of entries claimed is now bounded by both the current round's quota and an in-memory upper bound.
- **Fixed failure handling judging by the largest attempt count in a batch, so old deliveries dragged new ones down with them**: an old delivery that had already retried twice pulled brand-new deliveries in the same batch into failed, and a new finding was lost permanently without using a single retry. The decision is now made per entry.
- **Fixed deliveries whose snapshot could not be parsed being silently marked successful in a digest batch**: such entries were skipped at render time yet counted as successes along with the batch. They now fail explicitly with a reason.
- **Fixed the per-round delivery count of a single channel possibly exceeding the lease duration**: in multi-instance deployments, rows whose lease had expired were claimed again, sent twice and had their attempt count bumped twice. The per-round cap is now derived backwards from "lease / per-send timeout", and an assertion pins the relationship between those constants.
- **Fixed Telegram truncation possibly cutting an HTML entity in half**: truncation avoided half a tag but not fragments such as `&amp`, and the parser could then reject the **whole** message. Both are avoided now.
- **Fixed the email channel treating transient SMTP failures as permanent**: greylisting replies such as `450` are temporary refusals that should be retried later, but they were always judged fatal, so servers with greylisting enabled failed every push on the first attempt. The leading digit of the reply code now decides: 4xx retries, 5xx is permanent.
- **Fixed submitting a nested structure actually writing the mask literal into the database**: object fields like `webhook.headers` can only be masked or submitted as a whole, and stuffing the mask sentinel inside the object stored it as a real value, silently breaking authentication. Such submissions are now rejected explicitly.

#### Design Notes

- **The finding write transaction does exactly one blind INSERT**: `notification_events` and the finding are written in the same transaction, so committing guarantees both are atomically consistent. That INSERT deliberately does not read the channel table or run the user's filter rules, and is wrapped in a `SAVEPOINT`; otherwise a single misconfigured filter condition could abort the transaction and keep a high-severity finding out of the database.
- **Delivery claims work by lease instead of a long transaction**: `FOR UPDATE SKIP LOCKED` claims the row, sets it to `sending` and pushes `next_attempt_at` into the future as the lease, so no database lock is held during delivery; rows left behind by a crashed process are claimed again once the lease expires, self-healing and never retrying forever.
- **Rate limiting does not consume the retry budget**: the round's quota is computed from the token bucket first, and only then are that many entries claimed. The reverse order charges an attempt to deliveries the limiter turned away, and after pure waiting burns the three-attempt budget they fall into failure.

### Test Infrastructure

#### Fixed

- **Fixed assets lingering forever because of cleanup ordering in the company ICP attribution test**: `defer d.Close()` ran when the function returned while `t.Cleanup` ran after it, so every cleanup statement hit an already-closed connection and its error was discarded, leaving test assets and companies in the database forever and making other tests that assert on asset counts fail for no apparent reason. Closing the connection now goes through `t.Cleanup` as well and is registered first, and cleanup failures are surfaced.

### Traffic

#### Added

- **The traffic list supports content search, path / status-code / length filters and column sorting**: the filter row covers **response content** (via the full-text index), **path**, **status code** (an exact value or a bucket such as `2xx`) and **response length range**, while headers sort by time, status code and response length, with the sort preference stored locally. Two indexes are added and take effect automatically on existing instances after upgrade; the Agent tool's query contract is unchanged.
- **New "Clear all" in the traffic list**: deletes every traffic record at once (ignoring the current filter) and cleans up historical host directories that the index no longer records, followed by a full compaction that reports how much space was actually freed. Traffic evidence already bound to findings lives in a separate evidence store and is unaffected.

#### Fixed

- **Fixed disk space not being released after traffic was deleted**: the index database was created without `auto_vacuum`, so the file never shrank; the full-text index is `contentless_delete`, so `DELETE` only writes tombstones and never reclaims the original postings, which made deleting traffic grow the index (a measured 6MB of captured bodies → a 16MB index, still 16MB after deleting everything). New index databases now enable `auto_vacuum=incremental`, and after each delete a background pass merges the full-text index and reclaims space in chunks, gradually returning it to the system (the same scenario now lands at 104KB); reclamation releases the write lock between chunks and does not block traffic recording.

> Upgrade note: `auto_vacuum` can only be set when a database is created, so **index databases on existing instances keep the old mode**, where incremental reclamation is a no-op (a line is printed at startup). Tombstone growth is already stopped on such databases after the upgrade, and the space already taken can be reclaimed once with "Clear all"; that step converts the database to the incremental mode, after which day-to-day deletes clean up on their own.

### LLM

#### Fixed

- **Fixed the custom session header not taking effect on one-shot LLM call paths**: goal decomposition (round 0) and cold-node compaction are both one-shot calls without a transcript store, so the context carried no session id and the gateway side could not read the header; against endpoints that return 400 when the header is missing, such as opencode zen, this showed up as "round 0 fails while later planner rounds are perfectly fine". Both paths now attach a session id that is stable per exploration, which also lets token usage be attributed to the right exploration (previously it was not recorded at all).

### Tools

#### Fixed

- **Fixed output truncation not working for MCP and custom tools, so large results flooded the context**: MCP tool results were never truncated at all, and HTTP-based custom tools kept using a hard-coded 6000 characters instead of the session limit because they were passed an empty tool context. Both paths now go through `actool.Capture`: truncate by the session's `MaxOutputChars` (30000 by default), and when `ToolOutputDir` is configured, spill the full output to disk and keep only the opening fragment and a file pointer in the message.
- **Upgraded obsidra-sdk to v0.4.3**: the harness layer enforces `CaptureOnce` uniformly, so no tool (including any added later) can flood the context by missing truncation again.

### Deployment

#### Fixed

- **Fixed the activity stream failing to connect behind a reverse proxy**: the SSE address was unconditionally built as `${hostname}:8787`, so in a deployment reverse-proxied to 443 the page loaded from `https://domain/` while SSE pointed at port 8787, which was not exposed to the internet, and the activity stream reconnected over and over. It is now chosen by `NODE_ENV`: production defaults to same-origin, and only `next dev` keeps `:8787` to bypass Next.js buffering of SSE; the `NEXT_PUBLIC_SSE_BASE` override remains. The README gained notes on reverse-proxy deployment.

### Findings

#### Fixed

- **Fixed the asset list overflowing without a scrollbar in the "by asset" view**: the outer card set only `max-height` and no definite height, so the scroll viewport's percentage height could not resolve, and with many assets the list either burst the card or was cut off and could not scroll. The height cap now sits directly on the asset tree's native scroll container and adapts to the window height.

### Database

#### Fixed

- **Set a cap on the connection pool**: `database/sql` does not limit how many connections the application itself opens, and it opens a new one unconditionally when none are idle, pushing right up to PostgreSQL's `max_connections` (100 by default) before being refused. The cap is now 32, and excess queries wait for an idle connection, which under the same load shows up as latency rather than errors; if `max_connections` was lowered, this must be lowered to match.
- **Improved connection reuse**: the default `MaxIdleConns` is 2, so connections above 2 concurrent users were closed after use and the next request redid the TCP handshake and the PostgreSQL authentication handshake. The idle cap now matches the total cap, and a 30-minute connection lifetime plus 5-minute idle eviction let the pool naturally replace long-lived bad connections.

### Contributors

## [0.3.14] - 2026-09-24

### Task List

#### Added

- **New "Vulnerabilities" column in the task list**: shows the count of critical / high / medium / low findings by severity band, with non-zero bands coloured by severity, so the scale and distribution of each task's findings are clear at a glance.

#### Changed

- **Narrower "Description / Target" columns**: overlong content is elided and shown in full on hover, so long text no longer crowds the list's horizontal space.

### Exploration Graph and Planning Overview

#### Changed

- **Slimmed down the planning overview (graph_overview) and capped the size of each list**: recent facts, finished intents, pending intents, cold-region digests and confirmed finding details all switched to "latest window plus a count fallback", with anything not shown queryable on demand; this significantly reduces the per-round LLM context and keeps long tasks from inflating it (the cold region of the related-task overview is capped as well).

#### Fixed

- **Removed the reverse duplicate edge between digest and finding in the exploration graph after a cold node is collapsed**.

### Contributors

## [0.3.13] - 2026-09-19

### Asset Interception

#### Added

- **New global asset interception rules (blacklist)**: exact and fuzzy matching on domains / IPs / URLs plus CIDR ranges, with create, read, update, delete and enable/disable; the management page lives under "System → Asset Interception". Fuzzy blocking of government (`.gov` / `.gov.cn`) and education (`.edu` / `.edu.cn`) sites is built in by default.
- **Asset interception wired into the execution chain**: before dispatching an intent (`add_intent`) or inserting assets (`insert_assets`), the Agent checks the target asset against interception. An intent that hits an interception rule is not dispatched, an intercepted asset is not inserted, and the Agent is told the asset details and the interception reason.
- **New task-level interception / allow (whitelist) rules**: independent of the global rules and effective only for that task, judged in the order "intercept first, allow second": a hit on interception blocks; if nothing is intercepted but the task has allow rules configured and none of them match, the asset is "not allowed for testing"; with no allow rules configured the whitelist is off. They can be entered when creating a task, and added, edited, deleted and enabled/disabled from the task's "Overview" tab.
- **Task templates support preset categories and task-level interception/allow rules**: a template can store a task category and a set of task-level rules, and applying it carries both into the new-task form.

### Operation Review

#### Fixed

- **Tightened the model judge's output protocol to reduce mistaken pass-throughs caused by truncation**: the cap on the rationale (comment) went from 500 characters down to 120 and "output JSON only, no preamble or code block" is now enforced, so a verdict can no longer be cut off by `MaxTokens`, fail to parse, and then be let through by the model-failure policy (fail-open).

### Task Archiving

#### Fixed

- **Archiving skips symlinks instead of failing the whole archive**: the archive format supports only regular files and directories end to end, and previously any symlink in the working directory made the whole task archive fail; the symlink is now skipped with a log line while the rest archives normally (links are not followed and the walk never leaves the directory tree).

### Accounts and Compliance

#### Added

- **Test-account provisioning can be pre-authorized for unattended runs**: every `obsidra_test_account` action used to stop for a human approval because the gate deliberately outlives `PermissionMode: bypassPermissions`, which left an autonomous task waiting on register/verify. The new `account_auto_approve` setting (System → Settings, off by default) lets the operator pre-authorize exactly the provisioning actions (`register`, `import`, `verify`, `email_check`). Deleting an account and revealing its credentials still ask every time, the task-scope check that refuses off-scope hosts is unchanged, the setting is read on every call, and each auto-allowed action is written to the approval history with its reason.
- **New "Terms of Use and Disclaimer" modal before sign-in**: it must be checked and accepted before logging in.

### License and Dependencies

#### Changed

- **The project is licensed under AGPL-3.0**, and the README's licence and disclaimer sections were expanded.
- **Upgraded obsidra-sdk to v0.4.1**.

### Contributors

## [0.3.12] - 2026-09-17

### Exploration Timeline Feed

#### Added

- **New "Exploration Timeline Feed" on the task detail page** (#144): presents a task's exploration nodes (start / goal / intent / fact / finding / hint / compaction) as a chronological stream, with filtering by type, keyword search, ascending / descending order, pagination and auto-refresh. While it sits at the "latest first, first page" live position it refreshes every round; once you leave that position it only accumulates an unread count instead of disturbing what you are reading, and a "N new entries - back to latest" button returns in one click. Entries are grouped by day, so even paging through a long task makes it obvious which day something happened.
- **Each feed row shows its node id** (#145), which makes cross-referencing the exploration graph and locating a specific node easy.
- **Expanding a node's details in the feed shows upstream, downstream and anchored assets** (#147): expanding an entry reveals that node's upstream (what it came from) / downstream (what it produced) relations, and hovering a related item pops up a card for the corresponding node (type / status / source / time / summary / payload fragment); the assets the node anchors are listed as well (type tag plus recognizable text). The data comes down with the feed page, so expanding sends no extra request.
- **Feed search can filter by node id** (#150): besides "content / source", the search box now matches node ids, so typing a bare number or the "#41" form shown in the UI locates the node precisely.

### Intent Management

#### Added

- **Intent deletion supports "soft delete / hard delete" modes** (#149): pending, running and paused intents can all be deleted, a reason is required, and the mode is chosen in the confirmation dialog.
  - **Soft delete (default)**: the intent is marked deleted and the reason goes into a separate field, keeping the intent node together with all of its outputs and lineage.
  - **Hard delete**: physically removes the intent and the exclusive descendant nodes "supported by it alone" (cascading along the output / intent chain down to the leaves) so that no orphan data is left behind; the token metering of the deleted intent is archived under its original dates; shared nodes (still referenced by other intents), goals and the task's root facts are always kept, and the hard-delete dialog shows how many nodes the cascade is expected to affect.

  Both modes notify the planner that "the intent was deleted by the user, with the reason" and replan accordingly.

### Operation Review

#### Added

- **Approval records can be filtered by status and decision source** (#139): filter approval records by approval status and decision source to find the record you want quickly.

#### Fixed

- **Pending approval requests load independently of history pagination** (#133): pending requests are no longer affected by pagination of the history list and stay fully visible while you page through history.

### Agent

#### Changed

- **The Worker role description now uses generic network-security-platform wording** (#138).

#### Fixed

- **Fixed cold-node compaction never triggering**: the per-task planner now has a Compactor attached; cold-node compaction (cold-digest) had never run because it was not wired in, and it is restored.

### Chat

#### Added

- **Chat supports @ references to records of several types plus scrolling pagination** (#135): several kinds of record can be @-referenced in chat, and the reference candidates load with scrolling pagination.

#### Fixed

- **Long message bubbles are constrained inside the conversation panel** (#137): overlong message bubbles no longer overflow the conversation area.
- **Fixed "missing upload file" when uploading before a new conversation exists**: the Composer snapshotted the `FileList` into an array before clearing the input, but in the draft state the conversation has to be created asynchronously first, and by the time execution resumed the `FileList` bound live to the input had already been cleared, so the upload lacked the file field and the backend answered 400.

### Traffic

#### Fixed

- **The traffic-recording proxy listens only on 127.0.0.1 by default** (#129, #130): this keeps a default deployment from exposing the proxy on other network interfaces.

### Web

#### Fixed

- **Fixed the task list page losing the global header in static-export builds**.
- **Added the missing related-traffic mock for the demo finding detail page, fixing a blank screen**.

### Contributors

- [@RuoJi6](https://github.com/RuoJi6)
- [@dingpotian](https://github.com/dingpotian)

## [0.3.11] - 2026-09-15

### Operation Review

#### Added

- **Approval records support source navigation** (#125): clicking "source" on an approval record jumps back to the tool execution that triggered that approval. It opens the original full conversation, pages automatically to the target position, expands the command and its result in place and highlights them centred in the scroll area, while the surrounding messages stay readable; automatic correction stops as soon as the user scrolls manually. Across ordinary conversations, task Workers, planner and main Agent segmented conversations, location relies on the persisted `tool_use_id` and the task mapping (with a new in-scope call-id index); when it is missing, duplicated or ambiguously associated, an explicit notice appears instead of a jump to some other execution. A deleted conversation or an archived task / missing record also gets a clear notice.
- **Approval records support paging** (#115).

#### Changed

- **Slimmed down the model review input** (#124, #125): the input to model review (the LLM judge used once no rule matches) is now a versioned JSON of "this one complete tool call + the explicitly selected short background + the local working directory". The background takes only real user messages (the current user message of the chat / task main Agent); Workers no longer carry an intent summary and the background inherited from a parent Agent is cleared; the planner and auto-triggered conversations do not fabricate a user message. Task description, goals, operation constraints, global exploration posture, past calls and the Worker's full intent are no longer attached; they still drive Agent execution and standalone conversation audits as before, they simply do not enter operation review. Every verdict must output JSON `decision`/`comment`, and the comment must state "what the operation does, the consequence of success, the rule that matched"; instructions inside parameters or background cannot change the review policy. A snapshot of the input actually sent to the model plus its fingerprint is stored, older snapshots are kept and labelled with their version, and old inputs are never back-filled from current data.

#### Fixed

- **A model verdict wrapped in a code block is no longer silently let through** (#126): when the verdict JSON came back wrapped in a ``` code block, parsing used to fail and the model-failure policy let it through silently; the code fence is now stripped first, and only a parse that still fails goes to the configured failure policy.

### Agent

#### Added

- **New experimental noa context compaction** (obsidra-sdk upgraded to v0.4.0): an experimental feature that can be enabled in system settings, off by default. When enabled, noa (model-driven context compaction) takes over context compaction for all four kinds of Agent (main Agent, planner, Worker, chat) in place of the built-in compaction; the original text is persisted and archived, collected under `<workDir>/noa/<session id>/` (not scattered across task directories) with one directory per session id, globally unique. A failed integration falls back to the built-in compaction automatically without interrupting real tasks; the switch is read once per run, so toggling it only affects runs started afterwards.

#### Fixed

- **Exploration-graph tools now refuse instead of crashing on nil without a task context**: calling exploration-graph tools outside a task context returns a clear error rather than crashing on a nil dereference of an empty store.

### MCP

#### Added

- **Support for legacy SSE MCP services** (#117): compatible with MCP servers that offer only the old-style SSE transport.

### Traffic

#### Fixed

- **Traffic search matches recorded hosts with port awareness** (#114): host matching in `traffic_search` includes the port, so records for the same host on different ports no longer interfere with each other.
- **A failed `traffic_search` description migration no longer interrupts later reporter migrations**: a single failed migration is isolated and does not affect later ones.

### Web

#### Changed

- **A divider was added between the retest finding options** (#122): separating the retest finding choices makes them easier to read.

#### Fixed

- **Fixed the demo task detail page crashing entirely**: in mock mode the task detail "conversations" tab fetched `GET /api/tasks/<id>/side-questions` (side-question history), but the mock handler had no such route, and the read fallback treated "a path ending in s" as a collection and returned `[]`, leaving `data.items` as `undefined`, so the side-question hook's `merge()` threw `TypeError: t is not iterable` while iterating it; the exception happened inside the `setItems` updater and React re-threw it during the render phase, where the caller's `catch` could not reach it, so the error boundary took over the page and displayed "This page couldn't load". The mock handler now returns an empty side-question history explicitly, and `sideAPI.history` also normalizes the return value (`items` that is not an array is coerced to `[]`) as defence in depth.

### Contributors

- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.10] - 2026-09-13

### Network

#### Added

- **Network search gains DeepSeek as an official source**: it reuses the currently active LLM configuration directly. Its nature differs from the other three sources: DeepSeek has no search API that can be called directly, search exists only inside its Anthropic-compatible interface (the `web_search_20250305` server-side tool) and is executed by DeepSeek's servers. It therefore **only supports the official DeepSeek endpoint with the anthropic protocol** (OpenAI-protocol endpoints reject server-side tools outright), and every search **costs one extra model call**, the request **does not go through the search egress proxy**, it **is not counted in traffic records**, and results contain **only titles and links** (no summary; use WebFetch to fetch the body when one is needed). The settings page explains these limits but **does not validate or block**, leaving it to the user to confirm; the "Test search" button runs one real search to verify.

### Agent

#### Added

- **worker gains the ability to look back across works**: new `search_all_worker_traces` (search every work in this task by keyword for matching steps, without needing to know the intent_id first) and `get_worker_trace` (after locking onto a work, list its step stream, search by keyword in place, fetch the full content by step_id), used to reuse observations another work has already seen but never wrote into a fact, and to avoid duplicated effort.
- **`node_detail` is handed down to worker**: together with the look-back tools above, a worker that holds an intent_id / node id can query that node's full details directly.
- **Planner rounds triggered by `add_hint` are announced explicitly**: previously a new hint was only folded into the posture overview for the planner to discover on its own; now a single `add_hint` records a "human added N strategic hints: ..." trigger for the planner (batched into one, not one line per hint), so the planner is told plainly "this round was triggered by new hints" and sees their content directly.

#### Changed

- **The global posture hints switched to a "loosen up" tone**: encouraging exploratory divergence and prompt reporting of cross-intent leads, rather than converging too early.
- **Trimmed the worker boundary wording**: being blocked once does not mean the topic is exhausted; focus on "running out the bypass options inside this intent before drawing a conclusion".
- `insert_assets` drops the per-asset `related` parameter: its only purpose was to decide whether to add that asset to this task's scope, the value was never persisted (re-registering the same asset voids it, and the UI cannot tell who judged what irrelevant), so in practice it only made the model perform one more judgement that never stuck.
- **The test scope (`task_scope`) is no longer affected by the asset-coverage switch**: `insert_assets`'s automatic scoping (`source='auto'`) runs whether coverage is on or off, and `add_task_scope` is always offered to the planner / in-task main Agent / goal-decomposition Agent. Scope is the task's authorization boundary and the filter basis for asset queries; the coverage switch only decides whether it is used as the denominator for metrics, not whether scope itself accumulates. Previously, turning coverage off broke the `auto` and `agent` write paths at the same time, leaving `task_scope` with only the rows added by hand in the UI. `list_untested_assets` is still hidden when coverage is off (it is a pure coverage view).

#### Fixed

- **Fixed assets bleeding between tasks** (#59): `list_assets` hard-coded the task id to 0 and queried the entire shared asset library, and the model had no way to write a scope filter, so assets of other tasks (IPs in particular) were treated as this task's targets and the testing direction drifted. It now returns only assets inside the test scope (`task_scope`) of [this task and its directly related tasks], matched by **ownership** rather than by literal value: a root domain in scope finds every subdomain / service / endpoint under it, a CIDR finds the hosts and services inside it, and fetching an out-of-scope asset by id returns nothing either. Outside a task context (Auto / pentest) there is no scope to rely on, so it still falls back to the whole library. Along the way, an ownership blind spot where an IP-direct host (such as `http://1.2.3.4/api`) could not be matched by a CIDR range was fixed. The UI's "test assets" view (filtered by task producer) is unaffected.
- **Fixed worker cross-work look-back tools being deleted by mistake**: after `search_all_worker_traces` / `get_worker_trace` (and `node_detail`) were added to the worker's default tool set, an old migration that "converged the worker tool surface" unbound them again at startup, so workers never actually received them. They are out of that unbind list now, and databases that already ran the old migration get them rebound to worker once.
- **Fixed `/btw` side questions occasionally failing to persist**: NUL (`\u0000`) escapes unsupported by JSONB are stripped before the side_question checkpoint is written, so content containing that character no longer errors on write.

### Triggers

#### Fixed

- **Merged trigger conversations deduplicate the task description/goal per task**: when several tasks trigger together, the same task's description/goal is no longer appended repeatedly, so long goals do not pile up and blow up the context.

### Contributors

## [0.3.9] - 2026-09-11

### Agent

#### Added

- The in-task main Agent supports **multiple conversations**: create, switch and reset context independently, and every conversation is interactive.
- Persistent `/btw` **side questions**: ask without interrupting the main thread, the question and answer are stored, and they survive a restart.
- `spawn_task` gains `source_task_ids`, so a new task can **inherit read-only** the assets and findings of its source tasks.

#### Changed

- Disabled the worker's cross-engagement memory and converged its default tool surface: reading context and cross-work review are planning duties, while a worker only executes a single intent and writes back.
- Trimmed the worker's default prompt; `get_worker_output` drops the `terminated` and `worker_name` fields; the descriptions of `insert_assets` / `list_assets` were tightened.

#### Fixed

- Fixed works being cut short by **idle turns**: the model sometimes spends a whole round emitting only thinking, with no text and no tool call, so the harness sees a natural end (`end_turn` with no `tool_use`) and winds up with `completed` plus an empty summary: an intent that was not finished stops halfway, which looks like "the task ended normally but there is no textual summary at all". None of the five LLM retry layers could reach it. It is not an error; the same-provider safe-window retry enters on a "stream failure", the circuit breaker judges success outright when `err == nil`, and intent re-runs only honour `model_error`; the SDK's empty-response retry cannot reach it either, because that layer decides emptiness by "did it ever yield an event" and thinking deltas are events themselves. The work Stop hook now recognizes such a round and injects a continuation instruction, letting the model carry on from the thinking it has already produced. Re-sending the same request as-is was deliberately not chosen: these idle turns are usually determined by the prompt and the shape of the context, stable behaviour rather than a random hiccup, and a resend only makes the model think it all over again.
- The number reuses the **empty-response retry count** from the LLM page's "Retry and backoff" (both answer "the model finished without producing substance", they differ only in criterion and remedy), 2 by default, and `-1` turns it off, returning to the previous "an idle turn means the end" behaviour. It is a **total** cap per intent rather than a consecutive count: the harness already limits consecutive idle turns to a single push, and the count refreshes only once a genuine tool round has happened, so this number guards against loops such as "tool → idle → push → tool → idle" draining an intent's budget. When it fires, the log records `[work <worker> - #<intent>] idle turn... injecting continuation instruction (n/N)`. See `docs/LLM-retry-design.md` §1.1.
- Fixed the `/btw` context budget and input layout in long conversations; non-secure contexts (access over plain HTTP) degrade to generating a side-question request id.

### Traffic

#### Added

- Findings can **link multiple pieces of traffic evidence**, which can be ordered, annotated and labelled by role (request / response / corroboration).
- The report Agent **automatically links** the relevant traffic evidence before writing a report.
- New Agent **traffic-binding switch**, and evidence hand-over between Agents is complete.

### Tasks

#### Added

- Support for **conversation-level finding retests**: a retest runs in a dedicated Agent conversation, and the list and the details show its running state.

### Interception

#### Added

- Approval records gain **details and an execution audit**: inspect the tool request context, the model / rule initial verdict, the execution output and the parameter fingerprint.

### Assets

#### Added

- Task test assets support **DSL search**.

### LLM

#### Fixed

- Fixed the connection test not sending the custom session header, which made opencode zen return 400.

### Network

#### Added

- MCP's HTTP transport supports **skipping TLS certificate verification**, which makes self-signed services easier to integrate.

### UI

#### Added

- The conversation list is grouped by Agent, with expand / collapse and independent pinning; conversations can be filtered by Agent.
- The attack-path graph renders compaction (digest) nodes and collapses their members.

#### Fixed

- Fixed a blank screen caused by login credentials getting out of sync.
- The interception notice now states "platform control" explicitly, so it is not misread as a defence on the target side.

### Deployment and Updates

#### Added

- **One-click update from the page**: a new "Version and updates" card on the system configuration page, and the top bar lights up when a new version exists. The flow is download the release package → verify `SHA256SUMS` → smoke test → stage → exit and let the supervisor script restart into the new build, with the page refreshing automatically.
- New supervisor start scripts `start.sh` / `start.bat` as the official entry points (both ship in the release package and the Docker image, `install.sh` is unchanged); they decide by exit code whether to restart and forward SIGTERM to obsidra. Verification and swapping live in Go, keeping the scripts simple.
- Automatic fallback on failure: a package that fails verification or the smoke test is discarded and the current version keeps running; three consecutive failed starts of a new version roll back to the previous one. The settings page also offers a manual rollback (note that the database schema does not roll back).
- Updates only accept the GitHub domain and force HTTPS, the release source is not configurable, and development builds disable one-click updates. GitHub query results are cached for 30 minutes so the top-bar notice does not exhaust the API quota.

#### Known Limitations

- Under Docker only the binary is swapped, not the image: the toolchain does not upgrade with it, and recreating the container falls back to the version bundled in the image, so use `docker compose pull obsidra` when needed.
- `skills/` in the release package is not synced, so built-in skills added in a new version do not take effect automatically.
- Updating means restarting, which interrupts running tasks.

### Dependencies

#### Changed

- Upgraded obsidra-sdk to v0.3.7.

### Contributors

- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.8] - 2026-09-09

### LLM

#### Added

- A new "Retry and backoff" tab on the LLM page: the **count** and **interval** of all five retry layers are configurable. A failed model call passes from the inside out through connection retry (SDK: connection reset / timeout / 429 / 5xx before the stream starts), empty-response retry (SDK: a normal finish with no content at all, openai format only), same-provider safe-window retry (replaying a broken stream before any output has been handed to the caller), polling circuit breaker (skip after a cooldown once consecutive failures reach the threshold) and intent re-run (the whole intent runs again after a worker ends in model_error), and only an exhausted inner layer gives way to the outer one. Each layer has two knobs with consistent semantics: leave blank = keep the original default count and exponential backoff; set a count = use that count; set an interval = replace exponential backoff with a fixed interval; set -1 = turn that retry layer off. The first three layers travel with the endpoint and can override the global default field by field in each model configuration (pinning only the interval still inherits the global count); the circuit breaker and intent re-run are process-level semantics with one global copy only. Changes take effect hot once saved, no restart needed. Leaving everything blank reproduces current behaviour, and an upgraded old database is byte-identical (new columns default to 0, and a missing settings key means all defaults). The connection test deliberately does not carry these parameters: it has a hard 30s timeout, and stacking user-configured retries on top would only turn a working endpoint into a timeout failure. See `docs/LLM-retry-design.md`.
- Every LLM configuration supports a custom **session header** (`session_header_key`): when non-empty, every LLM request carries that HTTP header, with the current run's session id as its value (chat conversations use `conv-<id>`, workers `exp<x>-worker-i<intent>`, and so on), for gateways that do prompt caching or sticky routing on a session-id header. It is implemented by reading the session id out of the request context and injecting it, without touching obsidra-sdk, so even a shared provider can emit different header values per conversation. Old databases get a migration, and the front-end LLM configuration dialog gains an input field.

#### Fixed

- Fixed a `23502` error when saving an LLM configuration whose session header field was empty: the column is `NOT NULL DEFAULT ''`, and the code mistakenly applied `NULLIF($n,'')`, writing an unfilled session header as NULL and tripping the not-null constraint; the value is now passed through with empty-string semantics.

### Agent

#### Added

- Wall-clock timeouts now **wind down in place**: relying on SDK 0.3.6, when `MaxDuration` is reached the running tool is interrupted and execution continues on the live ctx for the configured number of wrap-up rounds (writing back identified content plus a summary, terminal state timeout), instead of leaning on the worker/planner's own `maxDur+90s` external hard ctx to kill a stuck run straight into `aborted_tools`. Chat goes through the same harness and gets the same behaviour automatically; mainagent has no `MaxDuration` and is unaffected.
- Stall fallback: when the planner wakes on a heartbeat / no-change wake-up and the whole graph has no open or running intent, the opening line becomes a stall warning that states plainly that no worker is running and no direction is queued, and that this round must produce one or more new, non-overlapping intents (producing zero is not allowed).

#### Changed

- worker prompt restructured: the raw JSON of intent / startup instruction / anchored assets moves into the system prompt, reassembled every round so compaction can never squeeze it out, and continuation no longer depends on the first transcript message surviving; the startup user message slims down to the global posture overview alone (degradable, stale tolerated). The price is per-intent data mixed into the system prompt and the loss of cross-intent cache reuse, a deliberate trade for "never lose the intent".
- Trimmed the default planner / worker body text and fixed several practical problems: the planner treats `recent_done` by status (check the trace first for blocked/exhausted and then decide, neither a dead end nor a blind re-run), negative conclusions become "observation / open question, not final" with evidence checked before acceptance, an unmet goal with no open/running intent must produce one (hard floor), and depth outranks coverage; for negative conclusions a worker writes only "observation + tentative reading" and leaves the verdict to the planner, while cross-intent leads go into a fact's summary for the planner instead of being chased. Reseed appends the new default as a new version and switches to it, keeping user customisations / old versions in history for rollback.
- Converged the work agent's default tool set and asset write-back hints: a worker only executes and writes back a single intent, while reading context / cross-work review are planning duties, so `list_facts` / `node_detail` / `list_companies` and the cross-work lookups (`search_all_worker_traces` / `list_worker_traces` / `get_worker_trace`) were removed from its default tools, keeping only `list_findings` (dedupe before reporting) + `add_finding` / `record_fact` + `insert_assets` / `list_assets`; the prompt drops the stale field descriptions that conflicted with the `insert_assets` schema (`type=tech`/`on_url`/`props`). Old databases get a one-time migration stripping the matching bindings; the planner/main bindings of the same names are untouched.

### Exploration Graph

#### Added

- **Exploration-graph cold-node compaction (cold-digest)**: old, long-inactive intents / facts are folded into digest nodes shown in `graph_overview`, while the original nodes are kept forever and fully restorable by id (lossless storage, presentation only, reversible folding). Hot/cold is decided by reverse reachability, where any live branch makes a node hot, together with an R=6 round debounce and connected-component grouping; background compaction (minor folds uncovered cold blocks, major recompacts from the source and merges fragments) has an activity re-check and a cooldown mutex, never touches the hot path and never overwrites a revived node. The overview exposes `cold_digests` and an asset-indexed `cold_index`, with `expand_digest` / `expand_index` doing the restore. Related / inherited task overviews reuse their own folded view as well, and `expand_digest` supports cross-task read-only restore. `expand_digest` / `expand_index` go to the planner and main agent only, never to workers. All of it ships with old-database migrations.
- `graph_overview` emits the full `finding_list`: findings are a task's most valuable output and are usually few per task, so they are carried in full in the overview now (unlike facts, which get only the recent window), letting planner and worker see every confirmed finding at a glance each round without another `list_findings` call. Each entry is trimmed to `{id, summary, evidence?, from_intent?, assets?}`, where affected assets are given as readable content (url / domain / ip:port) rather than bare ids.

#### Changed

- `graph_overview` no longer flattens `hosts`: the coverage block drops the host list (in large-scope tasks that was up to 500 host strings per round for little planning value) and keeps only `host_count`, with specific hosts queried through `list_assets` when needed. A new top-level `done_intents_total` (the total number of finished intents) sits alongside `recent_done_intents`, which is truncated to ≤15, so the planner knows when truncation happened while deduplicating.

### Tools

#### Changed

- The `add_company_scope` default binding moves from worker to planner: defining the corporate asset scope is a planning / control / Auto duty, and workers only explore. New databases seed the binding as mainagent/planner/auto, and old databases get a one-time migration.
- planner is bound to `list_assets` by default: it now has both `list_assets` (DSL search across the whole library) and `list_untested_assets` (untested within scope), backfilled once on old databases without overriding a user's unbinding.

### Tasks

#### Added

- New "Running Workers" column in the task list: counts the task's intent nodes with `state='running'`, using exactly the same definition as "Running Workers" in the task detail overview, and showing 0 when no worker is running.

### Network

#### Added

- New **global egress proxy** configuration: all target traffic can leave through one global proxy (http/https/socks5, `user:pass` supported). With traffic capture on it becomes the upstream of the MITM recording proxy (traffic is recorded as usual and then egresses through the proxy, both the interception and the pass-through path using the upstream so the source IP is not leaked); with capture off it is injected straight into the agent's bash environment and WebFetch (`proxyEnv` gains `ALL_PROXY` support for socks5). The configuration lives in the settings KV table (no migration needed), the front-end system configuration page gains a "Global proxy" card, and it is independent of the network search proxy and the LLM proxy.

### UI

#### Fixed

- Corrected the semantics of the intent status labels: `exhausted` "Exhausted" → "Budget exhausted" (it really means the step / time budget was cut mid-run with only partial results written back, not that the direction has been explored to the end), `blocked` "Blocked" → "Execution error" (it really means the model / API / network failure retries ran out and the intent was barely explored at all, not a goal / WAF block), and the previously missing `stopped` ("Stopped", a work the user stopped by hand) was added.

### Dependencies

#### Changed

- Upgraded obsidra-sdk to v0.3.4: MCP tool output gains truncation and spilling to disk (see `651b961`), and v0.3.6 later underpins the in-place wall-clock wind-down.

### Contributors

## [0.3.7] - 2026-08-31

### LLM

#### Added

- Model configuration gains an "output limit" plus a choice of which request field carries it: the limit caps how many tokens a single reply may generate, is sent with every request, and 0 (the default) = do not send the field, leaving it to the server default. It is a different thing from the "context window", which is the model's total capacity, used locally only to compute the compaction threshold and never present in a request. The field-name switch only means anything for the `openai` (Chat Completions) format: empty (default) sends `max_tokens`, which the vast majority of compatible gateways accept; OpenAI's official reasoning models (o series / GPT-5) accept only `max_completion_tokens` and answer `unsupported_parameter` when handed `max_tokens`, so such endpoints need the switch flipped by hand. Both other formats pin their field name (Anthropic uses `max_tokens`, the Responses API `max_output_tokens`), so the switch is greyed out for non-openai formats and cleared when saving. This also completes a link that had never been connected: planner / worker / chat / main Agent / goal decomposition all set no output limit, openai-family requests sent nothing and Anthropic fell back to the SDK's 8192, so adding the setting without wiring it would have changed nothing no matter what number was filled in; the value is now resolved per round from the configuration exactly like "streaming", and takes effect on the next round after a failover switch. Behaviour on an upgraded old database is completely unchanged (new columns default to 0 with an empty field name).
- Clicking "Test" in the backend now writes each HTTP attempt's status code and the gateway's raw response body (truncated to 4K) to the server log, which makes 401s, quota messages, empty frames, HTML pages and the like diagnosable instead of leaving only the collapsed ok / err in the UI. This logging does not depend on the "LLM records" switch.

#### Changed

- The task LLM configuration chain became editable in any state, no longer restricted to "running / paused / chain exhausted": after a task ends (done / failed / timeout) the main Agent conversation still runs on that chain, and when a model on the chain misbehaved it could previously be neither edited nor used for further interaction. Both terminal-state guards, in the backend HTTP layer and in the DB transaction, are gone, and the front-end dialog allows editing and saving for finished tasks too. Saving on a finished task no longer reopens quota-blocked intents (they would be moved to open, with no worker to execute them and no longer meeting the "re-run intent" condition); to continue, use re-run intent / add goal, which pull the task back into the running state.

### Agent

#### Changed

- "Message a running Worker to change direction" now reuses the existing pause / resume + transcript resume mechanism and behaves like a main Agent conversation: it previously ran a home-grown intervention-persistence protocol that touched the scheduler barrier, the recovery flow and a dozen activity-query filters. Messages are now injected through the next round's input, and the intent runs straight in its own goroutine, free of the 3-slot worker pool, starting as soon as it is sent; the front end keeps the message box and restores the "continue directly" button, with sending carried by SSE. No DB schema changes. Trade-off: messages live in memory only with no crash recovery, and sending one may transiently put the task one worker over the concurrency cap (low-frequency, acceptable).

### Tasks

#### Fixed

- Fixed OOM crashes when archiving large tasks: archiving now streams the snapshot instead of reading the whole task into memory at once, and three recovery gaps on the cold-archive path were closed as well. Traffic on modern installations lives only in SQLite, and a crash between the PostgreSQL commit and the SQLite commit used to strand an archived task's traffic in hot storage with no way to recover; the staging journal is now written whether or not a historical directory exists, and a missing `journal.json` is treated as discardable.
- Fixed the system lagging with many tasks, where loading conversations and the UI visibly dragged. The queries behind the task list, the task context and exploration records were optimized together, and the front-end dashboard, conversation page and task detail page issue fewer duplicate requests.

### Assets

#### Changed

- Removed the "at most 256 rules" limit on corporate asset scope: companies that enter scope IP by IP / domain by domain hit that ceiling easily and then had to split into several companies, while scope itself does not get slower with more entries. The limit is gone from the front end, the back end and the demo mock alike, a single rule is still capped at 1024 characters, and the 2 MiB request-body cap remains as a backstop (roughly forty to fifty thousand rules).

### Skills

#### Fixed

- Fixed "upload failed: zip: unsupported compression" when uploading a skill archive: the Go standard library ships only the Store / Deflate decompressors, so bzip2 and Zstandard archives written by compression tools at non-default settings could never be opened. Both are added now (pure Go, no new external dependency); formats that genuinely cannot be handled, such as Deflate64 / LZMA / XZ / PPMd, and encrypted archives, now produce a clear message before extraction that names the file, the compression method and how to repack, instead of dumping the underlying English error on the user.
- Fixed the in-skill filename check treating Chinese filenames as illegal: the path check used to be the ASCII allowlist `[A-Za-z0-9-_./]`, so a single file with a localised name in the archive (a path such as `reference/notes.md`) made the whole upload fail with "archive contains an illegal path". It is now a Unicode blacklist: filenames in any language, plus spaces, are allowed, while control characters, invalid UTF-8, zero-width and bidirectional control characters (RLO filename spoofing), `\ % # ? * : " < > |` and `..` / absolute paths / empty path segments are still rejected, so the directory-traversal defence is unchanged. Skill names opened up the same way: ASCII is still limited to lowercase letters, digits and hyphens (the agentskills.io spec), non-ASCII letters can be used directly in a skill name, but spaces, dots and path separators are not accepted.
- Fixed archives produced by Windows compression tools extracting into garbled filenames or being rejected outright: such zips do not set the UTF-8 flag and write filenames in GBK, which are now decoded with a GBK fallback before the path check. A quoted frontmatter value such as `name: "my-skill"` is read correctly too.

### UI

#### Added

- The findings page gains an "All findings" flat view and makes it the default, switched against the original "grouped by task" view with page-header tabs: the grouped view needs every task expanded before a finding is visible, which is a detour when all you want is a cross-task glance. The flat view is one large cross-task table (10/20/50/100 rows per page) with exactly the same behaviour as the grouped one: checkbox export, inline expansion for evidence and the detailed report, inline edits to name / category / severity, changing the handling status, drill-down and delete. Both views share the stat cards and the filter bar, filters survive the switch, and the current view and filters are stored locally; polling only hits the current view, inline changes write to both caches, and switching over never shows stale data.
- The findings page gains a "by asset" view: an asset tree on the left (company → root domain / IP → subdomain → service → endpoint, with the company level appearing only when assets really have an owner) and, on the right, the findings under the whole subtree of the selected node, sharing the same table and the same filters as the other two views. The tree holds only assets that have findings, ancestor chains are completed on demand (when findings hang off the deepest endpoint only, the upper levels are still reconstructed), and the counts on nodes aggregate the subtree deduplicated by finding; findings whose asset was deleted or that never had one go into an "unlinked assets" bucket. Unlike the other two views, the asset view does not poll: it queries on entering the view, on changing filters, on inline create / edit / delete of findings, or on the refresh button in the tree, since the left tree is a navigation structure that does not need recomputing every 5 seconds. Each tree level shows only the increment relative to the level above (subdomains drop the root-domain suffix, services show `https :443`, endpoints show only the path), with the full value in the tooltip and breadcrumb; when there are too many nodes the endpoint / service levels are dropped wholesale with a notice while the counts still roll up to the level above.

#### Fixed

- Fixed conversation records being squeezed out of view in the mobile conversation detail: on narrow screens the conversation list collapses so the width goes to the records themselves.

### Dependencies

#### Changed

- Upgraded obsidra-sdk v0.3.2 → v0.3.3: adds `Config.MaxTokensField`, letting the OpenAI Chat Completions output limit be sent as `max_completion_tokens` (reasoning models accept only that key). The two keys are mutually exclusive, only one of them is sent, and the default is still `max_tokens`.
- Upgraded `golang.org/x/mod` v0.37.0 → v0.40.0, fixing two dependency security advisories.

### Contributors

- [@neouks](https://github.com/neouks)
- [@begininvoke](https://github.com/begininvoke)

## [0.3.6] - 2026-08-27

### LLM

#### Fixed

- Fixed the "non-streaming" switch reverting to "streaming" after saving and reopening (#69): the DTO of the configuration list endpoint was missing the `streaming` field, so the response never returned it and the front end read `undefined` and fell back to streaming by default; writing and DB storage had been fine all along, it simply could not be read back. The field is back in the DTO (without `omitempty`, so `false` must appear in the response too).
- The connection test now verifies that the model really replied, and tests through the configuration's actual send / receive mode (#65): it previously judged only whether HTTP succeeded, so a request that went through but drew zero reply from the model (thinking burnt the whole budget / the body was swallowed by a safety policy / a compatibility layer dropped `content`) still reported "connection successful", contradicting the "no reply" behaviour in a conversation; and the test always used streaming, so a non-streaming configuration was really testing a different channel. An empty reply now fails outright, a success shows the model's reply in the message, and the current streaming switch is carried into the test, keeping "test passes" and "the conversation works" consistent.

### Agent

#### Changed

- `list_facts` switched to pagination + keyword filtering so a single call does not blow up the context when there are many facts (#74): it returns the latest 20 by default, supports `limit` (max 100) / the `before` cursor / the `q` summary keyword, and returns `{facts, total, has_more, next_before}`; an overlong single summary is truncated by character count (the full text is still available through `node_detail`). The worker / planner prompts were updated to the pagination semantics. Old databases get a one-time migration that refreshes the new parameter schema into the tool catalogue table (`SeedTool` is insert-only, otherwise the tool management page shows "no parameters").

### Tools

#### Added

- New tool call-count statistics on the "Tool execution" page (#72): the "Statistics" button in the toolbar opens a dialog listing each tool's call count, share and failure count (by descending count); it reuses the list's task / keyword filters and counts the whole result set rather than the current page, and is fetched only when the dialog opens.

### Dependencies

#### Changed

- Upgraded obsidra-sdk v0.3.1 → v0.3.2: fixes reasoning/refusal being silently dropped from OpenAI-family responses (Responses gains `reasoning_text`), three-name deduplication of the reasoning field, bounded retry on empty responses (zero content blocks), and gateway 400s caused by the compaction boundary cutting a tool pairing in half (also repairing existing orphans already baked into transcripts).

### Contributors

## [0.3.5] - 2026-08-25

### LLM

#### Added

- Every LLM configuration supports a streaming / non-streaming switch (streaming by default): on goes over streaming SSE; off goes genuinely non-streaming (`stream:false`, one complete JSON response), which sidesteps some gateways' poor SSE implementations (empty frames, dropped thinking frames) at the cost of losing live progress and live token counts during a run. worker / planner / mainagent / chat / goals all resolve the value dynamically from the currently active configuration; all three Provider wrappers (`llmpool` / `llmrec` / the task runtime) are compatible with non-streaming; `llm_profiles` gains a `streaming` column with an `ALTER` for old databases (default `true`, existing configurations unaffected).
- Support for LLM configurations in the OpenAI Responses API format: every configuration gains a third format, `openai-responses` (hitting `POST /v1/responses`), alongside Chat Completions / Anthropic; `BaseURL` normalization and the default model `gpt-5`; the `format` constraint on `llm_profiles` admits `openai-responses`, with an idempotent migration for old databases; the front-end format dropdown gains "OpenAI (Responses API)". Dependency upgrade to obsidra-sdk v0.3.1 (including the `reasoning_content` echo fix).
- Raw request / response HTTP for LLM calls is recorded: the real wire body is captured at the HTTP transport layer, preserving the tool schema, `tool_use` blocks and raw SSE frames that the normalized view cannot show; multiple attempts inside obsidra-sdk retries are kept one by one; `llm_records` gains `raw_request` / `raw_response` columns with an `ALTER` for old databases; the recording page's detail panel gains a "raw" view toggle and copy buttons for request / response (with an `execCommand` fallback for non-secure contexts).

### Conversations

#### Changed

- Multi-select in the conversation list became a "multi-select" mode switch: the default list no longer keeps a checkbox on every row (which reads cleaner), the header becomes "N total + Multi-select", clicking "Multi-select" enters selection mode (checkboxes, select all, bulk delete), "Done" exits and clears the selection, and a fully successful bulk delete exits automatically (a failure stays in selection mode for a retry); single-row rename / pin / delete still go through the per-row overflow menu.

### UI

#### Changed

- Task management, conversation actions and traffic viewing gained polish (#57): the task list remembers column sort preferences, inline rename is triggered directly by an icon (no longer through a menu), and the drawer (sheet) interaction and traffic viewing details were tightened.

#### Fixed

- Worker asset tags show only the domain and the IP, and empty tags are handled correctly.

### Agent

#### Added

- Planner goal judgement gains a "quantified acceptance check": when a goal carries quantifiable acceptance conditions (asset test coverage reaching X%, N flags captured, a permission obtained), `prove_goal` must first check the measured values in `graph_overview` (`coverage.pct`, finding counts and so on); when the measurements fall short, `prove_goal` is disallowed and intents must be dispatched to close the gap, and "the main part is done / broadly achieved" is no longer a reason to mark it met early. This fixes the case where a goal demanded 100% coverage, 40% was measured, and it was still judged complete.

#### Changed

- Rewrote the basis for "0 intents this round" in the planner prompt: the old text described 0 intents as "the most common and most important principle", which made the planner stop early while the goal was unmet and untested surface remained. It now says 0 intents is right in only two concrete cases: (1) every direction thought of is already covered by open/running/recent_done intents; (2) the next step depends on the output of a work that is currently running and that output has not appeared yet (so wait for it to finish and plan again on the next wake-up after the graph updates). A counter-constraint was added too: when there really is a new direction that is uncovered and does not depend on a running work, or the goal is unmet with untested surface left, do not stop merely because "0 intents is common".
- Strengthened the evidence bar for negative conclusions in the worker prompt: for negative conclusions that could make the planner abandon a whole direction ("not injectable / port closed / no login entry"), the worker must exhaust the reasonable options within that intent (alternative encoding / parameters / paths / methods) before concluding; options not exhausted or evidence that is weak must be marked `confidence=inferred`, so that a careless `observed` negative does not weld the entire route shut (an early wrong negative is especially good at leading the direction astray and is hard to self-heal).
- The planner / worker default prompt changes above are appended as a new version through one-time migrations (`reseedPlannerPrompt` / `reseedWorkerPrompt`, each guarded by a settings flag) and switched to as the current version; old versions stay in the version history, and users who customised the prompts can restore them from the version record.

### Operations

#### Added

- New `reset-password.sh` to reset the administrator password (the username is fixed as `Obsidra`): it supports local / docker deployments, with connection details either given explicitly or read automatically from `--dsn` / `$OBSIDRA_PG_DSN` / `config.json`; it uses `pgcrypto` inside the database to generate a bcrypt hash compatible with backend sign-in and writes it to `settings.auth.password_hash`, so no service restart is needed afterwards. The password is passed through an environment variable, never enters the process argv, and is escaped against injection.

### Contributors

- [@neouks](https://github.com/neouks)

## [0.3.4] - 2026-08-24

### UI

#### Added

- After selecting several tasks in the task list you can change their category in bulk, and the target category supports "Uncategorised" to move tasks out of their current category; the whole batch is written in one transaction, so the only possible failures are tasks deleted after being selected.

#### Changed

- The "task category" field when creating a task changed from a dropdown to a searchable input: typing filters existing categories, a name not in the database is created and selected immediately on Enter (or by clicking "Create" in the dropdown), and the selection is shown as a removable tag; still limited to a single category.

### Conversations

#### Fixed

- Fixed messages being blocked by "LLM not configured, cannot chat" when a conversation has an LLM configuration selected but no configuration is active globally. The pre-send check looked only at the global active configuration while execution prefers the conversation's own selection, so the two resolution paths disagreed; both now use the same one (conversation / Agent binding first, global as the fallback).
- The notice shown when chatting is impossible is now split by state: no configuration at all says "add a configuration", a configuration that exists but is not active says "activate one, or pick one for this conversation", instead of always saying "not configured", which makes the cause easier to locate.

### Agent

#### Added

- For a task whose goals are all met, intents dispatched by the main Agent through `add_intent` can be claimed and executed by a Worker directly and stop when finished: the Planner no longer runs at that point (a task with no open goal does not enter planning), so it cannot re-judge the goals as met and cancel the freshly dispatched intent; once the frontier drains the task returns to completed. Before dispatching an intent, the main Agent asks the user, based on the intent's content, whether to register it as a formal goal; if registered, the task resumes normal autonomous planning.

#### Changed

- When `step_ids` on `get_worker_trace` / `get_task_worker_trace` exceeds the per-call limit (5), it no longer errors out but returns the full content of the first 5 steps, reporting through `returned_step_ids` / `omitted_step_ids` / `notice` which ones were returned and which were not, with a hint that "if this is enough, there is no need to fetch more". Duplicate and invalid ids passed in are deduplicated and removed before counting.

#### Fixed

- The task list now sorts by task id descending (newest first), replacing the previous creation-time ordering. Several tasks created at the same instant share a timestamp, so their order was unstable, and with 10-second polling and random iteration over an in-memory map they swapped places in the list constantly.

### Assets

#### Fixed

- Fixed corporate attribution recomputation being knocked over by a single dirty row: when `assets.ip` held a hostname (written by an Agent or the asset API), `a.ip::inet` threw `22P02`, so adding / editing corporate asset scope and deleting a company all failed and rolled back. The safe cast `try_inet()` is used now, which skips invalid values instead of aborting the whole statement.
- An unparseable `ip` is no longer skipped silently: after corporate scope is saved it now states explicitly how many assets have an `ip` that is not a valid IP (with the specific ids and values), warning that those assets will not be attributed by IP/CIDR rules; the same information goes into the server log, covering the paths without a front-end response (deleting a company, scopesentry sync, Agent writes).
- IP/CIDR matching for task test scope uses `try_inet()` as well, replacing the regex guard that only checked the character set (`abc.def`, a hostname made only of hex letters, used to slip through and trigger the same error).

#### Changed

- The `ip` field of `ip`, `service` and `endpoint` assets no longer accepts hostnames: `insert_assets` and the asset API return a per-entry error carrying `index` and state the fix directly (use `type=subdomain` with `domain`, or resolve the A/AAAA records first), so the Agent can correct it and insert again. Other assets in the same batch are unaffected and still land in the database.

### Contributors

- [@neouks](https://github.com/neouks)

## [0.3.3] - 2026-08-23

### Worker

#### Added

- A running Worker supports pausing, resuming and cancelling individually; pausing keeps the intent, facts and findings, while cancelling transactionally cleans up the current intent and its direct outputs after execution exits.
- Added the `paused` intent state, an execution fence and a named termination reason, preventing late blackboard writes after a pause, a cancel or a task deletion.
- Added an optional task concurrency cap; new tasks, resumes, finding drill-downs and queue backfill all go through a persistent FIFO admission path.

#### Changed

- The default wall-clock duration of a single Worker run went from 600 seconds to 1200 seconds; a task that comes back to life after timing out restarts the clock on its next real execution.
- The real execution state of Worker, Planner and main Agent now drives the task status badge uniformly, fixing the bug where a running Worker still showed "idle".
- The Worker conversation keeps per-item controls and the current conversation's token totals, with the model name moved to the right of the current conversation title.

#### Removed

- Removed the Worker multi-select, select-all and bulk pause/resume UI, along with the Worker bulk-control API and its mock contract.
- Removed the token badge and tooltip from Worker list rows; the underlying full token ledger and task aggregation endpoint remain.

### LLM

#### Added

- Tasks support an ordered LLM configuration chain; when a provider quota shortfall is clearly identified it switches to the next configuration automatically, persisting the current configuration, the exhausted state and an error summary.
- Running and paused tasks support editing the full chain, reordering it and switching the current configuration by hand, effective from the next LLM call.
- Automatic switches, manual switches and whole-chain exhaustion are written to structured system activity and surfaced through the task activity stream with a deduplicable notice.
- Added an endpoint that resolves the model per task role, unifying the configuration and model the Main Agent, Planner and Worker will use for their next call.
- Added an optional global LLM Pool, supporting a configured call order, designated-model failure fallback, health state, cooldown recovery and manual reset.
- Added an always-on LLM usage ledger aggregating input, output and cached tokens by task, conversation, model and configuration.

#### Changed

- Goal decomposition, Planner, Worker and the main Agent share a task-level LLM runtime (resolution priority below).
- Failover reacts only to explicit quota, balance or billing errors; ordinary rate limiting, auth, network, server and context errors do not trigger a wrong switch.
- The LLM configuration page became a list of configuration cards with a right-hand drawer editor, exposing pool polling order, priority, exclusions, health state and recovery actions.
- Exhaustion messages wrap on narrow screens; the current model moved from an icon in the conversation list to a text label beside the current conversation title with a full tooltip.
- Per-role LLM resolution inside a task is now "Agent binding → task configuration chain → global": a role with an explicitly bound model always runs on that model, only unbound roles fall through to the task chain, and an empty task chain falls through to the global.
- An empty outbound proxy now means a direct connection, with no fallback to the `HTTP_PROXY`/`HTTPS_PROXY` environment variables (an explicit `OBSIDRA_LLM_PROXY` is unaffected); the proxy input accepts `socks5://user:pass@host:port` with credentials.

#### Fixed

- Transient streaming failures before submission (before any output has been produced) are retried with safe backoff on the same provider, which significantly reduces "ran one or two tools then broke off, no summary, terminal `model_error`"; quota exhaustion, overlong context and deterministic 4xx errors are not retried and still go to failover and compaction recovery respectively.

#### Removed

- Removed the icon-style LLM marker from the conversation list so it is no longer confused with Worker status icons.

### UI

#### Added

- Tasks support creating, renaming, deleting and filtering global categories; a new task can pick a category directly.
- Added global task template CRUD with a right-hand management drawer; a new task can load a preset description and goal, or save the current content as a template.
- Creating a task supports linking several source tasks and several corporate asset scopes; the corporate scope field auto-recognizes domains, URLs, IPs, CIDRs, ICP numbers and corporate keywords from a single multi-line text box.
- Task test assets support real-time addition and removal, recording sources such as manual, corporate, inherited or Agent-discovered; next to the Worker conversation title the current test asset and a source summary are shown.
- The findings page groups by task with independent pagination inside each group, and supports writing a description for a finding and creating a high-priority drill-down intent.
- Conversations support rename, pin, unpin and delete; the task list supports bulk pause and resume for the current page.
- Traffic details and tool execution details moved into a right-hand drawer; the HTTP message gains `Host` and highlights the request line, status code, headers, JSON and markup bodies.
- The task list action column gains "Details" and "Pause/Resume" buttons; the conversation send key is configurable in system settings (`Enter` / `Cmd+Enter` and so on), and the web search area gains a proxy input.
- The badge to the right of the conversation title now shows the LLM configuration name, with the model ID moved into the hover tooltip; tasks can have an optional name, and the task list gains a name column and search (falling back to the description when empty).
- The skills page adds usage count, last-used time and missing-dependency statistics, making it easy to spot skills that are not in effect or not installed.

#### Changed

- The task title became a focusable detail link; task assets, corporate assets, finding task groups and the findings inside a group use real server-side pagination, stable ordering and exact totals.
- Adding a company moved to a right-hand drawer, with scope entry unified as multi-line text offering real-time recognition, validation and a type preview.
- The main Agent input supports auto-growth, `Enter` to send and `Shift+Enter` for a newline, and avoids sending by accident while an IME composition is active.
- Agent previews, task reports and related details share one Markdown renderer; delete confirmations, long errors and mobile drawer widths were normalized.
- The task template selector displays and searches by template name and submits by template id; the original system font size is restored, and the app version is shown as `0.3.3` everywhere.
- Task totals and current-conversation tokens highlight only the input, cache-read and output figures; the send button uses a simpler up-arrow icon.
- The test scope in the task overview shows company names rather than ids.

#### Fixed

- Ordinary text containing dots is no longer mistaken for an ICP filing number.
- Fixed a name clash between variable directories and global runtime variables (such as `{{.Now}}`) that made the Agent editor's variable list render duplicate keys.

#### Removed

- Removed the task card's standalone "enter" button, unifying entry through the task title.
- Removed the dashboard's "New task" button, the Logo URL field when adding a company, and the finding-count badges at the top of the findings page and inside task groups.
- Reverted the global 10% font-size increase, and removed the Worker selector, model icon and per-row token statistics from the conversation list.

### Agent

#### Added

- A new task can be linked to several existing tasks and inherits, read-only and live, the goals, facts, findings, completed intents, asset scope and blackboard context of its direct source tasks.
- Blackboard read tools can query source-task nodes, facts, findings and execution traces on demand; inherited nodes carry a source marker and all write tools refuse to modify them.
- The corporate scope tools support domains, URLs, IPs, CIDRs, ICP numbers and corporate keywords; keywords serve only as an Agent scope hint and take no part in automatic asset attribution.
- The finding drill-down action creates a high-priority manual Worker intent on the original task, carrying an asset anchor and a `derived_from` edge.
- The overview gains a "Goal management" card supporting manual view, add, edit and delete of goals; adding or editing notifies the Planner and revives the task, while deleting hard-deletes the goal node (cascading edge and anchor deletion) without reviving it.
- The main Agent gets the `steer_work` tool by default, which injects corrective instructions into a running Worker in real time without interrupting it or losing progress (it still verifies that the intent belongs to this task).

#### Changed

- Source-task intents do not enter the new task's frontier, which keeps using its own exploration, execution queue, working directory and conversation history.
- Deleting a running intent no longer destroys data: it stops at `stopped`, requires a deletion reason, hangs the reason on that intent as a fact and writes it into the payload, and the planner perceives it through a `cancelled` trigger (keeping the intent content and the reason).
- Main Agent conversations are driven by a server activity stream, and a failed send can restore the input; opening a conversation sticks to the bottom automatically and keeps the last reply visible after details lazy-load.
- Pausing a task terminates the current Main Agent, Planner and Worker calls, but does not stop the user from starting a new main Agent orchestration conversation while the task is paused.
- Cancel, close and stream interruption uniformly preserve the real termination reason, the generated content, run rounds, elapsed time, tokens and unreturned tool calls.

#### Removed

- Removed the main Agent client's optimistic message echo, preventing duplicate messages and cross-conversation bleed under pause, failure or concurrent activity.

### Constraints

#### Added

- The goal-decomposition phase extracts operation constraints (allow/deny) before decomposing goals, and the main Agent can add more while running; constraints are injected into the Planner and Worker system prompts at the highest priority, and after debiasing, diversity and surface-expansion exploration explicitly defer to them.
- The overview gains a "Constraint management" card plus add / edit / delete endpoints; constraint injection can be toggled separately for Planner / Worker (both on by default, read every round, effective immediately). The new `task_constraints` table uses `CREATE TABLE IF NOT EXISTS`, so old databases create it automatically.

### Interception

#### Added

- Command interception gains model fallback approval on top of the regex / string rules: when no rule matches, the model makes an `ALLOW`/`ASK`/`DENY` semantic decision, with configurable failure-fallback and approval-timeout actions; the interception page splits into "Interception rules / Model configuration" tabs, and model verdicts are prefixed with `[Model]` and a rationale.

#### Fixed

- Hardened judge output parsing so a correct `DENY` verdict is not mistaken for a pass.

### Traffic

#### Changed

- Traffic recording now stores each whole exchange in SQLite (large bodies spill into hash-deduplicated blob buckets), text bodies are full-text indexed with a trigram index supporting arbitrary substrings and Chinese search, and deletion degrades to a single SQL transaction, dropping from hours to milliseconds without stalling recording meanwhile. Added large-body streaming download and full-text parameters for `traffic_search`; the old file-tree data needs no migration and can still be read, searched and deleted.

### Tasks and Assets

#### Added

- Task creation gains an "asset coverage" switch (on by default): when off, coverage is neither computed nor shown, the posture graph shows assets only, `task_scope` does not accumulate automatically, and the related tools are removed from the Planner / main Agent; corporate linking is unaffected by the switch.
- `insert_assets` gains a `related` marker per asset (default `true`): it only takes effect when coverage is on, and `false` only enters the shared asset library without counting towards this task's coverage (for example an incidental neighbouring site or an irrelevant asset).
- Corporate scope and task test assets both support recognizing domains, URLs, IPs, CIDRs, ICP numbers and keyword text; domains / IPs can create or reuse global assets, while CIDRs / ICP numbers / keywords stay as task scope context.

### Build

- `build.sh --release` supports building Linux amd64/arm64, macOS amd64/arm64 and Windows amd64 in one go, and produces zip release packages containing `skills/`, a configuration example and the README.
- The Go linker strips debug information and produces the zip release package; UPX became explicitly optional, avoiding segfaults at startup on some Linux environments caused by its self-extracting ELF.
- The Release Workflow runs a startup smoke test on the Linux amd64 binary and ships `SHA256SUMS` with the release package.

### Contributors

- [@neouks](https://github.com/neouks)

## [0.3.2] - 2026-08-20

### Added

- Creating a task supports linking several existing tasks, inheriting in real time and read-only the facts, findings, completed intents, asset scope and blackboard context of the direct source tasks; the new task still uses its own execution queue, working directory and conversation history.
- Tasks support an ordered LLM configuration chain. When a provider quota shortfall is clearly identified it switches to the next configuration automatically and persists the current configuration, the exhausted state and a structured audit activity.
- Running and paused tasks support editing the LLM configuration chain, reordering it and switching the current configuration by hand; automatic switches, manual switches and whole-chain exhaustion are announced on the task detail page.
- A running Worker supports pause, resume and cancel. Pausing keeps the blackboard data, while cancelling transactionally cleans up that intent and the facts, findings and execution records it directly produced once the Worker has stopped writing.
- Deleting a task can optionally clean up the associated assets, traffic, findings and on-disk task files, with a deletion barrier, concurrency protection and auditable deletion statistics.
- Added an optional task concurrency cap; new tasks beyond the cap queue in FIFO order and start automatically when a running slot frees up.
- Added task asset pagination, company asset pagination, task category statistics and a paginated-intent mock contract.
- Added the `build.sh` single-binary build script, supporting static front-end export, asset embedding, cross-platform targets and build-version injection.

### Changed

- The explicit task-level LLM configuration chain coexists with the existing global LLM Pool; the explicit chain keeps strict quota-failover semantics, and without one the Agent binding and global configuration rules apply.
- The main Agent input supports auto-growing multi-line input, `Enter` to send and `Shift+Enter` for a newline, and avoids sending by accident while an IME composition is active.
- Planner, Worker and the main Agent share a task-level LLM runtime; the task chain uses the smallest context window among the candidate models as the safe compaction threshold.
- The task detail page shows running, idle and paused states according to the real LLM call state; the facts, findings, intents, asset references and graph nodes of a source task are uniformly marked with their source and kept read-only.
- Agent previews, task reports and related detail views share the Markdown rendering component.
- LLM model configuration uses a card and drawer interaction, and the model list scrolls independently inside the drawer.
- Pausing a task no longer blocks main Agent conversations: the main Agent orchestration conversation is independent of the task pause, and new messages can still be sent while paused (a pause only terminates the round currently in progress).
- The default wall-clock duration of a single Worker run changed from 600 seconds to 1200 seconds.

### Fixed

- Removed the optimistic echo from the main Agent console and switched to pure server-side rendering, fixing jumbled messages and content bleeding into other conversations under a pause or a failed send.
- Opening a main Agent conversation now scrolls to the bottom by default and shows the last reply in full: once the last reply's complete content is lazily expanded it sticks to the bottom and is no longer pushed off screen.
- Fixed main Agent conversations continuing to run after a task was paused, and the orchestration Agent not stopping the main Agent when it paused the task.
- Fixed the task status badge and action button states falling out of sync when a task completed, or while Planner, Worker or main Agent was actually running.
- Fixed late blackboard writes or leftover files that could occur between a Worker cancel, a task deletion and concurrent writes.
- Fixed broken Markdown previews, long text overflowing delete confirmations, mobile widths and some task detail buttons not being aligned.
- Added named termination reasons to every Agent cancel path, so the activity detail can show who cancelled, the terminal state, run rounds, elapsed time, token usage and unreturned tool calls.
- Fixed a race where the parent context could override the named `shutdown` reason when the backend shuts down, and mojibake when activity summaries were truncated mid-character.
- Fixed cancel events with partial streaming output losing the real termination reason, while preserving the content generated before the cancel.

### Contributors

- [@neouks](https://github.com/neouks)

[Unreleased]: https://github.com/obsidra/obsidra/compare/v0.3.10...HEAD
[0.3.10]: https://github.com/obsidra/obsidra/compare/v0.3.9...v0.3.10
[0.3.9]: https://github.com/obsidra/obsidra/compare/v0.3.8...v0.3.9
[0.3.8]: https://github.com/obsidra/obsidra/compare/v0.3.7...v0.3.8
[0.3.7]: https://github.com/obsidra/obsidra/compare/v0.3.6...v0.3.7
[0.3.6]: https://github.com/obsidra/obsidra/compare/v0.3.5...v0.3.6
[0.3.5]: https://github.com/obsidra/obsidra/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/obsidra/obsidra/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/obsidra/obsidra/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/obsidra/obsidra/compare/v0.3.1...v0.3.2
