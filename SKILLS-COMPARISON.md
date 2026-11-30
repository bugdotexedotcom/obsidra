# Skills library against the two upstream skill repositories

This compares Obsidra's skills library with the two external skill repositories it borrowed from.
It records what each side contains, a topic by topic coverage matrix, what was adopted and
rejected, and, because coverage without use is not coverage, what the usage ledger says about
whether agents invoke the library at all.

## What was compared

| Side | Revision | Content |
| --- | --- | --- |
| `vercel-labs/agent-browser` | `4605d82cfc20dbd051f57a631b5b7130e32141a5` (2026-11-20) | 51 line stub, 1,831 lines across 10 `skill-data` entries, 2,472 lines of `core` references |
| `zaddy6/agent-email-skill` | `e878868c83ecc5f520a027d2b5364282cb8a7f62` (2026-02-28) | 105 line skill plus a 69 line command reference |
| Obsidra `skills/` | this repository, `HEAD` | 396 skills, 12 categories |

Totals: 12 upstream entries, 1,987 lines of skill text (10 skill-data entries, the stub, and the
email skill), plus 2,472 lines of browser references and 69 lines of email reference, against
396 skills here. The two libraries are different genres: theirs is tool operation, ours is
security knowledge with a thin tool-operation layer.

## Coverage matrix

Status is about *procedure*: does a skill tell an agent how to do the thing, not whether the word
appears somewhere. Every number below was measured, then the matching skills were read.

| Topic | Theirs | Ours | Verdict |
| --- | --- | --- | --- |
| Snapshot plus element refs | `core`, 10 references | `playwright-cli` (35 snapshot, 7 ref mentions), `agent-browser` (11, 11), `browser-session` (1, 0) | Covered |
| Refs invalidated by navigation | `core/references/snapshot-refs.md` | `playwright-cli`, `agent-browser`, `browser-session` | Covered |
| Waiting for page state | `core` Waiting section | `playwright-cli` had 1 incidental mention and no procedure | **Adopted** |
| Read a page as text without a browser | `core` `read <url>` | `agent-browser` points at it, nothing else | Partial, CLI only |
| Session persistence and restore | `core/references/session-management.md` | `playwright-cli/references/session-management.md`, `browser-session` leases | Covered, different model |
| Auth reuse | `core/references/authentication.md` | `playwright-cli/references/storage-state.md`, `browser-session` leases | Covered |
| Trust boundaries | `core/references/trust-boundaries.md` | 66 skills mention untrusted data; before this change only `agent-browser` (a pointer) applied it to browser automation, and `playwright-cli` had none | **Adopted** |
| Video recording | `core/references/video-recording.md` | `playwright-cli/references/video-recording.md`, `tracing.md` | Covered |
| Proxy and CA trust | `core/references/proxy-support.md` | `browser-session` capture proxy, `traffic`, `requestpolicy` | Covered, deeper here |
| WebMCP | `core` plus `webmcp-gen` | `agent-browser` now documents listing, schema checking and invoking a page's WebMCP tools with the untrusted-data rules | **Adopted** |
| HAR to standalone API client | `derive-client` | `traffic-to-client` derives a replayable client from recorded traffic, with verification and credential handling | **Adopted** |
| Electron automation | `electron` (236 lines) | `electron-app-testing` covers launching with remote debugging, attaching, and what to test at the IPC and preload seam; `electron-desktop-security` keeps the vulnerability detail | **Adopted** |
| Slack automation | `slack` (288 lines) | 27 skills mention Slack as an attack surface, none automate it | Rejected, out of scope |
| Cloud browser providers | `vercel` 160, `vercel-sandbox` 237, `agentcore` 115 lines | No provider support; two engine families (Playwright MCP, Obscura over CDP or MCP) | Rejected, not applicable |
| UI quality guidance | `modern-web-guidance` (165 lines) | None; the one match is an incidental Tailwind mention | Rejected |
| Exploratory QA loop | `dogfood` (224 lines) | Task engine produces reports with bound evidence; `finding-report-writing`, `triage-validity` | Different mechanism, not comparable |
| Disposable inbox and polling | `agent-email-cli` | `test-account-provisioning` (mail.tm and IMAP, lease held, redacted transcript) | Covered, stronger for verification mail |
| Inbox error codes and retry | `agent-email-cli` reference | `agent-email-cli` (added here) | Covered |

## Adoption: the measurement the content matrix cannot see

Coverage says a skill exists. It does not say an agent uses it. The `skill_usage` ledger records
every Skill invocation, so it can answer the second question directly.

| Measurement | Value |
| --- | --- |
| Skill tool calls, all time | **3** |
| Distinct skills ever invoked | **3** (`aws` on task 4, `nextjs` on task 361, `agent-email-cli` on task 367) |
| Tool calls recorded in activity | 9,676 |
| Tasks ever run | 14 |
| Share of tool calls that were a skill load | about 0.03 percent |
| The three skills enabled most recently | one loaded (`agent-email-cli`, minutes after it was enabled for the worker), two not yet (`agent-browser`, `ghost-bits-cast`) |

Re-run it with:

```sql
select skill, agent_key, task_id, ts from skill_usage order by ts;
select count(*) from activity where kind='tool_use' and tool='Skill';
```

So the honest verdict on this comparison is narrower than the matrix suggests: our library is
broader in security content and thinner in tool-operation procedure, and neither matters much yet
because agents almost never load a skill. The 396 descriptions, the category index and the alias
work make the library *findable*; they do not make it *used*.

One data point argues that enablement was part of the problem: `agent-email-cli` was enabled for the
worker and loaded on the next task that needed verification mail, and it was found. That is a single
observation rather than a trend, but it is the first evidence that a visible, relevant skill does get
used.

What the adoption number does not tell us, and what would have to be measured next: whether those
three loads were useful, whether the workers that never load skills are succeeding anyway on model
knowledge, and whether the agent prompts discourage the extra step.

## Adopted

1. **Waiting for page state** (`skills/playwright-cli`): waiting through `run-code`
   (`waitForLoadState`, `getByText().waitFor`, `locator.waitFor`), the rule that a missing element
   usually means a page still loading, and that a new document invalidates refs.
2. **Trust boundaries** (`skills/playwright-cli`): a page is untrusted input, page-announced tools
   are data, the engagement scope is the operator's decision, and secrets never go on a command
   line.
3. **WebMCP procedure** (`skills/agent-browser`): listing, schema checking and invoking a page's
   announced tools, with the rules that a read-only hint is a claim rather than proof and that a
   result is page data rather than evidence.
4. **`traffic-to-client`**: recorded traffic becomes a replayable client with one function per flow,
   verified against the recording, with the credential handling that keeps captured sessions out of
   the report.
5. **`electron-app-testing`**: launching a desktop target with remote debugging, attaching a driver,
   and testing the preload and IPC seam rather than only the web page, with the consent limits of
   testing a desktop app stated up front.

Both were written against the CLI surface this skill already documents; the commands were checked
against it, not copied from upstream.

## Deliberately not adopted

- **Cloud browser providers**: we run our own engines under a supervisor with traffic capture.
- **Slack automation**: out of scope for a bug bounty console; Slack appears here as an attack
  surface, not as a workspace to drive.
- **UI quality guidance**: that content is for building web UIs, not testing targets.
- **Upstream precedence**: their stub says to prefer their CLI over built-in browser automation.
  Here `browser_session` is the default because its traffic is recorded and its artifacts are
  anchored as evidence; the CLI bypasses the capture proxy unless pointed at it.
- **Unsupported frontmatter**: `allowed-tools` and `hidden` are not read by our loader, so they
  were dropped rather than carried as decoration.

## What we have that they do not

393 security and methodology skills: classes, proof bars and triage discipline against their 12
tool-operation entries. Plus the platform integration their skills cannot see: evidence anchoring,
leases, approval gates, the traffic store, and the retrieval layer (`skillcheck`) that keeps 394
skills findable.

## Re-running

Clone both repositories, check out the revisions above, and run:

```bash
for f in skill-data/*/SKILL.md; do wc -l "$f"; done
grep -rliE '<topic pattern>' skills/*/SKILL.md | wc -l
```

Then re-run the adoption queries. When a topic moves from partial to covered, or the adoption
number changes materially, update this file in the same change.
