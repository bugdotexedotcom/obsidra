# Side-Question Long Conversations and Context Budget

Fixed 2026-09-11. The original implementation treated the character count of the request JSON as tokens and inherited the main task's 32K output reservation, so heavy HTML, JS and tool results could reject a normal side question early.

## Open-source implementation review

- [Grok CLI side context](https://github.com/superagent-ai/grok-cli/blob/fb97af83f06dca873281d60168430f06c8de6324/src/agent/agent.ts#L739): extracts snippets from the most recent user and assistant text, a budget of about 2000 characters, at most 400 characters per item. It keeps no continuous side-question history on this path.
- [Grok CLI standalone request](https://github.com/superagent-ai/grok-cli/blob/fb97af83f06dca873281d60168430f06c8de6324/src/utils/side-question.ts): independent cancel signal; output capped at 2048 tokens when the model supports it; no tools.
- [Grok CLI main-session compaction](https://github.com/superagent-ai/grok-cli/blob/fb97af83f06dca873281d60168430f06c8de6324/src/agent/compaction.ts): estimates tokens, retains recent content, folds new content into the prior summary, and handles cross-turn truncation.
- [OpenCode session compaction](https://github.com/anomalyco/opencode/blob/b3f1a96c6dd7adeb28b36dd11add1998fc84d67b/packages/core/src/session/compaction.ts): full request estimate, output/buffer reservation, recent content plus a rolling summary, tool-free summary request; that implementation defaults to a recent budget of 8000 and a summary output cap of 4096 tokens.
- [OpenCode overflow recovery](https://github.com/anomalyco/opencode/blob/b3f1a96c6dd7adeb28b36dd11add1998fc84d67b/packages/core/src/session/runner/llm.ts): attempts overflow recovery only before assistant output has started, and the recovered call does not enter the same recovery path again.

Obsidra borrows the independent output budget, recent content with rolling summary, and bounded recovery. It keeps SDK 0.3.6's structured messages and tool pairing instead of copying Grok's text snippets, and does not write OpenCode's main-session compaction events into the Obsidra main transcript.

## Request budget and execution

- Messages use the SDK's UTF-8 byte estimate per content block plus a 4/3 margin; system prompts, tool schemas and message framing overhead are counted on top. The estimate is not an exact model token count.
- Side-question output defaults to at most 8192 tokens and never exceeds the output cap already set in the main configuration. The service environment variable `OBSIDRA_BTW_MAX_OUTPUT_TOKENS` sets a cap between 256 and 32768; it does not change the product default model or main-task parameters.
- The input budget is the context window minus the output cap and a safety margin; an unknown window uses the platform default of 200K. The safety margin is 5% of the window, at least 128 and at most 8192 tokens.
- Completed exchanges load in ascending ordinal order, at most 20 groups per batch. At most 20 groups of original text are kept, with a token budget of at most 1/4 of the input budget and never more than 16K.
- Exchanges beyond that are folded into a rolling summary. The summary carries the historical source and context time; an earlier assistant answer is not new tool evidence, and the latest main snapshot wins on conflict.
- If the main context is still too long, only the older messages of the copy are summarized, keeping at most the most recent 8K tokens; the cut point never splits a tool call from its result. An oversized single group goes into the summary whole.
- Summary input is chunked UTF-8-safely against the actual remaining window, with an output cap of 2048 tokens; an empty summary, truncation, a tool call or an over-budget summary is never cached. One side question allows at most 12 summary calls under the same 120-second deadline; reaching the cap fails explicitly instead of looping forever.
- If the model first reports a context overflow and has not yet emitted text or a tool call, it is retried at most once after further reduction; if the estimated size did not drop, recovery stops immediately. Other model errors and partial streamed output do not trigger this recovery.
- Every usage figure obtained -- summary, failed attempts and cancelled usage -- accrues to the same side-question request. When a provider returns no usage the record can still only be zero; an estimate must never masquerade as actual usage.

## Persistence and UI

`side_question_sessions.memory` stores the prior exchange summary, the ordinals it covers, and the main-context summary cached by snapshot identity. `side_question_requests.context_info` stores the preparation phase, the actual number of replayed groups, summary usage and budget estimates.

A summary is saved only while the original request is still running and the cleanup version matches; clearing also clears the cache, so a late write cannot restore cleared data. A new snapshot does not reuse the previous snapshot's summary. Summary fields are archived with v3 tasks; restoring an old v3 that lacks the fields backfills an empty object, and v1/v2 stay compatible.

POST first admits and returns the request; preparation and compaction then run in the background without holding the admission lock or a database transaction. SSE/history shows the preparing, folding exchanges, compacting the copy and answering phases; a compaction failure is saved as that side question's failed terminal state. The frontend keeps the error and restores a draft of the failed question instead of covering the input box with a floating notice; history polling no longer clears a submission error.

## Validation record

- 19/20/21/50-group replay, retention of an old conclusion across 20 groups, and summary-cache reuse after restart: automated checks pass.
- Very long Chinese-text answers and code context, chunked request budgets, tool pairing, unchanged snapshots, and cache invalidation on a new snapshot: automated checks pass.
- Summary failure/cancel/truncation/oversize/tool return, clear races, the call cap, single overflow recovery and no retry for partial streams: automated checks pass.
- Pagination, restart, v1/v2/v3 archiving, summary-cache and budget-metadata archive recovery on an independent PostgreSQL instance, an old v3 missing the new fields, and 20 parent sessions sharing four concurrency slots: pass.
- Go candidate service build, frontend TypeScript check, Biome check of the changed components, and a Next.js production build in a separate directory: pass.
- The built-in browser, using a standalone UI fixture, verified the folding phase, the summary-scope notice, draft recovery after failure, no floating error notices, no horizontal overflow and no console errors at 1280×720 and 390×844. The temporary fixture has been removed.
- Read-only replay of the existing Worker snapshots on this machine passes the new budget check; for example, Worker #3's 293085-character snapshot is no longer wrongly rejected by a local character count. This item involved no external model calls.
- The real-conversation test that sent a private Worker snapshot to Grok was rejected by automated approval review this time, was not executed, and does not count as a pass.
- 2026-09-11 00:37: the local backend was restarted as the user asked, reusing the existing database, data directory and login configuration. The running file matches the candidate binary's SHA-256; `/api/health` returns healthy from both the backend and the frontend proxy.

Validation commands (independent test database only):

```sh
go test -race ./sidequestion ./db ./server -run 'TestSide|TestCheckpoint|TestSnapshot|TestBuildRequest|TestService|TestMainSide|TestTaskArchive' -count=1
go build ./cmd/obsidra
npx tsc --noEmit
npm run build -- --webpack
```

The frontend production build used a separate copy so the `.next` of the current preview was not overwritten. The candidate service is at `/private/tmp/obsidra-btw-budget-candidate`, copied to `/private/tmp/obsidra-btw-preview/obsidra` and started; the original binary was backed up as `obsidra.before-context-budget` in the same directory.