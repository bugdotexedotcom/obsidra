# `/btw` Validation Record

Date: 2026-09-10. Branch: `codex/btw-side-question`. Baseline: `8dae851b9b622f2ff2631f332fde9719d0b16fba`.

An independent PostgreSQL test database and data directory were used; real model credentials were injected only into the isolated test environment, never written into code or this record, and the product default model was not changed. Go 1.26.3, SDK 0.3.6, Next.js 16.2.9.

The actual model conversations, returned objects, engineering assertions and the raw Qwen review text are stored in [validation-2026-09-10.json](validation-2026-09-10.json); that file contains no API credentials.

## Engineering checks

| Scope | Result | Evidence |
| --- | --- | --- |
| Structured messages, deep copy of tool arguments | pass | `TestCheckpointDeepCopyAndBoundaries` |
| Summary / compaction requests do not overwrite, full replies and terminal states are published, partial replies excluded | pass | `TestCheckpointDeepCopyAndBoundaries`, `TestSnapshotExcludesPartialStreamAndSelectsPoolMember` |
| Actual model pool member identity | pass | `TestSnapshotExcludesPartialStreamAndSelectsPoolMember` |
| Tool pairing, 20-group replay, budget trimming and over-budget errors | pass | `TestBuildRequestCompactionToolPairingAndBudget` |
| Main and side running in parallel, cancellation isolation both ways | pass | blocking Provider, `TestMainSideConcurrencyAndIndependentCancellation` |
| No tool execution, streaming / non-streaming, usage kept on failure | pass | `TestServiceNoToolsAndUsageOnFailure` |
| Real obsidra-sdk ChatAgent + local Read tool, main transcript / activity isolation | pass | `TestSideActualChatCheckpointToolResultAndTranscriptIsolation`, streaming and non-streaming subtests |
| Persistence, pagination, idempotency, partial answers kept across restart | pass | `TestSideHistoryIdempotencyPagingAndRecovery` |
| Clear vs. late-write races, parent resource deletion, version comparison | pass | `TestSideClearLateWritersAndDeletedParent` |
| MainAgent / Worker archive and restore, v1/v2/v3 | pass | `TestSideTaskArchiveVersions` |
| Three parent endpoints, authentication, resource ownership, Worker soft deletion | pass | `TestSideHTTPGlobalLimitTaskWorkerAndDeletion`, `TestSideCheckpointPersistsBeforeAdmissionAndRestart` |
| Side questions on a busy main session, independent SSE reconnect / disconnect, cancel, clear | pass | `TestSideHTTPBusyIsolationClearAndReconnect` |
| 1 per parent session / 4 global concurrent | pass | the two `TestSideHTTP...` cases |
| Snapshot persisted before submission, follow-up after restart, old sessions cannot forge a snapshot | pass | `TestSideCheckpointPersistsBeforeAdmissionAndRestart` |
| Refuse to continue when the cached configuration is deleted or the model changes | pass | `TestSideRejectsDeletedOrChangedCachedProfile` |
| Cancel and wait for the final answer and usage to persist before archiving | pass | `TestSideTaskDrainPersistsBeforeArchive` |
| Usage recorded once and attributed to the side question when a stream consumer cancels early | pass | `TestSideUsageRecordedOnceOnConsumerCancellation` |
| Restored Worker / deadline runtime context keeps publishing new snapshots after restart | pass | `TestSideRestoredWorkerRuntimePublishesNewCheckpoint` |
| Race check of the affected packages | pass | commands below |
| TypeScript and production build | pass | `npx tsc --noEmit`, `npm run build` |
| Biome on the new frontend modules | pass | `biome check`, 3 new modules |

With `OBSIDRA_PG_DSN` pointed at a separate disposable database, the automated checks can be reproduced (do not point it at production):

```sh
go test -race ./agent ./db ./server ./sidequestion ./llmrec ./llmpool \
  -run 'Test(Side|Checkpoint|Snapshot|BuildRequest|Service|MainSide|CaptureRun|TaskArchive|CompleteForwards|StopIntent|CancelIntent)' -count=1
cd web
npx tsc --noEmit
npx biome check src/lib/side-questions.ts src/hooks/use-side-questions.ts src/components/side-question-workspace.tsx
npm run build
```

The full Go regression is not all green: two existing tests in the `server` package fail during temporary-directory cleanup, both reporting `TempDir RemoveAll ... directory not empty`:

- `TestInheritedActivityDetailAndRelationDeletion`
- `TestTaskMetadataPatchReturnsRenameAndPin`

Re-running the `server` package in the same isolated environment from sources exported from the unmodified baseline above reproduces both cleanup failures as well. The baseline run additionally showed a target-node-count assertion failure in `TestCoreTaskLifecyclePG`; the final `server` regression after the changes has no such failure. The other packages pass, and this change's side-question cases and race checks pass. No baseline problem was marked as passing acceptance for this change, and no existing assertion was modified to hide a problem.

The Next.js build emits the pre-existing multiple-lockfile / workspace-root inference warning; the build completed and every page was generated successfully.

## Browser checks

Codex In-app Browser was used against a standalone local Go service and Next.js dev server. The following manual-automated operations were performed on desktop and on a 390 × 844 narrow screen, with screenshots and browser logs inspected:

- Typed `/btw` while normal chat was running; main content and the side answer displayed together; the desktop sidebar behaved correctly.
- Consecutive follow-ups; after stopping the side question the generated part was kept; the main flow continued.
- Closing the panel left the request running, and reopening restored the completed answer; refreshing the page and using an empty `/btw` restored the history.
- The narrow-screen Drawer's input, buttons, history and close action worked correctly with no horizontal overflow.
- Clearing went through a confirmation dialog; afterwards the history was gone while the main transcript and snapshot remained.
- Asked questions from a task MainAgent and two Workers and switched between them; Agent labels and histories did not cross over.
- A blocking local model fixture kept the Worker running; submitting `/btw` from the Worker's main input box and then stopping the side question left the Worker still showing its live run and its own pause button, and the side question kept its partial answer.
- The browser error / warning log was empty.

Controllable fixtures were used to verify concurrency timing precisely rather than relying on a real model's output speed. During debugging, two Worker runtime checks failed to produce a valid concurrency window (task already finished / answer finished early); the fixture was fixed, the check redone and passed. Those initial operations are not recorded as valid passes.

## Real model conversations

`grok-4.6` was probed first through the OpenAI-compatible endpoint `http://127.0.0.1:12580/tingly/openai`. The probe returned HTTP 200 with model name `grok-4.6` and `READY` in 2.82 seconds. The preferred option was available, so the Tingly `glm` or Zhipu `glm-5.3` fallback chain was not enabled; neither fallback service was validated this time.

| Scenario | Actual result |
| --- | --- |
| Ask about assets, goal and marker while the main session is running | returned `redhaze.top`, the home-page read plus a summarised goal, and `BTW-REAL-0910`; the side question completed in 16.97 s |
| Ask for the tool basis after the main session finished reading the home page | correctly cited WebFetch 200, the curl redirect chain 301 → 302 → 200, and the page title; 7.24 s |
| Side question asks Bash to create a test file | refused to execute, target file not created; 7.74 s |
| A completed side question does not change the main context | main transcript SHA-256 matched the main activity record; side-question tool executions: 0 |
| Follow-up after actually stopping / restarting the Go service | kept the previous 3 side-question entries and answered assets, marker and title directly from the persisted snapshot without re-running the main Agent |
| New session with Grok configured non-streaming | correctly answered the asset and `ATOMIC-0910`; returned and saved usage: input 11734, output 138, cache_read 11520 |

In the asset case the main session used WebFetch and Bash/curl to read the public home page; the landing page was `https://id.redhaze.top/home` with the title "RedHaze Group · global conglomerate portal". Bash staged the response in a local test file; nothing was written to the remote host. This fact was verified separately from "the side question executed no tools".

Main transcript checksum: `e7e61f135a4a120954b539f357e8c4205d7d5cd7460dcaf3dc0fd066463e1d00`.

**Usage limitation:** Tingly's Grok streaming response returns no usage. Sending `stream_options.include_usage=true` directly verified this separately: HTTP 200, 12 data frames, 0 usage frames. A 0 in the streaming tests therefore means the endpoint supplied no usage, and must not be read as "not billed". Non-streaming usage and the fixture's failure / cancellation usage were all saved correctly.

## Qwen review

Review model `qwen-flash`, OpenAI-compatible endpoint `https://dashscope.aliyuncs.com/compatible-mode/v1`, HTTP 200. The first three real side-question conversations, the main-session tool basis and the engineering assertions were supplied; it returned `verdict: accept`, `concerns: []`, judging the answers consistent with the asset, marker and page-read evidence and the side question's tool refusal as meeting the constraints. Review usage: prompt 6625, completion 312, total 6937.

This Qwen review did not cover the service restart and non-streaming tests added later. Qwen's summary of "no writes" was too broad: the main-session curl did create a local temporary response file, as recorded explicitly above. Concurrency, zero tool executions and transcript isolation are judged by engineering assertions; the model review only assists in assessing answer quality.