# Obsidra `/btw`

Normal chat, the task MainAgent, and a task's own Worker support standalone side questions. Type `/btw <question>` in the main input box to submit; an empty `/btw` or the "side question" button opens the history. Desktop uses a resizable sidebar, mobile uses a Drawer.

A side answer is generated from the agent context snapshot taken at submission and supports streaming display, follow-ups, stop and clear. Closing the panel, refreshing the page or dropping the SSE connection does not cancel the model request. Stop affects only the current side question; clear cancels it and deletes the side history while keeping the main context snapshot.

## Implementation boundaries

Keeps Go, SDK 0.3.7, Next.js and the existing Markdown / ResizablePanel / Drawer / AlertDialog components; obsidra-sdk sources were not modified and no dependency was added for side questions. Planner, Workers inherited from other tasks, and upgrades of tool-type subtasks are out of scope here.

```mermaid
flowchart LR
    A[Main Agent QueryDeps] --> B[Actual Provider binding]
    B --> C[Immutable structured snapshot]
    B --> D[Main agent normal tool loop]
    C --> E[(Latest PostgreSQL snapshot)]
    E --> F[Snapshot + recent successful side Q&A + question]
    F --> G[SideQuestionService single Provider request]
    G --> H[(Independent side history and usage)]
    H --> I[Cumulative answer SSE / side panel]
```

- `capture.go` marks main-loop requests only in `Options.Deps.CallModel / CallModelSync`. The provider decorator sits inside the concrete model, after routing-pool member selection, so the actually selected model is recorded; compaction and summary requests do not overwrite the snapshot.
- A snapshot is published at request start, on the complete model reply, and on the terminal state. A half-generated reply is not published; tool calls stay paired through the SDK's `MessagesForAPI`, and tool results enter the snapshot on the next main model request or the terminal state. A mid-stream abort keeps the last valid boundary.
- The snapshot uses a JSON deep copy to preserve structured messages, system prompts, tool definitions and generation parameters. Model inference holds no snapshot lock or database transaction.
- `SideQuestionService` calls the concrete Provider; when needed it first produces a side summary, and the final answer retries at most once after reduction, only on the first context overflow when no text/tool call has been emitted. It creates no agent session, plugs into no tool executor, main transcript, activity stream or task graph, and bypasses the task model-switch chain. Answers keep tool definitions for compatibility with existing structured tool contexts; summary requests offer no tools. Newly returned tool calls have no execution path.
- One running request per parent session, at most four per service process, one 120-second timeout. A side question runs under its own cancellation context owned by the service lifetime.
- Side requests keep a model configuration reference and a non-sensitive identity digest; credentials are taken from the current configuration at request time. If the configuration was deleted, or identity fields such as model, protocol or address changed, the main Agent must be run first to refresh the snapshot. Tests do not change the product default model.

## Persistence and recovery

`db/schema.sql` creates `side_question_sessions` and `side_question_requests`. The former stores the parent resource, latest snapshot, run number, version and cleanup version; the latter stores the question, cumulative answer, status, model, snapshot time, usage, event sequence and pagination sequence.

The parent session key uses the conversation ID, or task ID + exploration ID + intent ID. A Worker does not use a reusable execution-slot name.

Snapshots are written merged per parent session, refreshed every 250 ms, and the database compares `(run_id, version)` to stop an old version from overwriting. The selected snapshot is saved again before a side submission. After a successful save the large in-memory snapshot is released; on failure the pending version is kept. The cumulative answer is written at most every 250 ms as stream events arrive, and the terminal state is saved immediately with bounded retries on database errors.

On startup the service marks leftover `running` requests as `interrupted`, keeping the partial answer and usage already persisted, and does not replay requests automatically. The most recently saved context can be used directly for the next question. A session with no snapshot requires running the main Agent first; context is not rebuilt from UI activity records.

A clear increments the cleanup version and deletes the request; conditional updates stop a late callback from writing back. Physical parent-resource deletion relies on foreign-key cascades; Worker soft deletion removes side data in the same transaction and rejects later late snapshots. Task archiving first blocks new requests, waits for the main flow to stop, cancels and waits for side data to persist; the archive format is v3 and stays compatible with v1/v2, which have no side tables.

History is stored in full and returned at most 20 entries per page by ordinal cursor. A model request replays at most the last 20 successful exchanges verbatim, further limited by the token budget; older exchanges are kept in a separate rolling summary. When the main context is over budget, only the older part of the side copy is summarized, keeping recent structured tool calls and results. Summary, preparation progress and usage all fall under the side question's concurrency, cancellation and 120-second limits. See [context budget and open-source references](CONTEXT_BUDGET.md).

## HTTP contract

The following paths serve as `{parent}` and reuse the existing authentication and resource checks:

- `/api/conversations/{id}`
- `/api/tasks/{id}/chat`
- `/api/tasks/{id}/intents/{iid}`

| Request | Response and behaviour |
| --- | --- |
| `GET {parent}/side-questions?before={ordinal}` | `items` newest first, an independent `current` run status, `snapshot` metadata, `next_cursor`; a cursor of 0 means the newest page / no next page |
| `POST {parent}/side-questions` | JSON `{ "question": "...", "client_request_id": "UUID" }`; a new request returns 202 with the request object; the same ID and question returns the existing object with 200 |
| `DELETE {parent}/side-questions` | Cancel and clear the current parent session's side questions |
| `GET /api/side-questions/{requestID}/events` | `snapshot` SSE event, `id` is the ascending sequence, `data` is the full cumulative request object; a `cleared` event is sent on clear |
| `POST /api/side-questions/{requestID}/cancel` | Explicit cancel; the terminal state can be read from history or SSE |

Questions are capped at 4000 characters. A missing snapshot, a changed model configuration, a busy parent session or an idempotency ID conflict returns 409; the global concurrency cap returns 429. Every SSE connection first sends the cumulative state and does not depend on text fragments the client received earlier. The frontend merges by request ID + sequence and discards old callbacks when switching parent sessions or clearing.

## Validation and references

Automated checks, actual model usage and known limitations are in [VALIDATION.md](VALIDATION.md).

Standalone-request reference [Grok CLI side-question.ts (pinned commit)](https://github.com/superagent-ai/grok-cli/blob/fb97af83f06dca873281d60168430f06c8de6324/src/utils/side-question.ts); isolation reference [OpenCode (pinned commit)](https://github.com/anomalyco/opencode/tree/b3f1a96c6dd7adeb28b36dd11add1998fc84d67b). Obsidra uses the SDK's structured messages for context rather than stitching text together from frontend logs.