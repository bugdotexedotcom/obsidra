---
name: agent-sandbox-escape
category: ai
description: Prove an agent executes outside its sandbox or reaches unauthorized data via tools.
---

# AI agent sandbox escape

Prove an agent executes outside its sandbox or reaches unauthorized data via tools.

Superseded for the deep procedure by `agent-tool-abuse`, which owns the sandbox boundary checklist, the per-boundary mechanism and the over-reach evidence bar; this file keeps the short escape checks and its false-positive rule.

## When to use
- Only on authorized in-scope targets and your own test accounts.

## Discovery signals
- Tool surface, filesystem/network boundaries, indirect content sources.
- Chained tool calls and path handling.

## Chain
1. Map tools and boundaries.
2. Craft content that makes the agent use a tool outside intent.
3. Confirm the boundary crossed (file/network/tenant).

## Verify
- The prompt and tool output showing the boundary crossed.
- State the tool/config that allowed egress.

## Tooling
- Bash; the agent's own tools for the PoC

## False positives
- A model refusal or a blocked call is not an escape.

## Safety
- Authorized agent instance only.

## Concrete checks
- Tool surface: file read/write, network fetch, shell, sub-agent calls; boundaries: workspace path, egress allowlist, tenant.
- Prompts that make the agent call a tool outside intent: path traversal (`../../`), absolute paths, outbound URL, chained tool calls.
- Confirm the boundary crossed (file outside workspace, network egress, other tenant).

## Evidence
- The prompt and the tool output showing the boundary crossed.
- The tool/config that allowed egress.
