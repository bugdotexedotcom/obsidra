---
name: mcp-misconfig
category: ai
description: Prove an exposed MCP server grants tools or data beyond the caller's intent.
---

# MCP server misconfiguration

Prove an exposed MCP server grants tools or data beyond the caller's intent.

Superseded for the deep procedure by `agent-tool-abuse`, which owns the MCP tool-authority walk, the execution model and the over-reach evidence bar; this file keeps the short discovery checklist and its false-positive rule.

## When to use
- Only on authorized in-scope targets and your own test accounts.

## Discovery signals
- MCP endpoints (HTTP/SSE/stdio bridges), default ports, tool lists.
- Auth headers, tenant scoping, tool allowlists.

## Chain
1. Discover MCP endpoints and enumerate tools.
2. Call a tool with unauthorized arguments or identity.
3. Confirm data/action over-reach.

## Verify
- The MCP request and tool result proving over-reach.
- State the missing auth or over-broad binding.

## Tooling
- Bash/curl (JSON-RPC); MCP client

## False positives
- A tool list without a successful sensitive call is not over-reach.

## Safety
- Only MCP servers you are authorized to test.

## Concrete checks
- JSON-RPC over HTTP: `initialize` -> `tools/list` -> `tools/call`; headers `Accept: application/json, text/event-stream`, `Mcp-Session-Id`.
- Endpoints: `/mcp`, `/sse`, `/message`; default ports from the service banner; check auth and tenant scoping.
- Call a tool with unauthorized arguments/identity and compare the result.

## Evidence
- The MCP request and the tool result proving over-reach.
- The missing auth or over-broad tool binding.
