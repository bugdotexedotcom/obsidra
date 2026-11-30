# interactsh OOB sidecar

Keeps the platform's `oob_public_url` pointed at a live public interactsh domain
and bridges interactsh interactions into the platform's `oob_hits` table, so
`oob_create`/`oob_hits` work without a self-hosted callback server.

## Pieces
- `run.sh` — supervised loop (launchd): starts `interactsh-client` through the
  egress proxy, starts the bridge, and rewrites `settings.oob_public_url` when
  interactsh rotates its domain.
- `bridge.py` — tails the interactsh JSONL, maps HTTP `/oob/<token>` and DNS
  `<token>.<domain>` interactions to platform tokens (expiry-checked, deduped),
  inserts into `oob_hits`, persists its byte offset.

## Install (macOS)
1. Copy both scripts to `~/.obsidra/interactsh/` (launchd cannot read Desktop
   paths under TCC).
2. Install a LaunchAgent running `/bin/bash ~/.obsidra/interactsh/run.sh` with
   `KeepAlive` and a PATH containing docker + interactsh-client.
3. Ensure the egress proxy (default `http://127.0.0.1:18080`) can reach the
   public interactsh servers; direct access is blocked on some networks.

Interactions traverse the public ProjectDiscovery interactsh servers. If the
program forbids third-party OOB, self-host the interactsh server instead.
