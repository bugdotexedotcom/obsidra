#!/usr/bin/env bash
set -euo pipefail

mkdir -p /var/lib/cloudflare-warp /run/cloudflare-warp

# Start Cloudflare WARP daemon in background (inside this container's isolated netns).
/usr/bin/warp-svc >/var/log/warp-svc.log 2>&1 &

# Wait until warp-cli can talk to warp-svc (up to 15s).
for _ in $(seq 1 30); do
  if warp-cli --accept-tos status >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

# If a persisted Zero Trust registration already exists in /var/lib/cloudflare-warp, reconnect automatically.
if warp-cli --accept-tos registration show >/dev/null 2>&1; then
  warp-cli --accept-tos connect >/dev/null 2>&1 || true
fi

# Expose a lightweight SOCKS5 proxy inside this container's netns so Obsidra tasks
# route through this container's CloudflareWARP WireGuard TUN transparently.
exec microsocks -i 0.0.0.0 -p 1080
