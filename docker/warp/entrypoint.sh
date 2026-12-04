#!/usr/bin/env bash
set -euo pipefail

mkdir -p /var/lib/cloudflare-warp /run/cloudflare-warp

# Start Cloudflare WARP daemon in background.
/usr/bin/warp-svc >/var/log/warp-svc.log 2>&1 &
WARP_PID=$!

# Wait until warp-cli can talk to warp-svc (up to 15s).
for _ in $(seq 1 30); do
  if warp-cli --accept-tos status >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

# Always keep proxy mode on 127.0.0.1:40000 so container routing is never hijacked.
warp-cli --accept-tos mode proxy >/dev/null 2>&1 || true
warp-cli --accept-tos proxy port 40000 >/dev/null 2>&1 || true

# If a persisted registration already exists in /var/lib/cloudflare-warp, reconnect automatically.
if warp-cli --accept-tos registration show >/dev/null 2>&1; then
  warp-cli --accept-tos connect >/dev/null 2>&1 || true
fi

# Bridge WARP's loopback SOCKS5 proxy (:40000) to container network (:1080) so Obsidra can reach it.
exec socat TCP-LISTEN:1080,bind=0.0.0.0,fork,reuseaddr TCP:127.0.0.1:40000
