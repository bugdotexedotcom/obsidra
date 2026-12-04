#!/usr/bin/env bash
set -euo pipefail

TOKEN_URL="${1:-}"
if [ -z "$TOKEN_URL" ]; then
  echo "usage: warp-enroll <com.cloudflare.warp://...>" >&2
  exit 2
fi

# Ensure daemon is responsive.
for _ in $(seq 1 20); do
  if warp-cli --accept-tos status >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

warp-cli --accept-tos disconnect >/dev/null 2>&1 || true
warp-cli --accept-tos registration delete >/dev/null 2>&1 || true
warp-cli --accept-tos registration token "$TOKEN_URL"
warp-cli --accept-tos mode proxy
warp-cli --accept-tos proxy port 40000
warp-cli --accept-tos connect

# Poll up to 15s for Connected state and verify warp=on through SOCKS5.
for _ in $(seq 1 30); do
  if warp-cli --accept-tos status 2>/dev/null | grep -qi "Connected"; then
    break
  fi
  sleep 0.5
done

warp-cli --accept-tos status
TRACE="$(curl -fsS --max-time 10 -x socks5h://127.0.0.1:40000 https://cloudflare.com/cdn-cgi/trace 2>/dev/null || true)"
echo "$TRACE" | grep -E "^(ip|warp|loc|colo)=" || true
if ! echo "$TRACE" | grep -q "warp=on"; then
  echo "warning: warp trace did not confirm warp=on" >&2
  exit 1
fi
