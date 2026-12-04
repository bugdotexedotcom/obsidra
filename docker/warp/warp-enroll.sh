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
# HackerOne Gateway Zero Trust policies enforce WarpWithDnsOverHttps (WireGuard TUN),
# so do NOT call `mode proxy` (which Zero Trust rejects with "Operation not authorized").
warp-cli --accept-tos connect

# Poll up to 20s for Connected state.
CONNECTED=0
for _ in $(seq 1 40); do
  ST="$(warp-cli --accept-tos status 2>/dev/null || true)"
  if echo "$ST" | grep -qi "Status update: Connected"; then
    CONNECTED=1
    break
  fi
  sleep 0.5
done

warp-cli --accept-tos status
if [ "$CONNECTED" != "1" ]; then
  echo "warning: warp-cli did not reach Connected state" >&2
  exit 1
fi

# Verify traffic exits through SOCKS5 -> CloudflareWARP TUN (ifconfig.me is in H1 Gateway include list).
IP="$(curl -fsS --max-time 10 -x socks5h://127.0.0.1:1080 https://ifconfig.me 2>/dev/null || true)"
echo "egress_ip=${IP}"
