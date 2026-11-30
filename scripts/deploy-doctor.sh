#!/usr/bin/env bash
# deploy-doctor.sh - make a local Obsidra deploy verifiable instead of hopeful.
#
# The same container is deployed by more than one builder; a build from a different tree
# silently replaces the binary and drops fixes (parts of the test-account review tools and
# the sync fixes went missing twice that way). This script asserts that what is RUNNING is
# the build from THIS tree: same binary hash, every expected feature marker present, health
# green, and the egress rotation still alternating exits.
#
# Usage:
#   ./scripts/deploy-doctor.sh verify   # check the running container against this tree
#   ./scripts/deploy-doctor.sh deploy   # build+swap+restart, then verify
set -euo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)"

CONTAINER="${OBSIDRA_CONTAINER:-obsidra-obsidra-1}"
DIST="dist/arm64/obsidra"
MARKERS=(
  "bind_reviewer_evidence"
  "record_artifact_receipt"
  "from a decoy artifact"
  "not valid scope roots"
  "consolidated issue"
)
FAIL=0
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; FAIL=1; }

deploy() {
  echo "[*] building frontend"
  (cd web && npm run build:static >/dev/null)
  rsync -a --delete web/out/ server/webui/dist/
  echo "[*] building linux/arm64 binary"
  OBSIDRA_SKIP_FRONTEND=1 ./build.sh --target linux/arm64 >/dev/null
  cp dist/obsidra-linux-arm64/obsidra "$DIST"
  echo "[*] swapping into $CONTAINER and restarting"
  docker cp "$DIST" "$CONTAINER:/app/obsidra"
  docker restart "$CONTAINER" >/dev/null
  sleep 15
}

verify() {
  echo "[*] verifying running build against this tree"
  local dist_sha run_sha
  dist_sha=$(sha256sum "$DIST" | awk '{print $1}')
  run_sha=$(docker exec "$CONTAINER" sha256sum /app/obsidra | awk '{print $1}')
  if [ "$dist_sha" = "$run_sha" ]; then ok "binary hash matches this tree ($run_sha)"; else bad "binary drift: dist=$dist_sha running=$run_sha"; fi

  local missing=0
  for m in "${MARKERS[@]}"; do
    if docker exec "$CONTAINER" sh -c "strings -n 10 /app/obsidra | grep -qF \"$m\""; then :; else bad "feature marker missing: $m"; missing=1; fi
  done
  [ "$missing" = 0 ] && ok "all ${#MARKERS[@]} feature markers present"

  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8787/api/health || true)
  if [ "$code" = "200" ]; then ok "health endpoint 200"; else bad "health endpoint $code"; fi

  # Egress rotation: several requests through the capture proxy must not all share one exit IP.
  local ips
  ips=$(docker exec "$CONTAINER" sh -c 'for i in 1 2 3 4; do curl -s -m 12 -x http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem https://api.ipify.org; printf "\n"; done' 2>/dev/null | grep -E '^[0-9.]+$' | sort -u || true)
  local n
  n=$(printf '%s\n' "$ips" | grep -c . || true)
  if [ "$n" -ge 2 ]; then ok "egress rotates across $n exit IPs: $(echo $ips)"; else bad "egress did not rotate (distinct IPs=$n)"; fi

  if [ "$FAIL" = 0 ]; then echo "[+] deploy verified"; else echo "[x] deploy is NOT the build from this tree"; exit 1; fi
}

case "${1:-verify}" in
  deploy) deploy; verify ;;
  verify) verify ;;
  *) echo "usage: $0 verify|deploy" >&2; exit 2 ;;
esac
