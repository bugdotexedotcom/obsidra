#!/usr/bin/env bash
# deploy-overlay.sh — build the Obsidra runtime image from an already-built linux/arm64
# binary, carrying the identity/UA files with it so a redeploy can never leave the
# container advertising a stale or scanner-shaped browser identity.
#
#   ./docker/deploy-overlay.sh /tmp/obsidra-v17.1
set -euo pipefail
BIN="${1:?usage: deploy-overlay.sh <path-to-linux-arm64-binary>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMPD="$(mktemp -d /tmp/obsidra-overlay-XXXXXX)"
cleanup() { rm -rf "$TMPD"; }
trap cleanup EXIT

cp "$BIN" "$TMPD/obsidra"
mkdir -p "$TMPD/ua"
cp "$ROOT/docker/ua/user-agents.txt" "$TMPD/ua/user-agents.txt"
cp "$ROOT/docker/ua/curl"            "$TMPD/ua/curl"
cp "$ROOT/docker/ua/wget"            "$TMPD/ua/wget"
cp "$ROOT/docker/ua/sitecustomize.py" "$TMPD/ua/sitecustomize.py"

cat > "$TMPD/Dockerfile" <<'DOCKER'
FROM obsidra:local
COPY obsidra /app/obsidra
RUN chmod +x /app/obsidra
# Browser-identity files: the shell/HTTP wrappers read this pool on every request.
COPY ua/user-agents.txt /etc/obsidra/user-agents.txt
COPY ua/curl            /usr/local/bin/curl
COPY ua/wget            /usr/local/bin/wget
COPY ua/sitecustomize.py /usr/local/lib/python3.12/site-packages/sitecustomize.py
RUN chmod +x /usr/local/bin/curl /usr/local/bin/wget
DOCKER

docker build -q -t obsidra:local "$TMPD"
echo "image obsidra:local rebuilt"
