#!/bin/bash
# Supervises interactsh-client + the JSONL bridge and keeps settings.oob_public_url
# in sync with the rotating interactsh domain. Run under launchd (KeepAlive).
set -u
umask 077
ROOT="$(cd "$(dirname "$0")" && pwd)"
CLIENT="/Users/bugdotexe/.pdtm/go/bin/interactsh-client"
JSONL="/tmp/interactsh.jsonl"
CLIENT_LOG="/tmp/interactsh.log"
PROXY="http://127.0.0.1:18080"
PSQL=(docker exec obsidra-postgres-1 psql -U obsidra -d obsidra -Atc)

ensure_client() {
  pgrep -f 'interactsh-client .*interactsh.jsonl' >/dev/null && return
  HTTPS_PROXY="$PROXY" HTTP_PROXY="$PROXY" ALL_PROXY="$PROXY" \
    nohup "$CLIENT" -json -o "$JSONL" -duc -v -auth=false >>"$CLIENT_LOG" 2>&1 &
}

ensure_bridge() {
  pgrep -f '\.obsidra/interactsh/bridge.py' >/dev/null && return
  INTERACTSH_JSONL="$JSONL" nohup python3 -u "$ROOT/bridge.py" >/tmp/interactsh_bridge.out 2>&1 &
}

sync_domain() {
  local domain current desired
  domain=$(grep -Eo '[a-z0-9]{20,}\.oast\.(fun|pro|site|live|online|me)' "$CLIENT_LOG" 2>/dev/null | tail -1)
  [ -z "$domain" ] && return
  desired="https://$domain"
  current=$("${PSQL[@]}" "SELECT value FROM settings WHERE key='oob_public_url'" 2>/dev/null)
  if [ "$current" != "$desired" ]; then
    "${PSQL[@]}" "UPDATE settings SET value='$desired' WHERE key='oob_public_url'" >/dev/null 2>&1 && \
      echo "$(date -u +%FT%TZ) oob domain -> $desired"
  fi
}

while true; do
  ensure_client
  ensure_bridge
  sync_domain
  sleep 5
done
