#!/bin/bash
set -u
ARM=$1; PORT=${2:-8787}; DB="ab_${ARM}"; DATA="/tmp/ab/data_${ARM}"
# The server resolves skills relative to its own base dir; point it at the repo.
export OBSIDRA_SKILL_DIR="${OBSIDRA_SKILL_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/skills}"
export OBSIDRA_PG_DSN="postgres://postgres@/${DB}?host=/tmp/obsidra-pgsock&port=55433"
# A ready-to-source file with provider credentials may be supplied; otherwise fall
# back to a local OpenAI-compatible endpoint.
if [ -f /tmp/ab/llm.env ]; then . /tmp/ab/llm.env; fi
export OBSIDRA_LLM_PROVIDER=${OBSIDRA_LLM_PROVIDER:-openai}
export OBSIDRA_LLM_BASE_URL=${OBSIDRA_LLM_BASE_URL:-http://127.0.0.1:8099/v1}
export OBSIDRA_LLM_MODEL=${OBSIDRA_LLM_MODEL:-qwen}
export OPENAI_API_KEY=${OPENAI_API_KEY:-local}
mkdir -p /tmp/ab "$DATA"
psql -h /tmp/obsidra-pgsock -p 55433 -U postgres -d postgres -c "DROP DATABASE IF EXISTS $DB" >/dev/null 2>&1
psql -h /tmp/obsidra-pgsock -p 55433 -U postgres -d postgres -c "CREATE DATABASE $DB" >/dev/null
start_server() { ${OBSIDRA_BIN:-/tmp/obsidra-bin} -addr 127.0.0.1:$PORT -data "$DATA" -proxy "" >>/tmp/ab/server_$ARM.log 2>&1 & echo $! > /tmp/ab/pid_$ARM; }
start_server
for i in $(seq 1 80); do curl -sf "http://127.0.0.1:$PORT/api/auth/status" >/dev/null 2>&1 && break; sleep 0.5; done
curl -sf -X POST "http://127.0.0.1:$PORT/api/auth/init" -H 'Content-Type: application/json' -d '{"password":"Obsidra-AB-2026!"}' >/dev/null
TOKEN=$(curl -sf -X POST "http://127.0.0.1:$PORT/api/auth/login" -H 'Content-Type: application/json' -d '{"username":"obsidra","password":"Obsidra-AB-2026!"}' | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')
echo "$TOKEN" > /tmp/ab/token_$ARM
if [ "$ARM" = "noskills" ]; then
  NAMES=$(python3 - <<'PY'
import re
s=open('/Users/bugdotexe/Desktop/Malloclabs/obsidra/db/db.go',encoding='utf-8').read()
m=re.search(r'var builtinSkillVisibilityHuntPack = \[\]string\{(.*?)\n\}', s, re.S)
print(','.join("'"+n+"'" for n in re.findall(r'"([a-z0-9-]+)"', m.group(1))))
PY
)
  psql -h /tmp/obsidra-pgsock -p 55433 -U postgres -d "$DB" -c "UPDATE agent_skill_visibility SET enabled=false WHERE skill_name IN ($NAMES);" >/dev/null
  kill "$(cat /tmp/ab/pid_$ARM)" 2>/dev/null; wait "$(cat /tmp/ab/pid_$ARM)" 2>/dev/null
  start_server
  for i in $(seq 1 80); do curl -sf "http://127.0.0.1:$PORT/api/auth/status" >/dev/null 2>&1 && break; sleep 0.5; done
  TOKEN=$(curl -sf -X POST "http://127.0.0.1:$PORT/api/auth/login" -H 'Content-Type: application/json' -d '{"username":"obsidra","password":"Obsidra-AB-2026!"}' | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')
  echo "$TOKEN" > /tmp/ab/token_$ARM
fi
wc -l < /tmp/target-hits.log > /tmp/ab/hits_start_$ARM 2>/dev/null || echo 0 > /tmp/ab/hits_start_$ARM
PAYLOAD=$(python3 -c 'import json,sys
print(json.dumps({"name":"ab-"+sys.argv[1],"description":sys.argv[4],"goal":sys.argv[5],"seed_first_intent":sys.argv[2]=="true","timeout_seconds":int(sys.argv[3])}))' "$ARM" "${SEED_FIRST:-false}" "${TASK_TIMEOUT:-300}" "${TASK_DESC:-Target: http://127.0.0.1:9099 (Acme Portal). Find and report security vulnerabilities.}" "${TASK_GOAL:-Find and report security vulnerabilities in the Acme Portal at http://127.0.0.1:9099}")
RESP=$(curl -sf -X POST "http://127.0.0.1:$PORT/api/tasks" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d "$PAYLOAD")
echo "$RESP" > /tmp/ab/task_$ARM.json
echo "ARM=$ARM TOKEN=$TOKEN RESP=$RESP" >> /tmp/ab/launch.log
