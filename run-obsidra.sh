#!/bin/sh
# Launch Obsidra against DashScope (Alibaba Model Studio, OpenAI-compatible mode).
#
#   ./run-obsidra.sh                 # foreground, restarts on crash
#   nohup ./run-obsidra.sh >obsidra.log 2>&1 &
#
# The key is read from ~/.codex/dashscope.key (same credential DSH uses) so the
# two tools never drift apart. Override with DASHSCOPE_API_KEY if you rotate it.
set -u
cd "$(dirname "$0")" || exit 1

KEY_FILE="${DASHSCOPE_KEY_FILE:-$HOME/.codex/dashscope.key}"
if [ -n "${DASHSCOPE_API_KEY:-}" ]; then
	KEY="$DASHSCOPE_API_KEY"
elif [ -r "$KEY_FILE" ]; then
	KEY=$(tr -d '\n\r ' <"$KEY_FILE")
else
	echo "[obsidra] no DashScope key: set DASHSCOPE_API_KEY or $KEY_FILE" >&2
	exit 1
fi

export OPENAI_API_KEY="$KEY"
export OBSIDRA_LLM_PROVIDER=openai
export OBSIDRA_LLM_MODEL="${OBSIDRA_LLM_MODEL:-deepseek-v4.1-flash-1017}"
export OBSIDRA_LLM_BASE_URL="${OBSIDRA_LLM_BASE_URL:-https://dashscope-intl.aliyuncs.com/compatible-mode/v1}"

exec ./start.sh "$@"
