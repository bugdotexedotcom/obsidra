#!/bin/sh
# Obsidra supervisor start script (Linux / macOS / Docker ENTRYPOINT)
#
# Usage:
#   ./start.sh                       run in the foreground (Ctrl-C to stop)
#   nohup ./start.sh >obsidra.log 2>&1 &   keep running in the background
#   ./start.sh -addr :9000           extra arguments are passed through to obsidra unchanged
#
# It does exactly one thing: run obsidra, and after the process exits decide from its exit code whether to start it again.
#
#   0      user stopped it normally  → leave the loop
#   other  crash                    → rerun after a backoff (1→2→4... up to 60 seconds)
#
# This is a private build: upgrading means rebuilding and restarting, so the
# script does no downloading or binary swapping.
set -u

cd "$(dirname "$0")" || exit 1

BIN=./obsidra
[ -x "$BIN" ] || { echo "[obsidra] executable not found: $BIN" >&2; exit 1; }

MAX_DELAY=60

child=0
stopping=0

# Forward the stop signal to obsidra itself.
#
# This is required under Docker: docker stop only sends SIGTERM to PID 1 (this script),
# not to child processes. Without forwarding, obsidra never receives the signal, cannot
# shut down gracefully, and is hard-killed by SIGKILL after 10 seconds, cutting running
# tasks off mid-flight.
forward() {
	stopping=1
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
}
trap forward INT TERM

delay=1
while :; do
	"$BIN" "$@" &
	child=$!

	# A signal interrupts wait and makes it return >128. At that point the child is
	# still shutting down gracefully, so it must be waited on once more to get its
	# real exit code.
	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	child=0

	if [ "$stopping" -eq 1 ]; then
		echo "[obsidra] stopped"
		exit 0
	fi

	case "$code" in
		0)
			echo "[obsidra] exited normally"
			exit 0
			;;
		*)
			echo "[obsidra] exited abnormally (code=$code), restarting in ${delay}s" >&2
			sleep "$delay"
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
