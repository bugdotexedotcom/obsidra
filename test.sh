#!/usr/bin/env bash
# Test-suite entry point.
#
# Requires OBSIDRA_PG_DSN: most packages need PostgreSQL, and they fail (rather
# than skip) when it is not configured.
#
# Packages may run in parallel. They share one database, but the schema is
# versioned (db/migrate.go), so only the first open applies the locking DDL and
# later opens take no table locks - a concurrent open can no longer deadlock
# another package's transactions. Before that fix this script ran -p 1 to hide
# the deadlocks.
#
# Usage:
#   ./test.sh                 # everything
#   ./test.sh ./browser ./db  # selected packages
#   ./test.sh -race ./browser
set -euo pipefail

if [ -z "${OBSIDRA_PG_DSN:-}" ]; then
	cat >&2 <<'MSG'
test.sh: OBSIDRA_PG_DSN is not set.

Most packages need PostgreSQL and fail without it. Either:
  - export OBSIDRA_PG_DSN=postgres://user:pass@host:5432/db?sslmode=disable, or
  - run this from the compose network, e.g.
      docker compose run --rm --entrypoint ./test.sh obsidra
MSG
	exit 2
fi

pkgs=()
if [ "$#" -eq 0 ]; then
	pkgs=(./...)
else
	pkgs=("$@")
fi

exec go test -count=1 "${pkgs[@]}"
