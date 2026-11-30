#!/usr/bin/env bash
# Obsidra update script: ① Docker update (pull the new image and rebuild)  ② local build update (rebuild the binary)
# Paired with install.sh: install handles the first deployment, update handles upgrading to a new version.
# No manual DB migration is needed -- obsidra idempotently re-runs schema.sql on every start (with ADD COLUMN/CREATE
# INDEX IF NOT EXISTS), so "restart is migration". Data (the pgdata volume, ./data, ./skills) is untouched.
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }

# ── optional: sync the repository to the latest code (this is how compose/scripts/local build sources get updated) ───────
sync_repo(){
  [ -d .git ] && command -v git >/dev/null 2>&1 || { warn "not a git working copy, skipping git pull"; return; }
  [ "$(ask 'Pull the latest code (git pull --ff-only)? (y/n)' y)" = y ] || return
  if ! git pull --ff-only; then
    warn "git pull could not fast-forward (local changes or a diverged branch) -- resolve it manually and retry; continuing with the current code"
  fi
}

# ── ① Docker update ───────────────────────────────
update_docker(){
  command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 \
    || die "docker / docker compose not detected, deploy first with ./install.sh"
  [ -f .env ] || die ".env not found, run ./install.sh first to complete the initial deployment"

  # optional: upgrade to a specific version tag (leave empty to keep OBSIDRA_TAG from .env, default latest)
  local tag; tag="$(ask 'Target image tag (Enter to keep .env / latest)' '')"
  if [ -n "$tag" ]; then
    if grep -q '^OBSIDRA_TAG=' .env; then
      sed -i.bak "s|^OBSIDRA_TAG=.*|OBSIDRA_TAG=${tag}|" .env && rm -f .env.bak
    else
      printf '\nOBSIDRA_TAG=%s\n' "$tag" >> .env
    fi
    ok "OBSIDRA_TAG set to ${tag}"
  fi

  # Only touch obsidra: postgres is pinned to 16-alpine and does not need to be upgraded along
  # (pulling it just wastes bandwidth, and a major version bump carries compatibility risk).
  # obsidra declares depends_on postgres, so `up` with the service name starts pg if it is not
  # running, and leaves an already-running one in place without recreating it.
  info "Pulling the new image (obsidra only)..."
  docker compose pull obsidra
  info "Recreating and starting (schema is migrated automatically when obsidra restarts)..."
  docker compose up -d obsidra
  ok "Update complete → http://localhost:8787"
  info "View logs: docker compose logs -f obsidra"
  info "Clean up old images (optional): docker image prune -f"
}

# ── ② local build update ──────────────────────────────
update_local(){
  command -v go >/dev/null 2>&1 || die "Go not detected (>=1.26): https://go.dev/dl/"
  [ -f config.json ] || warn "config.json not found -- use ./install.sh if this is the first deployment"
  ok "Go: $(go version)"

  if command -v npm >/dev/null 2>&1; then
    info "Rebuilding frontend static artifacts..."
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && cp -r web/out server/webui/dist
    info "Recompiling the embedded single binary..."
    CGO_ENABLED=0 go build -tags embedui -trimpath -o obsidra ./cmd/obsidra
  else
    warn "npm not detected: compiling the backend **without the embedded frontend** (run npm run dev separately for the frontend)"
    CGO_ENABLED=0 go build -o obsidra ./cmd/obsidra
  fi
  ok "Build complete → ./obsidra"
  warn "Restart the running obsidra process for it to take effect (the schema migrates automatically on restart)"
}

echo "=============================="
echo "  Obsidra update"
echo "  1) Docker update (pull the new image and rebuild)"
echo "  2) Local update (rebuild with go)"
echo "=============================="
case "$(ask 'Choose' 1)" in
  1) sync_repo; update_docker ;;
  2) sync_repo; update_local ;;
  *) die "Invalid choice" ;;
esac
