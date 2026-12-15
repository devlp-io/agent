#!/usr/bin/env bash
set -euo pipefail

export PATH="/home/devlp/.local/bin:/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin:$PATH"
REPO_DIR="/mnt/c/Users/cxc/projects/agent"
DEV_DIR="${HOME}/.somscan-dev"
LOG_FILE="${DEV_DIR}/autostart.log"
LOCK_FILE="/tmp/somscan-autostart.lock"

mkdir -p "${DEV_DIR}"

exec 9>"${LOCK_FILE}"
if ! flock -n 9; then
  echo "[$(date -Iseconds)] auto-start already running, skipping" >> "${LOG_FILE}"
  exit 0
fi

log() {
  echo "[$(date -Iseconds)] $*" | tee -a "${LOG_FILE}"
}

log "=== SOM-SCAN auto-start initiated ==="

# 1. Wait up to 90s for Docker / somscan-pg to be ready (Docker Desktop may still be starting after boot)
for i in $(seq 1 45); do
  if docker start somscan-pg >/dev/null 2>&1 && docker exec somscan-pg pg_isready -U somscan >/dev/null 2>&1; then
    log "PostgreSQL (somscan-pg) ready."
    break
  fi
  if [ "$i" -eq 45 ]; then
    log "ERROR: PostgreSQL (somscan-pg) did not become ready within 90s."
    exit 1
  fi
  sleep 2
done

# 2. Ensure somscan-server is running locally on 127.0.0.1:8787
if ! curl -sf http://127.0.0.1:8787/api/health >/dev/null 2>&1; then
  pkill -f '[s]omscan-server' >/dev/null 2>&1 || true
  sed -i 's/\r$//' "${REPO_DIR}/scripts/start-dev.sh"
  chmod +x "${REPO_DIR}/scripts/start-dev.sh"
  setsid "${REPO_DIR}/scripts/start-dev.sh" > "${DEV_DIR}/server.log" 2>&1 < /dev/null &
  for i in $(seq 1 30); do
    if curl -sf http://127.0.0.1:8787/api/health >/dev/null 2>&1; then
      log "somscan-server healthy on http://127.0.0.1:8787"
      break
    fi
    sleep 1
  done
else
  log "somscan-server already running on http://127.0.0.1:8787"
fi

# 3. Ensure cloudflared quick tunnel is running and extract public URL
if ! pgrep -f '[c]loudflared tunnel' >/dev/null 2>&1; then
  rm -f "${DEV_DIR}/cloudflared.log"
  setsid "${HOME}/.local/bin/cloudflared" tunnel --no-autoupdate --url http://127.0.0.1:8787 > "${DEV_DIR}/cloudflared.log" 2>&1 < /dev/null &
fi

TUNNEL=""
for i in $(seq 1 30); do
  TUNNEL=$(grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' "${DEV_DIR}/cloudflared.log" 2>/dev/null | head -n 1 || true)
  if [ -n "${TUNNEL}" ] && curl -sf "${TUNNEL}/api/health" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

if [ -z "${TUNNEL}" ]; then
  log "ERROR: cloudflared tunnel URL did not appear in ${DEV_DIR}/cloudflared.log"
  exit 1
fi
log "Cloudflare tunnel live: ${TUNNEL}"

# 4. Sync Vercel Production NEXT_PUBLIC_API_BASE_URL & redeploy if tunnel changed
LAST_URL=""
if [ -f "${DEV_DIR}/last_tunnel_url" ]; then
  LAST_URL=$(cat "${DEV_DIR}/last_tunnel_url" 2>/dev/null || true)
fi

if [ "${TUNNEL}" != "${LAST_URL}" ]; then
  log "Updating Vercel Production NEXT_PUBLIC_API_BASE_URL -> ${TUNNEL}"
  cd "${REPO_DIR}/web"
  vercel env rm NEXT_PUBLIC_API_BASE_URL production -y >/dev/null 2>&1 || true
  printf '%s' "${TUNNEL}" | vercel env add NEXT_PUBLIC_API_BASE_URL production >> "${LOG_FILE}" 2>&1
  vercel --prod --yes >> "${LOG_FILE}" 2>&1
  printf '%s' "${TUNNEL}" > "${DEV_DIR}/last_tunnel_url"
  log "Vercel production deployed -> https://somscan.vercel.app"
else
  log "Vercel already synced with tunnel ${TUNNEL}"
fi

log "=== SOM-SCAN auto-start complete ==="
