#!/usr/bin/env bash
set -e

# Ensure PostgreSQL container is running
docker start somscan-pg >/dev/null 2>&1 || true
timeout=20
while [ $timeout -gt 0 ]; do
  docker exec somscan-pg pg_isready -U somscan >/dev/null 2>&1 && break
  sleep 0.5
  timeout=$((timeout-1))
done

HOME_DIR="$HOME"
REPO_DIR="/mnt/c/Users/cxc/projects/agent"

export ARTEX_PG_DSN="postgres://somscan:somscan_dev@127.0.0.1:5432/somscan?sslmode=disable"
export ARTEX_JWT_KEY_DIR="${HOME_DIR}/.somscan-dev/keys"
export ARTEX_SKILL_DIR="${REPO_DIR}/skills"
export SOMSCAN_PERSONA="${REPO_DIR}/persona.md"
export SOMSCAN_PAYMENT_SANDBOX="1"
export SOMSCAN_CORS_ORIGINS="https://somscan.vercel.app,http://localhost:3000"
export FIREBASE_PROJECT_ID="somscan-28602"

exec "${REPO_DIR}/dist/somscan-server" \
  --addr 127.0.0.1:8787 \
  --data "${HOME_DIR}/.somscan-dev/data" \
  --proxy 127.0.0.1:8788 \
  --exec-uid -1
