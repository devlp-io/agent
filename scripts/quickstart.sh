#!/usr/bin/env bash
# One-line SOM-SCAN Platform builder & starter (PostgreSQL + Embedded UI + Go Server).
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$DIR"

DATA_DIR="${SOMSCAN_DATA_DIR:-$HOME/.somscan/data}"
KEY_DIR="${ARTEX_JWT_KEY_DIR:-$HOME/.somscan/keys}"
ADDR="${SOMSCAN_ADDR:-127.0.0.1:8787}"
PROXY_ADDR="${SOMSCAN_PROXY_ADDR:-127.0.0.1:8788}"

mkdir -p "$DATA_DIR" "$KEY_DIR" "$DIR/dist" "$DIR/server/webui/dist"

# 1. Start PostgreSQL via Docker if ARTEX_PG_DSN is not already set
if [ -z "${ARTEX_PG_DSN:-}" ]; then
    command -v docker >/dev/null 2>&1 || {
        echo "[!] Set ARTEX_PG_DSN or install Docker to auto-start PostgreSQL." >&2
        exit 1
    }
    if docker ps -a --format '{{.Names}}' | grep -qx 'somscan-pg'; then
        docker start somscan-pg >/dev/null
    else
        docker run -d --name somscan-pg -p 127.0.0.1:5432:5432 \
            -e POSTGRES_USER=somscan -e POSTGRES_PASSWORD=somscan_dev -e POSTGRES_DB=somscan \
            postgres:16-alpine >/dev/null
    fi
    for _ in $(seq 1 20); do
        docker exec somscan-pg pg_isready -U somscan >/dev/null 2>&1 && break
        sleep 0.5
    done
    export ARTEX_PG_DSN="postgres://somscan:somscan_dev@127.0.0.1:5432/somscan?sslmode=disable"
fi

# 2. Build static frontend + Go server if not already built (or if SOMSCAN_REBUILD=1)
if [ "${SOMSCAN_REBUILD:-0}" = "1" ] || [ ! -x "$DIR/dist/somscan-server" ]; then
    (cd "$DIR/web" && npm ci --ignore-scripts && npm run build:static)
    rm -rf "$DIR/server/webui/dist"/*
    cp -r "$DIR/web/out/"* "$DIR/server/webui/dist/"
    go build -tags embedui -o "$DIR/dist/somscan-server" ./cmd/artex
fi

export ARTEX_JWT_KEY_DIR="$KEY_DIR"
export ARTEX_SKILL_DIR="${ARTEX_SKILL_DIR:-$DIR/skills}"
export SOMSCAN_PERSONA="${SOMSCAN_PERSONA:-$DIR/persona.md}"
export SOMSCAN_PAYMENT_SANDBOX="${SOMSCAN_PAYMENT_SANDBOX:-1}"
export SOMSCAN_CORS_ORIGINS="${SOMSCAN_CORS_ORIGINS:-https://somscan.vercel.app,http://localhost:3000}"

echo "[*] Starting SOM-SCAN server on http://$ADDR (default admin: devlp / 11lp)"
exec "$DIR/dist/somscan-server" \
    --addr "$ADDR" \
    --data "$DATA_DIR" \
    --proxy "$PROXY_ADDR" \
    --exec-uid -1

