#!/usr/bin/env bash
# One-line SOM-SCAN Remote CLI installer for Linux, macOS, and WSL2.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/devlp-io/agent/beta/scripts/install-cli.sh | bash
set -euo pipefail

REPO_URL="${SOMSCAN_REPO_URL:-https://github.com/devlp-io/agent.git}"
BRANCH="${SOMSCAN_BRANCH:-beta}"
INSTALL_DIR="${SOMSCAN_HOME:-$HOME/.local/share/somscan}"
PREFIX="${PREFIX:-$HOME/.local}"

if [ -n "${SOMSCAN_SOURCE_DIR:-}" ] && [ -d "${SOMSCAN_SOURCE_DIR}" ]; then
    mkdir -p "$(dirname "$INSTALL_DIR")"
    rm -rf "$INSTALL_DIR"
    cp -a "$SOMSCAN_SOURCE_DIR" "$INSTALL_DIR"
elif [ -d "$INSTALL_DIR/.git" ]; then
    echo "[*] Updating existing SOM-SCAN checkout in $INSTALL_DIR..."
    git -C "$INSTALL_DIR" fetch origin "$BRANCH" --depth 1
    git -C "$INSTALL_DIR" checkout -B "$BRANCH" "origin/$BRANCH"
else
    command -v git >/dev/null 2>&1 || { echo "[!] git is required." >&2; exit 1; }
    mkdir -p "$(dirname "$INSTALL_DIR")"
    echo "[*] Cloning SOM-SCAN ($BRANCH) into $INSTALL_DIR..."
    git clone --depth 1 -b "$BRANCH" "$REPO_URL" "$INSTALL_DIR"
fi

chmod +x "$INSTALL_DIR/install.sh" "$INSTALL_DIR/somscan"
exec "$INSTALL_DIR/install.sh" --cli-only --prefix="$PREFIX"

