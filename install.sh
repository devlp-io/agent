#!/usr/bin/env bash
# SOM-SCAN installer for Linux, macOS, and WSL2.
# Links `somscan` onto PATH so `somscan`, `somscan web`, and CLI commands work globally.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${PREFIX:-$HOME/.local}"
BIN="$PREFIX/bin"

for a in "$@"; do
    case "$a" in
        --cli-only|--no-toolkits) ;; # kept for backwards compatibility
        --prefix=*) PREFIX="${a#*=}"; BIN="$PREFIX/bin" ;;
        -h|--help)
            echo "usage: ./install.sh [--prefix=/path]"
            exit 0 ;;
    esac
done

echo "========================================================"
echo "  SOM-SCAN installer"
echo "  repo: $DIR"
echo "========================================================"

PY_SYS="$(command -v python3 || command -v python || true)"
[ -n "$PY_SYS" ] || { echo "[!] Python 3.10+ is required." >&2; exit 1; }
"$PY_SYS" -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" || {
    echo "[!] Python 3.10+ is required." >&2
    exit 1
}

mkdir -p "$BIN"
ln -sf "$DIR/somscan" "$BIN/somscan"
chmod +x "$DIR/somscan" "$BIN/somscan" 2>/dev/null || true

add_path() {
    local rc="$1"
    [ -f "$rc" ] || return 0
    grep -q "SOM-SCAN PATH" "$rc" 2>/dev/null && return 0
    printf '\n# SOM-SCAN PATH\nexport PATH="%s:$PATH"\n' "$BIN" >> "$rc"
}

case ":$PATH:" in
    *":$BIN:"*) ;;
    *)
        add_path "$HOME/.bashrc"
        add_path "$HOME/.zshrc"
        add_path "$HOME/.profile"
        ;;
esac

echo
echo "[✓] installed: $BIN/somscan"
echo "    somscan            prepare & start DB + Go backend + Next.js web"
echo "    somscan web        start Next.js web dev server only"
echo "    somscan connect    connect remote CLI with an admin token"
echo "    somscan login      authenticate remote CLI"
echo
echo "If 'somscan' is not found, open a new terminal or run:"
echo "    export PATH=\"$BIN:\$PATH\""
