#!/usr/bin/env bash
# Idempotent ethical-hacking & security-assessment toolkit bootstrapper for SOM-SCAN.
# Skips any tool already present in PATH.
set -euo pipefail

export PATH="$HOME/go/bin:$HOME/.local/bin:$PATH"

APT_PKGS=()
check_apt() {
  local bin="$1" pkg="$2"
  if command -v "$bin" >/dev/null 2>&1; then
    echo "[toolkit] skip (installed): $bin"
  else
    APT_PKGS+=("$pkg")
  fi
}

check_apt curl curl
check_apt python3 python3
check_apt jq jq
check_apt whois whois
check_apt dig dnsutils
check_apt nmap nmap
check_apt sqlmap sqlmap
check_apt nikto nikto
check_apt whatweb whatweb
check_apt ffuf ffuf
check_apt gobuster gobuster

if [ "${#APT_PKGS[@]}" -gt 0 ]; then
  echo "[toolkit] installing missing apt packages: ${APT_PKGS[*]}"
  if command -v apt-get >/dev/null 2>&1; then
    if [ "$(id -u)" -eq 0 ]; then
      apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${APT_PKGS[@]}"
    elif command -v sudo >/dev/null 2>&1; then
      sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${APT_PKGS[@]}"
    else
      echo "[toolkit] please install manually: ${APT_PKGS[*]}"
    fi
  elif command -v brew >/dev/null 2>&1; then
    brew install "${APT_PKGS[@]}"
  fi
fi

install_go_tool() {
  local bin="$1" pkg="$2"
  if command -v "$bin" >/dev/null 2>&1; then
    echo "[toolkit] skip (installed): $bin"
  elif command -v go >/dev/null 2>&1; then
    echo "[toolkit] installing $bin via go install..."
    go install "$pkg" || echo "[toolkit] warn: failed to install $bin"
  else
    echo "[toolkit] missing $bin (go not installed)"
  fi
}

install_go_tool subfinder "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
install_go_tool httpx "github.com/projectdiscovery/httpx/cmd/httpx@latest"
install_go_tool dnsx "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
install_go_tool nuclei "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"

echo "[toolkit] ready."

