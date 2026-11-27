# SOM-SCAN — Autonomous Security Assessment Platform

SOM-SCAN is an autonomous security assessment and vulnerability validation platform built on the Go + Next.js architecture, authorized-assessment persona (`persona.md`), and CLI/TUI tooling.

> **Branch note:** SOM-SCAN platform lives on the `beta` branch. The original Python-only CLI/TUI implementation remains preserved on `main`.

---

## Quick Start — One-Line Clone & Start

### Option 1: Docker Compose (Recommended — Any OS with Docker)

Includes PostgreSQL, the embedded Go + Next.js server, and the full security toolkit (`nmap`, `nuclei`, `sqlmap`, `playwright`, etc.):

```bash
git clone -b beta https://github.com/devlp-io/agent.git somscan && cd somscan && printf "POSTGRES_USER=somscan\nPOSTGRES_PASSWORD=somscan_change_me\nPOSTGRES_DB=somscan\n" > .env && docker compose up -d --build && docker compose logs -f artex
```

### Option 2: Local Source Build (Linux / macOS / WSL2)

**Prerequisites:** Go 1.26+, Node.js 20+, PostgreSQL 16+ (or Docker for PostgreSQL).

```bash
git clone -b beta https://github.com/devlp-io/agent.git somscan && cd somscan && (cd web && npm ci --ignore-scripts && npm run build:static) && mkdir -p server/webui/dist && cp -r web/out/* server/webui/dist/ && go build -tags embedui -o dist/somscan-server ./cmd/artex && export ARTEX_PG_DSN="postgres://somscan:somscan_dev@127.0.0.1:5432/somscan?sslmode=disable" && ./dist/somscan-server --addr 127.0.0.1:8787 --proxy 127.0.0.1:8788 --exec-uid -1
```

If you need a quick local PostgreSQL instance via Docker before running `./dist/somscan-server`:

```bash
docker run -d --name somscan-pg -p 127.0.0.1:5432:5432 -e POSTGRES_USER=somscan -e POSTGRES_PASSWORD=somscan_dev -e POSTGRES_DB=somscan postgres:16-alpine
```

---

## First-Time Setup & Login

1. **Check the server log** for the one-time setup token:
   ```text
   [auth] no admin password is set. Setup token for the /setup page: <token>
   ```
2. **Open** http://127.0.0.1:8787/setup in your browser.
3. Paste the **setup token** and set an admin password (minimum 12 characters).
4. **Sign in** at http://127.0.0.1:8787/login with username `SOM-SCAN` and your password.
5. **Configure an LLM provider** under **System → LLM** (`/system/llm`) — supports Anthropic, OpenAI, DeepSeek, Gemini, OpenRouter, and Ollama-compatible endpoints.
6. **Start an assessment** from **Chat** (`/chat`) or **Tasks → New task** (`/function/tasks`).

---

## Configuration

- **Config file:** Copy `config.example.json` to `config.json` or `.env.example` to `.env`.
- **Database:** `ARTEX_PG_DSN` (or `ARTEX_PG_HOST`, `ARTEX_PG_PORT`, `ARTEX_PG_USER`, `ARTEX_PG_PASSWORD`, `ARTEX_PG_DBNAME`, `ARTEX_PG_SSLMODE`).
- **Persona:** `persona.md` is loaded automatically at runtime via `agent/persona.go` (override path with `SOMSCAN_PERSONA=/path/to/persona.md`, or disable with `SOMSCAN_PERSONA=off`).
- **Skills:** Built-in skills live in `skills/` (override with `ARTEX_SKILL_DIR`).
- **Baseline Toolkit Auto-Setup:** On startup, SOM-SCAN checks for core security-assessment binaries (`curl`, `python3`, `jq`, `whois`, `dig`, `nmap`, `sqlmap`, `nikto`, `whatweb`, `ffuf`, `gobuster`, `subfinder`, `httpx`, `dnsx`, `nuclei`), skips any already installed, and auto-installs missing ones when `apt-get` (root/passwordless `sudo`), `brew`, or `go` is available (set `SOMSCAN_AUTO_INSTALL_TOOLS=0` to disable, or run `./scripts/bootstrap-toolkit.sh`).
- **Keys & Data:** Signing/encryption keys (`jwt.key`, `secret.key`) are stored in `ARTEX_JWT_KEY_DIR` (separate from `--data` workspace files).

---

## Legacy CLI / TUI

The existing SOM-SCAN Python CLI/TUI (`somscan.py`, `tui.py`, `agent_v8.py`) is still available:

```bash
python3 somscan.py --help
python3 somscan.py gui start   # Launches dist/somscan-server if built
```

---

## License

Released under the GNU Affero General Public License v3.0 (AGPL-3.0). See [LICENSE](LICENSE).
