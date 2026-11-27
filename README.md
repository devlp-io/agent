# SOM-SCAN — Autonomous Security Assessment Platform

SOM-SCAN is an autonomous security assessment and vulnerability validation platform built on the Go + Next.js architecture, authorized-assessment persona (`persona.md`), and CLI/TUI tooling.

> **Branch note:** SOM-SCAN platform lives on the `beta` branch. The original Python-only CLI/TUI implementation remains preserved on `main`.

---

## Quick Start — One-Line Install & Start

### Option 1: Remote CLI Only (Connect to an Existing SOM-SCAN Server)

Installs the `somscan` CLI (`connect`, `login`, `profiles`, `switch`, `status`, `devices`, `tasks`) in seconds using Python 3.10+ (no Go, Node.js, or Docker required):

**Linux / macOS / WSL2:**
```bash
curl -fsSL https://raw.githubusercontent.com/devlp-io/agent/beta/scripts/install-cli.sh | bash
```

**Windows (PowerShell):**
```powershell
git clone -b beta https://github.com/devlp-io/agent.git somscan; cd somscan; python somscan.py --help
```

Connect and manage multiple users on the same computer:

```bash
somscan connect --api http://127.0.0.1:8787 --token <CONNECT_TOKEN>
somscan login --api http://127.0.0.1:8787 --username devlp
somscan profiles          # list all connected user profiles
somscan switch <profile>  # switch active user
somscan whoami            # show active user & server
somscan status            # show credit balance & devices
somscan devices           # list or --revoke <id>
```

### Option 2: Full Platform (Local Source Build — Linux / macOS / WSL2)

**Prerequisites:** Go 1.26+, Node.js 20+, Docker (or PostgreSQL 16+ via `ARTEX_PG_DSN`).

```bash
git clone -b beta https://github.com/devlp-io/agent.git somscan && cd somscan && bash scripts/quickstart.sh
```

### Option 3: Docker Compose (Any OS with Docker)

Includes PostgreSQL, the embedded Go + Next.js server, and the full security toolkit (`nmap`, `nuclei`, `sqlmap`, `playwright`, etc.):

```bash
git clone -b beta https://github.com/devlp-io/agent.git somscan && cd somscan && printf "POSTGRES_USER=somscan\nPOSTGRES_PASSWORD=somscan_change_me\nPOSTGRES_DB=somscan\n" > .env && docker compose up -d --build && docker compose logs -f artex
```

---

## First-Time Setup & Login

1. **Open** http://127.0.0.1:8787/login in your browser.
2. **Sign in** with the seeded admin account: username **`devlp`**, password **`11lp`** (you can change the password or create additional users under **Admin Console → Users**).
3. **Configure an LLM provider** under **System → LLM** (`/system/llm`) — supports Anthropic, OpenAI, DeepSeek, Gemini, OpenRouter, and Ollama-compatible endpoints.
4. **Start an assessment** from **Chat** (`/chat`) or **Tasks → New task** (`/function/tasks`).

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
