# SOM-SCAN — Autonomous Security Assessment Platform

SOM-SCAN is an autonomous security assessment and vulnerability validation platform built on the Go backend (`cmd/artex`, `server/`, `agent/`, `db/`), Next.js frontend (`web/`), and remote CLI (`somscan.py`, `core/remote_cli.py`).

> **Branch note:** The current SOM-SCAN platform lives on the `beta` branch.

---

## Project Structure

```text
├── agent/          # Planner, adaptive complexity classifier, workers, tools, compaction
├── cmd/artex/      # Go server entrypoint (migrations, API, embedded or proxied UI)
├── config/         # Server & environment configuration
├── core/           # Remote CLI client & multi-user profile manager (stdlib Python)
├── db/             # PostgreSQL store, usage/cost ledger, and SQL migrations (db/migrations/)
├── server/         # HTTP API, auth (Firebase + local JWT), billing hooks, orchestration
├── skills/         # Built-in security assessment skills
├── web/            # Next.js frontend (Light & Blue SOM-SCAN UI, Admin Console, i18n)
├── scripts/        # One-line CLI installer, quickstart, backup & verification scripts
├── Dockerfile      # Multi-stage container build (frontend + Go backend + security tools)
├── cloudbuild.yaml # Google Cloud Run build & deploy pipeline
├── firebase.json   # Firebase & Firestore rules/indexes configuration
└── DEPLOYMENT.md   # Production deployment guide (Firebase, Cloud Run, Stripe, Vercel)
```

---

## Installation per Device

### Ubuntu / Debian / WSL2 (Recommended)

**Prerequisites:** `git`, `python3` (3.10+); `somscan` automatically checks and installs missing `go`, `nodejs`/`npm`, and `postgresql` (or reuses Docker) on first run.

```bash
git clone -b beta https://github.com/devlp-io/agent.git SOM-SCAN
cd SOM-SCAN
./install.sh          # optional: puts `somscan` on your PATH
somscan               # or ./somscan from the repo root
```

### macOS

**Prerequisites:** [Homebrew](https://brew.sh) + `git` + `python3` (3.10+).

```bash
git clone -b beta https://github.com/devlp-io/agent.git SOM-SCAN
cd SOM-SCAN
./install.sh          # optional: puts `somscan` on your PATH
somscan               # or ./somscan from the repo root
```

### Windows

- **Full stack (`somscan`):** Uses **WSL2 (Ubuntu)** automatically when invoked from PowerShell/cmd (`somscan.bat` delegates to WSL2), or run directly inside your WSL2 Ubuntu terminal using the Ubuntu instructions above.
- **Web-only or Remote CLI (native Windows, no WSL required):** Requires Node.js 20+ (for `somscan web`) or Python 3.10+ (for remote CLI):

```powershell
git clone -b beta https://github.com/devlp-io/agent.git SOM-SCAN
cd SOM-SCAN
.\install.ps1         # optional: adds `somscan` to your Windows User PATH
.\somscan.bat web     # web-only dev server (or `somscan web` after opening a new terminal)
```

### Remote CLI Only (Connect to an Existing SOM-SCAN Server)

Installs only the lightweight Python stdlib CLI (`connect`, `login`, `profiles`, `switch`, `status`, `devices`, `tasks`) on Linux, macOS, or WSL2 — no Go, Node.js, or PostgreSQL needed:

```bash
curl -fsSL https://raw.githubusercontent.com/devlp-io/agent/beta/scripts/install-cli.sh | bash
somscan connect --api http://127.0.0.1:8787 --token <CONNECT_TOKEN>
```

---

## Startup Modes

### Full Local Development Stack (`somscan`)

```bash
somscan
```

Automatically checks prerequisites, creates `.env` from `.env.example` (never overwrites an existing `.env`), starts/initializes PostgreSQL (`somscan-pg` Docker container or local PostgreSQL service), applies SQL migrations on backend startup, installs `web/node_modules` if missing, and starts:

- **Frontend (Next.js):** `http://localhost:3000`
- **Backend (Go + Proxy):** `http://127.0.0.1:8787` (proxy `127.0.0.1:8788`)
- **Default seeded admin:** username `devlp` / password `11lp`

### Web-Only Development Mode (`somscan web`)

```bash
somscan web
```

Checks Node.js/npm, installs `web/node_modules` if missing, ensures `web/.env.local` exists, and starts **only** the Next.js dev server at `http://localhost:3000` without starting PostgreSQL or the Go backend.

> **Note:** In dev mode, `/api/*` requests proxy to `http://localhost:8787` (override with `AUTOPENTEST_API`). If you want to preview the UI without running the backend, set `NEXT_PUBLIC_MOCK=1` in `web/.env.local`.

### Stopping the Servers

- Press **`Ctrl-C`** in the terminal running `somscan` or `somscan web` for graceful shutdown of both backend and frontend.
- If using background mode (`somscan gui start`), stop it with `somscan gui stop`.

---

## Environment Variables & Local Database

- Copy `.env.example` to `.env` (created automatically on first `somscan` run; never overwritten).
- **PostgreSQL:** Configured via `ARTEX_PG_DSN` (default: `postgres://somscan:somscan_dev@127.0.0.1:5432/somscan?sslmode=disable`). SQL migrations in `db/migrations/` run automatically and idempotently when the Go backend starts.
- **Optional integrations** (not required to run locally):
  - `FIREBASE_PROJECT_ID` / `NEXT_PUBLIC_FIREBASE_*` (Firebase Authentication)
  - `STRIPE_SECRET_KEY` / `STRIPE_WEBHOOK_SECRET` (set `SOMSCAN_PAYMENT_SANDBOX=1` for local billing testing)
  - `SOMSCAN_PERSONA` (defaults to `persona.md`)

---

## Troubleshooting

- **`somscan: command not found`:** Run `./somscan` from the repository root, or run `./install.sh` and open a new terminal (or `export PATH="$HOME/.local/bin:$PATH"`).
- **PostgreSQL connection error:** Ensure Docker is running (`docker start somscan-pg`) or local PostgreSQL is started (`sudo service postgresql start` / `brew services start postgresql@16`), or set `ARTEX_PG_DSN` in `.env`.
- **Port `8787` or `3000` already in use:** `somscan` detects already-running local services and reuses them; stop old processes or set `SOMSCAN_WEB_PORT=3001`.

---

## Production Deployment

For production deployment with **Firebase**, **Google Cloud Run** (`cloudbuild.yaml`), **PostgreSQL**, **Stripe**, and **Vercel** (`web/vercel.json`), see [`DEPLOYMENT.md`](DEPLOYMENT.md).

---

## License

Released under the GNU Affero General Public License v3.0 (AGPL-3.0). See [LICENSE](LICENSE).
