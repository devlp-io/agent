#!/usr/bin/env python3
"""
somscan — CLI & runtime entrypoint for the SOM-SCAN Security Assessment Platform.

Usage:
    somscan                     # Install/check prerequisites, start DB + backend + frontend
    somscan web                 # Start frontend web dev server only
    somscan gui [start|stop|status]
    somscan connect --token <tok> [--api <url>] [--profile <name>]
    somscan login [--username <u>] [--email <e>] [--api <url>]
    somscan profiles | switch <p> | whoami | status | devices | tasks | logout
"""
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import time
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from core.version import get_full_version


def _gui_home() -> pathlib.Path:
    d = pathlib.Path.home() / ".somscan"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _gui_healthy(host: str, port: int, timeout: float = 0.6) -> bool:
    for path in ("/api/health",):
        try:
            with urllib.request.urlopen(f"http://{host}:{port}{path}", timeout=timeout) as r:
                if 200 <= getattr(r, "status", 0) < 500:
                    return True
        except Exception:
            pass
    return False


def _gui_pid() -> int | None:
    try:
        return int((_gui_home() / "gui.pid").read_text().strip())
    except Exception:
        return None


def run_gui(args: list[str]) -> int:
    """`somscan gui` — start/stop/status for the Go backend + embedded Next.js UI."""
    host = "127.0.0.1"
    port = int(os.environ.get("SOMSCAN_PORT", "8787"))
    open_browser = True
    sub = args[0].lower() if args else ""
    flags = args[1:] if sub in ("start", "run", "serve", "stop", "kill", "status") else args
    it = iter(flags)
    for a in it:
        if a in ("--port", "-p"):
            port = int(next(it))
        elif a.startswith("--port="):
            port = int(a.split("=", 1)[1])
        elif a == "--host":
            host = next(it)
        elif a.startswith("--host="):
            host = a.split("=", 1)[1]
        elif a in ("--no-open", "-n"):
            open_browser = False

    if sub in ("stop", "kill"):
        pid = _gui_pid()
        if not pid:
            print("[gui] no pid file — nothing to stop")
            return 0
        try:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/PID", str(pid), "/F"],
                    check=False,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            else:
                os.kill(pid, signal.SIGTERM)
            print(f"[gui] stopped pid {pid}")
        except Exception as e:
            print(f"[gui] could not stop pid {pid}: {e}")
        try:
            (_gui_home() / "gui.pid").unlink()
        except Exception:
            pass
        return 0

    if sub == "status":
        pid = _gui_pid()
        alive = _gui_healthy(host, port)
        print(
            f"[gui] {'running' if alive else 'not running'}"
            + (f" · pid {pid}" if pid else "")
            + f" · http://{host}:{port}"
        )
        return 0 if alive else 1

    browse_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    if _gui_healthy(browse_host, port):
        print(f"[gui] already running · http://{browse_host}:{port}")
        return 0

    go_bin = None
    for cand in (
        HERE / "dist" / ("somscan-server.exe" if os.name == "nt" else "somscan-server"),
        HERE / "dist" / ("artex.exe" if os.name == "nt" else "artex"),
    ):
        if cand.exists():
            go_bin = str(cand)
            break

    go_exe = shutil.which("go")
    env = os.environ.copy()
    env.setdefault("SOMSCAN_PERSONA", str(HERE / "persona.md"))
    env.setdefault("ARTEX_SKILL_DIR", str(HERE / "skills"))
    env.setdefault("ARTEX_JWT_KEY_DIR", str(_gui_home() / "keys"))
    data_dir = _gui_home() / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    pathlib.Path(env["ARTEX_JWT_KEY_DIR"]).mkdir(parents=True, exist_ok=True)

    if go_bin:
        cmd = [go_bin, "--addr", f"{host}:{port}", "--data", str(data_dir), "--exec-uid", "-1"]
    elif go_exe and (HERE / "cmd" / "artex" / "main.go").exists():
        tags = ["-tags", "embedui"] if (HERE / "server" / "webui" / "dist" / "index.html").exists() else []
        cmd = [go_exe, "run", *tags, "./cmd/artex", "--addr", f"{host}:{port}", "--data", str(data_dir), "--exec-uid", "-1"]
    else:
        print("[gui] neither dist/somscan-server nor Go toolchain is available. Run `somscan` from repo root first.", file=sys.stderr)
        return 1

    log_path = _gui_home() / "gui.log"
    with open(log_path, "ab") as logf:
        proc = subprocess.Popen(cmd, cwd=str(HERE), env=env, stdout=logf, stderr=subprocess.STDOUT)
    (_gui_home() / "gui.pid").write_text(str(proc.pid))

    for _ in range(40):
        if _gui_healthy(browse_host, port):
            url = f"http://{browse_host}:{port}"
            print(f"[gui] ready · {url} (pid {proc.pid}, log {log_path})")
            if open_browser:
                try:
                    import webbrowser
                    webbrowser.open(url)
                except Exception:
                    pass
            return 0
        if proc.poll() is not None:
            print(f"[gui] exited early (code {proc.returncode}); check {log_path}", file=sys.stderr)
            return 1
        time.sleep(0.5)

    print(f"[gui] timed out waiting for health check; check {log_path}", file=sys.stderr)
    return 1


def print_help() -> None:
    print(f"""{get_full_version()} — Autonomous Security Assessment Platform

Usage:
  somscan                         Prepare environment, PostgreSQL, backend (:8787) & frontend (:3000)
  somscan web                     Start frontend web dev server only (:3000)
  somscan gui [start|stop|status] Start/stop/check background Go backend + embedded UI
  somscan connect --token <tok> [--api <url>] [--profile <p>]
  somscan login [--username <u>] [--email <e>] [--api <url>] [--profile <p>]
  somscan profiles | switch <p>   List or switch connected CLI user profiles on this PC
  somscan whoami                  Show active CLI user profile
  somscan status [--profile <p>]  Show connected account, credit balance, and devices
  somscan devices [--revoke <id>] List or revoke connected CLI devices
  somscan tasks                   List remote assessment tasks
  somscan logout [--profile <p>]  Remove local CLI credentials
  somscan -v, --version           Display current version
  somscan -h, --help              Show this help message
""")


def main() -> None:
    args = sys.argv[1:]

    if args and args[0].lower() == "gui":
        raise SystemExit(run_gui(args[1:]))

    if args and args[0].lower() in ("connect", "login", "logout", "status", "devices", "tasks", "profiles", "switch", "whoami"):
        from core.remote_cli import run_remote_command
        raise SystemExit(run_remote_command(args))

    if "-v" in args or "--version" in args:
        print(get_full_version())
        return

    if "-h" in args or "--help" in args or not args:
        print_help()
        return

    print(f"[somscan] unknown command: {' '.join(args)}", file=sys.stderr)
    print_help()
    raise SystemExit(2)


if __name__ == "__main__":
    main()
