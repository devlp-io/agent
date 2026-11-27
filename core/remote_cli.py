"""Remote SOM-SCAN CLI client for authenticated cloud connectivity.

Communicates strictly over outbound HTTPS with the SOM-SCAN backend using
short-lived connection tokens exchanged for revocable per-device tokens.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import platform
import socket
import stat
import sys
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

DEFAULT_API_URL = os.environ.get("SOMSCAN_API_URL", "http://127.0.0.1:8787").rstrip("/")
DEFAULT_FIREBASE_KEY = os.environ.get("NEXT_PUBLIC_FIREBASE_API_KEY", "") or os.environ.get("FIREBASE_WEB_API_KEY", "")
KEYRING_SERVICE = "somscan-cli"
KEYRING_USER = "device_token"


def default_credentials_path() -> Path:
    env_path = os.environ.get("SOMSCAN_CREDENTIALS_PATH", "").strip()
    if env_path:
        return Path(env_path)
    return Path.home() / ".somscan" / "credentials.json"


def _try_keyring_set(token: str) -> bool:
    try:
        import keyring  # type: ignore

        keyring.set_password(KEYRING_SERVICE, KEYRING_USER, token)
        return True
    except Exception:
        return False


def _try_keyring_get() -> str:
    try:
        import keyring  # type: ignore

        return keyring.get_password(KEYRING_SERVICE, KEYRING_USER) or ""
    except Exception:
        return ""


def _try_keyring_delete() -> None:
    try:
        import keyring  # type: ignore

        keyring.delete_password(KEYRING_SERVICE, KEYRING_USER)
    except Exception:
        pass


def load_credentials(path: Path | None = None) -> dict[str, Any]:
    target = path or default_credentials_path()
    data: dict[str, Any] = {}
    if target.exists():
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
        except Exception:
            data = {}
    if not data.get("device_token"):
        kr = _try_keyring_get()
        if kr:
            data["device_token"] = kr
    return data


def save_credentials(data: dict[str, Any], path: Path | None = None) -> Path:
    target = path or default_credentials_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target.parent, 0o700)
    except OSError:
        pass

    payload = dict(data)
    token = str(payload.get("device_token") or "")
    if token:
        _try_keyring_set(token)

    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    try:
        os.chmod(target, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    return target


def clear_credentials(path: Path | None = None) -> bool:
    target = path or default_credentials_path()
    _try_keyring_delete()
    if target.exists():
        target.unlink()
        return True
    return False


def _http_json(
    url: str,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 20.0,
) -> dict[str, Any]:
    req_headers = {"Accept": "application/json", "User-Agent": "somscan-cli/1.0"}
    if headers:
        req_headers.update(headers)
    raw_body: bytes | None = None
    if body is not None:
        raw_body = json.dumps(body).encode("utf-8")
        req_headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=raw_body, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8")
            return json.loads(text) if text else {}
    except urllib.error.HTTPError as exc:
        err_text = exc.read().decode("utf-8", errors="replace")
        try:
            err_json = json.loads(err_text)
            msg = err_json.get("error") or err_json.get("message") or err_text
        except Exception:
            msg = err_text or str(exc)
        raise RuntimeError(f"HTTP {exc.code}: {msg}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Connection failed: {exc.reason}") from exc


def _device_metadata(device_name: str = "", existing_device_id: str = "") -> dict[str, str]:
    hostname = socket.gethostname() or "somscan-host"
    return {
        "device_id": existing_device_id or f"cli-{uuid.uuid4().hex[:16]}",
        "device_name": device_name or hostname,
        "os": platform.system().lower() or "unknown",
        "arch": platform.machine().lower() or "unknown",
    }


def connect_with_token(
    api_url: str,
    token: str,
    device_name: str = "",
    credentials_path: Path | None = None,
) -> dict[str, Any]:
    base = api_url.rstrip("/")
    existing = load_credentials(credentials_path)
    meta = _device_metadata(device_name=device_name, existing_device_id=str(existing.get("device_id") or ""))
    res = _http_json(
        f"{base}/api/cli/connect",
        method="POST",
        body={
            "token": token.strip(),
            **meta,
        },
    )
    device_token = str(res.get("device_token") or "")
    if not device_token:
        raise RuntimeError("Server did not return a device_token")
    dev = res.get("device") or {}
    save_credentials(
        {
            "api_url": base,
            "device_token": device_token,
            "device_id": dev.get("device_id", meta["device_id"]),
            "device_name": dev.get("device_name", meta["device_name"]),
            "user_id": dev.get("user_id", ""),
        },
        path=credentials_path,
    )
    return res


def login_with_firebase(
    api_url: str,
    firebase_api_key: str,
    email: str,
    password: str,
    device_name: str = "",
    credentials_path: Path | None = None,
) -> dict[str, Any]:
    if not firebase_api_key.strip():
        raise RuntimeError(
            "Firebase Web API key is required for email/password login "
            "(set NEXT_PUBLIC_FIREBASE_API_KEY or pass --firebase-key, or use `somscan connect --token ...`)."
        )
    fb_res = _http_json(
        f"https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key={firebase_api_key.strip()}",
        method="POST",
        body={"email": email.strip(), "password": password, "returnSecureToken": True},
    )
    id_token = str(fb_res.get("idToken") or "")
    if not id_token:
        raise RuntimeError("Firebase authentication did not return an ID token")

    base = api_url.rstrip("/")
    auth_headers = {"Authorization": f"Bearer {id_token}"}
    _http_json(f"{base}/api/platform/auth/sync", method="POST", body={}, headers=auth_headers)
    ct_res = _http_json(f"{base}/api/platform/devices/connect-token", method="POST", body={}, headers=auth_headers)
    connect_token = str(ct_res.get("token") or "")
    if not connect_token:
        raise RuntimeError("Failed to mint CLI connection token")
    return connect_with_token(base, connect_token, device_name=device_name, credentials_path=credentials_path)


def fetch_status(api_url: str, device_token: str) -> dict[str, Any]:
    return _http_json(
        f"{api_url.rstrip('/')}/api/cli/me",
        headers={"X-SOMSCAN-Device-Token": device_token},
    )


def fetch_tasks(api_url: str, device_token: str) -> list[dict[str, Any]]:
    res = _http_json(
        f"{api_url.rstrip('/')}/api/cli/tasks",
        headers={"X-SOMSCAN-Device-Token": device_token},
    )
    return list(res.get("tasks") or [])


def revoke_device(api_url: str, device_token: str, device_db_id: int) -> dict[str, Any]:
    return _http_json(
        f"{api_url.rstrip('/')}/api/platform/devices/{device_db_id}/revoke",
        method="POST",
        body={},
        headers={"X-SOMSCAN-Device-Token": device_token},
    )


def _require_creds(api_url_override: str = "", credentials_path: Path | None = None) -> tuple[str, str]:
    creds = load_credentials(credentials_path)
    api_url = (api_url_override or str(creds.get("api_url") or DEFAULT_API_URL)).rstrip("/")
    token = str(creds.get("device_token") or "")
    if not token:
        raise RuntimeError("Not connected. Run `somscan connect --token <token>` or `somscan login` first.")
    return api_url, token


def run_remote_command(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="somscan", description="SOM-SCAN remote CLI commands")
    sub = parser.add_subparsers(dest="command", required=True)

    p_conn = sub.add_parser("connect", help="Connect this CLI using a single-use web console token")
    p_conn.add_argument("--token", required=True, help="Single-use connection token from the web UI")
    p_conn.add_argument("--api", default=DEFAULT_API_URL, help="SOM-SCAN API base URL")
    p_conn.add_argument("--name", default="", help="Friendly device name")

    p_login = sub.add_parser("login", help="Authenticate with Firebase email/password")
    p_login.add_argument("--email", default="", help="Account email")
    p_login.add_argument("--api", default=DEFAULT_API_URL, help="SOM-SCAN API base URL")
    p_login.add_argument("--firebase-key", default=DEFAULT_FIREBASE_KEY, help="Firebase Web API key")
    p_login.add_argument("--name", default="", help="Friendly device name")

    sub.add_parser("logout", help="Remove local device credentials")

    p_status = sub.add_parser("status", help="Show authenticated user, credit balance, and device status")
    p_status.add_argument("--api", default="", help="Override SOM-SCAN API base URL")
    p_status.add_argument("--json", action="store_true", help="Output raw JSON")

    p_dev = sub.add_parser("devices", help="List or revoke connected CLI devices")
    p_dev.add_argument("--api", default="", help="Override SOM-SCAN API base URL")
    p_dev.add_argument("--revoke", type=int, default=0, help="Revoke device by numeric ID")

    p_tasks = sub.add_parser("tasks", help="List remote assessment tasks accessible to this account")
    p_tasks.add_argument("--api", default="", help="Override SOM-SCAN API base URL")

    ns = parser.parse_args(argv)
    try:
        if ns.command == "connect":
            res = connect_with_token(ns.api, ns.token, device_name=ns.name)
            dev = res.get("device") or {}
            print(f"[+] Connected device '{dev.get('device_name')}' (id={dev.get('id')}, user={dev.get('user_id')})")
            return 0

        if ns.command == "login":
            email = ns.email.strip() or input("Email: ").strip()
            password = getpass.getpass("Password: ")
            res = login_with_firebase(ns.api, ns.firebase_key, email, password, device_name=ns.name)
            dev = res.get("device") or {}
            print(f"[+] Logged in and connected '{dev.get('device_name')}' (user={dev.get('user_id')})")
            return 0

        if ns.command == "logout":
            removed = clear_credentials()
            print("[+] Local CLI credentials cleared." if removed else "[*] No local CLI credentials found.")
            return 0

        if ns.command == "status":
            api_url, token = _require_creds(ns.api)
            data = fetch_status(api_url, token)
            if ns.json:
                print(json.dumps(data, indent=2))
                return 0
            u = data.get("user") or {}
            bal = float(u.get("credit_balance_micros", 0)) / 1_000_000.0
            print(f"Account : {u.get('email')} ({u.get('role')}, {u.get('status')})")
            print(f"Credits : ${bal:.2f}")
            print(f"Devices : {len(data.get('devices') or [])} registered")
            return 0

        if ns.command == "devices":
            api_url, token = _require_creds(ns.api)
            if ns.revoke > 0:
                revoke_device(api_url, token, ns.revoke)
                print(f"[+] Revoked device #{ns.revoke}")
                return 0
            data = fetch_status(api_url, token)
            devs = data.get("devices") or []
            if not devs:
                print("No CLI devices registered.")
                return 0
            for d in devs:
                print(
                    f"#{d.get('id')}  {d.get('device_name')}  "
                    f"[{d.get('os')}/{d.get('arch')}]  status={d.get('status')}  last_seen={d.get('last_seen_at')}"
                )
            return 0

        if ns.command == "tasks":
            api_url, token = _require_creds(ns.api)
            tasks = fetch_tasks(api_url, token)
            for t in tasks:
                print(f"{t.get('id')}  [{t.get('status')}]  {t.get('name') or t.get('description')}")
            return 0
    except Exception as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1
    return 0

