"""Remote SOM-SCAN CLI client for authenticated multi-user cloud connectivity.

Communicates strictly over outbound HTTPS with the SOM-SCAN backend using
short-lived connection tokens or credentials exchanged for revocable per-device
tokens. Supports multiple user profiles on the same computer/CLI.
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


def default_credentials_path() -> Path:
    env_path = os.environ.get("SOMSCAN_CREDENTIALS_PATH", "").strip()
    if env_path:
        return Path(env_path)
    return Path.home() / ".somscan" / "credentials.json"


def _try_keyring_set(profile: str, token: str) -> bool:
    try:
        import keyring  # type: ignore

        keyring.set_password(KEYRING_SERVICE, f"device_token:{profile}", token)
        return True
    except Exception:
        return False


def _try_keyring_get(profile: str) -> str:
    try:
        import keyring  # type: ignore

        return keyring.get_password(KEYRING_SERVICE, f"device_token:{profile}") or ""
    except Exception:
        return ""


def _try_keyring_delete(profile: str) -> None:
    try:
        import keyring  # type: ignore

        keyring.delete_password(KEYRING_SERVICE, f"device_token:{profile}")
    except Exception:
        pass


def load_store(path: Path | None = None) -> dict[str, Any]:
    target = path or default_credentials_path()
    raw: dict[str, Any] = {}
    if target.exists():
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
        except Exception:
            raw = {}
    # Migrate legacy single-profile shape transparently.
    if "profiles" not in raw and raw.get("device_token"):
        prof_name = str(raw.get("profile") or raw.get("user_id") or "default")
        raw = {
            "active_profile": prof_name,
            "profiles": {prof_name: dict(raw)},
        }
    profiles = raw.get("profiles")
    if not isinstance(profiles, dict):
        profiles = {}
    active = str(raw.get("active_profile") or "")
    for pname, pdata in profiles.items():
        if isinstance(pdata, dict) and not pdata.get("device_token"):
            kr = _try_keyring_get(pname)
            if kr:
                pdata["device_token"] = kr
    return {"active_profile": active, "profiles": profiles}


def save_store(store: dict[str, Any], path: Path | None = None) -> Path:
    target = path or default_credentials_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target.parent, 0o700)
    except OSError:
        pass

    profiles = store.get("profiles") or {}
    for pname, pdata in profiles.items():
        if isinstance(pdata, dict) and pdata.get("device_token"):
            _try_keyring_set(pname, str(pdata["device_token"]))

    target.write_text(json.dumps(store, indent=2), encoding="utf-8")
    try:
        os.chmod(target, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    return target


def load_credentials(path: Path | None = None, profile: str = "") -> dict[str, Any]:
    store = load_store(path)
    profiles = store["profiles"]
    pname = profile or store["active_profile"]
    if pname and pname in profiles:
        return dict(profiles[pname])
    if len(profiles) == 1:
        return dict(next(iter(profiles.values())))
    return {}


def save_credentials(data: dict[str, Any], path: Path | None = None, profile: str = "") -> Path:
    store = load_store(path)
    pname = (profile or str(data.get("profile") or data.get("username") or data.get("user_id") or "default")).strip()
    entry = dict(data)
    entry["profile"] = pname
    store["profiles"][pname] = entry
    store["active_profile"] = pname
    return save_store(store, path)


def switch_profile(profile: str, path: Path | None = None) -> dict[str, Any]:
    store = load_store(path)
    if profile not in store["profiles"]:
        raise RuntimeError(f"Profile '{profile}' not found. Available: {', '.join(store['profiles'].keys()) or 'none'}")
    store["active_profile"] = profile
    save_store(store, path)
    return dict(store["profiles"][profile])


def clear_credentials(path: Path | None = None, profile: str = "", remove_all: bool = False) -> bool:
    target = path or default_credentials_path()
    store = load_store(target)
    if remove_all:
        for pname in list(store["profiles"].keys()):
            _try_keyring_delete(pname)
        if target.exists():
            target.unlink()
            return True
        return False

    pname = profile or store["active_profile"]
    if not pname or pname not in store["profiles"]:
        return False
    _try_keyring_delete(pname)
    del store["profiles"][pname]
    if store["active_profile"] == pname:
        store["active_profile"] = next(iter(store["profiles"].keys()), "")
    if not store["profiles"]:
        if target.exists():
            target.unlink()
    else:
        save_store(store, target)
    return True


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
    profile: str = "",
    credentials_path: Path | None = None,
) -> dict[str, Any]:
    base = api_url.rstrip("/")
    existing = load_credentials(credentials_path, profile=profile) if profile else {}
    meta = _device_metadata(device_name=device_name, existing_device_id=str(existing.get("device_id") or ""))
    res = _http_json(
        f"{base}/api/cli/connect",
        method="POST",
        body={"token": token.strip(), **meta},
    )
    device_token = str(res.get("device_token") or "")
    if not device_token:
        raise RuntimeError("Server did not return a device_token")
    dev = res.get("device") or {}
    username = ""
    try:
        me = fetch_status(base, device_token)
        u = me.get("user") or {}
        username = str(u.get("username") or u.get("email") or "")
    except Exception:
        pass
    pname = (profile or username or str(dev.get("user_id") or "default")).strip()
    save_credentials(
        {
            "profile": pname,
            "api_url": base,
            "device_token": device_token,
            "device_id": dev.get("device_id", meta["device_id"]),
            "device_name": dev.get("device_name", meta["device_name"]),
            "user_id": dev.get("user_id", ""),
            "username": username,
        },
        path=credentials_path,
        profile=pname,
    )
    res["profile"] = pname
    return res


def login_with_username(
    api_url: str,
    username: str,
    password: str,
    device_name: str = "",
    profile: str = "",
    credentials_path: Path | None = None,
) -> dict[str, Any]:
    base = api_url.rstrip("/")
    pname = (profile or username.strip()).strip()
    existing = load_credentials(credentials_path, profile=pname)
    meta = _device_metadata(device_name=device_name, existing_device_id=str(existing.get("device_id") or ""))
    res = _http_json(
        f"{base}/api/cli/login",
        method="POST",
        body={"username": username.strip(), "password": password, **meta},
    )
    device_token = str(res.get("device_token") or "")
    if not device_token:
        raise RuntimeError("Server did not return a device_token")
    dev = res.get("device") or {}
    u = res.get("user") or {}
    save_credentials(
        {
            "profile": pname,
            "api_url": base,
            "device_token": device_token,
            "device_id": dev.get("device_id", meta["device_id"]),
            "device_name": dev.get("device_name", meta["device_name"]),
            "user_id": dev.get("user_id", u.get("id", "")),
            "username": u.get("username") or username.strip(),
        },
        path=credentials_path,
        profile=pname,
    )
    res["profile"] = pname
    return res


def login_with_firebase(
    api_url: str,
    firebase_api_key: str,
    email: str,
    password: str,
    device_name: str = "",
    profile: str = "",
    credentials_path: Path | None = None,
) -> dict[str, Any]:
    if not firebase_api_key.strip():
        raise RuntimeError(
            "Firebase Web API key is required for Firebase email login "
            "(or use --username for local account login, or `somscan connect --token ...`)."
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
    return connect_with_token(
        base,
        connect_token,
        device_name=device_name,
        profile=profile or email.strip(),
        credentials_path=credentials_path,
    )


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


def _require_creds(api_url_override: str = "", profile: str = "", credentials_path: Path | None = None) -> tuple[str, str, str]:
    creds = load_credentials(credentials_path, profile=profile)
    api_url = (api_url_override or str(creds.get("api_url") or DEFAULT_API_URL)).rstrip("/")
    token = str(creds.get("device_token") or "")
    pname = str(creds.get("profile") or profile or "")
    if not token:
        raise RuntimeError("Not connected. Run `somscan connect --token <token>` or `somscan login` first.")
    return api_url, token, pname


def run_remote_command(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="somscan", description="SOM-SCAN remote multi-user CLI commands")
    sub = parser.add_subparsers(dest="command", required=True)

    p_conn = sub.add_parser("connect", help="Connect a user profile using a single-use admin/web token")
    p_conn.add_argument("token_pos", nargs="?", default="", help="Single-use connection token")
    p_conn.add_argument("--token", default="", help="Single-use connection token")
    p_conn.add_argument("--api", "--server", dest="api", default=DEFAULT_API_URL, help="SOM-SCAN API base URL")
    p_conn.add_argument("--name", default="", help="Friendly device name")
    p_conn.add_argument("--profile", default="", help="Local profile name (for multi-user switching)")

    p_login = sub.add_parser("login", help="Authenticate with username/password or Firebase email/password")
    p_login.add_argument("--username", default="", help="Local account username (e.g. devlp or operator1)")
    p_login.add_argument("--email", default="", help="Firebase account email")
    p_login.add_argument("--api", "--server", dest="api", default=DEFAULT_API_URL, help="SOM-SCAN API base URL")
    p_login.add_argument("--firebase-key", default=DEFAULT_FIREBASE_KEY, help="Firebase Web API key")
    p_login.add_argument("--name", default="", help="Friendly device name")
    p_login.add_argument("--profile", default="", help="Local profile name")

    p_logout = sub.add_parser("logout", help="Remove local device credentials for a profile or all profiles")
    p_logout.add_argument("--profile", default="", help="Profile name to remove (defaults to active)")
    p_logout.add_argument("--all", action="store_true", help="Remove all stored user profiles")

    sub.add_parser("profiles", help="List all connected user profiles on this machine")
    sub.add_parser("whoami", help="Show the active local CLI profile")
    p_sw = sub.add_parser("switch", help="Switch the active CLI user profile")
    p_sw.add_argument("profile", help="Profile name to activate")

    p_status = sub.add_parser("status", help="Show authenticated user, credit balance, and device status")
    p_status.add_argument("--api", "--server", dest="api", default="", help="Override SOM-SCAN API base URL")
    p_status.add_argument("--profile", default="", help="Use a specific stored profile")
    p_status.add_argument("--json", action="store_true", help="Output raw JSON")

    p_dev = sub.add_parser("devices", help="List or revoke connected CLI devices")
    p_dev.add_argument("--api", "--server", dest="api", default="", help="Override SOM-SCAN API base URL")
    p_dev.add_argument("--profile", default="", help="Use a specific stored profile")
    p_dev.add_argument("--revoke", type=int, default=0, help="Revoke device by numeric ID")

    p_tasks = sub.add_parser("tasks", help="List remote assessment tasks accessible to this account")
    p_tasks.add_argument("--api", "--server", dest="api", default="", help="Override SOM-SCAN API base URL")
    p_tasks.add_argument("--profile", default="", help="Use a specific stored profile")

    ns = parser.parse_args(argv)
    try:
        if ns.command == "connect":
            tok = (ns.token or ns.token_pos).strip()
            if not tok:
                print("[!] Connection token is required (pass <TOKEN> or --token <TOKEN>).", file=sys.stderr)
                return 2
            res = connect_with_token(ns.api, tok, device_name=ns.name, profile=ns.profile)
            dev = res.get("device") or {}
            print(f"[+] Connected profile '{res.get('profile')}' on '{dev.get('device_name')}' (id={dev.get('id')}, user={dev.get('user_id')})")
            return 0

        if ns.command == "login":
            if ns.email.strip():
                password = getpass.getpass("Password: ")
                res = login_with_firebase(ns.api, ns.firebase_key, ns.email, password, device_name=ns.name, profile=ns.profile)
            else:
                username = ns.username.strip() or input("Username: ").strip()
                password = getpass.getpass("Password: ")
                res = login_with_username(ns.api, username, password, device_name=ns.name, profile=ns.profile)
            dev = res.get("device") or {}
            print(f"[+] Logged in profile '{res.get('profile')}' on '{dev.get('device_name')}' (user={dev.get('user_id')})")
            return 0

        if ns.command == "logout":
            removed = clear_credentials(profile=ns.profile, remove_all=ns.all)
            print("[+] Local CLI credentials cleared." if removed else "[*] No matching CLI profile found.")
            return 0

        if ns.command == "profiles":
            store = load_store()
            if not store["profiles"]:
                print("No connected profiles on this computer.")
                return 0
            for pname, pdata in store["profiles"].items():
                marker = "*" if pname == store["active_profile"] else " "
                print(f"{marker} {pname}  ({pdata.get('api_url')}, device={pdata.get('device_name')})")
            return 0

        if ns.command == "whoami":
            creds = load_credentials()
            if not creds:
                print("Not logged in.")
                return 1
            print(f"{creds.get('profile')} ({creds.get('username') or creds.get('user_id')}) @ {creds.get('api_url')}")
            return 0

        if ns.command == "switch":
            creds = switch_profile(ns.profile)
            print(f"[+] Active profile switched to '{creds.get('profile')}' (user={creds.get('user_id')})")
            return 0

        if ns.command == "status":
            api_url, token, pname = _require_creds(ns.api, ns.profile)
            data = fetch_status(api_url, token)
            if ns.json:
                print(json.dumps(data, indent=2))
                return 0
            u = data.get("user") or {}
            bal = float(u.get("credit_balance_micros", 0)) / 1_000_000.0
            print(f"Profile : {pname}")
            print(f"Account : {u.get('username') or u.get('email')} ({u.get('role')}, {u.get('status')})")
            print(f"Credits : ${bal:.2f}")
            print(f"Devices : {len(data.get('devices') or [])} registered")
            return 0

        if ns.command == "devices":
            api_url, token, _ = _require_creds(ns.api, ns.profile)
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
            api_url, token, _ = _require_creds(ns.api, ns.profile)
            tasks = fetch_tasks(api_url, token)
            for t in tasks:
                print(f"{t.get('id')}  [{t.get('status')}]  {t.get('name') or t.get('description')}")
            return 0
    except Exception as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1
    return 0
