#!/usr/bin/env python3
"""
SOM-SCAN Application Pentesting — Autonomous Execution Bridge
Integrates the Strix autonomous penetration testing engine (https://github.com/usestrix/strix,
licensed under the Apache License, Version 2.0) into SOM-SCAN's backend worker supervisor.

Notice: Preserves Strix's real AgentCoordinator, multi-agent orchestration, reporting state,
skills, MCP tooling, and SDK execution pipeline while exposing clean NDJSON telemetry and stdin
control channels for SOM-SCAN's Go backend.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import importlib.metadata
import json
import os
import re
import sys
import threading
import traceback
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")



_EMIT_LOCK = threading.Lock()
_URL_RE = re.compile(r"https?://[^\s\"'<>`)\]]+", re.IGNORECASE)


def _emit(payload: dict[str, Any]) -> None:
    line = json.dumps(payload, default=str, ensure_ascii=False)
    with _EMIT_LOCK:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()


def _check_mode() -> int:
    info: dict[str, Any] = {
        "python_ok": True,
        "strix_ok": False,
        "strix_version": "",
        "error": "",
    }
    try:
        import strix  # noqa: F401
        from strix.core.runner import run_strix_scan  # noqa: F401

        info["strix_ok"] = True
        try:
            info["strix_version"] = importlib.metadata.version("strix-agent")
        except Exception:
            info["strix_version"] = "installed"
    except Exception as exc:
        info["error"] = str(exc)
    sys.stdout.write(json.dumps(info) + "\n")
    sys.stdout.flush()
    return 0


def _register_local_sandbox_backend() -> None:
    from agents.sandbox.sandboxes.unix_local import (
        UnixLocalSandboxClient,
        UnixLocalSandboxClientOptions,
    )

    from strix.runtime.backends import register_backend

    async def _local_backend(
        *,
        image: str,  # noqa: ARG001 - unused by host UnixLocalSandbox
        manifest: Any,
        exposed_ports: tuple[int, ...],
        bind_mounts: list[dict[str, Any]] | None = None,  # noqa: ARG001
    ) -> tuple[Any, Any]:
        client = UnixLocalSandboxClient()
        options = UnixLocalSandboxClientOptions(exposed_ports=exposed_ports)
        session = await client.create(options=options, manifest=manifest)
        await session.start()
        return client, session

    register_backend("local", _local_backend, supports_bind_mounts=False)


def _build_targets(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    targets: list[dict[str, Any]] = []
    seen: set[str] = set()

    ws_dir = str(cfg.get("workspace_dir") or "").strip()
    if ws_dir and Path(ws_dir).exists():
        resolved = str(Path(ws_dir).resolve())
        seen.add(f"local:{resolved}")
        targets.append(
            {
                "type": "local_code",
                "details": {"target_path": resolved},
                "original": resolved,
            }
        )

    for raw_item in cfg.get("targets") or []:
        u = str(raw_item or "").strip()
        if not u or u in seen:
            continue
        seen.add(u)
        if u.startswith(("http://", "https://")):
            targets.append({"type": "web_application", "details": {"target_url": u}, "original": u})
        elif Path(u).exists():
            resolved = str(Path(u).resolve())
            targets.append({"type": "local_code", "details": {"target_path": resolved}, "original": resolved})

    raw_target = str(cfg.get("target") or "").strip()
    target_type = str(cfg.get("target_type") or "web_app").strip().lower()
    if raw_target and raw_target not in seen:
        seen.add(raw_target)
        if target_type == "repository":
            targets.append({"type": "repository", "details": {"target_repo": raw_target}, "original": raw_target})
        elif target_type == "ip_address":
            targets.append({"type": "ip_address", "details": {"target_ip": raw_target}, "original": raw_target})
        elif target_type == "local_code":
            targets.append({"type": "local_code", "details": {"target_path": raw_target}, "original": raw_target})
        else:
            targets.append({"type": "web_application", "details": {"target_url": raw_target}, "original": raw_target})

    return targets


def _compose_instructions(cfg: dict[str, Any]) -> str:
    parts: list[str] = []
    if desc := str(cfg.get("description") or "").strip():
        parts.append(f"Application Overview: {desc}")
    if obj := str(cfg.get("objectives") or "").strip():
        parts.append(f"Assessment Objectives:\n{obj}")
    if inst := str(cfg.get("instructions") or "").strip():
        parts.append(f"Operator Instructions:\n{inst}")

    allowed = [str(x).strip() for x in (cfg.get("allowed_domains") or []) if str(x).strip()]
    if allowed:
        parts.append("Authorized Scope Domains: " + ", ".join(allowed))

    excluded = [str(x).strip() for x in (cfg.get("excluded_paths") or []) if str(x).strip()]
    if excluded:
        parts.append("Excluded Paths (DO NOT TEST): " + ", ".join(excluded))

    auth_cfg = cfg.get("auth_config")
    if isinstance(auth_cfg, dict) and auth_cfg:
        auth_notes: list[str] = []
        if auth_cfg.get("authorization_header"):
            auth_notes.append(
                f"Authorization Header provided for authenticated testing: {auth_cfg['authorization_header']}"
            )
        acct = auth_cfg.get("test_account")
        if isinstance(acct, dict) and acct.get("username"):
            auth_notes.append(
                f"Authorized test account credentials — username: {acct['username']}, password: {acct.get('password', '')}"
            )
        if auth_notes:
            parts.append("Authentication Context:\n" + "\n".join(auth_notes))

    apk_files = [str(x).strip() for x in (cfg.get("apk_files") or []) if str(x).strip()]
    if apk_files:
        ws_dir = str(cfg.get("workspace_dir") or "").strip()
        parts.append(
            "Android APK / Mobile Application Assessment Scope:\n"
            f"- Workspace directory: {ws_dir}\n"
            f"- Staged app packages: {', '.join(apk_files)}\n"
            "- Split Archive Note: If any package is `.apks` / `.xapk` / `.zip`, unpack it first with `unzip -o <pkg> -d unpacked_splits` to extract `base.apk` and split APKs, then run `apktool d` and `jadx` on `base.apk`.\n"
            "- Methodology: Perform complete static & reverse-engineering inspection using `apktool`, `jadx`, `androguard`, `unzip`, `strings`, `python3`, `rg`. Decode `AndroidManifest.xml`, inspect DEX/Smali/Flutter/ReactNative/native libs, extract hardcoded secrets, Firebase DB URLs, paid-subscription/entitlement checks, and all REST/GraphQL/WebSocket backend endpoints. "
            "If requested or authorized to mod/unlock features, patch Smali/resources, rebuild with `apktool b`, align with `zipalign`, and sign all slices/universal APK with `apksigner`.\n"
            "- Live Runtime & Emulator: Local `adb`, `frida`, `objection`, and virtual Android emulators are available on PATH. If `$SOMSCAN_INTERNAL_API` is set, you can boot the virtual emulator via `curl -sS -X POST \"$SOMSCAN_INTERNAL_API/emulator\" -H \"Authorization: Bearer $OPENAI_API_KEY\" -H \"Content-Type: application/json\" -d '{\"action\":\"start\"}'`, then `adb install` / `adb install-multiple` and run Frida/ADB tests."
        )

    internal_api = os.environ.get("SOMSCAN_INTERNAL_API", "").strip()
    if internal_api:
        parts.append(
            "SOM-SCAN Cross-Module Integration (Create Linked Web Pentest Task):\n"
            "- Whenever you discover live backend domains, API base URLs, or web portals related to the app and the operator asked for web pentesting or linked tasks, spawn a real linked SOM-SCAN Web Pentest task via:\n"
            f"  `curl -sS -X POST \"{internal_api}/spawn-web-task\" -H \"Authorization: Bearer $OPENAI_API_KEY\" -H \"Content-Type: application/json\" -d '{{\"name\":\"<short name>\",\"description\":\"<backend urls & context>\",\"goal\":\"<concrete web/api attack goals>\",\"urls\":[\"https://...\"]}}'`\n"
            "- Do NOT spawn a web task against file-hosting URLs (like files.catbox.moe) that only served the APK download."
        )

    parts.append(
        "Execution Standard & Goal Creation: First analyze the target / APK workspace (unpack, inspect AndroidManifest.xml, components, code, and endpoints) "
        "to understand the attack surface. Do NOT invent goals before analyzing. After initial analysis, outline your concrete testing goals, "
        "delegate specialized sub-agents, probe endpoints, validate every hypothesis with real tools, record confirmed vulnerabilities via "
        "create_vulnerability_report, and call finish_scan when complete."
    )
    return "\n\n".join(parts)


def _normalize_scan_mode(raw: str) -> str:
    mode = (raw or "standard").strip().lower()
    if mode in ("quick", "standard", "deep"):
        return mode
    return "standard"


async def _run_assessment(cfg_path: Path) -> int:
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    assessment_id = int(cfg.get("assessment_id") or 0)
    scan_id = str(cfg.get("scan_id") or f"somscan-app-{assessment_id}")
    engine_mode = str(cfg.get("engine_mode") or "strix_local")
    use_docker = engine_mode == "docker"

    if not use_docker:
        os.environ["STRIX_RUNTIME_BACKEND"] = "local"

    from strix.config.loader import load_settings
    from strix.core.agents import AgentCoordinator
    from strix.core.runner import run_strix_scan
    from strix.report.state import ReportState, set_global_report_state

    if hasattr(load_settings, "cache_clear"):
        load_settings.cache_clear()
    _register_local_sandbox_backend()

    report_state = ReportState(run_name=scan_id)
    set_global_report_state(report_state)
    coordinator = AgentCoordinator()

    target_url = str(cfg.get("target") or "").strip()
    allowed_hosts: set[str] = set()
    parsed_primary = urlparse(target_url)
    if parsed_primary.hostname:
        allowed_hosts.add(parsed_primary.hostname.lower())
    for raw_t in cfg.get("targets") or []:
        try:
            tp = urlparse(str(raw_t))
            if tp.hostname:
                allowed_hosts.add(tp.hostname.lower())
        except Exception:
            pass
    for dom in cfg.get("allowed_domains") or []:
        d = str(dom).strip().lower()
        if d:
            allowed_hosts.add(d)

    seen_endpoints: set[str] = set()

    def maybe_emit_endpoints(text: str) -> None:
        if not text:
            return
        for match in _URL_RE.findall(text):
            cleaned = match.rstrip(".,;:)'\"")
            try:
                p = urlparse(cleaned)
                host = (p.hostname or "").lower()
            except Exception:
                continue
            if not host or (allowed_hosts and not any(host == h or host.endswith("." + h) for h in allowed_hosts)):
                continue
            if cleaned in seen_endpoints:
                continue
            seen_endpoints.add(cleaned)
            _emit(
                {
                    "type": "endpoint",
                    "endpoint": {
                        "url": cleaned,
                        "method": "GET",
                        "classification": "api" if "/api" in p.path.lower() or "graphql" in p.path.lower() else "web",
                        "auth_required": False,
                        "tech_stack": "",
                    },
                }
            )

    def on_vulnerability(report: dict[str, Any]) -> None:
        rid = str(report.get("id") or report.get("finding_id") or "").strip()
        sev = str(report.get("severity") or "medium").lower()
        cvss_raw = report.get("cvss")
        try:
            cvss_score = float(cvss_raw) if cvss_raw is not None else 0.0
        except (TypeError, ValueError):
            cvss_score = 0.0
        steps = report.get("reproduction_steps") or report.get("poc_description") or ""
        poc = report.get("poc_script_code") or report.get("poc_description") or ""
        endpoint = str(report.get("endpoint") or report.get("target") or target_url)
        if endpoint:
            maybe_emit_endpoints(endpoint)
        _emit(
            {
                "type": "finding",
                "finding": {
                    "finding_key": rid,
                    "title": str(report.get("title") or "Untitled Vulnerability"),
                    "severity": sev,
                    "confidence": str(report.get("confidence") or "high").lower(),
                    "validation_status": "validated"
                    if str(report.get("confidence") or "").lower() == "high"
                    else "needs_validation",
                    "category": str(report.get("cwe") or report.get("finding_class") or "application"),
                    "target": str(report.get("target") or target_url),
                    "endpoint": endpoint,
                    "description": str(report.get("description") or ""),
                    "technical_impact": str(report.get("impact") or report.get("technical_analysis") or ""),
                    "business_impact": str(report.get("impact") or ""),
                    "reproduction_steps": str(steps),
                    "evidence_json": {
                        "technical_analysis": report.get("technical_analysis") or "",
                        "code_locations": report.get("code_locations") or [],
                        "http_exchange_ids": report.get("http_exchange_ids") or [],
                        "evidence": report.get("evidence") or "",
                    },
                    "poc": str(poc),
                    "remediation": str(report.get("remediation_steps") or ""),
                    "cvss_score": cvss_score,
                    "discovering_agent": str(report.get("agent_id") or report.get("discovered_by") or "orchestrator"),
                },
            }
        )

    report_state.vulnerability_found_callback = on_vulnerability
    report_state.vulnerability_updated_callback = on_vulnerability

    def on_status(phase: str) -> None:
        _emit(
            {
                "type": "phase",
                "agent_id": "orchestrator",
                "event_type": "phase",
                "summary": phase,
            }
        )

    def on_stream_event(agent_id: str, event: Any) -> None:
        ev_type = getattr(event, "type", "") or ""
        if ev_type == "run_item_stream_event":
            item = getattr(event, "item", None)
            item_type = getattr(item, "type", "") if item is not None else ""
            raw_item = getattr(item, "raw_item", None)
            if item_type == "tool_call_item":
                tool_name = getattr(raw_item, "name", "") or "tool"
                args_str = str(getattr(raw_item, "arguments", "") or "")
                maybe_emit_endpoints(args_str)
                snippet = args_str[:220] + ("..." if len(args_str) > 220 else "")
                _emit(
                    {
                        "type": "tool_call",
                        "agent_id": agent_id,
                        "event_type": "tool_call",
                        "summary": f"{tool_name}({snippet})",
                    }
                )
            elif item_type == "message_output_item":
                content_parts: list[str] = []
                for part in getattr(raw_item, "content", ()) or ():
                    txt = getattr(part, "text", None)
                    if isinstance(txt, str) and txt.strip():
                        content_parts.append(txt.strip())
                msg_text = "\n".join(content_parts)
                if msg_text:
                    maybe_emit_endpoints(msg_text)
                    _emit(
                        {
                            "type": "activity",
                            "agent_id": agent_id,
                            "event_type": "agent_message",
                            "summary": msg_text[:1000],
                        }
                    )
            elif item_type == "tool_call_output_item":
                out = str(getattr(item, "output", "") or "")
                if out:
                    maybe_emit_endpoints(out)

    last_agent_snap: dict[str, tuple[str, str, str]] = {}
    last_tokens = (0, 0, 0)
    stop_monitor = asyncio.Event()

    async def monitor_loop() -> None:
        nonlocal last_tokens
        while not stop_monitor.is_set():
            try:
                async with coordinator._lock:
                    items = [
                        (
                            aid,
                            coordinator.parent_of.get(aid) or "",
                            coordinator.names.get(aid) or aid,
                            str(coordinator.statuses.get(aid) or "running"),
                            str((coordinator.metadata.get(aid) or {}).get("objective") or ""),
                            list((coordinator.metadata.get(aid) or {}).get("tools") or []),
                        )
                        for aid in list(coordinator.statuses.keys())
                    ]
                for aid, pid, name, status, obj, tools in items:
                    sig = (pid, name, f"{status}:{obj}")
                    if last_agent_snap.get(aid) != sig:
                        last_agent_snap[aid] = sig
                        _emit(
                            {
                                "type": "agent",
                                "agent_id": aid,
                                "parent_agent_id": pid,
                                "name": name,
                                "agent_type": "orchestrator" if not pid else "specialist",
                                "objective": obj,
                                "status": status,
                                "tools": tools,
                            }
                        )

                total_usage = getattr(report_state._llm_usage, "_total_usage", None)
                if total_usage is not None:
                    cur_in = int(getattr(total_usage, "input_tokens", 0) or 0)
                    cur_out = int(getattr(total_usage, "output_tokens", 0) or 0)
                    cached_det = getattr(total_usage, "input_tokens_details", None)
                    cur_cached = int(getattr(cached_det, "cached_tokens", 0) or 0) if cached_det else 0
                    d_in = cur_in - last_tokens[0]
                    d_out = cur_out - last_tokens[1]
                    d_cached = cur_cached - last_tokens[2]
                    if d_in > 0 or d_out > 0:
                        last_tokens = (cur_in, cur_out, cur_cached)
                        _emit(
                            {
                                "type": "usage",
                                "model": os.environ.get("SOMSCAN_LLM_MODEL") or os.environ.get("STRIX_LLM") or "",
                                "input_tokens": max(0, d_in),
                                "output_tokens": max(0, d_out),
                                "cached_tokens": max(0, d_cached),
                            }
                        )
                        _emit(
                            {
                                "type": "metrics",
                                "metrics": {
                                    "input_tokens": cur_in,
                                    "output_tokens": cur_out,
                                    "cached_tokens": cur_cached,
                                },
                            }
                        )
            except Exception:
                pass
            await asyncio.sleep(1.0)

    def _find_root_id() -> str | None:
        for aid, pid in coordinator.parent_of.items():
            if pid is None:
                return aid
        for aid in coordinator.statuses:
            return aid
        return None

    scan_task: asyncio.Task[Any] | None = None

    async def stdin_control_loop() -> None:
        loop = asyncio.get_running_loop()
        while not stop_monitor.is_set():
            line = await loop.run_in_executor(None, sys.stdin.readline)
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            try:
                cmd_obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            cmd = str(cmd_obj.get("cmd") or "").lower()
            if cmd == "pause":
                await coordinator.pause_budget()
                _emit({"type": "status", "status": "paused"})
            elif cmd in ("resume", "continue", "replan"):
                inst = str(cmd_obj.get("instruction") or "").strip()
                root_id = _find_root_id()
                if inst and root_id:
                    await coordinator.send(
                        root_id,
                        {
                            "from": "user",
                            "type": "instruction",
                            "priority": "high",
                            "content": inst,
                        },
                        interrupt=True,
                    )
                await coordinator.resume_budget()
                _emit({"type": "status", "status": "running"})
            elif cmd == "message":
                target_id = str(cmd_obj.get("agent_id") or "").strip() or (_find_root_id() or "")
                inst = str(cmd_obj.get("instruction") or "").strip()
                if target_id and inst:
                    await coordinator.send(
                        target_id,
                        {
                            "from": "user",
                            "type": "instruction",
                            "priority": "high",
                            "content": inst,
                        },
                        interrupt=True,
                    )
            elif cmd == "stop":
                coordinator.mark_shutting_down()
                await coordinator.trigger_budget_stop()
                _emit({"type": "status", "status": "cancelled"})
                if scan_task is not None and not scan_task.done():
                    scan_task.cancel()
                break

    scan_config: dict[str, Any] = {
        "targets": _build_targets(cfg),
        "scan_mode": _normalize_scan_mode(str(cfg.get("scan_mode") or "standard")),
        "skills": list(cfg.get("skills") or []),
        "user_instructions": _compose_instructions(cfg),
        "resume_instruction": str(cfg.get("resume_instruction") or "").strip(),
    }

    max_turns = int(cfg.get("max_turns") or 500)
    max_budget = cfg.get("max_budget_usd")
    max_budget_usd = float(max_budget) if max_budget and float(max_budget) > 0 else None

    _emit({"type": "status", "status": "running"})
    if target_url:
        maybe_emit_endpoints(target_url)

    mon_task = asyncio.create_task(monitor_loop())
    ctl_task = asyncio.create_task(stdin_control_loop())

    try:
        scan_task = asyncio.create_task(
            run_strix_scan(
                scan_config=scan_config,
                scan_id=scan_id,
                image=os.environ.get("STRIX_SANDBOX_IMAGE", "ghcr.io/usestrix/strix-sandbox:latest"),
                coordinator=coordinator,
                interactive=False,
                max_turns=max_turns,
                max_budget_usd=max_budget_usd,
                budget_policy="pause",
                proxy=use_docker,
                event_sink=on_stream_event,
                status_sink=on_status,
            )
        )
        await scan_task

        md_report = report_state.final_scan_result or ""
        total_usage = getattr(report_state._llm_usage, "_total_usage", None)
        tot_in = int(getattr(total_usage, "input_tokens", 0) or 0) if total_usage is not None else 0
        tot_out = int(getattr(total_usage, "output_tokens", 0) or 0) if total_usage is not None else 0
        if tot_in == 0 and tot_out == 0 and not md_report:
            _emit(
                {
                    "type": "status",
                    "status": "failed",
                    "error": "Strix scan exited before receiving any model response (0 tokens).",
                }
            )
            return 1
        if md_report:
            _emit(
                {
                    "type": "report",
                    "report": {
                        "title": f"SOM-SCAN Report — {cfg.get('name') or target_url}",
                        "format": "html",
                        "markdown": md_report,
                    },
                }
            )
        _emit({"type": "status", "status": "completed", "summary": "Autonomous assessment completed."})
        return 0
    except asyncio.CancelledError:
        _emit({"type": "status", "status": "cancelled", "summary": "Assessment stopped by operator."})
        return 0
    except Exception as exc:
        err_msg = str(exc) or traceback.format_exc(limit=4)
        _emit({"type": "status", "status": "failed", "error": err_msg})
        return 1
    finally:
        stop_monitor.set()
        mon_task.cancel()
        ctl_task.cancel()
        with contextlib.suppress(BaseException):
            await mon_task


def main() -> int:
    parser = argparse.ArgumentParser(description="SOM-SCAN Strix Execution Bridge")
    parser.add_argument("--check", action="store_true", help="Verify Python & Strix installation")
    parser.add_argument("--config", type=str, default="", help="Path to assessment scan_config.json")
    args = parser.parse_args()

    if args.check:
        return _check_mode()
    if not args.config:
        sys.stderr.write("error: --config path is required\n")
        return 2
    return asyncio.run(_run_assessment(Path(args.config)))


if __name__ == "__main__":
    raise SystemExit(main())
