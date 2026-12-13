---
name: mobile-network-traffic
description: "Invoke when configuring Android emulator/device proxies, capturing mobile HTTP/HTTPS/WebSocket traffic, and inspecting payloads via mitmproxy or SOM-SCAN proxy."
---

# Mobile Network Traffic

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-NETWORK-1**).

## Required Tools
`adb, mitmdump, tcpdump`

## Execution Methodology & Instructions
1. Configure test device proxy (`adb -s <serial> shell settings put global http_proxy <host>:<port>`) and reset (`:0`) when done.
2. Inspect TLS usage, unencrypted HTTP requests, sensitive headers (`Authorization`, API keys in query params), and WebSocket frames.
3. Correlate captured runtime hosts with statically extracted `mobile_endpoints`.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
