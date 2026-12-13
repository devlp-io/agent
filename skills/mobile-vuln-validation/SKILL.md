---
name: mobile-vuln-validation
description: "Invoke when triaging candidate static/dynamic mobile findings to reproduce actual impact and filter out false positives."
---

# Mobile Vuln Validation

Authorized SOM-SCAN Android Security Testing Playbook (**All MASVS Categories**).

## Required Tools
`adb, frida, curl`

## Execution Methodology & Instructions
1. Never promote a theoretical scanner match (e.g. `usesCleartextTraffic` without live/endpoint impact, or unused utility class) without inspecting real reachability.
2. Attach reproducible artifacts: manifest snippet, decompiled file/line, HTTP capture, or ADB screenshot.
3. Downgrade non-exploitable informational items properly.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
