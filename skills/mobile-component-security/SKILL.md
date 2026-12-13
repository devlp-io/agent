---
name: mobile-component-security
description: "Invoke when assessing exported Activities, Services, Broadcast Receivers, and Content Providers (`content://`) for IPC privilege bypass or SQLi/Path Traversal."
---

# Mobile Component Security

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-PLATFORM-1**).

## Required Tools
`adb, apktool`

## Execution Methodology & Instructions
1. Enumerate all exported components missing explicit signature permissions.
2. Test exported Content Providers (`adb shell content query --uri content://...`, `--projection` SQLi, `openFile` path traversal) cleanly on isolated test device.
3. Test exported Activities/Broadcasts with extra Bundle parameters via `adb shell am start/broadcast`.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
