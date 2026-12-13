---
name: mobile-dynamic-analysis
description: "Invoke when executing authorized runtime exploration, activity launching, logcat monitoring, and local artifact inspection on a connected Android emulator or device."
---

# Mobile Dynamic Analysis

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-STORAGE / MASVS-PLATFORM**).

## Required Tools
`adb, frida, objection`

## Execution Methodology & Instructions
1. Confirm target device via `adb devices -l` and verify device profile (rooted vs non-rooted emulator; never assume root silently).
2. Install target/modified APK in the isolated test profile (`adb -s <serial> install -r <apk>`) and launch main launcher activity.
3. Monitor `adb logcat` filtered by app PID (`adb logcat --pid=...`) for leaked bearer tokens, SQL queries, or OTPs.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
