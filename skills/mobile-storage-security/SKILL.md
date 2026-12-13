---
name: mobile-storage-security
description: "Invoke when auditing Android SharedPreferences, SQLite databases, internal/external files, caches, backups, keyboard caches, and logs for sensitive data exposure."
---

# Mobile Storage Security

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-STORAGE-1 / MASVS-STORAGE-2**).

## Required Tools
`adb, frida`

## Execution Methodology & Instructions
1. During active session testing, inspect `/data/data/<pkg>/shared_prefs`, `databases/`, `cache/`, and external SD card paths (`/sdcard/Android/data/<pkg>/`).
2. Verify whether tokens, PINs, PII, or session cookies are stored in plaintext XML or unencrypted SQLite.
3. Record exact file names and sanitized field values (redacting live secrets).

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
