---
name: mobile-objection-testing
description: "Invoke when running interactive Objection runtime security modules for Android storage, keystore, memory, and UI component inspection."
---

# Mobile Objection Testing

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-STORAGE / MASVS-CRYPTO**).

## Required Tools
`objection, frida, adb`

## Execution Methodology & Instructions
1. Attach to the test app (`objection -g <package> explore`).
2. Inspect Android environment (`env`), KeyStore entries (`android keystore list`), SharedPreferences, SQLite DBs, and clipboard contents after sensitive login flows.
3. Capture concrete file paths and sanitized proof outputs.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
