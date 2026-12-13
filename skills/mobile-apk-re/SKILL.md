---
name: mobile-apk-re
description: "Invoke when performing end-to-end Android APK reverse engineering combining Apktool resource/Smali decoding and JADX Java/Kotlin recovery."
---

# Mobile Apk Re

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-CODE / MASVS-RESILIENCE**).

## Required Tools
`apktool, jadx, trufflehog`

## Execution Methodology & Instructions
1. Decode resources and Smali into an isolated working folder (`apktool d -f original.apk -o decoded/`).
2. Decompile DEX bytecode into readable Java/Kotlin (`jadx -d jadx/ original.apk`).
3. Map authentication managers, crypto helpers, API clients, and root/pinning checks across recovered packages.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
