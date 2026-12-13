---
name: mobile-native-analysis
description: "Invoke when analyzing Android JNI/NDK native `.so` shared libraries (`lib/<abi>/*.so`) for hardcoded secrets, memory corruption, or obfuscated verification."
---

# Mobile Native Analysis

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-CODE / MASVS-RESILIENCE**).

## Required Tools
`r2, gdb, binwalk`

## Execution Methodology & Instructions
1. Enumerate exported JNI symbols (`JNI_OnLoad`, `Java_*`) in native `.so` files using `r2` or `nm`/`strings`.
2. Check security hardening flags (`RELRO`, `Stack Canary`, `NX`, `PIE`).
3. Inspect native string tables and anti-tamper checks safely.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
