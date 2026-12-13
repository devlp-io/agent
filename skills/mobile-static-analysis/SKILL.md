---
name: mobile-static-analysis
description: "Invoke when executing static SAST rules across APK source, configs, and secrets aligned with OWASP MASVS controls."
---

# Mobile Static Analysis

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-STORAGE / MASVS-CRYPTO**).

## Required Tools
`mobsfscan, semgrep, trufflehog`

## Execution Methodology & Instructions
1. Run `semgrep --config auto` or `mobsfscan` against decompiled `jadx/` source trees.
2. Run `trufflehog filesystem <unpacked_dir>` to locate leaked tokens, private keys, or non-public service credentials.
3. Deduplicate findings by `(CWE, file, line)` and confirm exploitability before promoting beyond informational.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
