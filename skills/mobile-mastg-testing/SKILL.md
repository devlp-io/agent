---
name: mobile-mastg-testing
description: "Invoke when executing standardized OWASP MASTG test cases (`MASTG-TEST-*`) systematically against an APK version."
---

# Mobile Mastg Testing

Authorized SOM-SCAN Android Security Testing Playbook (**OWASP MASTG**).

## Required Tools
`adb, frida, apksigner`

## Execution Methodology & Instructions
1. Follow documented MASTG test steps for signing, backup flags, debuggable builds, TLS pinning, keystore protection, and WebView configuration.
2. Record exact tool command output and version metadata as evidence.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
