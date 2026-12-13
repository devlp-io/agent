---
name: mobile-masvs-compliance
description: "Invoke when performing structured OWASP MASVS v2 compliance mapping (`STORAGE`, `CRYPTO`, `AUTH`, `NETWORK`, `PLATFORM`, `CODE`, `RESILIENCE`, `PRIVACY`)."
---

# Mobile Masvs Compliance

Authorized SOM-SCAN Android Security Testing Playbook (**OWASP MASVS v2**).

## Required Tools
`apktool, jadx, semgrep, adb`

## Execution Methodology & Instructions
1. Map every tested control to its specific `MASVS-*` ID and status (`Pass`, `Fail`, `Not Applicable`, `Manual Verification Needed`).
2. Ensure coverage across static checks, runtime behavior, and backend API boundaries.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
