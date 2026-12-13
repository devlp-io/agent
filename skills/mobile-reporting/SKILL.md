---
name: mobile-reporting
description: "Invoke when compiling an executive and technical Android APK penetration test report combining static, dynamic, modification diff, and shared Web API findings."
---

# Mobile Reporting

Authorized SOM-SCAN Android Security Testing Playbook (**OWASP MASVS / PTES**).

## Required Tools
`somscan`

## Execution Methodology & Instructions
1. Generate full report covering Scope, App Metadata, Environment, Methodology, Verified Findings with MASVS/CWE/CVSS, Evidence, Original vs Modified Diffs, Shared Backend Findings, Remediation, and Limitations.
2. Ensure all secret tokens and private keys in screenshots/logs are redacted.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
