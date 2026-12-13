---
name: mobile-apk-modification
description: "Invoke when making authorized, documented patches to decoded APK XML resources, network_security_config, or Smali methods without altering original.apk."
---

# Mobile Apk Modification

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-RESILIENCE**).

## Required Tools
`apktool`

## Execution Methodology & Instructions
1. Verify written engagement authorization and confirm work occurs strictly inside an isolated modification directory (`mods/<id>/src`).
2. Preserve `original.apk` untouched; record every file modification with pre/post hash and rationale (e.g., adding test CA in `network_security_config.xml` for staging proxy testing).
3. Avoid malware-like patterns, persistence, or hidden telemetry.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
