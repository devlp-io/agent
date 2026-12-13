---
name: mobile-diff-analysis
description: "Invoke when comparing an Original APK against a Modified/Patched APK version (hashes, manifest, permissions, components, files, certificates, and runtime behavior)."
---

# Mobile Diff Analysis

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-CODE / Patch Validation**).

## Required Tools
`apktool, apksigner`

## Execution Methodology & Instructions
1. Compare SHA-256 digests of `original.apk` and `signed_apk`, added/removed permissions, changed `<application>` security flags, modified `.xml`/`.smali` files, and signing certificate identities.
2. Document behavior delta observed dynamically after installing the modified test build on emulator.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
