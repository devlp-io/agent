---
name: mobile-apk-signing
description: "Invoke when signing rebuilt test APKs with isolated debug/test keys using keytool and apksigner and verifying v1/v2/v3 signatures."
---

# Mobile Apk Signing

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-CODE-1**).

## Required Tools
`keytool, apksigner`

## Execution Methodology & Instructions
1. Use only isolated workspace test keystores (`somscan-test-debug.p12`); never expose private key material or passwords in reports or UI logs.
2. Sign via `apksigner sign --ks <keystore> --out rebuilt-signed.apk rebuilt-aligned.apk`.
3. Verify with `apksigner verify --verbose --print-certs rebuilt-signed.apk` and note in testing documentation that differing certificate signatures require uninstalling the original app on test devices.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
