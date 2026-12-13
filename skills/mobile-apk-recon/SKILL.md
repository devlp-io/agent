---
name: mobile-apk-recon
description: "Invoke when onboarding or triaging an Android APK/XAPK/APKS artifact: extracts package metadata, SDK targets, hashes, certificates, ABIs, DEX layout, and external endpoints."
---

# Mobile Apk Recon

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-STORAGE / MASVS-PLATFORM**).

## Required Tools
`aapt, unzip, androguard, trufflehog`

## Execution Methodology & Instructions
1. Verify immutable SHA-256 hash of `original.apk` before running extraction.
2. Dump archive structure (`unzip -l app.apk`) and identify DEX counts, native `lib/<abi>/*.so`, assets, and META-INF signing blocks.
3. Extract application package ID, `versionCode`, `versionName`, `minSdkVersion`, and `targetSdkVersion` (`aapt dump badging app.apk` or SOM-SCAN `/api/mobile/apps/upload`).
4. Sweep DEX strings and JSON/XML assets for external URLs, Firebase instances, and third-party SDKs.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
