---
name: mobile-manifest-analysis
description: "Invoke when auditing AndroidManifest.xml security flags, permissions, backup policy, cleartext settings, exported components, and custom intent filters."
---

# Mobile Manifest Analysis

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-PLATFORM-1 / MASVS-STORAGE-2**).

## Required Tools
`apktool, aapt, somscan-axml`

## Execution Methodology & Instructions
1. Inspect `<application>` attributes: confirm `android:debuggable="false"`, `android:allowBackup="false"`, and `android:usesCleartextTraffic="false"`.
2. Audit `android:networkSecurityConfig` XML for `<trust-anchors>` trusting user CAs (`<certificates src="user"/>`) in release builds or broad domain `<domain-config cleartextTrafficPermitted="true">`.
3. Enumerate all `<activity>`, `<service>`, `<receiver>`, and `<provider>` entries where `android:exported="true"` or `<intent-filter>` is present without a `signature` permission.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
