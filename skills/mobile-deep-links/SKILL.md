---
name: mobile-deep-links
description: "Invoke when auditing Android custom URI schemes (`app://`), App Links (`https://`), and intent URI parsing."
---

# Mobile Deep Links

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-PLATFORM-2**).

## Required Tools
`adb, apktool`

## Execution Methodology & Instructions
1. Inspect all `<intent-filter>` `<data android:scheme/host/pathPrefix>` declarations in `AndroidManifest.xml`.
2. Test whether arbitrary parameters passed via `adb shell am start -W -a android.intent.action.VIEW -d "scheme://host?..."` trigger sensitive actions, WebView URL loading, or token exfiltration.
3. Verify whether Android App Links `assetlinks.json` domain verification is enforced.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
