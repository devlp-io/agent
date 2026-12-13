---
name: mobile-apk-rebuilding
description: "Invoke when compiling a modified APK source directory back into an aligned Android archive via Apktool and zipalign."
---

# Mobile Apk Rebuilding

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-CODE**).

## Required Tools
`apktool, zipalign`

## Execution Methodology & Instructions
1. Run `apktool b <mod_src> -o rebuilt-unsigned.apk` and capture full stdout/stderr build logs.
2. If resource compilation errors occur, inspect `apktool.yml` and `res/` XML changes; never drop integrity checks silently.
3. Run `zipalign -f -p 4 rebuilt-unsigned.apk rebuilt-aligned.apk` before signing.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
