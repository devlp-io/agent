---
name: mobile-jadx-analysis
description: "Invoke when inspecting decompiled Java/Kotlin classes recovered by JADX for business logic, crypto misuse, API schemas, and secret handling."
---

# Mobile Jadx Analysis

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-CRYPTO / MASVS-AUTH**).

## Required Tools
`jadx, semgrep`

## Execution Methodology & Instructions
1. Launch non-GUI JADX decompilation (`jadx --deobf -d jadx_out original.apk`) when obfuscation is present.
2. Search recovered sources for Retrofit `@GET`/`@POST`/`@Headers`, OkHttp `CertificatePinner`, `WebView.addJavascriptInterface`, and `MessageDigest` / `Cipher.getInstance` calls.
3. Flag weak crypto (`AES/ECB`, static IVs, hardcoded keys, MD5/SHA1 password digests).

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
