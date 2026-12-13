---
name: mobile-webview-security
description: "Invoke when inspecting Android WebView settings, `@JavascriptInterface` bridges, `file://` access, and hybrid JS-to-native bridges."
mcps: browser
---

# Mobile Webview Security

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-PLATFORM-2**).

## Required Tools
`jadx, frida, adb`

## Execution Methodology & Instructions
1. Audit `WebSettings`: flag `setJavaScriptEnabled(true)` combined with `setAllowFileAccess(true)`, `setAllowUniversalAccessFromFileURLs(true)`, or untrusted deep-link URL routing.
2. Inspect every `@JavascriptInterface` annotated method for command/file/token exposure to loaded pages.
3. Validate origin checks inside `shouldOverrideUrlLoading`.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
