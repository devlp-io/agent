---
name: mobile-frida-instrumentation
description: "Invoke when hooking Android runtime Java/Kotlin or native JNI functions via Frida during authorized dynamic testing."
---

# Mobile Frida Instrumentation

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-RESILIENCE / MASVS-CRYPTO**).

## Required Tools
`frida, adb`

## Execution Methodology & Instructions
1. Confirm `frida-server` matches device ABI (`adb -s <serial> shell getprop ro.product.cpu.abi`) and list running processes (`frida-ps -D <serial>`).
2. Attach cleanly with `frida -D <serial> -f <package> -l <hook.js>` on a dedicated test account.
3. Trace crypto inputs/outputs, TrustManager validation calls, SharedPreferences writes, and WebView URL loads.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
