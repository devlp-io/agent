---
name: mobile-cert-pinning
description: "Invoke when testing TLS certificate validation, custom TrustManagers, HostnameVerifiers, and certificate pinning controls on Android."
---

# Mobile Cert Pinning

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-NETWORK-2**).

## Required Tools
`frida, mitmdump, apktool`

## Execution Methodology & Instructions
1. Inspect X509TrustManager implementations (`checkServerTrusted` empty catch/no-op!) and HostnameVerifier (`return true`) statically via JADX first.
2. Verify whether HTTPS interception fails cleanly due to strict pinning vs broken proxy setup — never report TLS pinning absent or secure without verified test evidence.
3. Test authorized controlled pinning bypass hooks in an isolated test environment only when authorized.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
