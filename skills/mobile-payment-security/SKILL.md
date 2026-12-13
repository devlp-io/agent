---
name: mobile-payment-security
description: "Invoke when assessing mobile in-app billing, mobile money gateways, wallet transfers, and checkout verification flows."
mcps: browser
---

# Mobile Payment Security

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-AUTHZ / Payment Integrity**).

## Required Tools
`mitmdump, frida, apktool`

## Execution Methodology & Instructions
1. Inspect whether client APK validates purchase receipts or payment success flags locally instead of server-to-server verification.
2. Test tampered amounts/currencies/decimals/negative values against backend endpoints using disposable test accounts.
3. Verify idempotency keys and signed webhook enforcement.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
