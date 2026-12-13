---
name: mobile-auth-testing
description: "Invoke when testing mobile login, MFA/OTP, biometric prompt bypass, password reset, and OAuth/JWT token validation workflows."
mcps: browser
---

# Mobile Auth Testing

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-AUTH-1 / MASVS-AUTH-2**).

## Required Tools
`frida, jwt_tool, mitmdump`

## Execution Methodology & Instructions
1. Evaluate BiometricPrompt usage: confirm `CryptoObject` cryptographic binding rather than simple boolean `onAuthenticationSucceeded` callbacks.
2. Inspect OAuth redirect schemes (`customscheme://callback`) for missing PKCE or state verification.
3. Analyze mobile JWTs with `jwt_tool` (`alg=none`, weak secret, expiry enforcement, server-side revocation on logout).

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
