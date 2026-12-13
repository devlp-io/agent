---
name: mobile-business-logic
description: "Invoke when auditing mobile-specific multi-step workflows, affiliate/referral limits, OTP verification gates, and offline/online state synchronization."
mcps: browser
---

# Mobile Business Logic

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-AUTH / API Business Logic**).

## Required Tools
`mitmdump, frida, curl`

## Execution Methodology & Instructions
1. Trace client-vs-server state transitions in login, KYC, checkout, and transfer screens.
2. Test step skipping (calling completion endpoint without step 1), parameter replay, and small concurrent batches for race conditions on single-use quotas.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
