---
name: mobile-authz-testing
description: "Invoke when validating BOLA/IDOR, privilege escalation, and multi-tenant authorization boundaries across mobile APIs using two distinct test accounts."
mcps: browser
---

# Mobile Authz Testing

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-AUTHZ / API1:2023**).

## Required Tools
`curl, mitmdump, jwt_tool`

## Execution Methodology & Instructions
1. Capture authenticated requests from Account A and Account B via proxy traffic.
2. Replay Account A resource IDs/endpoints using Account B bearer token without modifying client validation assumptions.
3. Prove real cross-account data read/write impact cleanly using controlled test records.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
