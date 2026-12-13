---
name: mobile-api-security
description: "Invoke when transitioning discovered/captured mobile backend endpoints into authorized API security assessments shared with SOM-SCAN Web Pentester."
mcps: browser
---

# Mobile Api Security

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-NETWORK / OWASP API Top 10**).

## Required Tools
`curl, nuclei, ffuf, sqlmap`

## Execution Methodology & Instructions
1. Share ONLY scope-approved hosts/endpoints discovered in the APK into SOM-SCAN Web Pentester assets.
2. Test REST/GraphQL/RPC endpoints observed from mobile traffic for BOLA, BFLA, injection, mass assignment, and unauthenticated admin operations.
3. Correlate backend findings back to the exact APK screen and source class that calls each endpoint.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
