---
name: mobile-firebase-audit
description: "Invoke when static or traffic analysis discovers Firebase configuration (`firebaseio.com`, `firestore.googleapis.com`, `cloudfunctions.net`, Firebase Storage buckets)."
---

# Mobile Firebase Audit

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-STORAGE / Cloud BaaS**).

## Required Tools
`curl, trufflehog`

## Execution Methodology & Instructions
1. Never flag public `firebaseConfig` identifiers alone as vulnerabilities.
2. Test Firestore REST, `.json` Realtime Database paths, Storage buckets (`cloud_enum`/`s3scanner`), and callable Cloud Functions both unauthenticated and with two non-admin test accounts.
3. Demonstrate actual unauthorized read, write, or privileged function invocation before reporting.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
