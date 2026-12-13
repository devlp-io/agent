---
name: mobile-smali-analysis
description: "Invoke when Java decompilation fails on complex methods or when exact Smali register-level inspection and minimal control-flow patching are needed."
---

# Mobile Smali Analysis

Authorized SOM-SCAN Android Security Testing Playbook (**MASVS-RESILIENCE / MASVS-CODE**).

## Required Tools
`apktool, baksmali`

## Execution Methodology & Instructions
1. Locate target `.smali` class matching the decompiled method signature.
2. Trace `const-string`, `invoke-virtual`, `if-eqz`/`if-nez`, and `return-void` / `return v0` instructions safely.
3. Document exact `.line` and method signature before creating any patch proposal.

## Safety Boundaries & Guardrails
- Only analyze, modify, build, or test Android applications and backend endpoints inside authorized workspace scope.
- Never alter or overwrite `original.apk`; apply modifications solely inside isolated modification workspaces and sign only with isolated test certificates.
- Never store unredacted private signing keys, live user credentials, or production tokens inside reports or logs.

## Expected Outputs & Evidence Requirements
- Structured verification artifacts (command outputs, decoded source snippets, SANITIZED HTTP/logcat captures, or diffs) linked directly to the target `version_id` and SOM-SCAN shared Findings/Evidence store.
