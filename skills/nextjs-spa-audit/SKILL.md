---
name: nextjs-spa-audit
description: "Invoke this skill when assessing Next.js, React, Vue, Firebase, or Supabase single-page applications: mining /_next/static/chunks/*.js and source maps for leaked credentials/endpoints, testing Next.js middleware/Server Actions auth bypasses, and auditing exposed Firestore/Supabase/Cloud Function permissions."
mcps: browser
---

# Next.js, SPA & BaaS Security Audit

Target checklist for modern JavaScript frontends and serverless backends during an **authorized** engagement.

## 1. Static Bundle & Secret Mining
- Fetch the entry HTML and enumerate `/_next/static/chunks/*.js`, `/_next/static/*/_buildManifest.js`, and any `.js.map` source maps.
- Run `trufflehog` or targeted regex sweeps across downloaded JS chunks for private keys, webhook secrets, internal admin base URLs, hardcoded Bearer tokens, or non-public `NEXT_PUBLIC_` variables that accidentally expose server secrets.
- Extract hidden API paths, admin panels (`/admin`, `/internal`, `/api/trpc/*`, `/api/admin/*`), and feature flags referenced inside client bundles.

## 2. Next.js Framework & Routing Checks
- Inspect `__NEXT_DATA__` SSR JSON payloads for leaked PII, internal tokens, or unredacted database rows.
- Test Next.js middleware auth bypasses (`x-middleware-subrequest`, trailing slashes, case differences, `.json` data routes `/_next/data/<buildId>/...json`).
- Test exposed Server Actions (`Next-Action` header POSTs) for missing server-side session/role checks even when UI controls are hidden.

## 3. Firebase / Cloud Functions / Supabase BaaS
- Check extracted `firebaseConfig` (`projectId`, `apiKey`, `authDomain`) with two separate test accounts (`User A` vs `User B`) and unauthenticated requests:
  - Test Firestore REST (`firestore.googleapis.com/v1/projects/<id>/databases/(default)/documents/<collection>`) for overly permissive read/write security rules.
  - Probe Cloud Functions (`us-central1-<project>.cloudfunctions.net/<fn>`) discovered in JS bundles for missing ID-token verification, missing role checks on `admin*` functions, and client-controlled `uid`/`email`/`amount` fields.
- For Supabase, test `/rest/v1/<table>?select=*` using the extracted `anon` key to verify Row-Level Security (RLS) enforcement.

## Evidence Standard
- Record exact curl requests or Playwright screenshots proving unauthorized access or secret validity (never publish false positives for standard public client API keys without demonstrating privilege impact).
