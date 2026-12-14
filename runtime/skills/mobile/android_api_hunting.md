---
name: android_api_hunting
description: Mobile backend API, authentication, authorization (BOLA/IDOR), payment/business logic, and request-signing vulnerability hunting from extracted APK intelligence
---

# Mobile Backend & API Vulnerability Hunting

Use API endpoints, headers, signing algorithms, and mobile client assumptions extracted during APK reverse engineering to uncover high-impact server-side vulnerabilities across authorized targets.

## 1. Authentication, Token & Session Weaknesses
- Reverse-engineer header builders and token refresh flows (JWT, OAuth2 PKCE, custom HMAC/AES request signatures).
- Test JWT weaknesses (`alg: none`, signature bypass, claim modification like `user_id` / `role`, expired token replay) and weak OTP/SMS/PIN validation (missing rate limit, response leakage, client-only verification).
- Check deep-link / OAuth callback handlers for account takeover or token leakage.

## 2. Authorization (IDOR / BOLA / BFLA) & Multi-Tenant Bypass
- Replay extracted REST/GraphQL/gRPC calls substituting object IDs, UUIDs, account numbers, or tenant identifiers across users/roles.
- Probe mobile-only administrative or debug endpoints discovered in decompiled strings, hidden build flavors, or Retrofit/OkHttp interfaces.

## 3. Mobile Business Logic & Payment Manipulation
- Verify server-side enforcement of prices, discounts, quantities, subscription receipts, wallet balances, and workflow step ordering.
- Look for discrepancies where Android client validation restricts values or transitions but backend APIs accept arbitrary parameters or concurrent replay requests.
