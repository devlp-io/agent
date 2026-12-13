---
name: payment-logic-race
description: "Invoke this skill when testing e-commerce checkouts, digital wallets, exchanges, affiliate payouts, promo codes, or credit/billing workflows for business logic flaws, numeric edge cases, state-machine skips, and race conditions."
mcps: browser
---

# Payment, Exchange & Business Logic Testing

Targeted offensive methodology for financial, wallet, affiliate, and checkout flows under an **authorized** scope.

## Boundaries
- Test strictly with dedicated test accounts and disposable resources you own or created during testing.
- Keep concurrency bursts small (e.g., 5–10 parallel requests) to prove race conditions without causing Denial of Service.

## 1. Numeric, Type & Precision Tampering
- Probe numeric fields (`amount`, `quantity`, `price`, `bonusPct`, `fee`, `rate`, `credits`) with:
  - Negative values (`-1`, `-100`), zero (`0`), tiny decimals (`0.0001`), scientific notation (`"1e9"`, `"1e-8"`), numeric strings (`"1"` vs `1`), booleans (`true`), and `NaN` / `null`.
  - Currency/network mismatches (e.g., swapping `currency` or `network` parameters between high-value and low-value assets while keeping the same numeric amount).

## 2. State-Machine & Verification Bypass
- Replay or skip workflow steps: call `confirm` / `capture` / `complete` / `payout` endpoints directly without completing the prior payment or OTP verification step.
- Test client-trusted totals: supply manipulated `total`, `discount`, or `commission` fields alongside item IDs to verify whether the server recalculates authoritatively.
- Tamper webhook/callback URLs or replay verified payment callbacks to see if credits/orders increment repeatedly (idempotency failure).

## 3. Concurrency & Race Conditions
- Use short HTTP/2 single-packet or parallel async Python bursts (5–10 simultaneous requests with identical Bearer token) against:
  - Coupon/promo redemption & gift card claims
  - Balance transfers, crypto withdrawals, and payout requests
  - Free-trial credit claims or vote/limit counters
- Verify resulting ledger/balance state directly after the burst to prove double-spend or negative-balance drift.
