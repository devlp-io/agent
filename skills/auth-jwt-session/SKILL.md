---
name: auth-jwt-session
description: "Invoke this skill when auditing login, registration, password reset, MFA/OTP, OAuth/SSO, JWT tokens, and session lifecycle security: JWT alg=none/key-confusion/weak secrets via jwt_tool, account takeover chains, and session fixation."
mcps: browser
---

# Authentication, JWT & Session Security

Checklist for identity, token, and session controls under an **authorized** engagement.

## 1. JWT Exploitation (`jwt_tool`)
- Inspect decoded header and claims (`jwt_tool <token>`).
- Test systematically against protected endpoints (never rely solely on decoding):
  - **`alg: none`**: `jwt_tool <token> -X a`
  - **Key Confusion (RS256 -> HS256)** using any discovered JWKS / public key (`/jwks.json`, `/.well-known/openid-configuration`): `jwt_tool <token> -X k -pk pubkey.pem`
  - **Weak HMAC secret**: `jwt_tool <token> -C -d /usr/share/seclists/Passwords/Leaked-Databases/rockyou-50.txt` (or targeted list)
  - **Claim & `kid` tampering**: elevate `role` / `admin` / `sub`, check `kid` path traversal (`/dev/null` or SQLi), and test whether expired (`exp`) or logged-out tokens stay accepted.

## 2. Password Reset, OTP & Account Takeover
- Test password reset endpoints for:
  - Host header poisoning (`Host` / `X-Forwarded-Host`) altering the emailed reset link domain.
  - Token leakage in URL `Referer`, response body, or predictable/short numeric codes.
  - Email parameter pollution / array syntax (`email[]=attacker@..&email[]=victim@..`) or account pre-takeover via unverified signup overwrites.
- Test OTP / 2FA verification endpoints for:
  - Missing per-account attempt limits (`X-Forwarded-For` / `X-Real-IP` rotation bypass checks with small request samples).
  - Step-skipping: directly requesting the post-MFA endpoint with the pre-MFA cookie/token.

## 3. Session & Role Boundary Verification
- Maintain two distinct accounts (`Admin`/`User A` vs `User B`) and verify privilege checks on every sensitive endpoint, WebSocket handshake, and export route.
- Confirm logout and password change actually invalidate existing session cookies/JWTs server-side.
