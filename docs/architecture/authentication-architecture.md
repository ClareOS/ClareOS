# Authentication Architecture

## Overview

ClareOS uses a multi-tenant, cookie-session-first identity architecture where **ClareOS remains the authoritative system for user identities, sessions, organizations, roles, and granular permissions**, completely separate from Cloudflare Account OAuth (used only to manage external Cloudflare resources) and Cloudflare Access (optional Zero Trust edge perimeter).

## Compatibility Evaluation: Better Auth vs. Existing ClareOS Auth Runtime

During Phase 0/1, ClareOS's runtime constraints were evaluated against Better Auth (`better-auth`):

1. **Dual-Runtime Database Binding**: ClareOS runs on both Cloudflare D1 (`D1DatabaseLike` async prepared statement interface) and Node.js 22 built-in `node:sqlite` (`LocalD1Database`), without Drizzle, Prisma, or `better-sqlite3` native addons.
2. **Existing Password & Credential Format**: ClareOS hashes passwords with `@noble/hashes` Argon2id (`$argon2id$v=19$m=19456,t=2,p=1$...`), verifies WebAuthn ES256/RS256 assertions natively using Web Crypto, and encrypts TOTP secrets via HKDF-AES-256-GCM.
3. **Existing Schema & Tests**: 127 automated tests validate the existing endpoints (`/api/auth/login`, `/api/auth/register`, `/api/auth/mfa/*`, `/api/auth/passkeys/*`, `/api/auth/oauth/*`, `/api/team/*`) and `wm_session` HttpOnly + `Partitioned` + `SameSite=None` cookies with CSRF token verification (`X-CSRF-Token` + `X-Requested-With`).

### Architectural Decision

- Do **not** replace or duplicate the existing working `authRoutes` + `authMiddleware` core, which would risk breaking multi-org selection tokens, Argon2id hashes, custom 24-permission RBAC overrides, and existing tests.
- Evaluate `better-auth` in Phase 1 and adopt Better Auth's standardized schema conventions, plugins/patterns (or compatible Hono adapter/handlers where non-conflicting), while extending ClareOS's unified Hono auth backend with:
  - **Magic-Link authentication** (`/api/auth/magic-link/start`, `/api/auth/magic-link/verify`)
  - **Email OTP authentication** (`/api/auth/email-otp/send`, `/api/auth/email-otp/verify`)
  - **Dedicated frontend routes**: `/login`, `/register`, `/forgot-password`, `/reset-password`, `/verify-email`, `/verify-mfa`, `/passkey`, `/auth/callback`, `/account/security`, `/account/sessions`, `/account/connected-accounts`
  - **Turnstile bot-protection verification** on auth endpoints when configured.

## Identity & Session Boundaries

```
Browser (HttpOnly wm_session cookie + in-memory X-CSRF-Token)
   │
   ▼
Hono authMiddleware() ──► SHA-256(token) lookup in `sessions` + `users` + `organization_members`
   │                        ├── Checks idle_expires_at (24h) & expires_at (7d)
   │                        ├── Enforces MFA step-up when mfa_enabled=1 and mfa_verified=0
   │                        └── Computes 24 effective permissions (role + custom_permissions_json)
   ▼
Route Guard: requireVerifiedEmail() + requirePermission(...)
```

## Social Account Linking Safety

- Google, GitHub, and Microsoft OAuth 2.0 flows use PKCE (S256), encrypted state storage (`user_oauth_states`), and nonced `postMessage` popup callbacks (`/api/auth/oauth/:provider/callback`).
- **Unverified Email Protection**: Social providers never auto-link to an existing ClareOS user account unless the provider verifies email ownership (`email_verified = true`) AND the existing user's email is verified or explicitly linked while authenticated.
