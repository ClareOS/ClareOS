# Authentication & SSO

ClareOS separates **Domain A (Control-Plane User Identity)** from **Domain B (Cloudflare Infrastructure Connectivity)**:

- **Domain A (Sign-In)**: Controls who can open ClareOS. Supports Email + Password (Argon2id), WebAuthn Passkeys, TOTP MFA, and optional Google / GitHub / Microsoft SSO.
- **Domain B (Cloudflare Access)**: Controls which Cloudflare accounts ClareOS manages via scoped API Tokens or Cloudflare OAuth 2.0 (`CLOUDFLARE_OAUTH_*`).

Never confuse SSO user sign-in credentials with Cloudflare account tokens — logging in with GitHub or Google never grants ClareOS access to Cloudflare infrastructure.

---

## Session Cookie & Lifetime Model

Sessions are issued on `/api/auth/register`, `/api/auth/login`, `/api/auth/mfa/verify`, `/api/auth/passkeys/login-verify`, `/api/auth/switch-organization`, and SSO callbacks (`createSessionForUser` in `src/worker/routes/auth.ts`):

- **Storage**: 32-byte cryptographically random token (`generateSecureToken(32)`). Only its **SHA-256 hash** (`token_hash`) is stored in D1 `sessions`.
- **Idle Timeout (`SESSION_IDLE_TTL_MS`)**: **24 hours** sliding window. Whenever a request arrives more than 60 seconds after `last_active_at`, `authMiddleware` extends `idle_expires_at` asynchronously (`waitUntil`).
- **Absolute Timeout (`SESSION_ABSOLUTE_TTL_MS`)**: **7 days** hard maximum regardless of activity.
- **Cookie Flags (`wm_session`)**:
  - **HTTPS / `x-forwarded-proto: https`**: `HttpOnly; Secure; SameSite=None; Partitioned; Path=/` (enables embedded iframe contexts safely over HTTPS).
  - **Local HTTP (`http://localhost:3000`)**: `HttpOnly; SameSite=Lax; Path=/` (`Secure` omitted so plain HTTP local dev works).
- **Bearer Fallback**: API callers can also send `Authorization: Bearer <token>`, though the web UI relies strictly on HTTP-only cookies plus CSRF protection.

---

## CSRF & Origin Validation

Every cookie-authenticated mutating request (`POST`, `PUT`, `PATCH`, `DELETE`) undergoes CSRF validation inside `authMiddleware`:
1. Preferred: Matching `X-CSRF-Token` header against the session's `csrf_token` stored in D1.
2. Same-Origin Custom Header Fallback: `Origin` hostname matches `X-Forwarded-Host` / `Host` **and** `X-Requested-With` equals `WorkerManager` or `ClareOS`.

Requests failing both checks are rejected with HTTP `403 CSRF validation failed`.

---

## Password Security & Account Lockout Policy

- **Hashing**: `@noble/hashes/argon2` **Argon2id** (`m = 16384 KiB`, `t = 2`, `p = 1`, unique random salt). Password length must be `8–128` characters.
- **Account Lockout**: After **5 consecutive failed password attempts** on a known email (`failed_login_attempts >= 5`), ClareOS locks password login for **15 minutes** (`locked_until`, returning HTTP `429`).
- **Rate Limiting**: All auth endpoints additionally enforce fixed-window D1-backed (`rate_limits`, fallback `APP_KV`) per-IP and per-email rate limits (for example, `login:<ip>` max 20 / 5 min, `login_email:<sha256>` max 12 / 5 min).
- **Suspicious Login Detection**: Each successful sign-in compares `ip_address` against the user's last 10 successful sign-ins in `login_history`. If the IP is unseen, `is_suspicious = 1` is logged and a warning notification (`Sign-in from new IP address`) is inserted into `notifications`.

---

## Domain A Social Sign-In (Google, GitHub, Microsoft)

Social SSO (`GET /api/auth/oauth/providers`, `POST /api/auth/oauth/:provider/start`) uses **Authorization Code + PKCE (`S256`)** inside a popup flow:

| Provider | Environment Variables | Requested Scopes | Callback Path |
| :--- | :--- | :--- | :--- |
| Google | `AUTH_GOOGLE_CLIENT_ID`, `AUTH_GOOGLE_CLIENT_SECRET` | `openid email profile` | `/api/auth/oauth/google/callback` |
| GitHub | `AUTH_GITHUB_CLIENT_ID`, `AUTH_GITHUB_CLIENT_SECRET` | `read:user user:email` | `/api/auth/oauth/github/callback` |
| Microsoft | `AUTH_MICROSOFT_CLIENT_ID`, `AUTH_MICROSOFT_CLIENT_SECRET` | `openid email profile User.Read` | `/api/auth/oauth/microsoft/callback` |

### Security Rules for Account Auto-Linking
- **Never Pre-Takeover Unverified Accounts**: If a password user already exists in `users` with `email_verified = 0`, SSO login refuses to auto-link (`HTTP 400` in popup: *"An unverified account with this email already exists"*). The existing owner must verify their email and sign in first.
- **Verified Provider Email Required**: ClareOS enforces provider-side verification flags (`email_verified` on Google, verified GitHub `/user/emails`, or Microsoft `xms_edov` / `email_verified` claims).

---

## Related Guides

- [MFA (TOTP) & WebAuthn Passkeys](./mfa-and-passkeys.md)
- [Password Recovery](./password-recovery.md)
- [Authentication Issues Troubleshooting](../troubleshooting/authentication.md)
