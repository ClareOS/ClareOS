# Security Model & Threat Overview

This page summarizes how ClareOS protects user identities, Cloudflare infrastructure credentials, source bundles, and proxy traffic, based on verified controls in `src/worker/security.ts`, `src/worker/crypto.ts`, `src/worker/security-headers.ts`, `src/proxy-worker/`, and `scripts/scan-git-history.ts`.

---

## 1. Encryption at Rest (AES-256-GCM Vault)

All high-value secrets persisted in D1 are encrypted before write (`encryptSecret` in `src/worker/crypto.ts`):
- **Encrypted Columns**:
  - `cloudflare_accounts`: API tokens and OAuth access/refresh tokens.
  - `project_env_vars`: `secret_text` variable values (never returned to browser clients).
  - `users`: `mfa_secret_encrypted` (TOTP Base32 seed).
  - `git_triggers`: Git webhook secret & GitHub access token.
  - `alert_webhooks`: Webhook HMAC signing secret.
  - `worker_proxy_mappings`: Gateway API key hashes & JWT signing secrets.
- **Fail-Closed Production Key Policy (`ensureAutoEncryptionKey`)**:
  - In production (`ENVIRONMENT="production"` or non-local HTTPS `APP_URL`), ClareOS **throws immediately and refuses to serve requests** if `ENCRYPTION_KEY` is missing or shorter than 16 characters (unless `ALLOW_AUTO_ENCRYPTION_KEY="true"` with D1 bound).
  - Master key rotation is supported without downtime via `ENCRYPTION_KEY_PREVIOUS` and `ENCRYPTION_KEY_VERSION`.
- **Automatic Log & Error Redaction (`redactSecrets`, `sanitizeAuditDetails`)**:
  - Patterns resembling tokens, secrets, passwords, authorization headers, or cookies are scrubbed before writing `audit_logs`, returning 500 JSON errors, or saving deployment failure messages.

---

## 2. Authentication, Sessions & CSRF Defense

- **Password Hashing**: `@noble/hashes/argon2` **Argon2id** (`m=16384, t=2, p=1`) with unique per-password salts; account lockout after `5` failed logins (`15 min`).
- **Session Storage & Timeouts**: SHA-256 hashed 32-byte tokens stored in D1 `sessions`, enforcing **24-hour sliding idle timeout** and **7-day absolute timeout**.
- **Cookie Security**: `HttpOnly` cookie (`wm_session`), automatically upgraded to `Secure; SameSite=None; Partitioned` over HTTPS.
- **CSRF Defense**: Every cookie-authenticated mutating request (`POST`, `PUT`, `PATCH`, `DELETE`) requires either an exact `X-CSRF-Token` match or same-host `Origin` + `X-Requested-With` custom header validation.
- **Role-Based & Email-Verified Access Control**: 5 roles, 24 granular permission keys, anti-escalation checks (`findUnauthorizedPermissionGrants`), and 3-tier `requireVerifiedEmail` enforcement (`sensitive`, `delegation`, `always`).

---

## 3. Transport & Browser Security Headers (`src/worker/security-headers.ts`)

- **Strict Content Security Policy (CSP)**:
  - Production defaults to `script-src 'self'`, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`, and `frame-ancestors 'none'` (API) / `'self'` (HTML), plus HSTS (`max-age=31536000; includeSubDomains`) over HTTPS.
  - CodeMirror inline styling works cleanly under strict CSP via injected `<meta name="csp-nonce">` (`EditorView.cspNonce`) without permitting `script-src 'unsafe-inline'` in production.
  - OAuth popup callback HTML pages generate per-request cryptographic nonces (`setNoncedHtmlSecurityHeaders`).
- **Additional Headers**: `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`, `X-Frame-Options: DENY` (unless `CSP_FRAME_ANCESTORS` is `'self'`), `Cross-Origin-Opener-Policy`, and `Cache-Control: no-store` on `/api/auth/*`.

---

## 4. SSRF, DNS Rebinding & Header Sanitization

Protected surfaces: **Worker Proxy upstreams** (`upstream-fetch.ts`), **Alert Webhooks** (`alerts.ts`), and **Git Auto-Deploy downloads** (`git-deploy.ts`).
- Blocks HTTP (unless explicitly non-production localhost where never allowed remotely anyway — proxy upstreams and alert webhooks require HTTPS), custom ports, credentials embedded in URLs, private RFC 1918, loopback, link-local (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), and IPv6 private ranges.
- Performs DNS resolution verification (`resolveAndValidateUpstreamDns`) to defeat DNS rebinding into internal networks, and uses `redirect: 'manual'` to prevent open-redirect SSRF bypasses.
- Worker Proxy strips `Authorization` and `Cookie` headers upstream by default unless explicitly opted in per mapping, and never logs request bodies or secret headers in `worker_proxy_logs`.

---

## 5. Upload & Repository Hygiene Controls

- **ZIP Uploads (`loadAndValidateZipArchive`, `readSafeZipEntry`)**: 10 MB compressed & extracted ceiling, 300-file ceiling, `PK` magic-byte verification, UTF-8 / null-byte checks, extension allowlist, and strict `sanitizeModulePath` blocking Zip Slip (`../`).
- **R2 Browser Uploads (`validateR2ObjectKey`, `validateUploadedContentMatch`)**: Blocks dangerous executable extensions (`.exe`, `.sh`, `.bat`, `.dll`, `.ps1`, `.jar`, etc.), validates magic bytes on images/PDF/WASM/ZIP/JSON, and blocks HTML/SVG XSS masquerading under non-HTML extensions.
- **Pre-Build & Git History Guardrails**: `vite.config.ts` aborts builds if private key/env/db/artifact filenames exist, and `npm run security:scan-history` (`scripts/scan-git-history.ts`) audits every Git commit and blob for exposed keys or forbidden paths.

---

## Related Guides

- [Security Hardening Checklist](./administration/security-hardening.md)
- [Secrets & Credential Management](./configuration/secrets.md)
- [Authentication & SSO](./administration/authentication.md)
