# Troubleshooting: Authentication, MFA, Passkeys & Permissions

Diagnose sign-in failures, email verification blocks, CSRF errors, MFA loops, Passkey failures, and RBAC permission denials.

---

## Email Verification Errors (403)

ClareOS returns two distinct HTTP `403` error codes from `requireVerifiedEmail` (`src/worker/security.ts`):

### `EMAIL_VERIFICATION_REQUIRED`
- **Cause**: Your account has `email_verified = 0`, and either an outbound email provider (`RESEND_API_KEY` or `EMAIL_WEBHOOK_URL`) is configured, `REQUIRE_EMAIL_VERIFICATION="true"`, or you are calling `/api/team/invitations/accept` (`always` mode).
- **Resolution**:
  1. Check your inbox for the verification email sent on registration or provisioning (`/?verifyToken=...`).
  2. In **Security & Identity**, use the resend verification trigger (`POST /api/auth/resend-verification`) or paste the token directly.
  3. **Admin Lockout Warning**: If `REQUIRE_EMAIL_VERIFICATION="true"` was set *without* configuring `RESEND_API_KEY` or `EMAIL_WEBHOOK_URL`, admins cannot verify emails or use emergency recovery. Unset `REQUIRE_EMAIL_VERIFICATION` or configure outbound email immediately.

### `EMAIL_VERIFICATION_UNAVAILABLE`
- **Cause**: You are running in `production`, outbound email delivery is unconfigured, and you either:
  - Hold a role below `org_admin` (`developer`, `operator`, `viewer`) calling a mutating route, **or**
  - Are calling a `delegation` route (creating an organization, adding/editing/removing team members, or creating team invitations) — even as `super_admin`.
- **Resolution**:
  - Configure `RESEND_API_KEY` + `EMAIL_FROM` or `EMAIL_WEBHOOK_URL` so users can verify their addresses cleanly.
  - Or sign in via **Google / GitHub / Microsoft SSO** (which creates/links accounts with `email_verified = 1`).

---

## CSRF Validation Failed (403)

- **Error**: `HTTP 403 CSRF validation failed`
- **Cause**: Cookie-authenticated mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) require either a matching `X-CSRF-Token` header or matching `Origin` + `Host`/`X-Forwarded-Host` plus `X-Requested-With: ClareOS` (or `WorkerManager`).
- **Resolution**:
  - Refresh the page so `GET /api/auth/me` restores the latest `csrfToken` in memory (note: tokens rotate on `switch-organization`, `mfa/verify`, and `sessions/rotate`).
  - If running behind a reverse proxy, ensure the proxy forwards `Host` / `X-Forwarded-Host` matching your browser's `Origin` and verify `APP_URL` matches the public URL.
  - Automated scripts calling `/api/*` should either use `Authorization: Bearer <token>` or fetch and echo `X-CSRF-Token`.

---

## Account Temporarily Locked (429)

- **Error**: `HTTP 429 Account temporarily locked due to repeated failed attempts. Try again in 15 minutes.`
- **Cause**: Five consecutive invalid password submissions triggered `locked_until` (`+15 minutes`).
- **Resolution**:
  - Wait 15 minutes for the lock window to clear automatically, or complete a password reset via **Forgot Password** (if email is configured), which atomically clears `failed_login_attempts` and `locked_until`.
  - If triggered by an automated script or brute-force IP, verify IP rate limits (`login:<ip>`, `login_email:<hash>`) did not also trip.

---

## Passkey (`rpId` or Origin) Mismatch

- **Errors**: `WebAuthn origin mismatch`, `Passkey RP ID or user presence verification failed`, or browser prompt refusing to list/create passkeys.
- **Cause**: Passkeys bind cryptographically to the Relying Party ID (`rpId = new URL(APP_URL || req.url).hostname`). Passkeys created on `localhost` cannot authenticate on `clareos.example.com`, and if `APP_URL` is misconfigured behind a reverse proxy, `expectedRpId` / `expectedOrigin` will not match the browser's `window.location.origin`.
- **Resolution**:
  - Ensure `APP_URL` exactly matches the scheme + host + port users open in their browser (e.g., `http://localhost:3000` locally or `https://clareos.example.com` in production).
  - Never include a trailing slash in `APP_URL`.

---

## Passkey Sign Counter Regression Detected (401)

- **Error**: `Passkey sign counter regression detected`
- **Cause**: The authenticator reported a `signCount` less than or equal to the previously recorded positive `sign_count` (or lost a race in concurrent login requests).
- **Resolution**:
  - Sign in using your password + TOTP MFA (or recovery code), remove the suspect passkey in **Security & Identity**, and re-register if hardware was reset/synced anomalously.

---

## Missing Permission or Forbidden (403)

- **Errors**: `Forbidden: missing permission "<key>"` or `Forbidden: requires <role> role or higher`.
- **Resolution**:
  - Check your role and custom permissions in **Team & Permissions** against the [24-Permission Matrix](../administration/users-and-roles.md#complete-24-permission-matrix).
  - Remember that `operator` intentionally lacks `projects.write` and `resources.write`, `developer` lacks `security.manage` and `accounts.delete`, and deleting Worker Proxy mappings requires `org_admin` or `super_admin`.

---

## Related Guides

- [Authentication & SSO](../administration/authentication.md)
- [MFA & WebAuthn Passkeys](../administration/mfa-and-passkeys.md)
- [Configuration & Startup Errors](./configuration-errors.md)
