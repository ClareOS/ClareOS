# Password Recovery

ClareOS provides self-service password reset links via transactional email as well as administrator-assisted recovery considerations when outbound email is unconfigured.

---

## Self-Service Password Reset Flow

1. On the sign-in screen, click **Forgot Password** and enter your email (`POST /api/auth/forgot-password`).
   - Protected by per-IP (`5 / 5 min`) and per-email (`5 / 5 min`) rate limits.
   - **Fail-Closed Check**: If neither `RESEND_API_KEY` nor `EMAIL_WEBHOOK_URL` is configured (`isEmailDeliveryConfigured(env) === false`), ClareOS immediately returns **HTTP `503`** explaining that outbound email is not configured on this server.
2. When email delivery **is** configured and the user exists, ClareOS:
   - Deletes any prior unused `password_resets` rows for that user.
   - Stores a SHA-256 hash of a 24-byte token expiring in **30 minutes**.
   - Sends an email linking to `<APP_URL>/?resetToken=<token>`.
   - Returns a uniform message (*"If an account matches that email, a password reset link has been sent."*) so account existence cannot be enumerated.
3. Opening the link or submitting the token + new password (`8–128` chars) to `POST /api/auth/reset-password` executes an **atomic D1 batch transaction**:
   - Updates `users.password_hash` (Argon2id), clears `failed_login_attempts` and `locked_until`, and updates `password_updated_at`.
   - Marks `password_resets.used_at` as consumed.
   - **Revokes all active sessions** in `sessions` for that user across all workspaces.
   - Cleans up any remaining unused reset tokens for that user.

---

## Changing Password While Signed In

In **Security & Identity**, submit your current password and new password (`POST /api/auth/change-password`). ClareOS verifies your current Argon2id hash, updates the password, and revokes **all other sessions** (`id != currentSessionId`) automatically while keeping your current session active.

---

## Recovering Access When Outbound Email Is Unconfigured

If a user forgets their password on an instance where **no email provider** (`RESEND_API_KEY` or `EMAIL_WEBHOOK_URL`) is configured:

1. **Recommended Fix**: Configure `RESEND_API_KEY` + `EMAIL_FROM` (or `EMAIL_WEBHOOK_URL`) in `.env` or Cloudflare Worker Secrets (`npx wrangler secret put`), restart/redeploy, and use the normal **Forgot Password** flow.
2. **Locked After Failed Attempts**: Wait **15 minutes** for the automatic temporary lockout (`locked_until`) to expire before retrying or using password reset.
3. **Team Member Re-Provisioning**: Because ClareOS does not expose an admin "force set password" UI route to preserve password privacy, if an account has no email configured and no active session or SSO link, configuring transactional email is the supported recovery path.

> **Important Security Warning**: Never expose raw D1 reset tokens in application logs or UI responses. All tokens are stored strictly as SHA-256 hashes in D1.

---

## Related Guides

- [Authentication & SSO](./authentication.md)
- [Admin Bootstrap & Recovery](./admin-bootstrap.md)
- [Environment Variables](../configuration/environment-variables.md)
