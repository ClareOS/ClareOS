# First Login & Registration

When ClareOS starts with an empty database, there are no pre-seeded usernames or default passwords. The first user registers through the web UI and automatically initializes the workspace.

---

## 1. Creating the Initial Organization & Super Admin

1. Open your ClareOS URL (for example, `http://localhost:3000`).
2. On the authentication screen, select the **Register Organization** tab.
3. Fill in all required fields:
   - **Full Name**: Minimum `2` characters (max `120`).
   - **Organization Name**: Minimum `2` characters (max `120`). ClareOS generates a unique URL-safe `slug` automatically.
   - **Email Address**: Valid email address (normalized to lowercase).
   - **Password**: Between `8` and `128` characters (hashed server-side using **Argon2id**).
4. Submit the form.

### What Happens Automatically

When `POST /api/auth/register` succeeds:
1. A new record is created in `users` with `email_verified = 0`.
2. A new record is created in `organizations`.
3. You are added to `organization_members` with the **`super_admin`** role (which holds all `24` permissions).
4. If outbound email (`RESEND_API_KEY` or `EMAIL_WEBHOOK_URL`) is configured, ClareOS sends a 24-hour verification link (`/?verifyToken=...`).
5. A session cookie (`wm_session`, `HttpOnly`) and in-memory CSRF token are issued immediately, logging you straight into the **Overview** dashboard.

> **Security Note:** Public registration is rate-limited to `10` requests per `300` seconds per IP address. Any additional user who uses the public **Register Organization** form creates their **own** separate tenant organization — they do **not** join yours. To add engineers to your existing organization, invite or provision them inside **Team & Permissions**.

---

## 2. Signing In Later

On subsequent visits, you can sign in using any configured method on the **Sign In** screen (`AuthView.tsx`):

- **Email & Password** (`POST /api/auth/login`)
- **Passkey / WebAuthn** ("Sign in with Passkey" button, once you have registered a passkey under **Security & Identity**)
- **Social SSO** (Google, GitHub, or Microsoft buttons, shown when their `AUTH_*` env vars are configured)

### Multi-Factor Authentication (MFA) Prompt

If TOTP MFA is enabled on your user account and you sign in with a password or SSO (Passkeys satisfy strong verification directly), ClareOS pauses at an MFA challenge screen where you enter:
- A 6-digit TOTP code from your authenticator app, **or**
- An unused single-use recovery code (`XXXXX-XXXXX`).

### Multi-Organization Selection Prompt

If your email belongs to **more than one organization**, password/passkey login returns a `requiresOrgSelection` prompt so you explicitly pick which workspace to enter rather than defaulting silently.

---

## 3. Recommended First Actions After Login

1. **Verify your email** (if email delivery is enabled) by clicking the emailed link or pasting the token under **Security & Identity**.
2. **Enable TOTP MFA or register a Passkey** under **Security & Identity** — especially on `super_admin` and `org_admin` accounts.
3. **Connect your first Cloudflare account** under **Cloudflare Accounts** — see [Connect a Cloudflare Account](../tutorials/connect-cloudflare.md).

---

## Next Steps

- Take the [Dashboard Tour](./dashboard-tour.md) to get familiar with every section of the ClareOS console.
