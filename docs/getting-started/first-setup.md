# First-Time Setup

After installing ClareOS, configure your cryptographic secrets, runtime URL, and optional integrations before inviting users or connecting production Cloudflare accounts.

---

## 1. Mandatory Security Keys

### `ENCRYPTION_KEY` (Critical)

ClareOS encrypts all stored Cloudflare API tokens, Cloudflare OAuth tokens, project `secret_text` Worker secrets, Git webhook secrets, alert webhook signing secrets, TOTP secrets, and proxy JWT secrets with **AES-256-GCM**.

Generate a 32-byte base64 key:

```bash
openssl rand -base64 32
```

Add it to `.env`:

```dotenv
ENCRYPTION_KEY="YOUR_GENERATED_32_BYTE_BASE64_KEY"
ENCRYPTION_KEY_VERSION="v1"
```

> **Warning — Production Fail-Closed Behavior:** When `ENVIRONMENT="production"` (or `APP_URL` is a non-local `https://` URL), ClareOS **refuses to start or serve requests** if `ENCRYPTION_KEY` is missing or shorter than 16 characters — unless both `ALLOW_AUTO_ENCRYPTION_KEY="true"` and a bound `DB` (D1) database are explicitly present. Always set a real `ENCRYPTION_KEY` in production.

### `SESSION_SECRET`

Used as an HMAC signing/entropy secret (`openssl rand -base64 32`):

```dotenv
SESSION_SECRET="YOUR_GENERATED_SESSION_SECRET"
```

---

## 2. Runtime URL (`APP_URL`) & Environment Mode

Set `ENVIRONMENT` and `APP_URL` to match where ClareOS is hosted:

| Deployment Target | `ENVIRONMENT` | `APP_URL` Example | Notes |
| --- | --- | --- | --- |
| Local laptop | `development` | `http://localhost:3000` | Allows `http://` cookies (`SameSite=Lax`) |
| Production Node or Cloudflare Worker | `production` | `https://clareos.example.com` | Enforces production fail-closed checks, `Secure; SameSite=None; Partitioned` HTTPS cookies, and WebAuthn Relying Party (`rpId`) matching `APP_URL` hostname |

> **Important for Passkeys & OAuth:** WebAuthn passkeys derive `rpId` from `APP_URL` (falling back to the request origin), and Cloudflare/Social OAuth build callback URLs from `APP_URL`. Mismatched `APP_URL` values cause OAuth redirect or WebAuthn RP ID errors.

---

## 3. Optional Transactional Email (Recommended for Teams)

To send password reset emails and email verification links, configure **either** Resend **or** an HTTPS email webhook:

### Option A: Resend

```dotenv
RESEND_API_KEY="re_YOUR_RESEND_KEY"
EMAIL_FROM="ClareOS <noreply@example.com>"
```

### Option B: Custom HTTPS Webhook

```dotenv
EMAIL_WEBHOOK_URL="https://mailer.example.com/send"
EMAIL_WEBHOOK_SECRET="YOUR_HMAC_SHARED_SECRET"
```

> **How ClareOS behaves without email configured:**
> - In **development**, users can use operational routes without verifying email (`X-Email-Verification-Status: unverified-dev-unconfigured`).
> - In **production**, `super_admin` and `org_admin` users retain emergency access to operational routes (`unconfigured_admin_recovery`), **but** team invitations/role delegation, invitation acceptance, non-admin write routes, and **Forgot Password** reset links are blocked until email delivery is configured. See [Admin Bootstrap & Email Verification Policy](../administration/admin-bootstrap.md).

---

## 4. Optional Integrations

Add only the integrations you plan to use:

| Feature | Env Vars Needed | Guide |
| --- | --- | --- |
| Cloudflare OAuth 2.0 | `CLOUDFLARE_OAUTH_CLIENT_ID`, `CLOUDFLARE_OAUTH_CLIENT_SECRET`, `CLOUDFLARE_OAUTH_SCOPES` | [Connect Cloudflare](../tutorials/connect-cloudflare.md) |
| Social SSO Login | `AUTH_GOOGLE_*`, `AUTH_GITHUB_*`, `AUTH_MICROSOFT_*` | [Authentication & SSO](../administration/authentication.md) |
| GitHub Repo Integration | `GITHUB_INTEGRATION_CLIENT_ID`, `GITHUB_INTEGRATION_CLIENT_SECRET` | [Git Integration](../user-guide/git-integration.md) |
| AI Assistant | `GEMINI_API_KEY` | [AI Features](../user-guide/ai-features.md) |

---

## Next Steps

- Create your first organization and Super Admin account in [First Login & Registration](./first-login.md).
