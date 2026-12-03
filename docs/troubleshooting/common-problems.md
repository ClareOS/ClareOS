# Common Problems & Quick Triage

Start here if something in ClareOS fails unexpectedly. Match your symptom below or jump directly to the area-specific troubleshooting guide.

---

## Quick Symptom Index

| Symptom | Most Likely Cause | Where to Look |
| :--- | :--- | :--- |
| Server crashes on boot / returns HTTP `500`: `ENCRYPTION_KEY must be configured in production` | Production runtime detected without `ENCRYPTION_KEY` secret | [Configuration & Startup Errors](./configuration-errors.md#encryption_key-must-be-configured-in-production) |
| Blank page or refused to display inside an iframe | `CSP_FRAME_ANCESTORS` defaults to `'none'` / `'self'` | [Configuration & Startup Errors](./configuration-errors.md#csp-or-iframe-embedding-blocked) |
| HTTP `403` with `EMAIL_VERIFICATION_REQUIRED` or `EMAIL_VERIFICATION_UNAVAILABLE` | Unverified account attempting restricted action | [Authentication Issues](./authentication.md#email-verification-errors-403) |
| HTTP `403 CSRF validation failed` | Missing/stale `X-CSRF-Token` or host/origin mismatch | [Authentication Issues](./authentication.md#csrf-validation-failed-403) |
| HTTP `429 Account temporarily locked` | 5+ consecutive invalid password attempts | [Authentication Issues](./authentication.md#account-temporarily-locked-429) |
| Passkey registration/sign-in fails immediately | Browser URL hostname does not match `APP_URL` (`rpId` mismatch) | [Authentication Issues](./authentication.md#passkey-rpid-or-origin-mismatch) |
| Bulk deployment fails or hangs with `DEPLOY_QUEUE` error on Free plan | `[[queues.producers]]` left active in `wrangler.toml` without Paid plan | [Deployment Errors](./deployment-errors.md#queues-plan-error) |
| ZIP upload rejected (`400` or `413`) | Size > 10 MB, > 300 entries, path traversal (`..`), or disallowed file extension | [Deployment Errors](./deployment-errors.md#zip-upload-rejected-400--413) |
| Proxy deployment blocked (`409 ROUTE_CONFLICT`) | Existing Worker route already bound on that Cloudflare Zone pattern | [Proxy Errors](./proxy-errors.md#route-conflict-409) |
| Proxy returns `400` on save with Rate Limit `> 10000` | UI input allows `100000` while backend schema enforces max `10000` | [Proxy Errors](./proxy-errors.md#rate-limit-validation-error-400) |
| Proxy returns `503` on public traffic | `PROXY_STRICT_RATE_LIMIT="true"` (or mapping `strictRateLimit`) enabled without working DO/KV store | [Proxy Errors](./proxy-errors.md#strict-rate-limit-unavailable-503) |
| Forgot Password returns `503` | Neither `RESEND_API_KEY` nor `EMAIL_WEBHOOK_URL` is configured | [Configuration & Startup Errors](./configuration-errors.md#outbound-email-returns-503) |
| AI Studio Assistant returns `503` / disabled error | `GEMINI_API_KEY` is not configured on the server | [AI Features Guide](../user-guide/ai-features.md) |
| D1/R2/KV/Worker API calls fail on Cloudflare | Missing API Token permissions or expired token | [Cloudflare API Errors](./cloudflare-errors.md) |
| HTTP `503 DATABASE_SCHEMA_NOT_READY`: `Database schema is not initialized or migrations are pending` | Worker deployed without applying D1 migrations via `npm run deploy` (`DISABLE_RUNTIME_MIGRATIONS="true"`) | [Deployment Errors](./deployment-errors.md#d1-schema-not-ready--migration-bypass-detected-503-database_schema_not_ready) |

---

## General Diagnostic Workflow

1. **Check `/api/health`**: Open `/api/health` in your browser or with `curl`. It should return `{ "ok": true, "service": "clareos" }`. If it returns `500`, check `ENCRYPTION_KEY` and D1/KV bindings first.
2. **Inspect HTTP Response Status & JSON `code`**: ClareOS error responses return `{ error: "...", code: "..." }` with secrets automatically redacted.
3. **Review In-App Activity**: Open **Monitoring & Alerts** -> **Deployment Errors**, **Sync Errors**, or **Audit Logs** to see denied permissions (`authorization.permission_denied`, `authorization.email_verification_denied`) and upstream error messages.
4. **Browser Network Console**: Check the failing `/api/*` request's response JSON and status code; client UI banners display exact server messages.

---

## Dedicated Troubleshooting Guides

- [Authentication Issues](./authentication.md)
- [Deployment Errors](./deployment-errors.md)
- [Proxy Errors](./proxy-errors.md)
- [Cloudflare API Errors](./cloudflare-errors.md)
- [Configuration & Startup Errors](./configuration-errors.md)
