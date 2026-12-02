# Security Hardening Checklist

Use this checklist before exposing ClareOS on a public domain or managing production Cloudflare accounts.

---

## 1. Encryption & Secrets Hygiene

- [ ] **Generate and set explicit `ENCRYPTION_KEY`**: Set a 32-byte random secret (`openssl rand -base64 32`) via `npx wrangler secret put ENCRYPTION_KEY`. Never rely on `ALLOW_AUTO_ENCRYPTION_KEY="true"` in production.
- [ ] **Set `SESSION_SECRET`**: Generate an independent 32-byte random secret (`openssl rand -base64 32`).
- [ ] **Scope Cloudflare API Tokens Strictly**: Do not use a Cloudflare Global API Key. Create scoped API Tokens limited only to the permissions you need (see [Connect a Cloudflare Account](../tutorials/connect-cloudflare.md)).
- [ ] **Scan Git History Before Pushing**: Run `npm run security:scan-history` (`scripts/scan-git-history.ts`) to ensure no `.env`, `.dev.vars`, `.db`, `.pem`, `.key`, or credential literals were ever committed.

## 2. Production Runtime, Migrations & Email Enforcement

- [ ] **Verify `ENVIRONMENT="production"` and HTTPS `APP_URL`**: Ensures HSTS (`Strict-Transport-Security`), `Secure; SameSite=None; Partitioned` session cookies, and fail-closed encryption startup.
- [ ] **Apply D1 Migrations Explicitly (`DISABLE_RUNTIME_MIGRATIONS="true"`)**: Run migrations before deploying new releases and enable `DISABLE_RUNTIME_MIGRATIONS="true"` in production so unmigrated schemas fail closed instead of executing runtime DDL.
- [ ] **Bind `DEPLOY_QUEUE` or Leave `ALLOW_NON_DURABLE_QUEUE="false"`**: Without `DEPLOY_QUEUE` in production, ClareOS refuses non-durable `ctx.waitUntil()` fallbacks and holds jobs in the durable outbox unless `ALLOW_NON_DURABLE_QUEUE="true"` is explicitly opted into.
- [ ] **Configure Outbound Email (`RESEND_API_KEY` + `EMAIL_FROM` or `EMAIL_WEBHOOK_URL`)**: Required for self-service password reset, email verification, and production team delegation (`delegation` mode).
- [ ] **Verify Admin Email Immediately**: Confirm your `super_admin` user has `email_verified = 1` before inviting team members or setting `REQUIRE_EMAIL_VERIFICATION="true"`. Any emergency unverified-admin recovery access in production emits an `authorization.email_verification_bypassed` audit entry.

## 3. Browser & Transport Headers

- [ ] **Keep `CSP_FRAME_ANCESTORS` Unset (Default `'none'`)**: Unless explicitly embedding ClareOS in an approved corporate dashboard iframe, leave `CSP_FRAME_ANCESTORS` unset so API and dynamic responses enforce `frame-ancestors 'none'` and `X-Frame-Options: DENY`.
- [ ] **Preserve Strict CORS**: Only same-origin, configured `APP_URL`, and explicit localhost origins (in non-production dev/test mode) are permitted by `src/worker/index.ts`.

## 4. Rate Limiting, Sliding Windows & Webhook Hardening

- [ ] **Enable `RATE_LIMIT_STRICT="true"` in Production**: When `true`, `POST /api/workers/sync` and rate-limited endpoints fail closed (`HTTP 503`) if D1/KV rate-limit storage becomes unavailable. Both app D1 and Proxy Gateway use weighted sliding-window estimation against boundary bursts.
- [ ] **Enable `PROXY_STRICT_RATE_LIMIT="true"` for Public Proxy Gateways**: Any Worker Proxy mapping with `rateLimitPerMinute` configured will fail closed (`HTTP 503`) rather than fail open if `RATE_LIMITER_DO` / `PROXY_KV` / `DB` cannot evaluate the counter.
- [ ] **Bind `RATE_LIMITER_DO` on Standalone Primary Proxy Workers**: Standalone KV counters are eventually consistent; bind the `RateLimiterDO` Durable Object (`PROXY_REQUIRE_DO` / `RATE_LIMITER_DO`) on Cloudflare Workers for atomic rate-limit enforcement.
- [ ] **GitHub Webhook Guards**: Auto-deploy webhook ingestion enforces a **2 MB** body limit (`HTTP 413`), sliding-window rate limits (`HTTP 429`), and HMAC verification **before** atomic `github_webhook_deliveries` deduplication.

## 5. Worker Proxy & Webhook SSRF Protections

ClareOS includes built-in SSRF defenses (`src/proxy-worker/proxy-config.ts`, `src/proxy-worker/upstream-fetch.ts`, `src/worker/services/alerts.ts`, `src/worker/services/git-deploy.ts`):
- **Upstream Origins**: Only `*.workers.dev` upstreams are permitted by default; `allowCustomHttpsOrigin` additionally requires `HTTPS` and rejects private RFC 1918, loopback, link-local (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), and IPv6 ULA/link-local addresses.
- **DNS Rebinding Check**: `resolveAndValidateUpstreamDns` validates resolved IP records over Cloudflare DoH before connecting and uses `redirect: 'manual'` on proxy and webhook fetches.
- **Alert Webhooks**: Must use HTTPS port `443` on public hostnames and should specify a `signingSecret` (`X-ClareOS-Signature-256`).
- **Git Webhooks**: Configure an HMAC `webhookSecret` (`X-Hub-Signature-256`) on every auto-deploy trigger and validate repository URLs.

## 6. Archive & Storage Upload Safety

Built into `src/worker/security.ts`, `src/worker/routes/projects.ts`, `src/worker/routes/git.ts`, and `src/worker/routes/resources.ts`:
- ZIP uploads and streamed GitHub zipballs enforce a **10 MB** streaming byte limit (`HTTP 413`), **300 file entries** cap, valid `PK` magic bytes, UTF-8 / null-byte validation, and pre-normalization `unsafeOriginalName` inspection (`getRawZipEntryName`) to block Zip Slip traversal, backslashes, absolute paths, and disallowed extensions.
- R2 uploads block dangerous executable extensions (`.exe`, `.dll`, `.bat`, `.sh`, `.ps1`, `.jar`, etc.), verify magic headers for binary formats (`.png`, `.jpg`, `.gif`, `.webp`, `.pdf`, `.wasm`, `.zip`), and block HTML/SVG payloads disguised under non-HTML extensions.

## 7. Team, Identity & AI Governance

- [ ] **Strong Password & MFA Hygiene**: Passwords use OWASP Argon2id (`m=19456, t=2, p=1`) with automatic transparent upgrade on login; TOTP tracks `totp_last_used_step` to block same-window replays; WebAuthn enforces persisted `userVerification` policy and always returns empty `allowCredentials: []`.
- [ ] **Enforce MFA (TOTP) or WebAuthn Passkeys** for all `org_admin` and `super_admin` accounts.
- [ ] **Configure AI Governance & Quotas**: Control organization-wide AI availability via `aiEnabled` (`PATCH /api/organization`), daily limits via `AI_DAILY_ORG_REQUEST_LIMIT` / `AI_DAILY_ORG_CHAR_LIMIT`, and rely on server-side `redactAiPayload` before external model calls.
- [ ] **Apply Least-Privilege RBAC**: Grant `viewer`, `operator`, or `developer` roles plus custom permission exclusions (`resources.destructive: false`, `accounts.delete: false`) rather than making everyone an admin.
- [ ] **Review Audit Logs Regularly**: Monitor **Monitoring & Alerts -> Audit Logs** and **Security & Identity -> Login History** for suspicious IPs (`is_suspicious = 1`) or denied permission attempts. Use `INCIDENT_RETENTION_HOLD="true"` when investigating incidents.

---

## Related Guides

- [Security Model & Threat Overview](../security.md)
- [Secrets & Credential Management](../configuration/secrets.md)
- [Maintenance & Cleanup](./maintenance.md)
