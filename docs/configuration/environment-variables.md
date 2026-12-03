# Environment Variables

This guide covers how ClareOS reads environment variables across `.env` (Node.js `server.ts`), `wrangler.toml` `[vars]`, and Cloudflare Worker Secrets (`bunx --no-install wrangler secret put`), including important parity notes discovered in the codebase.

---

## 1. Core Security & Runtime Variables

| Variable | `.env.example` Default | `wrangler.toml` `[vars]` Default | Production Requirement |
| --- | --- | --- | --- |
| `ENVIRONMENT` | `"development"` | `"production"` | Set `"production"` on public/prod hosts; enables fail-closed key & production policy checks |
| `APP_URL` | `""` (`http://localhost:3000` auto-local) | *(Auto-detected on `*.workers.dev` or set via secret)* | Auto-detected from canonical `https://*.workers.dev` URL; required via secret/var for custom domains |
| `PORT` | *(Unset; Node default `3000`)* | N/A (Workers runtime) | Express listen port in `server.ts` |
| `ENCRYPTION_KEY` | `""` | *(Auto-provisioned once by `bun run deploy` if missing)* | **Mandatory in production** (`>=16` chars, 32-byte hex/base64; persisted once in `.data/` locally) |
| `ENCRYPTION_KEY_PREVIOUS` | `""` | *(Optional secret)* | Comma-separated previous keys accepted during zero-downtime key rotation |
| `ENCRYPTION_KEY_VERSION` | `"v1"` | *(Omitted so dashboard rotations persist)* | Tag recorded alongside newly encrypted rows; preserved via `keep_vars = true` |
| `ALLOW_AUTO_ENCRYPTION_KEY` | `"false"` | *(Unset)* | Keep `"false"` in production; only allows DB-coordinated auto-key when `"true"` and `DB` is bound |
| `SESSION_SECRET` | `""` | *(Auto-provisioned once by `bun run deploy` if missing)* | Recommended 32-byte HMAC secret (persisted once in `.data/` locally when unset) |
| `CSP_FRAME_ANCESTORS` | `""` | *(Unset)* | Leave empty for strict `'none'` (API) / `'self'` (HTML), or supply safe origin list |
| `PLATFORM_CURATOR_USER_IDS` | `""` | *(Optional secret/var)* | Comma-separated verified `users.id` UUIDs granted platform catalog curator access (overridden by DB `revoked` entries) |

---

## 2. Verification, Retention & Rate-Limit Variables

| Variable | Default Behavior | Notes / Codebase Audit Note |
| --- | --- | --- |
| `REQUIRE_EMAIL_VERIFICATION` | Unset (auto-enforced whenever email provider is configured) | Set `"true"` to force strict verification even without email delivery configured. *Note: Not listed in `.env.example` or `wrangler.toml`, and Node `server.ts` passes it via `process.env` fallback; add explicitly to Cloudflare `[vars]` when deploying to Workers.* |
| `AUTH_LOGIN_HISTORY_RETENTION_DAYS` | `90` (clamped `7–3650`) | Controls pruning of `login_history` during scheduled cleanup. *Note: Also works via `process.env` in Node, and must be added explicitly under `[vars]` in `wrangler.toml` for Cloudflare Workers.* |
| `OPERATIONAL_RETENTION_DAYS` | `30` (clamped `1–3650`) | Retention days for aged operational records (`deployment_batches`, `ai_usage_daily`, closed `worker_tail_sessions`, and read `notifications`) |
| `WEBHOOK_RETENTION_DAYS` | `14` (clamped `1–365`) | Retention days for deduplicated `github_webhook_deliveries` records |
| `PROXY_LOG_RETENTION_DAYS` | `30` (clamped `1–3650`) | Retention days for `worker_proxy_logs` telemetry rows |
| `INCIDENT_RETENTION_HOLD` | `"false"` | When `"true"`, skips `cleanupExpiredOperationalRecords` pruning to preserve forensic evidence during incidents |
| `DISABLE_RUNTIME_MIGRATIONS` | `"true"` in `wrangler.toml`, `"false"` locally | When `"true"`, skips runtime DDL bootstrap and fails closed (`503 D1_MIGRATIONS_PENDING`) until SQL migrations in `migrations/` are applied |
| `RATE_LIMIT_STRICT` | `.env.example`: `"false"`; `wrangler.toml`: `"true"` | Fails closed (`503`) if proxy rate limiter storage is unavailable |
| `PROXY_STRICT_RATE_LIMIT` | Alias of `RATE_LIMIT_STRICT` | Checked alongside `RATE_LIMIT_STRICT` in proxy router & bundle builder |

---

## 3. Transactional Email Variables

| Variable | Provider Option | Notes |
| --- | --- | --- |
| `RESEND_API_KEY` | Resend API (Option A) | Enables `https://api.resend.com/emails` delivery |
| `EMAIL_FROM` | Resend / Webhook | Sender identity (defaults in webhook/Resend payload; always set in production) |
| `EMAIL_WEBHOOK_URL` | HTTPS Webhook (Option B) | Used if Resend is not set |
| `EMAIL_WEBHOOK_SECRET` | HTTPS Webhook (Option B) | Optional HMAC secret signing outbound email webhook requests |

---

## 4. OAuth, GitHub & AI Variables

| Variable | Purpose | Notes |
| --- | --- | --- |
| `CLOUDFLARE_OAUTH_CLIENT_ID` | Cloudflare Account OAuth 2.0 (PKCE) | Register a PKCE (`S256`, auth method `none`) client in Cloudflare Dashboard |
| `CLOUDFLARE_OAUTH_REDIRECT_URI` | Cloudflare OAuth Callback URI | Explicit callback URL (default `<APP_URL>/api/integrations/cloudflare/callback`) |
| `CLOUDFLARE_OAUTH_CLIENT_SECRET` | Optional Cloudflare OAuth Secret | Optional; omitted for public PKCE (`none`) clients |
| `CLOUDFLARE_OAUTH_SCOPES` | Cloudflare OAuth baseline/default scopes | Default: `"openid profile email offline_access account:read workers-platform.read"` |
| `AUTH_GOOGLE_CLIENT_ID` / `AUTH_GOOGLE_CLIENT_SECRET` | Domain A: Google SSO Login | Callback: `<APP_URL>/api/auth/oauth/google/callback` |
| `AUTH_GITHUB_CLIENT_ID` / `AUTH_GITHUB_CLIENT_SECRET` | Domain A: GitHub SSO Login | Callback: `<APP_URL>/api/auth/oauth/github/callback` |
| `AUTH_MICROSOFT_CLIENT_ID` / `AUTH_MICROSOFT_CLIENT_SECRET` | Domain A: Microsoft SSO Login | Callback: `<APP_URL>/api/auth/oauth/microsoft/callback` |
| `GITHUB_INTEGRATION_CLIENT_ID` / `GITHUB_INTEGRATION_CLIENT_SECRET` | Domain B: GitHub Repo Integration | Strictly separate from `AUTH_GITHUB_*`; accepts GitHub env aliases `INTEGRATION_CLIENT_ID_GITHUB` / `INTEGRATION_CLIENT_SECRET_GITHUB` during `npm run deploy` |
| `APP_ID_GITHUB` / `APP_PRIVATE_KEY_GITHUB` | Domain B: GitHub App Credentials | Numeric GitHub App ID and PEM private key used for repository integration (`server.ts` & Workers) |
| `GEMINI_API_KEY` | Server-side AI assistant | Enables Code Assist, Diagnosis, and SQL Assist (`gemini-4-hydrogen`) |
| `AI_DAILY_ORG_REQUEST_LIMIT` | Daily org AI request cap | Default `250` requests per UTC day per organization (`src/worker/routes/ai.ts`) |
| `AI_DAILY_ORG_CHAR_LIMIT` | Daily org AI input-character cap | Default `500000` input characters per UTC day per organization (`src/worker/routes/ai.ts`) |

---

## 5. Deployment Engine Variables

| Variable | Default | Clamped / Validated Range |
| --- | --- | --- |
| `DEPLOY_MAX_CONCURRENCY` | `"5"` | Clamped `1` to `20` concurrent deployments per queue batch (`src/worker/index.ts`) |
| `DEPLOY_MAX_RETRIES` | `"3"` | Max retry attempts per deployment job |
| `ALLOW_NON_DURABLE_QUEUE` | `"false"` | In production without `DEPLOY_QUEUE`, `"false"` keeps jobs in `Pending` durable outbox instead of falling back to `ctx.waitUntil` |

---

## Setting Secrets on Cloudflare Workers

Never commit secrets to `wrangler.toml` or Git. Use Wrangler CLI (`wrangler.toml` enables `keep_vars = true`, so dashboard-managed plaintext vars and existing secrets are preserved automatically across deploys):

```bash
npx wrangler secret put ENCRYPTION_KEY
npx wrangler secret put SESSION_SECRET
npx wrangler secret put RESEND_API_KEY
```

---

## Related Documentation

- [Complete Settings Reference](./complete-settings-reference.md)
- [Secrets & Credential Management](./secrets.md)
- [Cloudflare Bindings & Infrastructure](./cloudflare-bindings.md)
