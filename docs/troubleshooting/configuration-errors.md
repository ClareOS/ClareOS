# Troubleshooting: Configuration & Startup Errors

Diagnose environment variable errors, boot failures, iframe embedding blocks, missing email/AI config, and Wrangler/database setup errors.

---

## `ENCRYPTION_KEY must be configured in production`

- **Symptom**: Every request returns HTTP `500` with `ENCRYPTION_KEY must be configured in production. Set a 32-byte secret via wrangler secret put ENCRYPTION_KEY.` (or `Refusing isolate-local fallback key`).
- **Cause**: `isProductionRuntime` (`src/worker/security.ts`) detected production mode (`ENVIRONMENT="production"`, `NODE_ENV="production"`, or a non-local `https://` `APP_URL`) while `ENCRYPTION_KEY` is empty/unset.
- **Resolution**:
  1. Generate a 32-byte key: `openssl rand -base64 32`
  2. On **Node.js**: set `ENCRYPTION_KEY="..."` in `.env` and restart `bun run dev`.
  3. On **Cloudflare Workers**: run `bunx --no-install wrangler secret put ENCRYPTION_KEY`.
  *(If you are strictly developing locally on HTTP, verify `ENVIRONMENT="development"` and `APP_URL="http://localhost:3000"` in `.env`.)*

---

## `ENCRYPTION_KEY must be at least 16 characters`

- **Cause**: `ENCRYPTION_KEY` was set to a short string (`< 16` characters).
- **Resolution**: Replace with a strong `32`-byte Base64/Hex random secret (`44` chars Base64 or `64` chars Hex). Note: if secrets were already encrypted under the short key earlier, wait—actually `getEncryptionKey` rejects `< 16` chars everywhere, so encrypted secrets couldn't have been created under it.

---

## Failed to Decrypt Secrets After Restart or Key Change

- **Symptom**: Sync/deploy fails with `Failed to decrypt secret` or Cloudflare account errors after migrating servers.
- **Cause**: `ENCRYPTION_KEY` changed without setting `ENCRYPTION_KEY_PREVIOUS`, or D1 `.data/worker-manager.db` was copied without copying the matching `ENCRYPTION_KEY` / `.env`.
- **Resolution**:
  - Restore the original `ENCRYPTION_KEY`, or put the old key into `ENCRYPTION_KEY_PREVIOUS` temporarily during rotation (see [Maintenance & Cleanup](../administration/maintenance.md#zero-downtime-master-encryption-key-rotation-encryption_key)).
  - In local development without an explicit `ENCRYPTION_KEY`, verify `.data/worker-manager.db` (`_wm_system_secrets` table) and `APP_KV` are intact.

---

## CSP or Iframe Embedding Blocked

- **Symptom**: Browser refuses to load ClareOS inside an `<iframe>` (`Refused to frame ... because an ancestor violates the following Content Security Policy directive: "frame-ancestors 'none'"`).
- **Cause**: Production CSP defaults strictly to `frame-ancestors 'none'` (`X-Frame-Options: DENY`).
- **Resolution**: If you intentionally host ClareOS inside an approved parent portal frame, set `CSP_FRAME_ANCESTORS="'self' https://portal.example.com"` in `.env` or `wrangler.toml` `[vars]`. Avoid semicolons (`;`) or newlines, which `sanitizeDirectiveValue` rejects.

---

## Outbound Email Returns `503`

- **Symptom**: Clicking **Forgot Password** or **Resend Verification Email** returns `HTTP 503 ... outbound email delivery is not configured on this server`.
- **Cause**: Both `RESEND_API_KEY` and `EMAIL_WEBHOOK_URL` are empty.
- **Resolution**: Configure either:
  - **Resend**: `RESEND_API_KEY` + `EMAIL_FROM`, **or**
  - **Webhook**: `EMAIL_WEBHOOK_URL` (HTTPS) + optional `EMAIL_WEBHOOK_SECRET`.

---

## `REQUIRE_EMAIL_VERIFICATION` or `AUTH_LOGIN_HISTORY_RETENTION_DAYS` Ignored or Missing

- **Note on Repository Defaults**: Both variables are supported in `src/worker/security.ts` and `src/worker/services/auth-cleanup.ts`, respectively, **but** are omitted from `.env.example` and `wrangler.toml` `[vars]` (and omitted from the explicit `env` forwarder object in `server.ts`, where Node falls back via `process.env`).
- **Resolution**:
  - **Local Node (`server.ts`)**: Export them in `.env` / shell environment (`process.env`).
  - **Cloudflare Workers (`wrangler.toml`)**: Add them explicitly under `[vars]` before `bun run deploy -- --approve-migrations` (or `bun run deploy:workers-ci` via Workers Builds).

---

## Vite Build Fails with Forbidden Filename Error

- **Symptom**: `bun run build` aborts citing sensitive/forbidden file patterns in `vite.config.ts`.
- **Cause**: `vite.config.ts` scans project files and blocks committing/bundling artifacts matching patterns such as `prompt`, `walkthrough`, `implementation_plan`, `chat_history`, `credentials.json`, `.pem`, `.key`, `.db`, `.sqlite`, `.env*` (other than `.env.example`), or subdirectory `wrangler.*`.
- **Resolution**: Remove or move accidental scratch/key/database files out of tracked source directories (keep `.data/` gitignored and never add files named `credentials.json` or `*prompt*`).

---

## Related Guides

- [Complete Settings Reference](../configuration/complete-settings-reference.md)
- [Environment Variables](../configuration/environment-variables.md)
- [Cloudflare Bindings](../configuration/cloudflare-bindings.md)
