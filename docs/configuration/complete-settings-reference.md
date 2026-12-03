# Complete Settings Reference

This reference documents every verified runtime variable, Cloudflare binding, organization preference, project option, deployment/canary setting, proxy gateway policy field, and browser storage key in ClareOS. Each setting includes all ten operational details verified directly against the current codebase.

---

## Table of Contents

- [1. Core Runtime & Encryption Settings](#1-core-runtime--encryption-settings)
- [2. Email Verification & Retention Settings](#2-email-verification--retention-settings)
- [3. OAuth, SSO, Git & AI Integration Settings](#3-oauth-sso-git--ai-integration-settings)
- [4. Deployment Engine & Proxy Gateway Environment Vars](#4-deployment-engine--proxy-gateway-environment-vars)
- [5. Cloudflare Infrastructure Bindings (`wrangler.toml`)](#5-cloudflare-infrastructure-bindings-wranglertoml)
- [6. Organization & Browser UI Settings](#6-organization--browser-ui-settings)
- [7. Worker Project, Deployment, Canary & Git Settings](#7-worker-project-deployment-canary--git-settings)
- [8. Worker Proxy Header & Gateway Policy Settings](#8-worker-proxy-header--gateway-policy-settings)

---

## 1. Core Runtime & Encryption Settings

### `ENVIRONMENT`
- **Location**: `.env` (`ENVIRONMENT`) or `wrangler.toml` `[vars]`.
- **Exact Purpose**: Declares whether ClareOS runs in `development`, `test`, or `production` mode.
- **Plain-Language Explanation**: Controls strict security posture (`isProductionRuntime` in `src/worker/security.ts`). When set to `production`, ClareOS refuses isolate-local fallback encryption keys and switches unverified-email handling from relaxed dev bypass to production admin-recovery-only rules.
- **Accepted Values / Format**: `'development' | 'production' | 'test'` (case-insensitive trimmed string).
- **Default Value**: `.env.example`: `"development"`; `wrangler.toml`: `"production"`. Node `server.ts` falls back to `'production'` if `NODE_ENV=production`, otherwise `'development'`.
- **Example**: `ENVIRONMENT="production"`
- **When to Use / Change**: Keep `"development"` locally; always use `"production"` on any public, staging, or live Cloudflare deployment.
- **Risks & Impact**: Running `"development"` on a public server weakens email-verification enforcement and allows automatic encryption key fallback if `ENCRYPTION_KEY` is forgotten. Note that a non-local `https://` `APP_URL` also triggers production checks automatically unless `ENVIRONMENT` explicitly overrides to `development`/`test`.
- **Related Settings**: `APP_URL`, `ENCRYPTION_KEY`, `ALLOW_AUTO_ENCRYPTION_KEY`, `REQUIRE_EMAIL_VERIFICATION`.

### `APP_URL`
- **Location**: `.env` or Cloudflare Worker Secret/Var (`APP_URL`).
- **Exact Purpose**: Canonical external base URL of your ClareOS control-plane server.
- **Plain-Language Explanation**: Used for CORS origin allowlisting, constructing email verification and password reset URLs, validating OAuth callback redirects (`redirectUri`), and computing the WebAuthn Relying Party domain (`rpId = new URL(APP_URL).hostname`).
- **Accepted Values / Format**: Full `http://` or `https://` origin URL with no trailing slash.
- **Default Value**: `.env.example`: `"http://localhost:3000"`; falls back to incoming `request.url` origin if unset.
- **Example**: `APP_URL="https://clareos.example.com"`
- **When to Use / Change**: Set whenever hosting behind a reverse proxy, custom domain, or `workers.dev` URL.
- **Risks & Impact**: Wrong `APP_URL` breaks Passkey registration/sign-in (`rpId` mismatch), causes OAuth callback origin rejections, and breaks verification links sent in emails.
- **Related Settings**: `ENVIRONMENT`, `CLOUDFLARE_OAUTH_*`, `AUTH_*`.

### `PORT`
- **Location**: `.env` / OS environment (`PORT`) for Node.js `server.ts`.
- **Exact Purpose**: TCP listening port for the local Express server.
- **Plain-Language Explanation**: Tells `server.ts` which port on `0.0.0.0` to bind for `/api/*`, `/_proxy-gateway/*`, and the Vite/SPA UI. Ignored in Cloudflare Workers deployment.
- **Accepted Values / Format**: Valid integer TCP port (`1–65535`).
- **Default Value**: `3000`.
- **Example**: `PORT=3000`
- **When to Use / Change**: Keep `3000` in standard setups; change only if running Node behind a local port-mapping proxy outside this sandbox.
- **Risks & Impact**: Changing away from `3000` in single-port preview iframes breaks preview routing unless `APP_URL` and proxy forwarding match.
- **Related Settings**: `APP_URL`.

### `ENCRYPTION_KEY`
- **Location**: `.env` or Cloudflare Worker Secret (`npx wrangler secret put ENCRYPTION_KEY`).
- **Exact Purpose**: Primary AES-256-GCM master key encrypting tokens, secrets, TOTP keys, and webhook signing secrets in D1.
- **Plain-Language Explanation**: Every sensitive value stored in ClareOS is encrypted before hitting D1 using SHA-256 key derivation (`deriveAesKey`) from this secret.
- **Accepted Values / Format**: String of at least `16` characters (`32`-byte random secret encoded as Base64 or Hex recommended, e.g., `openssl rand -base64 32`).
- **Default Value**: `""` (empty). Dev mode with `DB` + `APP_KV` generates a durable auto-key; **production fails closed**.
- **Example**: `ENCRYPTION_KEY="YOUR_GENERATED_32_BYTE_BASE64_KEY"`
- **When to Use / Change**: Always set before adding any real Cloudflare tokens or deploying to production; rotate periodically with `ENCRYPTION_KEY_PREVIOUS`.
- **Risks & Impact**: Losing `ENCRYPTION_KEY` makes every encrypted Cloudflare token, project `secret_text`, TOTP MFA secret, and Git/Alert webhook secret permanently unreadable. Setting fewer than 16 chars causes every API request to fail immediately with HTTP `500`.
- **Related Settings**: `ENCRYPTION_KEY_PREVIOUS`, `ENCRYPTION_KEY_VERSION`, `ALLOW_AUTO_ENCRYPTION_KEY`.

### `ENCRYPTION_KEY_PREVIOUS`
- **Location**: `.env` or Cloudflare Worker Secret (`ENCRYPTION_KEY_PREVIOUS`).
- **Exact Purpose**: Comma-separated list of older master encryption keys accepted for read-only decryption during key rotation.
- **Plain-Language Explanation**: When you replace `ENCRYPTION_KEY` with a new secret, existing rows encrypted under the old key still need to be decrypted until you re-encrypt or rotate them.
- **Accepted Values / Format**: Comma-separated list of secret strings (`>=16` chars each).
- **Default Value**: `""` (none).
- **Example**: `ENCRYPTION_KEY_PREVIOUS="YOUR_OLD_32_BYTE_KEY_V1"`
- **When to Use / Change**: Temporarily during zero-downtime `ENCRYPTION_KEY` rotation.
- **Risks & Impact**: Leaving an exposed/compromised key inside `ENCRYPTION_KEY_PREVIOUS` indefinitely keeps older ciphertexts decryptable with that old key; remove once all records are re-saved under the new key.
- **Related Settings**: `ENCRYPTION_KEY`, `ENCRYPTION_KEY_VERSION`.

### `ENCRYPTION_KEY_VERSION`
- **Location**: `.env` or Cloudflare Worker Dashboard/Env var (omitted from `wrangler.toml` `[vars]` so dashboard updates persist via `keep_vars = true`).
- **Exact Purpose**: Version label stored in metadata alongside encrypted values (`key_version` column).
- **Plain-Language Explanation**: Tracks which master key generation encrypted each Cloudflare account token so admins can audit rotation progress without rebuilds resetting `v2` back to `v1`.
- **Accepted Values / Format**: Short plain string tag (`v1`, `v2`, `2026-q4`).
- **Default Value**: `"v1"` at runtime if unset.
- **Example**: `ENCRYPTION_KEY_VERSION="v2"`
- **When to Use / Change**: Increment whenever you rotate `ENCRYPTION_KEY`.
- **Risks & Impact**: Non-secret metadata only; mistyping does not prevent decryption (`decryptSecretWithEnv` iterates `ENCRYPTION_KEY` then `ENCRYPTION_KEY_PREVIOUS`), though it mislabels which generation encrypted new records.
- **Related Settings**: `ENCRYPTION_KEY`, `ENCRYPTION_KEY_PREVIOUS`.

### `ALLOW_AUTO_ENCRYPTION_KEY`
- **Location**: `.env` or `wrangler.toml` `[vars]`.
- **Exact Purpose**: Allows D1-coordinated automatic encryption key generation even when `isProductionRuntime` is true.
- **Plain-Language Explanation**: Normally production refuses to auto-generate an encryption key and throws an error at startup if `ENCRYPTION_KEY` is unset. Setting this to `"true"` permits bootstrap **only** if `DB` (D1) is bound (KV-only auto-keys remain blocked in production).
- **Accepted Values / Format**: `"true"` or `"false"`.
- **Default Value**: `"false"`.
- **Example**: `ALLOW_AUTO_ENCRYPTION_KEY="false"`
- **When to Use / Change**: Keep `"false"` in production. Only use temporarily for ephemeral isolated demos where D1 coordination is guaranteed and setting Wrangler secrets is impossible.
- **Risks & Impact**: Relying on an auto-generated key stored inside D1 `_wm_system_secrets` eliminates split-key isolation (anyone with raw D1 export access could read both ciphertext and the auto-key).
- **Related Settings**: `ENCRYPTION_KEY`, `ENVIRONMENT`.

### `SESSION_SECRET`
- **Location**: `.env` or Cloudflare Worker Secret (`SESSION_SECRET`).
- **Exact Purpose**: Server-side HMAC-SHA256 secret recommended in `.env.example` / `wrangler.toml`.
- **Plain-Language Explanation**: Configured alongside `ENCRYPTION_KEY` (`openssl rand -base64 32`) as environment entropy/signing configuration in `WorkerEnv`. Note that user sessions are stored as SHA-256 hashes of 32-byte cryptographically random tokens in D1 `sessions`.
- **Accepted Values / Format**: High-entropy random string (32-byte Base64 recommended).
- **Default Value**: `""` (empty).
- **Example**: `SESSION_SECRET="YOUR_GENERATED_SESSION_SECRET"`
- **When to Use / Change**: Generate during first-time setup and keep secret.
- **Risks & Impact**: Never expose in client bundles or public repos.
- **Related Settings**: `ENCRYPTION_KEY`.

### `CSP_FRAME_ANCESTORS`
- **Location**: `.env` or `wrangler.toml` `[vars]`.
- **Exact Purpose**: Overrides the `Content-Security-Policy` `frame-ancestors` directive (`src/worker/security-headers.ts`).
- **Plain-Language Explanation**: Controls which external websites may embed ClareOS inside an `<iframe>`.
- **Accepted Values / Format**: Validated space-separated CSP sources (no `;`, newlines, or `'unsafe-*'`; e.g., `'self' https://portal.example.com`).
- **Default Value**: Unset/empty -> defaults strictly to `'none'` on API/dynamic responses and `'self'` on static SPA HTML.
- **Example**: `CSP_FRAME_ANCESTORS="'self' https://console.example.com"`
- **When to Use / Change**: Leave empty in standard production for clickjacking protection; set only when intentionally embedding ClareOS in an approved internal portal iframe.
- **Risks & Impact**: Overly permissive values (such as `*` or untrusted origins) re-expose users to clickjacking attacks; invalid directives with semicolons are stripped/ignored to avoid CSP header injection.
- **Related Settings**: `APP_URL`.

---

## 2. Email Verification & Retention Settings

### `RESEND_API_KEY` & `EMAIL_FROM`
- **Location**: `.env` or Cloudflare Worker Secrets (`RESEND_API_KEY`, `EMAIL_FROM`).
- **Exact Purpose**: Option A transactional email provider credentials using Resend (`https://api.resend.com/emails`).
- **Plain-Language Explanation**: When `RESEND_API_KEY` is non-empty, ClareOS marks outbound email delivery as configured (`isEmailDeliveryConfigured(env) === true`) and sends verification & password reset emails via Resend.
- **Accepted Values / Format**: `RESEND_API_KEY`: valid Resend API key string; `EMAIL_FROM`: sender email/display header (`ClareOS <noreply@example.com>`).
- **Default Value**: `""` (disabled).
- **Example**: `RESEND_API_KEY="re_YOUR_KEY"`, `EMAIL_FROM="ClareOS <noreply@example.com>"`
- **When to Use / Change**: Set in production whenever onboarding teams or enabling self-service password reset.
- **Risks & Impact**: Without Resend or `EMAIL_WEBHOOK_URL`, `/api/auth/forgot-password` returns HTTP `503`, and production team delegation (`delegation` mode) + invite acceptance (`always` mode) are blocked for unverified users.
- **Related Settings**: `EMAIL_WEBHOOK_URL`, `REQUIRE_EMAIL_VERIFICATION`.

### `EMAIL_WEBHOOK_URL` & `EMAIL_WEBHOOK_SECRET`
- **Location**: `.env` or Cloudflare Worker Secrets (`EMAIL_WEBHOOK_URL`, `EMAIL_WEBHOOK_SECRET`).
- **Exact Purpose**: Option B generic HTTPS webhook for outbound transactional emails (`src/worker/services/email.ts`).
- **Plain-Language Explanation**: If `RESEND_API_KEY` is empty, ClareOS POSTs JSON email payloads (`{ to, from, subject, text, html }`) to this HTTPS endpoint, optionally signed with `EMAIL_WEBHOOK_SECRET`.
- **Accepted Values / Format**: Valid HTTPS URL for webhook; shared secret string for HMAC signature.
- **Default Value**: `""` (disabled).
- **Example**: `EMAIL_WEBHOOK_URL="https://mailer.example.com/send"`, `EMAIL_WEBHOOK_SECRET="YOUR_MAILER_HMAC_SECRET"`
- **When to Use / Change**: When using Postmark/SendGrid/custom relay instead of Resend.
- **Risks & Impact**: An unreachable webhook causes registration verification send errors (`emailDeliveryFailed: true`) or `503` on password reset requests.
- **Related Settings**: `RESEND_API_KEY`, `EMAIL_FROM`.

### `REQUIRE_EMAIL_VERIFICATION`
- **Location**: `wrangler.toml` `[vars]` or `.env` (read via `env.REQUIRE_EMAIL_VERIFICATION` and `process.env.REQUIRE_EMAIL_VERIFICATION`). *(Note: Omitted from `.env.example` and `server.ts` explicit `env` map, but checked in `src/worker/security.ts`.)*
- **Exact Purpose**: Forces strict email verification checks (`strictEnforcement = true`) even when no outbound email provider is configured.
- **Plain-Language Explanation**: Disables both the dev-mode bypass (`unconfigured_dev`) and the production admin emergency bypass (`unconfigured_admin_recovery`) on `requireVerifiedEmail('sensitive')`.
- **Accepted Values / Format**: `'true'` (strict) or unset / `'false'`.
- **Default Value**: Unset (`strictEnforcement` equals `emailDeliveryConfigured`).
- **Example**: `REQUIRE_EMAIL_VERIFICATION="true"`
- **When to Use / Change**: Set to `'true'` only if you verify users out-of-band (or via SSO) and want zero unverified bypasses anywhere.
- **Risks & Impact**: Setting `REQUIRE_EMAIL_VERIFICATION="true"` when no email provider is configured **locks out unverified `super_admin` users** from sensitive operational APIs (except auth/SSO routes), because they can neither receive verification links nor use admin recovery.
- **Related Settings**: `RESEND_API_KEY`, `EMAIL_WEBHOOK_URL`, `ENVIRONMENT`.

### `AUTH_LOGIN_HISTORY_RETENTION_DAYS`
- **Location**: `wrangler.toml` `[vars]` or `.env` (`AUTH_LOGIN_HISTORY_RETENTION_DAYS`). *(Note: Missing from `.env.example` and `server.ts` explicit `WorkerEnv` mapping, so on Node it relies on `process.env`; add to `[vars]` on Cloudflare Workers.)*
- **Exact Purpose**: Number of days to keep rows in `login_history` before scheduled auth cleanup deletes older records (`src/worker/services/auth-cleanup.ts`).
- **Plain-Language Explanation**: Controls log retention window for user sign-in audit history during periodic Cron/interval cleanup (`cleanupExpiredAuthRecords`).
- **Accepted Values / Format**: Integer number of days, automatically clamped between `7` and `3650`.
- **Default Value**: `90` days.
- **Example**: `AUTH_LOGIN_HISTORY_RETENTION_DAYS="180"`
- **When to Use / Change**: Increase (`365+`) for SOC2/compliance audit retention or decrease (`30`) to keep small D1 databases lean.
- **Risks & Impact**: Setting very short windows (`7`) removes older suspicious-IP login forensic records sooner.
- **Related Settings**: `wrangler.toml` `[triggers] crons`.

---

## 3. OAuth, SSO, Git & AI Integration Settings

### `CLOUDFLARE_OAUTH_CLIENT_ID`, `CLOUDFLARE_OAUTH_CLIENT_SECRET`, `CLOUDFLARE_OAUTH_SCOPES`
- **Location**: `.env` / Worker Secrets (`ID`, `SECRET`) + `wrangler.toml` `[vars]` (`SCOPES`).
- **Exact Purpose**: Configures Cloudflare Account OAuth 2.0 (Authorization Code + PKCE) for connecting managed Cloudflare accounts without manually pasting API tokens.
- **Plain-Language Explanation**: Powers the **Connect via Cloudflare OAuth** tab in **Cloudflare Accounts**. Redirects to Cloudflare (`https://dash.cloudflare.com/oauth2/auth`) with callback `<APP_URL>/api/accounts/oauth/callback`.
- **Accepted Values / Format**: Registered Cloudflare OAuth Client ID & Secret; space-separated scope string.
- **Default Value**: ID/Secret empty; `CLOUDFLARE_OAUTH_SCOPES` defaults to `"openid profile email offline_access workers-platform.read workers-platform.write account:read"`.
- **Example**: `CLOUDFLARE_OAUTH_SCOPES="openid profile email offline_access workers-platform.read workers-platform.write account:read"`
- **When to Use / Change**: When operators prefer browser OAuth consent + automatic token refresh over scoped API tokens.
- **Risks & Impact**: Missing/narrow scopes prevent D1/R2/KV or Worker uploads; mismatched Redirect URI causes Cloudflare to reject the callback.
- **Related Settings**: `APP_URL`, Settings page **Authorized Redirect URI**.

### `AUTH_GOOGLE_*`, `AUTH_GITHUB_*`, `AUTH_MICROSOFT_*` (Domain A User Login SSO)
- **Location**: `.env` or Cloudflare Worker Secrets (`AUTH_GOOGLE_CLIENT_ID`/`SECRET`, `AUTH_GITHUB_CLIENT_ID`/`SECRET`, `AUTH_MICROSOFT_CLIENT_ID`/`SECRET`).
- **Exact Purpose**: Enables user sign-in and account linking with Google, GitHub, or Microsoft OAuth 2.0 (`src/worker/routes/auth.ts`).
- **Plain-Language Explanation**: Shows SSO login buttons on the Sign In screen and allows users to link/unlink SSO providers under **Security & Identity**.
- **Accepted Values / Format**: Provider OAuth Client ID and Client Secret strings.
- **Default Value**: `""` (buttons hidden unless configured).
- **Example**: `AUTH_GOOGLE_CLIENT_ID="YOUR_GOOGLE_CLIENT_ID"`, `AUTH_GOOGLE_CLIENT_SECRET="YOUR_GOOGLE_SECRET"`
- **When to Use / Change**: When teams authenticate through corporate Google Workspace, GitHub, or Microsoft Entra/MSA accounts.
- **Risks & Impact**: Strictly isolated from Cloudflare API tokens and GitHub repo integration (`GITHUB_INTEGRATION_*`). Callback URLs must match `<APP_URL>/api/auth/oauth/<provider>/callback`.
- **Related Settings**: `APP_URL`, `GITHUB_INTEGRATION_CLIENT_ID`.

### `GITHUB_INTEGRATION_CLIENT_ID`, `GITHUB_INTEGRATION_CLIENT_SECRET`, `APP_ID_GITHUB`, & `APP_PRIVATE_KEY_GITHUB` (Domain B)
- **Location**: `.env` or Cloudflare Worker Vars/Secrets (`APP_ID_GITHUB` as `plain_text`; client secret & `APP_PRIVATE_KEY_GITHUB` as `secret_text`).
- **Exact Purpose**: Credentials enabling Domain B GitHub App / OAuth repository integration (`githubIntegrationConfigured` returned by `GET /api/git/triggers`).
- **Plain-Language Explanation**: Separates CI/CD GitHub repository integration from user login SSO (`AUTH_GITHUB_*`). During `npm run deploy`, GitHub Environment aliases `INTEGRATION_CLIENT_ID_GITHUB` and `INTEGRATION_CLIENT_SECRET_GITHUB` map canonically to `GITHUB_INTEGRATION_CLIENT_ID` and `GITHUB_INTEGRATION_CLIENT_SECRET`.
- **Accepted Values / Format**: GitHub App/OAuth Client ID & Secret, positive numeric `APP_ID_GITHUB`, and valid PEM `APP_PRIVATE_KEY_GITHUB`.
- **Default Value**: `""`.
- **Example**: `GITHUB_INTEGRATION_CLIENT_ID="YOUR_GH_APP_ID"`, `APP_ID_GITHUB="123456"`
- **When to Use / Change**: When connecting organization-level GitHub integration or GitHub App credentials.
- **Risks & Impact**: Never reuse `AUTH_GITHUB_*` credentials here; keep `APP_PRIVATE_KEY_GITHUB` and client secrets encrypted as Worker Secrets. Repo archive import (`POST /api/git/import-repo`) also accepts per-request `githubToken` PATs for private repos.
- **Related Settings**: `AUTH_GITHUB_CLIENT_ID`.

### `GEMINI_API_KEY`
- **Location**: `.env` or Cloudflare Worker Secret (`GEMINI_API_KEY`).
- **Exact Purpose**: Authenticates backend calls to Gemini (`gemini-4-hydrogen` via `@google/genai`) in `src/worker/routes/ai.ts`.
- **Plain-Language Explanation**: Unlocks **AI Code Assist** (Projects), **AI Diagnose** (Deployments), and **AI SQL Assist** (D1 console). Strictly server-side; rate-limited to `30` requests/min/user.
- **Accepted Values / Format**: Valid Gemini API key string.
- **Default Value**: `""` (AI features disabled; `/api/ai/status` returns `configured: false`).
- **Example**: `GEMINI_API_KEY="YOUR_GEMINI_API_KEY"`
- **When to Use / Change**: Set if engineers want in-console AI code drafting, SQL drafting, and deployment log diagnostics.
- **Risks & Impact**: Code/schema/error text from explicitly triggered AI actions is sent to Google Gemini API. Keep out of frontend env (`VITE_*`) so browsers never see the key.
- **Related Settings**: User permission `ai.use`.

---

## 4. Deployment Engine & Proxy Gateway Environment Vars

### `DEPLOY_MAX_CONCURRENCY`
- **Location**: `.env` or `wrangler.toml` `[vars]`.
- **Exact Purpose**: Maximum number of deployment jobs processed concurrently per queue batch (`handleQueueBatch` in `src/worker/index.ts`).
- **Plain-Language Explanation**: Controls how many Cloudflare accounts receive Worker uploads simultaneously during a multi-account deployment batch.
- **Accepted Values / Format**: Numeric string, clamped in code to `1–20`.
- **Default Value**: `"5"`.
- **Example**: `DEPLOY_MAX_CONCURRENCY="5"`
- **When to Use / Change**: Lower (`2`–`3`) if hitting Cloudflare API rate limits; raise (`10`–`20`) for large 100+ account rollouts.
- **Risks & Impact**: Values above `10` increase transient Cloudflare `429` rate-limit risk or D1 write contention under heavy bursts.
- **Related Settings**: `DEPLOY_MAX_RETRIES`, `DEPLOY_QUEUE`.

### `DEPLOY_MAX_RETRIES`
- **Location**: `.env` or `wrangler.toml` `[vars]`.
- **Exact Purpose**: Maximum retry attempts for transient deployment job failures (`deployment-engine.ts`).
- **Plain-Language Explanation**: Number of automatic exponential-backoff retries before marking a failed target job `Failed`.
- **Accepted Values / Format**: Numeric integer string (`0`+).
- **Default Value**: `"3"`.
- **Example**: `DEPLOY_MAX_RETRIES="3"`
- **When to Use / Change**: Keep `3` for resilience against transient upstream Cloudflare 5xx/429s; set `1` if you want immediate failure feedback without retries.
- **Risks & Impact**: Higher values extend overall batch completion time when tokens are invalid or scripts fail permanently.
- **Related Settings**: `DEPLOY_MAX_CONCURRENCY`.

### `RATE_LIMIT_STRICT` / `PROXY_STRICT_RATE_LIMIT`
- **Location**: `.env`, `wrangler.toml` `[vars]`, and generated standalone Primary Proxy Worker env.
- **Exact Purpose**: Controls fail-closed behavior (`HTTP 503`) if the Worker Proxy rate-limiter backend (`RATE_LIMITER_DO` / `PROXY_KV` / `DB`) is unavailable (`gateway-policy.ts`, `proxy-router.ts`).
- **Plain-Language Explanation**: When enabled (or when `ENVIRONMENT="production"` and neither variable is `'false'`), a proxy mapping with `rateLimitPerMinute` configured refuses to forward traffic if its rate limiter fails, instead of allowing unthrottled requests through.
- **Accepted Values / Format**: `'true' | 'false'`. `PROXY_STRICT_RATE_LIMIT` is an equivalent alias checked alongside `RATE_LIMIT_STRICT`.
- **Default Value**: `.env.example`: `RATE_LIMIT_STRICT="false"`; `wrangler.toml`: `"true"`; standalone proxy bundle (`bundle-builder.ts`) enforces strict by default unless set to `"false"`.
- **Example**: `RATE_LIMIT_STRICT="true"`
- **When to Use / Change**: Keep `"true"` in production proxy environments; set `"false"` only during local testing without Durable Objects/KV.
- **Risks & Impact**: Strict mode (`"true"`) protects origins from rate-limit bypass outages at the cost of returning `503` if DO/KV fails. Non-strict mode (`"false"`) risks unthrottled proxy traffic during KV outages.
- **Related Settings**: `RATE_LIMITER_DO`, `PROXY_KV`, `gatewayPolicy.rateLimitPerMinute`, `gatewayPolicy.strictRateLimit`.

### `PROXY_MAPPINGS_JSON`
- **Location**: Optional environment variable on standalone Primary Proxy Worker (`hostname-resolver.ts`).
- **Exact Purpose**: Static JSON lookup map of `public_hostname` -> upstream target configuration.
- **Plain-Language Explanation**: Allows standalone proxy deployments without direct D1 binding to carry pre-serialized hostname routing config alongside `PROXY_KV`.
- **Accepted Values / Format**: JSON string mapping hostnames to proxy target objects.
- **Default Value**: Unset (`DB` / `PROXY_KV` dynamic lookup).
- **Example**: Managed automatically when exporting/deploying proxy bundle manifests.
- **When to Use / Change**: Used when operating a standalone edge Primary Proxy Worker decoupled from control-plane D1.
- **Risks & Impact**: Must stay synchronized with ClareOS mapping changes (updating mappings in UI pushes to `PROXY_KV` on connected runtimes).
- **Related Settings**: `PROXY_KV`, `DB`.

---

## 5. Cloudflare Infrastructure Bindings (`wrangler.toml`)

### `DB` (`[[d1_databases]]`)
- **Location**: `wrangler.toml` (`binding = "DB"`, `migrations_dir = "migrations"`) or local `LocalD1Database` (`.data/worker-manager.db`).
- **Exact Purpose**: Primary relational D1/SQLite database binding.
- **Plain-Language Explanation**: Stores tenants, users, sessions, encrypted tokens/secrets, projects, revisions, deployments, proxies, alerts, and audit logs.
- **Accepted Values / Format**: Cloudflare D1 binding (`binding = "DB"`).
- **Default Value**: `clareos-db` discovered, validated, and migrated automatically by `npm run deploy`; `.data/worker-manager.db` locally.
- **Example**: `[[d1_databases]]` / `binding = "DB"`
- **When to Use / Change**: Always mandatory.
- **Risks & Impact**: Missing `DB` disables API auth, persistence, and authoritative key coordination. Always back up D1 before destructive migrations.
- **Related Settings**: `migrations/`, `ALLOW_AUTO_ENCRYPTION_KEY`.

### `SOURCE_BUCKET` (`[[r2_buckets]]`)
- **Location**: `wrangler.toml` (`binding = "SOURCE_BUCKET"`) or `.data/r2/` locally.
- **Exact Purpose**: R2 object storage binding for Worker project files and immutable revision snapshots.
- **Plain-Language Explanation**: Stores every project source file (`orgs/<orgId>/projects/<projectId>/files/...`) and versioned snapshot for rollbacks.
- **Accepted Values / Format**: Cloudflare R2 bucket binding (`binding = "SOURCE_BUCKET"`).
- **Default Value**: Auto-provisioned on deploy; `.data/r2/` locally.
- **Example**: `[[r2_buckets]]` / `binding = "SOURCE_BUCKET"`
- **When to Use / Change**: Always mandatory.
- **Risks & Impact**: Deleting objects inside `SOURCE_BUCKET` breaks project builds and historical version rollbacks.
- **Related Settings**: `DB`.

### `APP_KV` (`[[kv_namespaces]]`)
- **Location**: `wrangler.toml` (`binding = "APP_KV"`) or `LocalKVNamespace` in `server.ts`.
- **Exact Purpose**: Key-value namespace for OAuth PKCE state, multi-org selection tokens, proxy mapping cache, and KV rate-limit fallback.
- **Plain-Language Explanation**: Holds ephemeral state (`org_select:*` 300s TTL, OAuth challenges, `30s`/`120s` proxy cache entries).
- **Accepted Values / Format**: Cloudflare KV binding (`binding = "APP_KV"`).
- **Default Value**: Auto-provisioned on deploy; in-memory locally.
- **Example**: `[[kv_namespaces]]` / `binding = "APP_KV"`
- **When to Use / Change**: Mandatory on control plane.
- **Risks & Impact**: Missing `APP_KV` breaks multi-org login challenge tokens, OAuth state verification, and local key bootstrap.
- **Related Settings**: `PROXY_KV`.

### `ASSETS` (`[assets]`)
- **Location**: `wrangler.toml` `[assets]`.
- **Exact Purpose**: Serves compiled React UI static files from `./dist` ahead of Worker SPA routing.
- **Plain-Language Explanation**: Configured with `not_found_handling = "single-page-application"` and `run_worker_first = ["/api/*", "/_proxy-gateway/*"]` so API & gateway paths always invoke the Hono Worker before asset fallback.
- **Accepted Values / Format**: `directory = "./dist"`, `binding = "ASSETS"`.
- **Default Value**: Enabled in `wrangler.toml`.
- **Example**: `run_worker_first = ["/api/*", "/_proxy-gateway/*"]`
- **When to Use / Change**: Keep `run_worker_first` intact whenever deploying updates.
- **Risks & Impact**: Removing `/api/*` or `/_proxy-gateway/*` from `run_worker_first` causes SPA index HTML to swallow API calls.
- **Related Settings**: `npm run build`, `npm run deploy`.

### `DEPLOY_QUEUE` (`[[queues.producers]]` / `[[queues.consumers]]`)
- **Location**: `wrangler.toml` lines 27–36 (commented by default) or `LocalQueue` in `server.ts`.
- **Exact Purpose**: Optional Cloudflare Queue for high-scale asynchronous deployment execution.
- **Plain-Language Explanation**: When bound, batches push deployment jobs to `clareos-deploy-queue` (`max_batch_size = 5`, `max_retries = 3`, DLQ `clareos-deploy-dlq`). When omitted, Free-plan Cloudflare Workers use `ctx.waitUntil` directly.
- **Accepted Values / Format**: Cloudflare Queue producer + consumer binding named `DEPLOY_QUEUE`.
- **Default Value**: Commented out in `wrangler.toml` (for Workers Free plan compatibility); enabled via `LocalQueue` in `server.ts`.
- **Example**: `binding = "DEPLOY_QUEUE"` / `queue = "clareos-deploy-queue"`
- **When to Use / Change**: Uncomment on Cloudflare Workers **Paid** plan when deploying large 50–200 account batches regularly.
- **Risks & Impact**: Uncommenting on a Workers Free plan causes `wrangler deploy` to fail because Queues require a Paid plan.
- **Related Settings**: `DEPLOY_MAX_CONCURRENCY`, `DEPLOY_MAX_RETRIES`.

### `PROXY_KV` & `RATE_LIMITER_DO` (Standalone Primary Proxy Worker)
- **Location**: Generated Primary Proxy Worker config (`GET /api/proxy/deployment-config`, `src/proxy-worker/bundle-builder.ts`).
- **Exact Purpose**: Distributed caching (`PROXY_KV`) and atomic per-IP/hostname rate limiting (`RATE_LIMITER_DO` Durable Object `RateLimiterDurableObject`).
- **Plain-Language Explanation**: Deployed on the Primary Account's edge proxy Worker so every Cloudflare PoP enforces accurate rate limits and fast route lookups without hitting D1 on every request.
- **Accepted Values / Format**: `PROXY_KV` KV binding + `RATE_LIMITER_DO` Durable Object binding.
- **Default Value**: Optional on control plane; included in Primary Proxy Worker deployment manifest.
- **Example**: Returned verbatim by `GET /api/proxy/deployment-config?scriptName=clareos-proxy`.
- **When to Use / Change**: Bind on standalone Primary Proxy Workers when enforcing `rateLimitPerMinute` in production.
- **Risks & Impact**: Without `RATE_LIMITER_DO` + `PROXY_KV` in strict mode, rate-limited proxy routes return `503`.
- **Related Settings**: `RATE_LIMIT_STRICT`, `gatewayPolicy.rateLimitPerMinute`.

### `[triggers] crons`
- **Location**: `wrangler.toml` lines 39–40 (`crons = ["*/15 * * * *"]`).
- **Exact Purpose**: Schedules periodic background Worker inventory sync and auth/session/token table cleanup (`handleScheduledSync`).
- **Plain-Language Explanation**: Every 15 minutes on Cloudflare (or every 15 minutes via `setInterval` in `server.ts`), triggers inventory sync and `cleanupExpiredAuthRecords`.
- **Accepted Values / Format**: Standard 5-field Cron expression (`"*/15 * * * *"`).
- **Default Value**: `"*/15 * * * *"`.
- **Example**: `crons = ["*/15 * * * *"]`
- **When to Use / Change**: Adjust frequency if you want faster/slower background polling, noting per-organization intervals are further gated by `syncIntervalMinutes`.
- **Risks & Impact**: Removing the cron disables automatic drift detection and stops automatic pruning of expired sessions, tokens, and `login_history`.
- **Related Settings**: `syncIntervalMinutes`, `AUTH_LOGIN_HISTORY_RETENTION_DAYS`.

---

## 6. Organization & Browser UI Settings

### Organization Name (`name`)
- **Location**: UI **Settings → Organization Preferences** (`PATCH /api/organization`).
- **Exact Purpose**: Display name of the active tenant organization.
- **Plain-Language Explanation**: Shown in the top breadcrumb, sidebar footer, and Organization switcher.
- **Accepted Values / Format**: Non-empty string (`2–120` chars).
- **Default Value**: Provided during registration (`auth.register`) or organization creation.
- **Example**: `"Acme Edge Platform"`
- **When to Use / Change**: Rename workspaces as teams grow. Requires `org.settings` permission (`org_admin` or `super_admin`) + email verification clearance.
- **Risks & Impact**: Purely cosmetic display update; `slug` and `organizationId` remain stable.
- **Related Settings**: `syncIntervalMinutes`.

### Scheduled Sync Interval (`syncIntervalMinutes`)
- **Location**: UI **Settings → Organization Preferences → Scheduled Sync Interval (Minutes)** (`PATCH /api/organization`).
- **Exact Purpose**: Minimum minutes between scheduled automatic Worker inventory syncs for this organization.
- **Plain-Language Explanation**: Prevents unnecessary Cloudflare API polling by specifying how frequently scheduled runs refresh `account_worker_inventory` and check token health.
- **Accepted Values / Format**: Integer `5` to `1440` (minutes).
- **Default Value**: `15` minutes.
- **Example**: `30`
- **When to Use / Change**: Lower to `5` (or use manual sync) during rapid migration sprints; raise (`60`–`1440`) for quiet/stable accounts.
- **Risks & Impact**: Very frequent syncs across 50+ accounts consume Cloudflare API rate limits; very high intervals (`1440`) delay drift and expired-token alerts up to 24 hours.
- **Related Settings**: `crons` (`*/15 * * * *`).

### `wm_theme` (`localStorage`)
- **Location**: Browser `localStorage` (`wm_theme`), controlled via top-right Sun/Moon button or **Settings → Interface Theme**.
- **Exact Purpose**: Stores user Light vs. Dark theme preference locally in the browser.
- **Plain-Language Explanation**: Toggles Tailwind `.dark` class on `<html>` across the entire UI.
- **Accepted Values / Format**: `'light' | 'dark'`.
- **Default Value**: `'dark'`.
- **Example**: `localStorage.getItem('wm_theme') === 'dark'`
- **When to Use / Change**: Anytime per user/device preference.
- **Risks & Impact**: Browser-local only; no security or backend impact.
- **Related Settings**: None.

### `wm_dismissed_notifications` (`localStorage`)
- **Location**: Browser `localStorage` (`wm_dismissed_notifications`), controlled via Notification Slide-Over Drawer.
- **Exact Purpose**: Persists alert IDs dismissed by the user so they don't keep incrementing the bell badge on reload.
- **Plain-Language Explanation**: Stores up to the 200 most recently dismissed notification IDs in browser storage.
- **Accepted Values / Format**: JSON string array of notification IDs (trimmed to last `200`).
- **Default Value**: `[]`.
- **Example**: `["dep:abc:Failed"]`
- **When to Use / Change**: Clicking Dismiss / Clear All in Notifications.
- **Risks & Impact**: Dismissing hides an alert locally in that browser only; underlying failures remain in **Monitoring & Alerts** and other browsers until resolved.
- **Related Settings**: None.

---

## 7. Worker Project, Deployment, Canary & Git Settings

### Project `mainModule`, `compatibilityDate`, `compatibilityFlags`, `observabilityEnabled`
- **Location**: UI **Projects → Project Settings** (`POST/PATCH /api/projects`).
- **Exact Purpose**: Controls the Cloudflare Workers module bundle metadata uploaded on deployment.
- **Plain-Language Explanation**: `mainModule` selects the entry script file; `compatibilityDate` pins Cloudflare runtime semantics; `compatibilityFlags` unlocks opt-in runtime APIs (e.g., `nodejs_compat`); `observabilityEnabled` turns Cloudflare Workers observability logs on/off.
- **Accepted Values / Format**: `mainModule`: valid sanitized path (`src/index.ts`); `compatibilityDate`: `YYYY-MM-DD`; `compatibilityFlags`: string array; `observabilityEnabled`: boolean.
- **Default Value**: `mainModule = 'src/index.ts'`, `compatibilityDate = '2026-01-01'`, `compatibilityFlags = []`, `observabilityEnabled = true`.
- **Example**: `compatibilityDate: "2026-01-01"`, `compatibilityFlags: ["nodejs_compat"]`
- **When to Use / Change**: Adjust when adopting new Cloudflare runtime APIs or migrating legacy Workers.
- **Risks & Impact**: Wrong `mainModule` fails Worker upload; invalid `compatibilityDate` breaks Cloudflare deployment validation.
- **Related Settings**: `worker_bindings`.

### Deployment `environmentName`, `mode`, `targetScriptName`, `batchIdempotencyKey`
- **Location**: UI **Deployments & Canary → Launch Deployment** (`POST /api/deployments`).
- **Exact Purpose**: Determines which environment bindings apply, whether scripts can be created vs. updated, target script names per account, and idempotency protection.
- **Plain-Language Explanation**: Lets one codebase deploy into `staging` or `production` across up to `200` accounts simultaneously, with custom script names per account.
- **Accepted Values / Format**: `environmentName`: `1–60` chars; `mode`: `'update-existing' | 'create-new'`; `targetScriptName`: `1–63` chars matching `^[a-z0-9-]+$`; `batchIdempotencyKey`: optional max `120` chars.
- **Default Value**: `environmentName = 'production'`, `mode = 'update-existing'`.
- **Example**: `mode: "update-existing"`, `targetScriptName: "edge-api-eu"`
- **When to Use / Change**: Use `create-new` when provisioning brand-new scripts; `update-existing` for routine releases.
- **Risks & Impact**: Accidentally reusing a live script name in `targetScriptName` overwrites that script on the target Cloudflare account.
- **Related Settings**: `DEPLOY_MAX_CONCURRENCY`, `DEPLOY_MAX_RETRIES`.

### Canary `canaryPercentage`, `autoRollbackEnabled`, `errorThresholdPercent`
- **Location**: UI **Deployments & Canary → Canary Rollouts** (`POST/PATCH /api/canary/rollouts`).
- **Exact Purpose**: Controls gradual traffic splitting between a stable version and a new canary version on Cloudflare Workers.
- **Plain-Language Explanation**: Routes e.g. `10%` of requests to the new version while keeping `90%` on stable, and automatically reverts to `100%` stable if observed 5xx/error rate hits `errorThresholdPercent` during health evaluation.
- **Accepted Values / Format**: `canaryPercentage`: integer `1–99` (`100` on promote, `0` on rollback); `autoRollbackEnabled`: boolean; `errorThresholdPercent`: number `0.1–100`.
- **Default Value**: `canaryPercentage = 10`, `autoRollbackEnabled = true`, `errorThresholdPercent = 5`.
- **Example**: `canaryPercentage: 10, autoRollbackEnabled: true, errorThresholdPercent: 2.5`
- **When to Use / Change**: During risky edge runtime changes where progressive rollout lowers blast radius.
- **Risks & Impact**: Too high a threshold or disabled auto-rollback increases impact of buggy canary code. Note that health evaluation executes when triggered via **Evaluate Health** (`POST /api/canary/rollouts/:id/evaluate`).
- **Related Settings**: `linkedProxyMappingId`, `canary.auto_rollback` webhook event.

### Git Trigger `branchPattern` & `deployMode`
- **Location**: UI **Git Auto-Deploy → Create Trigger** (`POST/PATCH /api/git/triggers`).
- **Exact Purpose**: Filters which GitHub `push` branches trigger automatic deployments (`1–160` chars).
- **Plain-Language Explanation**: Only webhook push events matching `branchPattern` (e.g. `main`, `release/*`, comma-separated) launch a deployment batch.
- **Accepted Values / Format**: Branch name or wildcard/comma-separated pattern (`1–160` chars); `deployMode`: `'update-existing' | 'create-new'`.
- **Default Value**: `branchPattern = 'main'`, `deployMode = 'update-existing'`.
- **Example**: `branchPattern: "main,release/*"`
- **When to Use / Change**: Separate `staging` vs. `production` auto-deploy triggers per branch.
- **Risks & Impact**: Broad wildcard patterns can trigger unintended production deployments from feature branches.
- **Related Settings**: `webhook_secret` (`X-Hub-Signature-256`).

---

## 8. Worker Proxy Header & Gateway Policy Settings

### `headerPolicy.forwardAuthorization`
- **Location**: UI **Worker Proxy → Create Mapping / Details → Header Policy**.
- **Exact Purpose**: Controls whether client `Authorization` headers pass through the proxy to the upstream Worker.
- **Plain-Language Explanation**: Strips `Authorization` by default so control-plane/gateway JWTs or browser credentials don't accidentally leak to upstreams unless the upstream expects them.
- **Accepted Values / Format**: Boolean (`true` / `false`).
- **Default Value**: `false`.
- **Example**: `false` (or `true` when upstream validates end-user tokens directly)
- **When to Use / Change**: Enable only if the upstream Worker requires caller `Authorization` headers and trusts the proxy channel.
- **Risks & Impact**: Forwarding gateway credentials to untrusted custom origins risks credential leakage.
- **Related Settings**: `headerPolicy.forwardCookies`, `gatewayPolicy.requireJwt`.

### `headerPolicy.forwardCookies`
- **Location**: UI **Worker Proxy → Create Mapping / Details → Header Policy**.
- **Exact Purpose**: Controls whether client `Cookie` headers are forwarded upstream (`proxy-headers.ts`).
- **Plain-Language Explanation**: Drops cookies by default so unrelated cookies on shared parent domains are never exposed to secondary Worker apps.
- **Accepted Values / Format**: Boolean (`true` / `false`).
- **Default Value**: `false`.
- **Example**: `false`
- **When to Use / Change**: Enable only for upstream Workers running stateful cookie sessions on a dedicated subdomain.
- **Risks & Impact**: Forwarding cookies across multi-tenant subdomains can leak session cookies (`wm_session`, etc.) if paths/subdomains overlap.
- **Related Settings**: `headerPolicy.forwardAuthorization`.

### `headerPolicy.addForwardedHost`
- **Location**: UI **Worker Proxy → Create Mapping / Details → Header Policy**.
- **Exact Purpose**: Appends a clean server-generated `X-Forwarded-Host: <publicHostname>` header on upstream requests while always stripping client-spoofed `X-Forwarded-*` headers.
- **Plain-Language Explanation**: Tells the secondary Worker which custom public hostname the user originally requested, since `Host` is rewritten to the upstream `*.workers.dev` host during fetch.
- **Accepted Values / Format**: Boolean (`true` / `false`).
- **Default Value**: `true`.
- **Example**: `true`
- **When to Use / Change**: Keep `true` so upstreams can build canonical links; disable if an upstream rejects `X-Forwarded-Host`.
- **Risks & Impact**: Minimal; spoofed client `X-Forwarded-Host` values are always stripped before setting the verified hostname.
- **Related Settings**: `publicHostname`.

### `gatewayPolicy.rateLimitPerMinute`
- **Location**: UI **Worker Proxy → Create / Edit Mapping → Gateway Policy (`Rate limit req/min`)**.
- **Exact Purpose**: Per-client-IP, per-hostname maximum allowed requests per 60-second window.
- **Plain-Language Explanation**: Protects upstream Secondary Workers from bursts and abuse right at the Primary Proxy edge.
- **Accepted Values / Format**: Integer `1` to `10000`, or `null` (disabled). *(Audit Note: The HTML `<input>` currently sets `max={100000}`, but backend Zod validation strictly enforces `<= 10000`.)*
- **Default Value**: `null` (unlimited).
- **Example**: `300`
- **When to Use / Change**: Recommended on all public proxy APIs to prevent abuse and excess Worker invocation billing.
- **Risks & Impact**: Setting too low throttles legitimate traffic (`429`); with `strictRateLimit`/`RATE_LIMIT_STRICT`, DO/KV failures return `503`.
- **Related Settings**: `gatewayPolicy.strictRateLimit`, `RATE_LIMIT_STRICT`, `RATE_LIMITER_DO`.

### `gatewayPolicy.strictRateLimit`
- **Location**: Proxy mapping `gatewayPolicy.strictRateLimit` (`POST/PATCH /api/proxy/mappings`).
- **Exact Purpose**: Per-mapping override requiring rate-limiter state storage (`RATE_LIMITER_DO` / `PROXY_KV` / `DB`) to fail closed (`503`) if unavailable.
- **Plain-Language Explanation**: Ensures a specific sensitive endpoint never allows requests through when rate limiting fails.
- **Accepted Values / Format**: Boolean (`true` / `false`).
- **Default Value**: `false` (though production/standalone global defaults still enforce strictness unless disabled).
- **Example**: `true`
- **When to Use / Change**: Enable for login/webhook/billing endpoints even in non-strict dev/staging environments.
- **Risks & Impact**: Outage in KV/DO blocks traffic (`503`) instead of failing open.
- **Related Settings**: `RATE_LIMIT_STRICT`, `gatewayPolicy.rateLimitPerMinute`.

### `gatewayPolicy.requireApiKey` & `apiKey`
- **Location**: UI **Worker Proxy → Create / Edit Mapping → Require API Key**.
- **Exact Purpose**: Enforces presence and constant-time SHA-256 verification of `X-API-Key` header (`gateway-policy.ts`).
- **Plain-Language Explanation**: Blocks requests missing a matching `X-API-Key` with HTTP `401` before touching your secondary Worker. Only the SHA-256 hash and hint are stored in D1.
- **Accepted Values / Format**: `requireApiKey`: boolean; `apiKey`: string up to `256` chars.
- **Default Value**: `requireApiKey = false`, `apiKeyHashSha256 = null`.
- **Example**: `requireApiKey: true`, client sends `X-API-Key: <YOUR_PROXY_API_KEY>`
- **When to Use / Change**: Machine-to-machine APIs, internal microservices, or webhook gateways.
- **Risks & Impact**: Plaintext API key cannot be retrieved after saving — save a copy in your password manager when generating.
- **Related Settings**: `gatewayPolicy.requireJwt`.

### `gatewayPolicy.requireJwt`, `jwtSecret`, `jwtIssuer`, `jwtAudience`
- **Location**: UI **Worker Proxy → Create / Edit Mapping → Require JWT (HS256)**.
- **Exact Purpose**: Validates `Authorization: Bearer <token>` HS256 JWTs at the proxy edge, supporting zero-downtime `rotateJwtSecret` (`jwtPreviousSecret`), optional `iss` (`jwtIssuer`), and `aud` (`jwtAudience`).
- **Plain-Language Explanation**: Offloads HMAC-SHA256 JWT authentication and expiration (`exp`) checks to the proxy before forwarding to upstream Workers.
- **Accepted Values / Format**: `jwtSecret`: max `512` chars (`ENCRYPTION_KEY`-encrypted at rest); `jwtIssuer` / `jwtAudience`: max `255` chars.
- **Default Value**: `requireJwt = false`.
- **Example**: `requireJwt: true, jwtIssuer: "https://auth.example.com", jwtAudience: "api.example.com"`
- **When to Use / Change**: Authenticated public APIs where clients present short-lived HS256 JWTs.
- **Risks & Impact**: Supports HS256 symmetric signing only (not RS256 JWKS). Rotate secrets via `rotateJwtSecret` + `clearPreviousJwtSecret` to avoid breaking active tokens.
- **Related Settings**: `ENCRYPTION_KEY`, `headerPolicy.forwardAuthorization`.

### `gatewayPolicy.corsEnabled` & `corsAllowOrigin`
- **Location**: UI **Worker Proxy → Create / Edit Mapping → Enable CORS**.
- **Exact Purpose**: Handles `OPTIONS` CORS preflights at the edge and appends validated `Access-Control-Allow-Origin` response headers.
- **Plain-Language Explanation**: Lets browser apps call proxied Worker APIs cleanly without needing duplicate CORS boilerplate in every upstream Worker.
- **Accepted Values / Format**: `corsEnabled`: boolean; `corsAllowOrigin`: `'*'` or valid `http://`/`https://` origin without credentials (`max 255` chars).
- **Default Value**: `corsEnabled = false`, `corsAllowOrigin = '*'`.
- **Example**: `corsEnabled: true, corsAllowOrigin: "https://app.example.com"`
- **When to Use / Change**: Browser-facing APIs hosted on a different origin than the proxy hostname.
- **Risks & Impact**: Avoid `corsAllowOrigin: '*'` if upstream reads sensitive user credentials or cookies.
- **Related Settings**: `headerPolicy.forwardCookies`.

### `gatewayPolicy.ipAllowlist`
- **Location**: UI **Worker Proxy → Create / Edit Mapping → IP Allowlist**.
- **Exact Purpose**: Restricts proxy access to specific client IPv4/IPv6 addresses or CIDR prefixes (`gateway-policy.ts`).
- **Plain-Language Explanation**: Comma-separated list in UI (`max 50` entries, `max 64` chars each). Empty array allows all IPs.
- **Accepted Values / Format**: Array of up to `50` valid IP/CIDR strings (`max 64` chars each).
- **Default Value**: `[]` (allow all).
- **Example**: `["203.0.113.10", "198.51.100.0/24"]`
- **When to Use / Change**: Admin endpoints, corporate VPN-only tools, or partner webhook allowlisting.
- **Risks & Impact**: Misconfigured or stale office IPs lock out legitimate users with `403`. Relies on Cloudflare `CF-Connecting-IP` (or first `X-Forwarded-For` in local testing).
- **Related Settings**: `gatewayPolicy.rateLimitPerMinute`.

### `allowCustomHttpsOrigin` & `healthCheckPath`
- **Location**: UI **Worker Proxy → Create / Edit Mapping** (`allowCustomHttpsOrigin` toggle & Health Check Path).
- **Exact Purpose**: `allowCustomHttpsOrigin` permits HTTPS origins other than `*.workers.dev` (still enforcing SSRF/port-443/DNS safety); `healthCheckPath` sets the path probed by **Test Health**.
- **Plain-Language Explanation**: By default ClareOS restricts proxy upstreams strictly to verified `*.workers.dev` hostnames; enabling `allowCustomHttpsOrigin` allows custom public HTTPS Worker domains while preserving private-IP/SSRF blocking.
- **Accepted Values / Format**: `allowCustomHttpsOrigin`: boolean; `healthCheckPath`: path string max `200` chars.
- **Default Value**: `allowCustomHttpsOrigin = false`, `healthCheckPath = '/'`.
- **Example**: `healthCheckPath: "/healthz"`
- **When to Use / Change**: Set `healthCheckPath` to an unauthenticated `200 OK` route on your upstream Worker (especially when `requireApiKey`/`requireJwt` is enabled or `/` returns `404`).
- **Risks & Impact**: Non-`200`/`404` health check paths can cause false `unhealthy` alerts; custom origins remain strictly HTTPS port `443` with DNS anti-rebinding validation.
- **Related Settings**: `upstreamWorkerUrl`.
