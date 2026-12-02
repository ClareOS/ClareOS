# Glossary

Alphabetical reference of ClareOS terms, bindings, roles, and Cloudflare concepts used across this documentation.

---

### `APP_KV`
Primary Cloudflare Workers KV namespace binding used by ClareOS for ephemeral tokens (such as temporary MFA setup secrets, multi-org login selection challenges, non-atomic KV-only rate-limit fallbacks, and local dev durable encryption key fallback).

### Audit Log (`audit_logs`)
Immutable-style D1 activity trail recording security-sensitive and operational events (`auth.login`, `authorization.permission_denied`, `deployment.batch_created`, `team.role_updated`, `proxy.mapping_created`, etc.) with automatic secret redaction.

### Binding (`project_bindings` / `Wrangler`)
A connection wiring a Worker script to external state or runtime variables at execution time: `plain_text`, `secret_text`, `kv_namespace`, `r2_bucket`, `d1`, `durable_object_namespace`, `service`, or `queue`.

### Bulk Deployment Batch (`deployment_batches` & `deployment_jobs`)
A coordinated deployment launching one **Worker Project** simultaneously across `1–50` connected Cloudflare accounts with per-account script name overrides, idempotency keys, exponential retries, and attempt tracking.

### Canary Rollout (`canary_rollouts`)
A traffic-splitting deployment shifting `1–99%` of requests on a Cloudflare Worker script between a `stableVersionId` and `canaryVersionId`, supporting gradual percentage ramps, error-threshold health evaluation, automatic rollback, and full promotion.

### `DB` (D1 Database)
Cloudflare D1 (SQLite-based serverless SQL database) serving as ClareOS's primary control-plane store (`migrations/0001`–`0009`), emulated locally via `better-sqlite3`-style `LocalD1Database` in `.data/worker-manager.db`.

### Delegation Policy Mode (`delegation`)
One of `evaluateEmailVerificationPolicy`'s three enforcement tiers. Blocks unverified users (even `super_admin`) from creating orgs or inviting/modifying team members in production when outbound email delivery is unconfigured.

### Domain A vs. Domain B Identity
- **Domain A**: Control-plane user authentication (`users`, `sessions`, TOTP, Passkeys, Google/GitHub/Microsoft SSO).
- **Domain B**: Target Cloudflare account infrastructure credentials (`cloudflare_accounts`, scoped API Tokens, Cloudflare OAuth 2.0).

### Drift (`is_drifted` / `worker.drift_detected`)
Condition detected during Worker inventory sync when a live script on Cloudflare was modified externally outside ClareOS (for example via Wrangler CLI or the Cloudflare Dashboard) since ClareOS's last deployment checksum.

### `ENCRYPTION_KEY` / `ENCRYPTION_KEY_PREVIOUS`
Master AES-256-GCM secret encrypting stored tokens, secrets, TOTP secrets, and webhook signing secrets. `ENCRYPTION_KEY_PREVIOUS` enables zero-downtime key rotation by allowing read-only decryption of older ciphertexts.

### Gateway Policy (`gatewayPolicy`)
Security and traffic rules enforced per hostname on the **Worker Proxy**: `rateLimitPerMinute`, `strictRateLimit`, `requireApiKey`, `requireJwt` (HS256 + issuer/audience + rotation), `corsEnabled` / `corsAllowOrigin`, and `ipAllowlist`.

### Organization (`organizations`)
Hard tenant isolation boundary in ClareOS. Every account, project, secret, deployment, proxy mapping, alert webhook, and audit log belongs strictly to one `organization_id`.

### Permission Key (`PermissionKey`)
One of 24 fine-grained authorization capabilities (`accounts.read` through `automation.manage`) evaluated by `requirePermission(...)`. Roles assign default sets; `customPermissions` allows per-member overrides (except `super_admin`).

### Primary Account vs. Secondary Account (Worker Proxy)
- **Primary Account**: Holds your public custom domain Zone, proxied DNS records, wildcard Worker Route (`*.apps.example.com/*`), and the `clareos-proxy` gateway Worker.
- **Secondary Account(s)**: Hold backend Workers (`*.workers.dev`) whose traffic is fronted securely behind the Primary Account hostname.

### `RATE_LIMITER_DO`
Cloudflare Durable Object binding (`RateLimiterDO`) recommended on standalone Primary Proxy Workers to enforce strictly atomic per-minute request quotas across global edge PoPs.

### Relying Party ID (`rpId`)
Domain scope used for WebAuthn Passkeys, derived dynamically from `new URL(APP_URL || request.url).hostname`. Passkeys only authenticate on the matching hostname.

### `secret_text`
Write-only encrypted Worker runtime environment variable encrypted at rest in `project_env_vars` via AES-256-GCM and decrypted only in memory during Worker deployment.

### `SOURCE_BUCKET` (R2 Bucket)
Cloudflare R2 object storage binding storing immutable Project source snapshots (`project_revisions`), emulated locally under `.data/r2/`.

### TOTP MFA & Recovery Codes
RFC 6238 6-digit Time-based One-Time Password multi-factor authentication paired with 8 SHA-256-hashed single-use `XXXXX-XXXXX` backup recovery codes.

### Zip Slip
Path-traversal vulnerability in malicious `.zip` archives using `../` or absolute paths to write outside target extraction paths. Blocked strictly by `sanitizeModulePath` in `src/worker/security.ts`.
