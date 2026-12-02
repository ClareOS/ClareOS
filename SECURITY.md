# Security Architecture & Threat Model

## Threat Model

| Threat Vector | Mitigation Implemented |
| --- | --- |
| **Encryption Key Bootstrap & Rotation** | Production runtimes (`ENVIRONMENT=production` or HTTPS non-local `APP_URL`) fail closed unless `ENCRYPTION_KEY` is explicitly configured via Worker Secrets. Local dev auto-key bootstrap reads authoritative D1 (`_wm_system_secrets`) first, reconciles any drifted `APP_KV` entry to match D1, and fails closed on D1/KV read, write, or reconciliation errors (never falling back to isolate-local keys). KV-only auto-key fallback (when `DB` is unbound in local dev) is explicitly documented as non-atomic and disallowed in production. Zero-downtime rotation is supported via `ENCRYPTION_KEY_PREVIOUS`. |
| **Credential Leakage to Browser** | `sanitizeAccountForClient()` strips all encrypted columns. `secret_text` bindings return `plain_value = NULL` and `isSecretConfigured = true` after saving. `redactSecrets()` scrubs `Bearer` tokens, JWTs, and Cloudflare tokens from logs and API errors. |
| **Browser Security Headers (CSP / HSTS / Clickjacking)** | Production API, OAuth, Express, and static SPA responses enforce `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `object-src 'none'`, `base-uri 'self'`, `script-src 'self'`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` on `/api/auth/*`, and HTTPS `Strict-Transport-Security`. API JSON responses omit `'unsafe-inline'`; OAuth callbacks use per-response nonces (`script-src`/`style-src 'nonce-...'`); production HTML injects a per-request `<meta name="csp-nonce">` for `style-src-elem 'self' 'nonce-...' https://fonts.googleapis.com` (`CodeEditor` passes `EditorView.cspNonce`), while `style-src-attr 'unsafe-inline'` is scoped exclusively to inline DOM style attributes required by `@codemirror/view` (`dom.style.cssText`). |
| **Password Cracking, MFA, Passkeys & Email Recovery** | Passwords are hashed using Argon2id (`@noble/hashes/argon2`) with OWASP `m=19456, t=2, p=1` cost (with transparent rehash upgrade on login for legacy hashes), 16-byte random cryptographic salts, and constant-time equality checks. TOTP MFA tracks `totp_last_used_step` atomically to reject same-window code replays. WebAuthn passkeys enforce server-persisted `userVerification` policies (`required` when specified or MFA-enabled) and always return `allowCredentials: []` to prevent credential enumeration. Password reset and email verification flows require configured transactional email delivery and return `503` without issuing orphaned tokens when unconfigured; production unverified-admin recovery access emits `authorization.email_verification_bypassed` audit records and blocks delegation. |
| **Cross-Tenant Data Access (IDOR)** | Every D1 query scopes by `auth.organizationId` derived strictly from the server-verified session record. Browser-supplied `userId` or `organizationId` fields are ignored. |
| **Privilege Escalation** | `requireRole()` enforces `viewer < operator < developer < org_admin < super_admin` on all mutating and administrative routes. |
| **CSRF Attacks** | Cookie-authenticated `POST`/`PUT`/`PATCH`/`DELETE` requests require a session-bound `X-CSRF-Token` or verified matching `Origin` + `X-Requested-With: WorkerManager`. Session cookies use `HttpOnly; Secure; SameSite=None; Partitioned`. |
| **Zip Slip / Path Traversal** | `getRawZipEntryName()` + `sanitizeModulePath()` inspect raw archive entry names before JSZip normalization to reject `..`, `.`, absolute paths, Windows backslashes, null bytes, non-alphanumeric path segments, and unsupported extensions. Streamed GitHub archives and ZIP uploads abort above 10 MB (`413`). |
| **OAuth State Tampering & Replay** | OAuth `state` is hashed with SHA-256, bound to `organization_id` + `user_id`, expires in 10 minutes, and is atomically marked `consumed_at` on callback. PKCE `S256` protects the code exchange. |
| **SQL Injection** | All D1/SQLite queries use parameterized `?` bindings (`stmt.bind(...)`). |
| **Brute-Force, Sliding-Window Limits & Webhook Safety** | Fail-closed atomic D1 sliding-window rate limiting protects `/api/auth/*`, `/api/accounts/token`, `/api/deployments`, `/api/git/webhooks/*`, and `/api/proxy/mappings`. Edge Proxy Gateway enforces sliding-window estimation via Durable Objects (`RateLimiterDurableObject`) or atomic D1 and refuses non-atomic KV fallback in production/strict mode. GitHub webhook ingestion caps payloads at 2 MB (`413`) and verifies HMAC signatures before claiming `delivery_id` atomically (`github_webhook_deliveries`). |
| **Worker Proxy SSRF & Header Spoofing** | Proxy mappings validate public hostnames strictly, enforce HTTPS upstream origins (`*.workers.dev` by default; custom public HTTPS origins require explicit opt-in on both create and update), validate public DNS A/AAAA resolution to block DNS rebinding into private ranges (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, `172.16.0.0/12`, `192.168.0.0/16`, `localhost`), disable redirects (`redirect: 'manual'`), strip sensitive headers by default, and redact all logs. |
| **Deployment Leases, Rollbacks & AI Controls** | Deployment jobs use single-active lease fencing (`lease_token`), expired lease recovery to DLQ with replay (`POST /api/deployments/:id/replay`), fail-closed `Pending` outbox when `DEPLOY_QUEUE` is unbound in production without `ALLOW_NON_DURABLE_QUEUE=true`, separate `cf_etag` vs `cf_version_id`, and immutable `effective_manifest_json` rollback manifests. AI routes enforce the org `aiEnabled` toggle, daily per-org request/character quotas, and secret redaction (`redactAiPayload`). |
| **Shared Wildcard Route Destruction** | Deleting one proxy mapping checks remaining dependencies on `(zone_id, route_pattern)` and refuses to delete Cloudflare Zone Worker Routes shared by other active mappings. |

## Security Checklist

- [x] OWASP Argon2id (`m=19456`) password hashing, TOTP replay prevention, WebAuthn UV/anti-enumeration & transactional email gating
- [x] Fail-closed production `ENCRYPTION_KEY` enforcement, D1/KV reconciliation & `ENCRYPTION_KEY_PREVIOUS` rotation
- [x] Strict CSP (`style-src-elem` nonces, scoped `style-src-attr`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, HSTS, and per-response nonced OAuth popups
- [x] HTTP-only secure cookies & SHA-256 hashed session tokens
- [x] CSRF verification on cookie mutations
- [x] Strict origin-checked CORS (no `*` with credentials)
- [x] Parameterized SQL across all endpoints
- [x] AES-256-GCM credential & secret encryption
- [x] Secret redaction in logs, audit details, AI prompts, and API responses
- [x] Pre-normalization ZIP path traversal & streaming archive size validation (`413`)
- [x] Sliding-window rate limiting, signature-first webhook deduplication, and 2 MB webhook payload cap
- [x] SSRF prevention, DNS validation, explicit custom HTTPS opt-in, header sanitization, and metadata-only proxy logging
- [x] Deployment lease fencing, DLQ replay, rollback manifest isolation, and bounded operational retention (`INCIDENT_RETENTION_HOLD`)
- [x] Fail-closed build artifact guard (blocks `.aistudio/`, walkthroughs, credentials, DB files, and sourcemaps)
- [x] Pre-release Git history secret-scanning script (`bun run security:scan-history`)
- [x] Organization isolation & RBAC enforcement
- [x] Comprehensive audit logging

## Pre-Release Git History Secret Scanning

Removing a secret, key file, or internal artifact from the working tree or latest commit does **not** remove it from prior Git history. Before releasing or pushing:

1. Scan all branches, tags, and reachable commits (`bun run security:scan-history`, `gitleaks detect --source . --log-opts="--all"`, or `trufflehog git file://.`).
2. Inspect for Cloudflare tokens (`cfat_`), private keys (`BEGIN PRIVATE KEY`), `.env` / `.dev.vars` files, SQLite dumps, service-account JSONs, and internal AI Studio prompt/walkthrough dumps.
3. **If any secret is detected in history, rotate and revoke every affected credential immediately before doing anything else.**
4. Rewrite history only after rotation (`git filter-repo` or BFG Repo-Cleaner), then force-push all branches/tags and notify collaborators to re-clone or rebase onto the rewritten refs.
