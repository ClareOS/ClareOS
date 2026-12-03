# Secrets & Credential Management

ClareOS protects three distinct categories of secrets. Keeping them clearly separated prevents accidental exposure across browsers, Worker bundles, and logs.

---

## 1. Server Master Encryption Secrets

| Secret | Role | Handling Rule |
| --- | --- | --- |
| `ENCRYPTION_KEY` | Encrypts all stored tokens and secrets via Web Crypto **AES-256-GCM** | 32-byte random secret (`openssl rand -base64 32`). Required (`>=16` chars) in production. Never commit to Git or place in `wrangler.toml` `[vars]`. |
| `ENCRYPTION_KEY_PREVIOUS` | Comma-separated older keys accepted for **read-only decryption** during key rotation | Keep old key(s) here while rotating newly written records to `ENCRYPTION_KEY_VERSION="v2"`. |
| `ENCRYPTION_KEY_VERSION` | Plain version tag (e.g., `v1`, `v2`) | Stored alongside ciphertext to track which key encrypted a record; omitted from `wrangler.toml` `[vars]` and preserved via `keep_vars = true`. |
| `SESSION_SECRET` | HMAC-SHA256 secret | Generated with `openssl rand -base64 32`. |

> **Audit Correction:** Older documentation stated ClareOS silently creates an auto-generated fallback AES key in `APP_KV` in production if `ENCRYPTION_KEY` is missing. In the current codebase (`src/worker/security.ts`), **production runtimes fail closed** unless `ENCRYPTION_KEY` is set explicitly (or both `ALLOW_AUTO_ENCRYPTION_KEY="true"` and an authoritative `DB` binding exist). Always configure an explicit `ENCRYPTION_KEY` in production.

---

## 2. Encrypted Database Credentials (Server-Side Vault)

Every sensitive token or secret stored in D1 is encrypted with `ENCRYPTION_KEY` before `INSERT`/`UPDATE` and **never returned to browser clients**:

- **Cloudflare API Tokens & OAuth Access/Refresh Tokens** (`cloudflare_accounts`) — Clients receive only masked `token_preview`, `token_health`, and expiration metadata via `sanitizeAccountForClient`.
- **Worker Project `secret_text` Bindings** (`worker_bindings`) — Clients receive `plain_value: null` and `isSecretConfigured: true` (`projects.ts`). Only decrypted server-side during Worker upload by `deployment-engine.ts`.
- **Proxy Gateway Secrets** (`worker_proxy_mappings`) — Gateway API keys are stored only as SHA-256 hashes + short hint (`apiKeyHashSha256`, `apiKeyHint`), and HS256 JWT signing secrets (`jwtSecret`, `jwtPreviousSecret`) are AES-256-GCM encrypted in D1 and never returned in API JSON.
- **Git Webhook Secrets & Alert Webhook Signing Secrets** — Encrypted at rest in `project_git_triggers` and `alert_webhooks`.
- **User TOTP Secrets** — Encrypted in `users.mfa_secret_encrypted` (`recovery_codes` stored as SHA-256 hashes).

---

## 3. Password & Log Redaction Rules

- **Passwords**: Hashed with `@noble/hashes` **Argon2id** (`m = 16384`, `t = 2`, `p = 1`) and random 16-byte salts.
- **Log Redaction**: `redactSecrets()` and `sanitizeAuditDetails()` scrub Bearer tokens, `cf_` / token-like strings, and object keys containing `password`, `secret`, `token`, `apikey`, `jwt`, `authorization`, `cookie`, `credential`, or `private_key` before writing `audit_logs` or HTTP error payloads.

---

## 4. Rotating Secrets Safely

- **Cloudflare Account API Token**: Open **Cloudflare Accounts → Rotate Token** (`PATCH /api/accounts/:id`), paste the new scoped token, and verify health immediately.
- **Master `ENCRYPTION_KEY`**: Move current key to `ENCRYPTION_KEY_PREVIOUS`, put the new key in `ENCRYPTION_KEY`, increment `ENCRYPTION_KEY_VERSION="v2"` in the Cloudflare Dashboard or deployment env (`keep_vars = true` preserves it across rebuilds), and restart/redeploy. See [Maintenance & Cleanup](../administration/maintenance.md).
- **Domain B GitHub App Key (`APP_PRIVATE_KEY_GITHUB`)**: Store only as a Worker Secret / GitHub Environment Secret (never committed or logged; automatically scrubbed by `redactSecrets()` and `extractEnvSecrets()`).
- **Proxy Gateway JWT Secret**: Use **Rotate JWT Secret** in **Worker Proxy → Mapping Details** to move the active secret to `jwtPreviousSecret` temporarily so both old and new JWTs validate during rollover, then click **Clear Previous Secret**.

---

## Related Documentation

- [Tutorial: Manage Worker Secrets](../tutorials/manage-secrets.md)
- [Security Hardening](../administration/security-hardening.md)
- [Complete Settings Reference](./complete-settings-reference.md)
