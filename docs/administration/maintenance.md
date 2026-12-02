# Maintenance & Cleanup

ClareOS automates routine synchronization and transient table pruning via scheduled triggers (`wrangler.toml` `crons = ["*/15 * * * *"]` and a 15-minute background `setInterval` in `server.ts`), while providing zero-downtime key rotation paths for encryption and gateway secrets.

---

## Automated Scheduled Jobs (`handleScheduledSync`)

Every 15 minutes (`src/worker/index.ts`), ClareOS executes two tasks sequentially:

### 1. Connected Account Worker Sync (`syncAllConnectedAccounts`)
Fetches live script inventories, deployments, and settings across connected Cloudflare accounts when due, detecting external modifications (drift) and remote script deletions (`is_deleted_remote = 1`) without overwriting ClareOS project sources.

### 2. Auth & Session Retention Cleanup (`cleanupExpiredAuthRecords`)
Implemented in `src/worker/services/auth-cleanup.ts`, this job safely prunes expired, consumed, or aged rows in bounded, index-friendly batches (**500 rows/batch**, max **10 batches/table** per run) so D1 stays compact without hitting query execution limits:

| Table | What Is Pruned | Retention Rule |
| :--- | :--- | :--- |
| `webauthn_challenges` | Expired or consumed challenges | `expires_at <= now OR consumed_at IS NOT NULL` |
| `email_verifications` | Expired or verified tokens | `expires_at <= now OR verified_at IS NOT NULL` |
| `password_resets` | Expired or used tokens | `expires_at <= now OR used_at IS NOT NULL` |
| `sessions` | Expired, idle-timed-out, or revoked sessions | `expires_at <= now OR idle_expires_at <= now OR revoked_at IS NOT NULL` |
| `oauth_states` | Domain B Cloudflare OAuth states | `expires_at <= now OR consumed_at IS NOT NULL` |
| `user_oauth_states` | Domain A Social SSO states | `expires_at <= now OR consumed_at IS NOT NULL` |
| `rate_limits` | Expired rate-limit buckets | `expires_at <= nowEpochSec` |
| `login_history` | Aged authentication logs | `created_at < now - AUTH_LOGIN_HISTORY_RETENTION_DAYS` (default **90 days**, clamped **7–3650 days**) |

### 3. Operational Retention Cleanup (`cleanupExpiredOperationalRecords`)
Also in `src/worker/services/auth-cleanup.ts`, operational logs and transient tables are pruned in bounded batches unless `INCIDENT_RETENTION_HOLD="true"` is set:

| Table | What Is Pruned | Retention Rule |
| :--- | :--- | :--- |
| `deployment_batches` | Terminal batches (`Completed`, `Partial`, `Failed`, `Cancelled`) | `created_at < now - OPERATIONAL_RETENTION_DAYS` (default **30 days**) |
| `github_webhook_deliveries` | Deduplicated webhook delivery keys | `received_at < now - WEBHOOK_RETENTION_DAYS` (default **14 days**) |
| `worker_proxy_logs` | Historical proxy edge telemetry | `created_at < now - PROXY_LOG_RETENTION_DAYS` (default **30 days**) |
| `ai_usage_daily` | Aged daily AI quota counters | `day_utc < now - OPERATIONAL_RETENTION_DAYS` |
| `worker_tail_sessions` | Expired or closed live-tail sessions | `expires_at <= now OR (status = 'closed' AND created_at < now - OPERATIONAL_RETENTION_DAYS)` |
| `notifications` | Read notifications (`read_at IS NOT NULL`) | `read_at IS NOT NULL AND created_at < now - OPERATIONAL_RETENTION_DAYS` |

> **Isolation & Incident Hold**: Each table runs in its own try/catch block, and setting `INCIDENT_RETENTION_HOLD="true"` pauses all operational deletion immediately for incident forensics.

---

## Zero-Downtime Master Encryption Key Rotation (`ENCRYPTION_KEY`)

Follow this exact sequence to rotate `ENCRYPTION_KEY` without breaking active accounts or secrets:

1. **Generate a new 32-byte key**:
   ```bash
   openssl rand -base64 32
   ```
2. **Stage the old key in `ENCRYPTION_KEY_PREVIOUS`**:
   - Put the **current** `ENCRYPTION_KEY` into `ENCRYPTION_KEY_PREVIOUS` (or append comma-separated if rotating a second time: `"oldKey1,oldKey2"`).
   - Set the **new** key as `ENCRYPTION_KEY`.
   - Bump `ENCRYPTION_KEY_VERSION` (e.g., from `"v1"` to `"v2"`).
3. **Restart or redeploy**:
   - `decryptSecretWithEnv` attempts `ENCRYPTION_KEY` first and automatically falls back through `ENCRYPTION_KEY_PREVIOUS` when reading older records.
   - Any newly created or updated token/secret/MFA key is immediately encrypted with the new `ENCRYPTION_KEY` and tagged with `"v2"`.
4. **Re-encrypt existing secrets**:
   - Rotate Cloudflare account tokens (`Rotate Token` in **Cloudflare Accounts**), re-save `secret_text` variables in Projects, and re-save Git/Alert webhook secrets as needed.
5. **Retire `ENCRYPTION_KEY_PREVIOUS`**:
   Once you verify zero active records still depend on `"v1"`, clear `ENCRYPTION_KEY_PREVIOUS` and redeploy.

---

## Rotating Other Secrets

- **Worker Proxy Gateway JWT Secrets**: Open **Worker Proxy -> Mappings -> Edit**, check **Rotate JWT Secret**, and either enter a new secret or let ClareOS auto-generate one. Previous secrets remain valid temporarily during the grace window until you click **Clear Previous JWT Secret**.
- **Cloudflare API Tokens**: Use **Cloudflare Accounts -> Rotate Token** to validate and store a replacement token in place without breaking existing deployment history, proxy mappings, or resource bindings.

---

## Applying Database Migrations

- **Local Node.js (`server.ts`)**: Migrations in `migrations/` (`0001_initial.sql` through `0012_security_and_reliability_hardening.sql`) apply automatically on server start via `LocalD1Database.applyMigrations('migrations')` unless `DISABLE_RUNTIME_MIGRATIONS="true"`.
- **Cloudflare D1 Production**: Run migrations explicitly before deploying new Worker releases (required when `DISABLE_RUNTIME_MIGRATIONS="true"`):
  ```bash
  npx wrangler d1 migrations apply clareos-db --remote
  ```
- **Git Hygiene Check**: Periodically run `npm run security:scan-history` in CI to verify no secrets or temporary DB snapshots entered version control.

---

## Related Guides

- [Backups & Disaster Recovery](./backups-and-recovery.md)
- [Environment Variables](../configuration/environment-variables.md)
- [Database & Migrations Reference](../configuration/cloudflare-bindings.md)
