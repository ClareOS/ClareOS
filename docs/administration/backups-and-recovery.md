# Backups & Disaster Recovery

Backing up ClareOS requires protecting **both** your databases/object stores **and** your master `ENCRYPTION_KEY`. Backing up D1 alone without `ENCRYPTION_KEY` leaves every encrypted Cloudflare token, project secret, TOTP MFA key, and webhook secret unrecoverable.

---

## What Needs to Be Backed Up

| Component | Local Development (`server.ts`) | Cloudflare Workers Production | Contains Encrypted Secrets? |
| :--- | :--- | :--- | :--- |
| **Control-Plane Database** | `.data/worker-manager.db` (SQLite) | D1 database (`DB`) | **Yes** (`cloudflare_accounts`, `project_env_vars`, `users.mfa_secret_encrypted`, `git_triggers`, `alert_webhooks`, `worker_proxy_mappings`) |
| **Source Snapshots & R2** | `.data/r2/` directory tree | R2 bucket (`SOURCE_BUCKET`) | No (plain project module snapshots stored per deployment/revision) |
| **Encryption Master Key(s)** | `ENCRYPTION_KEY` (& `ENCRYPTION_KEY_PREVIOUS`) in `.env` | Cloudflare Worker Secret `ENCRYPTION_KEY` | **Master key itself — store separately in a secure vault!** |
| **KV State** | In-memory `LocalKVNamespace` (ephemeral per `server.ts` process) | KV namespaces (`APP_KV`, `PROXY_KV`) | Ephemeral cache/challenges (plus non-prod auto-key if used) |

> **Rule of Two**: Never store your `ENCRYPTION_KEY` backup inside the same archive or bucket as your D1 database backup. Store `ENCRYPTION_KEY` in a separate hardware vault or enterprise secrets manager.

---

## Backing Up Local Node.js Environments

1. Stop `npm run dev` briefly (or use SQLite online `.backup` to avoid partial-write frames):
   ```bash
   sqlite3 .data/worker-manager.db ".backup '/path/to/backups/clareos-YYYYMMDD.db'"
   tar -czf /path/to/backups/clareos-r2-YYYYMMDD.tar.gz .data/r2/
   ```
2. Back up your `.env` secrets separately in your password manager (never commit `.env` to Git).

---

## Backing Up Cloudflare Workers Production

1. **Export D1 Database**:
   ```bash
   npx wrangler d1 export clareos-db --remote --output=clareos-d1-backup.sql
   ```
   *(Store the exported `.sql` file encrypted/restricted; it contains encrypted ciphertext columns and hashed user sessions/credentials.)*
2. **Sync/Snapshot R2 Bucket (`SOURCE_BUCKET`)**:
   Use R2 lifecycle/replication or `rclone` against Cloudflare R2 S3-compatible endpoints to copy `clareos-source-bucket` objects to a secondary backup bucket.
3. **Verify Secret Inventory**:
   Ensure your secrets manager holds current copies of `ENCRYPTION_KEY`, `ENCRYPTION_KEY_PREVIOUS` (if mid-rotation), `SESSION_SECRET`, OAuth secrets, and email credentials. Wrangler secrets cannot be downloaded after upload.

---

## Restoring Project Revisions & Rollbacks (Application-Level Recovery)

Inside ClareOS, every successful project snapshot saved before deployment is stored in `project_revisions` (metadata in D1 + source bundle in R2 `SOURCE_BUCKET`):

- **Project Rollback**: Open **Versions & Rollbacks** (`VersionsView`), select a project, pick any prior revision (`version_number`), and click **Restore / Rollback**. ClareOS loads the immutable source snapshot from R2 and deploys a new batch restoring that exact code and configuration.
- **Canary Rollback**: Inside **Deployments & Canary -> Canary Rollouts**, click **Rollback** on an active rollout (`PATCH /api/canary/rollouts/:id` with `{ action: "rollback" }`), or enable **Auto-Rollback** on error rate threshold breaches.

---

## Related Guides

- [Maintenance & Cleanup](./maintenance.md)
- [Secrets & Credential Management](../configuration/secrets.md)
- [Deployments & Canary Rollouts](../user-guide/deployments.md)
