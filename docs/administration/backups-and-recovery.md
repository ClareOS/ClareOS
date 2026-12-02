# Backups & Disaster Recovery

Backing up ClareOS requires protecting **both** all stateful databases/object stores **and** your cryptographic key material (`ENCRYPTION_KEY`, `SESSION_SECRET`, and self-hosted local key files). Backing up the primary SQLite/D1 database alone without the encryption key leaves encrypted Cloudflare tokens, project secrets, TOTP MFA secrets, webhook secrets, and proxy credentials unrecoverable.

---

## What Needs to Be Backed Up

| Component | Self-Hosted (`server.ts`, under `.data/` or `$CLAREOS_DATA_DIR`) | Cloudflare Workers Production | Contains Sensitive or Key Material? |
| :--- | :--- | :--- | :--- |
| **Control-Plane Database** | `.data/worker-manager.db` (`LocalD1Database`, SQLite WAL) | D1 database (`DB`) | **Yes** (encrypted tokens/secrets, password hashes, sessions, deployments, `deployment_outbox`, `deployment_dlq`) |
| **KV Store** | `.data/local-kv.db` (`LocalKVNamespace`, SQLite WAL) | KV namespaces (`APP_KV`, `PROXY_KV`) | Persistent `mfa_pending:`, `org_select:`, rate-limit counters, and cached KV state |
| **Deployment Queue** | `.data/local-queue.db` (`LocalQueue`, SQLite WAL) | Queue (`DEPLOY_QUEUE`) | Queued, delayed, active, and `dead_letter` deployment job records |
| **Source Snapshots (R2)** | `.data/r2/` directory tree (`LocalR2Bucket`) | R2 bucket (`SOURCE_BUCKET`) | Project revision & deployment source bundles |
| **Environment Configuration** | `.env` | Worker vars / Secrets (`wrangler secret`) | **Yes** (runtime config, OAuth/email credentials, optional `ENCRYPTION_KEY` / `SESSION_SECRET`) |
| **Local Encryption Key** | `.data/local-encryption.key` | Cloudflare Secret `ENCRYPTION_KEY` | **Critical key material — store in a separate vault!** |
| **Local Session Secret** | `.data/local-session.secret` | Cloudflare Secret `SESSION_SECRET` | **Critical signing secret — store in a separate vault!** |

> **Rule of Two**: Never store `.env`, `.data/local-encryption.key`, `.data/local-session.secret`, or `ENCRYPTION_KEY` inside the same archive or storage bucket as your database backups. Keep key material in a separate hardware vault or secrets manager. Never print or log key contents into shell history or CI logs.

---

## Backing Up Self-Hosted Node.js Environments

Self-hosted ClareOS uses SQLite Write-Ahead Logging (WAL) across **all three** SQLite databases (`worker-manager.db`, `local-kv.db`, and `local-queue.db`).

> **WAL Consistency Warning**: Never copy only `.db` files with `cp`, `rsync`, or `tar` while the server is running. Committed frames may still live in `-wal` / `-shm` sidecar files; copying `.db` alone risks point-in-time inconsistency or corruption. Always use SQLite's online `.backup` API or take the snapshot after a clean shutdown (`PRAGMA wal_checkpoint(TRUNCATE)`).

### 1. Consistent Online Database & Object Backup

Run online SQLite backups for **all three** databases plus an R2 snapshot archive:

```bash
BACKUP_DIR="/path/to/backups/clareos-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

sqlite3 .data/worker-manager.db ".backup '${BACKUP_DIR}/worker-manager.db'"
sqlite3 .data/local-kv.db ".backup '${BACKUP_DIR}/local-kv.db'"
sqlite3 .data/local-queue.db ".backup '${BACKUP_DIR}/local-queue.db'"

tar -czf "${BACKUP_DIR}/r2.tar.gz" -C .data r2
chmod 600 "${BACKUP_DIR}"/*.db "${BACKUP_DIR}/r2.tar.gz"
```

### 2. Separate Key & Environment Backup

Back up `.env`, `.data/local-encryption.key`, and `.data/local-session.secret` into your encrypted password manager or secrets vault (never commit them to Git and never bundle them inside the same tarball as `.db` files).

### 3. Verify the Backup Snapshot

Validate integrity of all three backed-up SQLite files before rotating older backups:

```bash
sqlite3 "${BACKUP_DIR}/worker-manager.db" "PRAGMA integrity_check;"
sqlite3 "${BACKUP_DIR}/local-kv.db" "PRAGMA integrity_check;"
sqlite3 "${BACKUP_DIR}/local-queue.db" "PRAGMA integrity_check;"
```

Each check must return `ok`. Also confirm the backup timestamp matches and `r2.tar.gz` lists expected snapshot objects (`tar -tzf "${BACKUP_DIR}/r2.tar.gz" | head`).

---

## Restoring Self-Hosted Node.js Environments

Follow this exact order to avoid WAL replay mismatches, orphaned encryption keys, or premature queue execution:

1. **Stop the ClareOS server** cleanly (`SIGTERM` / `SIGINT`) so HTTP traffic stops, active queue jobs drain, and SQLite WAL files checkpoint and close. Confirm no server process is still accessing `.data/`.
2. **Preserve existing keys first**: Before touching `.data/`, verify whether `.data/local-encryption.key` and `.data/local-session.secret` (or `.env` overrides) match the backup you are restoring. Never delete or regenerate `local-encryption.key` if existing database ciphertext depends on it.
3. **Move aside existing `.data/` database & sidecar files** (do **not** leave stale `-wal` or `-shm` files next to restored `.db` files, or SQLite could replay old WAL frames onto a restored database):
   ```bash
   rm -f .data/worker-manager.db .data/worker-manager.db-wal .data/worker-manager.db-shm
   rm -f .data/local-kv.db .data/local-kv.db-wal .data/local-kv.db-shm
   rm -f .data/local-queue.db .data/local-queue.db-wal .data/local-queue.db-shm
   ```
4. **Restore databases, R2 snapshots, `.env`, and key files**:
   ```bash
   mkdir -p .data
   chmod 700 .data

   cp "${BACKUP_DIR}/worker-manager.db" .data/worker-manager.db
   cp "${BACKUP_DIR}/local-kv.db" .data/local-kv.db
   cp "${BACKUP_DIR}/local-queue.db" .data/local-queue.db

   rm -rf .data/r2
   tar -xzf "${BACKUP_DIR}/r2.tar.gz" -C .data

   # Restore .env, .data/local-encryption.key, and .data/local-session.secret from your vault
   ```
5. **Enforce strict permissions** before starting the server (on POSIX/Linux/macOS hosts):
   ```bash
   chmod 700 .data .data/r2
   chmod 600 .data/worker-manager.db .data/local-kv.db .data/local-queue.db \
     .data/local-encryption.key .data/local-session.secret .env
   ```
   *(Note: Windows and non-POSIX filesystems do not map Unix `0700`/`0600` mode bits identically; configure equivalent OS-level NTFS/directory ACLs restricting access strictly to the service account.)*
6. **Start ClareOS and verify recovery**:
   - Confirm `PRAGMA integrity_check;` returns `ok` on all restored SQLite databases.
   - Check `/api/health` returns healthy (`ok: true`, migrations intact).
   - Sign in with an existing user session or fresh login to verify `SESSION_SECRET` / `local-session.secret`, and open a connected Cloudflare account or project variable to verify decryption with `ENCRYPTION_KEY` / `local-encryption.key`.

---

## Recovery After an Interrupted Deployment

If ClareOS terminates unexpectedly mid-deployment (power loss, OOM kill, or forced restart):

1. **Automatic Startup Recovery**: On boot, `server.ts` first runs `recoverSelfHostedDeploymentState()` (which transitions expired deployment leases back to `Retrying`, dispatches pending `deployment_outbox` entries, and re-enqueues stranded `Queued`/`Retrying` rows) and **then** arms persisted `local-queue.db` jobs via `LocalQueue.recoverPersistedJobs()` while respecting any active unexpired `lease_expires_at` window.
2. **Active Lease Protection**: Any job whose lease has not yet expired is deferred rather than deleted or prematurely re-executed; jobs actively uploading to Cloudflare renew their lease via periodic heartbeats.
3. **Dead-Lettered Jobs (`deployment_dlq`)**: If a deployment exceeded `max_attempts` during repeated interruptions, inspect **Deployments -> Dead-Letter Queue (DLQ)** or query `deployment_dlq`, verify the target Worker/revision state, and trigger an operator **Replay** once safe.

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
