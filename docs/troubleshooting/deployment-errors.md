# Troubleshooting: Deployment, Project & ZIP Errors

Resolve issues when validating projects, uploading ZIP source archives, running bulk deployments, or managing Canary rollouts.

---

## Cloudflare Workers Builds Guard Error (`Blocked unverified Cloudflare Workers Builds deployment`)

- **Symptom**: Cloudflare Workers Builds fails during `[build]` (`npm run build:wrangler`) with `Blocked unverified Cloudflare Workers Builds deployment: running bare wrangler deploy bypasses D1 migrations and Stage 5 schema verification`.
- **Cause**: The Cloudflare Dashboard **Deploy command** is still set to bare `wrangler deploy` (`npx wrangler deploy` / `bunx wrangler deploy`), which skips D1 migrations and Stage 5 schema verification.
- **Resolution**:
  - Open **Cloudflare Dashboard -> Workers & Pages -> `clareos` -> Settings -> Builds & Deployments**.
  - Set **Build command** to `npm run build`.
  - Set **Deploy command** to `npm run deploy`.
  - Set **Production branch** to `main`.
  - Keep `wrangler.toml` `[build] command = "npm run build:wrangler"` intact; `npm run deploy` runs D1 migrations, verifies Stage 5 schema parity, and issues the ephemeral proof required for Worker upload.

---

## Queues Plan Error

- **Symptom**: `npm run deploy` (or `wrangler deploy`) fails with an error mentioning **Cloudflare Queues requires a Workers Paid plan**, or `DEPLOY_QUEUE` bindings fail to provision.
- **Cause**: `[[queues.producers]]` / `[[queues.consumers]]` were uncommented in `wrangler.toml` on a Cloudflare Workers Free account.
- **Resolution**:
  - On **Workers Free** plans, keep the `[[queues.*]]` blocks commented out in `wrangler.toml`. ClareOS automatically falls back to direct asynchronous execution via `ctx.waitUntil` (`deployment-engine.ts`) without requiring `DEPLOY_QUEUE`.
  - On **Workers Paid** plans, create the queue first (`bunx --no-install wrangler queues create clareos-deploy-queue`) before uncommenting the `[[queues.*]]` blocks.

---

## ZIP Upload Rejected (`400` / `413`)

`src/worker/security.ts` enforces strict ZIP validation (`POST /api/projects/:id/upload-zip`):

| HTTP Status | Server Message | Cause & Fix |
| :--- | :--- | :--- |
| `413` | `ZIP package exceeds max size limit (10485760 bytes)` / `Extracted ZIP contents exceed 10 MB limit` | Reduce bundle size under **10 MB** both compressed and uncompressed (strip `node_modules/`, `.map`, large static assets). |
| `400` | `Uploaded file is not a valid ZIP archive (invalid magic bytes)` | File is `.tar.gz`, corrupted, or lacks `PK` ZIP magic bytes. Re-compress as a standard `.zip`. |
| `400` | `ZIP archive exceeds maximum entry limit (300 files)` | Consolidate files or exclude non-Worker build artifacts so total entries stay `<= 300`. |
| `400` | `Path traversal segment rejected` / `Unsafe absolute path rejected` | Zip contents cleanly from the project root (`zip -r bundle.zip src/ package.json`) with no `..` or leading `/`. |
| `400` | `Unsupported file extension` | Only `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.jsx`, `.tsx`, `.json`, `.txt`, `.html`, `.css`, `.sql`, `.wasm`, `.toml` are accepted. |
| `400` | `Module ... is not valid UTF-8 text` / `contains disallowed null bytes` | Non-`.wasm` binary files or UTF-16 encoded files are blocked. Convert source files to UTF-8. |

---

## Bulk Deployment Job Errors

### `create-new` Mode Failure ("Script already exists")
- **Cause**: Deployment mode was set to `create-new`, and the target script name already exists on that Cloudflare account.
- **Fix**: Switch mode to `update-existing`, or provide a distinct per-account **Script Name Override** in the deployment matrix.

### Invalid Script Name Override (`400`)
- **Cause**: Cloudflare script names must match `^[a-z0-9-]+$` (lowercase letters, numbers, and hyphens only, `1–63` chars). Underscores, spaces, and uppercase letters are rejected by Zod validation.

### Batch Target Limit Exceeded (`400`)
- **Cause**: `POST /api/deployments/bulk` caps a single batch at **50 target accounts** (`targetAccounts: z.array(...).min(1).max(50)`). Split deployments of 51+ accounts into two sequential batches.

### Upstream Cloudflare Rate Limiting (`429`) or Transient Network Errors
- **Behavior**: ClareOS automatically retries transient errors up to `DEPLOY_MAX_RETRIES` (default `3`, configurable `0–10`) with backoff, recording each attempt in `deployment_attempts` alongside Cloudflare Ray IDs.
- **Tuning**: If pushing many large scripts concurrently hits Cloudflare API rate limits, lower `DEPLOY_MAX_CONCURRENCY` in `wrangler.toml` / `.env` (e.g., from `5` to `2` or `3`).

---

## Canary Rollout Errors

- **No Versions Available (`GET /api/canary/versions`)**: Ensure the script has been deployed at least once using Cloudflare Workers Versions (`update-existing` deployment or existing Workers Versions script) and your API token has `Workers Scripts: Read/Edit`.
- **Canary Percentage Validation (`400`)**: `canaryPercentage` must be an integer between `1` and `99`. Use `action: "promote"` to shift to `100%` or `action: "rollback"` to revert to `0%`.

---

## D1 Schema Not Ready / Migration Bypass Detected (`503 DATABASE_SCHEMA_NOT_READY`)

- **Symptom**: `/api/health` or `/api/auth/register` returns HTTP `503` with `code: "DATABASE_SCHEMA_NOT_READY"`, `migrationBypassDetected: true`, and `"Database schema is not initialized or migrations are pending. Apply D1 migrations and retry."`.
- **Cause**: `wrangler.toml` enforces `DISABLE_RUNTIME_MIGRATIONS = "true"` so Worker requests fail closed instead of running concurrent DDL. Deploying via raw Cloudflare Dashboard bundle uploads, misconfigured Workers Builds (`npm run build` + bare `wrangler deploy`), or bypassing the deployment controller skips `wrangler d1 migrations apply`.
- **Resolution**:
  1. Run dry-run preflight checks (`npm run deploy -- --env=production --dry-run`).
  2. Build and deploy through the unified controller (`npm run build && npm run deploy`), or apply only migrations cleanly via `npm run deploy -- --mode=migrate` (`--env=staging` for `clareos-db-staging`, `--env=preview` for `clareos-db-preview`).
  3. Confirm Stage 5 verification passes and `GET /api/health` returns HTTP `200` with `database: "ready"`.

---

## Related Guides

- [Deploy a Worker Tutorial](../tutorials/deploy-worker.md)
- [Cloudflare API Errors](./cloudflare-errors.md)
- [AI Features Guide](../user-guide/ai-features.md)
