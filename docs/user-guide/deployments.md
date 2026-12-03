# Deployments & Canary Rollouts

The **Deployments & Canary** view handles both **multi-account bulk deployments** and **Cloudflare gradual version percentage (canary) rollouts**.

---

## 1. Bulk Multi-Account Deployments

From the **Bulk Deployments** tab (`DeploymentsView.tsx`), you can push one project snapshot to `1` to `200` connected Cloudflare accounts in a single batch (`POST /api/deployments`):

### Configuration Options
- **Project**: The ClareOS project whose files, bindings, and secrets will be bundled and uploaded.
- **Environment Name**: E.g., `production`, `staging` (1–60 chars). Selects environment-matching bindings & secrets.
- **Deploy Mode**:
  - `update-existing`: Updates matching Workers and attaches existing/new configuration safely.
  - `create-new`: Deploys scripts expecting new target script creation.
- **Per-Account Script Name Override**: Each selected account can receive its own lowercase alphanumeric/hyphen `targetScriptName` (1–63 chars, `[a-z0-9-]+`), defaulting to the project slug.
- **Commit Message**: Optional note stored on the immutable revision created for the batch (max 240 chars).
- **Idempotency Key (`batchIdempotencyKey`)**: API callers can supply an idempotency key so duplicate network retries return HTTP `200` with `idempotentReplay: true` instead of creating duplicate batches.

### Execution Architecture (`DEPLOY_QUEUE`, Leases, Outbox & DLQ Replay)
1. **Validation & Snapshot**: ClareOS snapshots the project files, bindings, and resolved metadata (`effective_manifest_json` including `mainModule`, `compatibilityDate`, `compatibilityFlags`, and `observabilityEnabled`) into an immutable revision and creates `deployment_batches` + per-account `deployments` rows (`Queued`). Rollbacks (`POST /api/projects/:id/rollback`) deploy using `effective_manifest_json` so historical compatibility settings remain intact even if live project configs drift.
2. **Queue vs. Production Fail-Closed Outbox**:
   - When `DEPLOY_QUEUE` (Cloudflare Queues — Paid plan or local `LocalQueue`) is bound, jobs are sent to the queue and consumed in batches controlled by `DEPLOY_MAX_CONCURRENCY` (`1–20`, default `5`).
   - When `DEPLOY_QUEUE` is omitted in **production** (`ENVIRONMENT=production`) and `ALLOW_NON_DURABLE_QUEUE` is not `"true"`, jobs remain safely in the durable outbox (`outbox_status = 'pending_queue'`) rather than falling back to non-durable `ctx.waitUntil`.
3. **Leases, Retries, DLQ Replay & Cancellation**:
   - Workers acquire a single-active fencing lease (`lease_token`, `lease_expires_at`); mid-lease cancellation (`POST /api/deployments/:id/cancel`) is rejected (`HTTP 409`) to prevent split-brain writes.
   - Scheduled lease recovery sweeps (`recoverExpiredDeploymentLeases`) reclaim expired leases back to `Queued` or move exhausted attempts (`attempt_count >= max_attempts`) to `dlq`, which operators can replay via `POST /api/deployments/:id/replay`.
4. **Rate Limits**: `POST /api/deployments` is rate-limited to `30` batch creations per `60` seconds per organization.
5. **AI Failure Diagnosis**: Failed jobs expose an **AI Diagnose** button (`POST /api/ai/diagnose`) when `GEMINI_API_KEY` is configured and AI is enabled for the organization.

---

## 2. Gradual Canary Rollouts

Switch to the **Canary Rollouts** tab to split live traffic across two Cloudflare Worker versions on a specific account and script (`src/worker/routes/canary.ts`, `src/worker/services/canary.ts`):

1. Select a connected **Cloudflare Account** and enter the **Script Name**, then click **Load Versions** (`GET /api/canary/versions`). ClareOS fetches versions from both Cloudflare's Versions API and ClareOS `deployment_versions` (`cf_version_id` is stored strictly separate from `cf_etag`, and ETag-only records are rejected for percentage splits).
2. Choose:
   - **Stable Version ID** (the fallback baseline version)
   - **Canary Version ID** (must differ from Stable Version ID)
   - **Initial Canary Percentage**: Integer between `1` and `99` (default `10%`, meaning `90%` stable / `10%` canary).
   - **Auto-Rollback Enabled** (default `true`) and **Error Threshold %** (`0.1` to `100`, default `5%`).
   - **Linked Proxy Mapping (optional)**: If linked to a ClareOS Proxy Mapping, health evaluation reads error counts directly from `worker_proxy_logs` since rollout start; otherwise it queries the past 1 hour of Cloudflare Worker GraphQL Analytics.
3. Click **Start Canary Rollout** (`POST /api/canary/rollouts`).

### Managing an Active Canary
- **Adjust Split**: Slide traffic anywhere between `1%` and `99%` (`action: 'split'`).
- **Evaluate Health** (`POST /api/canary/rollouts/:id/evaluate`): Computes current `errorRatePercent`. If `autoRollbackEnabled` is active, `totalRequests > 0`, and `errorRatePercent >= errorThresholdPercent`, ClareOS automatically rolls traffic back to `100%` Stable Version and fires a `canary.auto_rollback` alert webhook.
- **Promote (`100%` Canary)** or **Manual Rollback (`100%` Stable)**: Requires confirmation dialog in the UI.

> **Verification Note:** Percentage splits and rollbacks invoke Cloudflare's Worker Deployments API (`createPercentageWorkerDeployment`); tested via contract mocks locally and `UNVERIFIED` against live Cloudflare unless executed with live credentials.

---

## 3. Isolated Preview Environments

From **Sites & Apps** → **Preview Environments** (`PreviewEnvironmentsTab.tsx`), operators can create, inspect, deploy, health-check, expire, and delete isolated preview environments (`POST /api/sites-apps/:projectId/previews`, `GET/PATCH/DELETE /api/previews/:previewId`) without touching production deployments or resources:

### Lifecycle & Production Isolation
1. **Immutable Source Revision**: Every preview pins a specific immutable source `project_revisions` snapshot (never a derived preview revision and never silently mutating when `project_files` change).
2. **Wrangler & Diff Review + Explicit Confirmation**: ClareOS parses and validates the pinned snapshot's `wrangler.toml`/`wrangler.jsonc`, strips production `routes`/`custom_domains`, shows a full config/bindings/secrets diff against production, and requires explicit confirmation bound to a SHA-256 `confirmationDigest` before any provisioning or deployment runs. Any configuration, secret, or revision change invalidates stale confirmations.
3. **Isolated Resources vs. Explicit Shared Reuse**: D1 databases, KV namespaces, R2 buckets, and Queues default to `preview_owned` isolated resources. Resources that cannot be auto-isolated (e.g., Durable Object namespaces or explicit shared storage) require an explicit `shared_approved` decision before deploy.
4. **Secrets Isolation**: Production secrets are excluded by default and never auto-copied or exposed in API responses, diffs, logs, or audit trails. Authorizing production secret reuse requires explicit `projects.secrets` (and agency `admin` level in delegated workspaces).
5. **Routing & DNS Protection**: Supports `workers_dev`, `custom_domain`, and `worker_route`. Preview hostnames are checked against `domain_mappings`, `worker_proxy_mappings`, active previews, and remote Cloudflare DNS/custom domain/route records so existing production routes and DNS records are never overwritten.
6. **Health Checks, Expiration & Safe Cleanup**: Preview health checks (`POST /api/previews/:previewId/health-check`) remain isolated from production `monitoring_incidents`. Configurable TTLs (`ttlHours`) and scheduled sweeps (`cleanupExpiredPreviewEnvironments`) clean up only `preview_owned` resources in bounded batches after verifying no production or sibling-preview dependencies exist, recording partial failures (`cleanup_failed`) for safe retry while preserving deployment and audit history.
7. **Direct Production Guardrails**: Direct production/bulk deployment endpoints (`POST /api/deployments`, `POST /api/deployments/one-click`, `POST /api/projects/:id/rollback`) reject `preview-*` environment names and active preview script targets.

---

## 4. Cloudflare Deployment CLI Safety

The repository deployment CLI (`scripts/cloudflare-deploy.ts`) uses explicit safety controls for resource creation and remote D1 migrations.

### Resource Provisioning

- Automatic Cloudflare resource creation is **disabled by default**.
- Use `--auto-create` only when the deployment is explicitly intended to create missing resources.
- `--no-auto-create` explicitly keeps automatic resource creation disabled.
- Existing resources are not a reason to enable provisioning automatically.

### Remote D1 Migration Approval

- Live remote D1 migrations require the explicit `--approve-migrations` flag.
- Without approval, a live migration run is rejected before Cloudflare inspection.
- Use `--skip-migrate` when the deployment must not run remote migrations.
- The migration execution step also enforces the approval requirement independently.
- Dry runs do not perform remote migration-history inspection or apply migrations.

### Migration-History Preflight

Before applying remote migrations, the deployment plan checks the selected D1 database:

1. It inspects the database's table list using the selected environment and database configuration.
2. A genuinely fresh database, with no application tables and no migration-history table, is accepted.
3. If application tables exist but `d1_migrations` is missing, deployment stops. The CLI will not guess the database's migration state or apply migrations without verified history.
4. If `d1_migrations` exists, the CLI reads its applied migration names and validates them against the repository's required migration manifest.
5. Unknown, duplicate, or out-of-order migration entries cause the preflight to fail.
6. Pending repository migrations may remain unapplied; the preflight verifies recorded history rather than requiring every migration to have already run.

### Environment Isolation and Operational Safety

- Migration-history inspection uses the database name and environment arguments resolved for the selected deployment.
- Production, staging, and preview environments must retain their own database/resource configuration. Do not substitute a production database when operating on staging or preview.
- A failed or unverifiable migration-history check blocks the migration step.
- Review the generated deployment plan and target environment before authorizing a live migration.
- These guardrails do not independently authorize resource provisioning or remote migrations. Worker deployment remains a separate deployment-plan action.

### Cloudflare Workers Builds Configuration

When deploying ClareOS itself through **Cloudflare Workers Builds** (native Git integration):

- **Build command:** `bun install --frozen-lockfile && bun run build:ci` (fully account-independent; requires zero Cloudflare credentials)
- **Deploy command:** `bun run deploy:workers-ci` (`tsx scripts/cloudflare-deploy.ts --mode=upgrade --env=production --db-name=clareos-db --skip-build --approve-migrations --no-auto-create`)

`wrangler.toml` keeps `[build] command = "npm run build:wrangler"`, which invokes `scripts/wrangler-build-guard.ts` to block bare `wrangler deploy` invocations (`WORKERS_CI=1` / `CF_WORKERS_CI=1`) that bypass D1 migrations and Stage 5 schema verification while permitting `build:ci` dry-run validation and Stage 5 verified deployments.

## Related Documentation

- [Tutorial: Deploy a Worker](../tutorials/deploy-worker.md)
- [Logs, Audit Trail & History](./logs.md)
- [Troubleshooting Deployment Errors](../troubleshooting/deployment-errors.md)

