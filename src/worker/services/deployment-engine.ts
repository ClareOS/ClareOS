import { validateUpstreamUrl } from '../../proxy-worker/proxy-config';
import { safeOutboundFetch } from '../../proxy-worker/upstream-fetch';
import { CloudflareApiClient, CloudflareApiException, type WorkerMetadataPayload } from '../cloudflare-api';
import { generateUuid, redactKnownSecrets, redactSecrets, sha256Hex } from '../crypto';
import { decryptSecretWithEnv, getEncryptionKey, inferModuleContentType, isProductionRuntime } from '../security';
import type { BatchStatus, D1PreparedStatementLike, DeployQueueMessage, DeploymentStatus, WorkerEnv } from '../types';
import { dispatchAlertEvent } from './alerts';
import { resolveAccountToken, type CloudflareAccountRow } from './credentials';
import { createProjectRevisionSnapshot, validateProjectSource, type SnapshotPackage } from './projects';

export const DEPLOYMENT_LEASE_DURATION_MS = 120_000;
export const DEFAULT_DEPLOYMENT_LEASE_HEARTBEAT_INTERVAL_MS = 30_000;

const IDEMPOTENCY_KEY_RE = /^[a-zA-Z0-9._:-]{1,120}$/;

export class DeploymentConflictError extends Error {
  public readonly status = 409;
  constructor(message: string) {
    super(message);
    this.name = 'DeploymentConflictError';
  }
}

export class DeploymentLeaseLostError extends Error {
  public readonly status = 409;
  constructor(message = 'Deployment lease ownership was lost during execution') {
    super(message);
    this.name = 'DeploymentLeaseLostError';
  }
}

export interface ProcessDeploymentJobOptions {
  leaseDurationMs?: number;
  leaseHeartbeatIntervalMs?: number;
  nowFn?: () => number;
}

export interface ProcessDeploymentJobResult {
  finalStatus: DeploymentStatus;
  leaseActiveHeld?: boolean;
  leaseExpiresAt?: string | null;
  leaseLost?: boolean;
}

class DeploymentLeaseHeartbeat {
  private readonly env: WorkerEnv;
  private readonly deploymentId: string;
  private readonly organizationId: string;
  private readonly leaseOwner: string;
  private readonly leaseDurationMs: number;
  private readonly heartbeatIntervalMs: number;
  private readonly nowFn: () => number;
  private readonly abortController = new AbortController();
  private timer: ReturnType<typeof setInterval> | null = null;
  private inFlightRenewal: Promise<boolean> | null = null;
  private lastRenewedAtMs: number;
  private lost = false;
  private lossReason: string | null = null;
  private stopped = false;

  constructor(params: {
    env: WorkerEnv;
    deploymentId: string;
    organizationId: string;
    leaseOwner: string;
    leaseDurationMs: number;
    heartbeatIntervalMs: number;
    nowFn: () => number;
  }) {
    this.env = params.env;
    this.deploymentId = params.deploymentId;
    this.organizationId = params.organizationId;
    this.leaseOwner = params.leaseOwner;
    this.leaseDurationMs = Math.max(50, params.leaseDurationMs);
    this.heartbeatIntervalMs = Math.max(10, params.heartbeatIntervalMs);
    this.nowFn = params.nowFn;
    this.lastRenewedAtMs = this.nowFn();
  }

  get signal(): AbortSignal {
    return this.abortController.signal;
  }

  get isLost(): boolean {
    return this.lost;
  }

  markBaselineRenewed(): void {
    this.lastRenewedAtMs = this.nowFn();
  }

  private markLost(reason: string): void {
    if (this.lost) return;
    this.lost = true;
    this.lossReason = reason;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    this.abortController.abort(new DeploymentLeaseLostError(reason));
  }

  start(): void {
    if (this.stopped || this.lost || this.timer) return;
    this.timer = setInterval(() => {
      void this.renew();
    }, this.heartbeatIntervalMs);
    this.timer.unref?.();
  }

  stop(): void {
    this.stopped = true;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async waitForPendingRenewal(): Promise<void> {
    if (this.inFlightRenewal) {
      await this.inFlightRenewal.catch(() => false);
    }
  }

  assertOwned(): void {
    if (this.lost) {
      throw new DeploymentLeaseLostError(this.lossReason ?? undefined);
    }
  }

  async renew(): Promise<boolean> {
    if (this.stopped || this.lost) return false;
    if (this.inFlightRenewal) return this.inFlightRenewal;

    const run = async (): Promise<boolean> => {
      try {
        const nowMs = this.nowFn();
        const nowIso = new Date(nowMs).toISOString();
        const nextExpiresIso = new Date(nowMs + this.leaseDurationMs).toISOString();
        const res = await this.env.DB.prepare(
          `UPDATE deployments
           SET lease_expires_at = ?, updated_at = ?
           WHERE id = ? AND organization_id = ? AND lease_owner = ?
             AND status IN ('Validating', 'Running')`
        )
          .bind(nextExpiresIso, nowIso, this.deploymentId, this.organizationId, this.leaseOwner)
          .run();

        if (Number(res.meta?.changes ?? 0) !== 1) {
          this.markLost(
            `Lease renewal fenced out for deployment ${this.deploymentId} (owner ${this.leaseOwner}); deployment was reclaimed, cancelled, or completed.`
          );
          return false;
        }
        this.lastRenewedAtMs = nowMs;
        return true;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        this.markLost(`Lease heartbeat renewal failed for deployment ${this.deploymentId}: ${redactSecrets(msg)}`);
        return false;
      } finally {
        this.inFlightRenewal = null;
      }
    };

    this.inFlightRenewal = run();
    return this.inFlightRenewal;
  }

  async ensureFreshOrThrow(): Promise<void> {
    this.assertOwned();
    if (this.inFlightRenewal) {
      await this.inFlightRenewal;
      this.assertOwned();
    }
    const elapsed = this.nowFn() - this.lastRenewedAtMs;
    if (elapsed >= this.heartbeatIntervalMs) {
      const ok = await this.renew();
      if (!ok) {
        this.assertOwned();
      }
    }
  }
}

async function assertDeploymentIsolationBeforeRemoteCall(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    cloudflareAccountId: string;
    environmentName: string;
    targetScriptName: string;
  }
): Promise<void> {
  const envName = params.environmentName.trim();
  const scriptName = params.targetScriptName.trim();

  if (/^preview-/i.test(envName)) {
    const activePreview = await env.DB.prepare(
      `SELECT id, slug, status
       FROM preview_environments
       WHERE organization_id = ? AND project_id = ? AND cloudflare_account_id = ?
         AND LOWER(environment_name) = LOWER(?) AND LOWER(target_script_name) = LOWER(?)
         AND deleted_at IS NULL AND status NOT IN ('deleting', 'deleted', 'expired')
       LIMIT 1`
    )
      .bind(params.organizationId, params.projectId, params.cloudflareAccountId, envName, scriptName)
      .first<{ id: string; slug: string; status: string }>();

    if (!activePreview) {
      throw new CloudflareApiException(
        `Preview deployment "${scriptName}" (${envName}) does not match an active, non-deleting preview environment.`,
        409
      );
    }

    const [prodProject, nonPreviewDeploy, domainMapping, proxyMapping] = await Promise.all([
      env.DB.prepare(
        `SELECT slug FROM worker_projects
         WHERE organization_id = ? AND LOWER(slug) = LOWER(?)
         LIMIT 1`
      )
        .bind(params.organizationId, scriptName)
        .first<{ slug: string }>(),
      env.DB.prepare(
        `SELECT environment_name FROM deployments
         WHERE organization_id = ? AND cloudflare_account_id = ?
           AND LOWER(target_script_name) = LOWER(?)
           AND LOWER(environment_name) NOT LIKE 'preview-%'
           AND status NOT IN ('Cancelled')
         LIMIT 1`
      )
        .bind(params.organizationId, params.cloudflareAccountId, scriptName)
        .first<{ environment_name: string }>(),
      env.DB.prepare(
        `SELECT hostname FROM domain_mappings
         WHERE organization_id = ? AND COALESCE(target_account_id, cloudflare_account_id) = ?
           AND LOWER(target_script_name) = LOWER(?)
         LIMIT 1`
      )
        .bind(params.organizationId, params.cloudflareAccountId, scriptName)
        .first<{ hostname: string }>(),
      env.DB.prepare(
        `SELECT public_hostname FROM worker_proxy_mappings
         WHERE organization_id = ? AND LOWER(secondary_worker_script_name) = LOWER(?)
         LIMIT 1`
      )
        .bind(params.organizationId, scriptName)
        .first<{ public_hostname: string }>(),
    ]);

    if (prodProject || nonPreviewDeploy || domainMapping || proxyMapping) {
      throw new CloudflareApiException(
        `Preview script "${scriptName}" conflicts with an existing production Worker, domain mapping, or proxy mapping and was blocked before remote upload.`,
        409
      );
    }
    return;
  }

  const [previewEnvOwner, previewScriptRes] = await Promise.all([
    env.DB.prepare(
      `SELECT slug FROM preview_environments
       WHERE organization_id = ? AND cloudflare_account_id = ?
         AND LOWER(target_script_name) = LOWER(?)
         AND deleted_at IS NULL AND status != 'deleted'
       LIMIT 1`
    )
      .bind(params.organizationId, params.cloudflareAccountId, scriptName)
      .first<{ slug: string }>(),
    env.DB.prepare(
      `SELECT pe.slug
       FROM preview_environment_resources per
       JOIN preview_environments pe ON pe.id = per.preview_environment_id
       WHERE per.organization_id = ? AND per.cloudflare_account_id = ?
         AND per.binding_type = 'worker_script' AND per.cleanup_status = 'active'
         AND LOWER(COALESCE(per.resource_name, per.resource_id)) = LOWER(?)
         AND pe.deleted_at IS NULL AND pe.status != 'deleted'
       LIMIT 1`
    )
      .bind(params.organizationId, params.cloudflareAccountId, scriptName)
      .first<{ slug: string }>(),
  ]);

  const ownerSlug = previewEnvOwner?.slug || previewScriptRes?.slug;
  if (ownerSlug) {
    throw new CloudflareApiException(
      `Script "${scriptName}" is reserved for active preview environment "${ownerSlug}" and cannot be targeted by non-preview deployments.`,
      409
    );
  }
}

export function validateBatchIdempotencyKey(key: string): void {
  if (!IDEMPOTENCY_KEY_RE.test(key)) {
    throw new Error(
      'Invalid batchIdempotencyKey: only 1-120 alphanumeric characters, dots, underscores, colons, and hyphens are permitted'
    );
  }
}

export function computeDeploymentRequestFingerprint(params: {
  organizationId: string;
  projectId: string;
  environmentName: string;
  mode: 'create-new' | 'update-existing';
  targets: DeploymentTargetInput[];
  revisionId?: string;
  isRollback?: boolean;
  rollbackFromBatchId?: string;
  commitMessage?: string;
}): string {
  const normalizedTargets = [...params.targets]
    .map((t) => ({
      cloudflareAccountId: t.cloudflareAccountId.trim(),
      targetScriptName: t.targetScriptName.trim(),
      mode: t.mode || params.mode,
    }))
    .sort((a, b) =>
      `${a.cloudflareAccountId}:${a.targetScriptName}`.localeCompare(
        `${b.cloudflareAccountId}:${b.targetScriptName}`
      )
    );

  const canonical = JSON.stringify({
    organizationId: params.organizationId,
    projectId: params.projectId,
    environmentName: params.environmentName.trim(),
    mode: params.mode,
    revisionId: params.revisionId ?? null,
    isRollback: Boolean(params.isRollback),
    rollbackFromBatchId: params.rollbackFromBatchId ?? null,
    commitMessage: params.commitMessage ?? null,
    targets: normalizedTargets,
  });

  return sha256Hex(canonical);
}

export interface DeploymentTargetInput {
  cloudflareAccountId: string;
  targetScriptName: string;
  mode?: 'create-new' | 'update-existing';
}

export interface LogEntry {
  timestamp: string;
  level: 'info' | 'warn' | 'error';
  message: string;
}

function appendLog(existingJson: string, level: LogEntry['level'], message: string): string {
  let list: LogEntry[] = [];
  try {
    list = JSON.parse(existingJson || '[]');
  } catch {
    list = [];
  }
  list.push({
    timestamp: new Date().toISOString(),
    level,
    message: redactSecrets(message),
  });
  return JSON.stringify(list);
}

export type DeploymentDispatchMode = 'durable' | 'non_durable' | 'misconfigured';

export function resolveDeploymentDispatchMode(env: WorkerEnv): DeploymentDispatchMode {
  if (env.DEPLOY_QUEUE) return 'durable';
  if (!isProductionRuntime(env) || env.ALLOW_NON_DURABLE_QUEUE === 'true') {
    return 'non_durable';
  }
  return 'misconfigured';
}

/**
 * Dispatches a deployment job to Cloudflare Queues when bound.
 * In production, fails loudly unless ALLOW_NON_DURABLE_QUEUE=true is explicitly set,
 * so the transactional outbox retains pending entries instead of risking silent isolate drops.
 * In development/test, cleanly runs via waitUntil / inline fallback when DEPLOY_QUEUE is omitted.
 */
export async function dispatchDeploymentJob(
  env: WorkerEnv,
  msg: DeployQueueMessage,
  delaySeconds?: number
): Promise<void> {
  if (env.DEPLOY_QUEUE) {
    await env.DEPLOY_QUEUE.send(msg, delaySeconds ? { delaySeconds } : undefined);
    return;
  }

  if (isProductionRuntime(env) && env.ALLOW_NON_DURABLE_QUEUE !== 'true') {
    throw new Error(
      'Durable Cloudflare Queue binding (DEPLOY_QUEUE) is required in production. Configure [[queues]] in wrangler.toml or set ALLOW_NON_DURABLE_QUEUE=true explicitly.'
    );
  }

  const runJob = async () => {
    await processDeploymentJob(env, msg);
  };

  if (env.waitUntil) {
    env.waitUntil(
      runJob().catch((err) => {
        console.error(
          '[Non-Durable Deployment Dispatch Error]',
          redactSecrets(err instanceof Error ? err.message : String(err))
        );
      })
    );
  } else {
    await runJob();
  }
}

const inFlightOutboxRecovery = new WeakMap<object, Promise<{ processed: number; dispatched: number; failed: number }>>();
const inFlightSelfHostedRecovery = new WeakMap<object, Promise<SelfHostedRecoverySummary>>();

async function dispatchOutboxEntry(
  env: WorkerEnv,
  outboxId: string,
  msg: DeployQueueMessage,
  currentAttempts: number
): Promise<boolean> {
  const now = new Date().toISOString();
  try {
    await dispatchDeploymentJob(env, msg);
    await env.DB.prepare(
      `UPDATE deployment_outbox
       SET status = 'dispatched', attempts = ?, dispatched_at = ?, last_error = NULL
       WHERE id = ? AND status = 'pending'`
    )
      .bind(currentAttempts + 1, now, outboxId)
      .run();
    return true;
  } catch (err) {
    const nextAttempts = currentAttempts + 1;
    const nextStatus = nextAttempts >= 10 ? 'failed' : 'pending';
    const safeErr = redactSecrets(err instanceof Error ? err.message : 'Queue dispatch failed');
    await env.DB.prepare(
      `UPDATE deployment_outbox
       SET status = ?, attempts = ?, last_error = ?
       WHERE id = ? AND status = 'pending'`
    )
      .bind(nextStatus, nextAttempts, safeErr, outboxId)
      .run();
    return false;
  }
}

export async function recoverPendingDeploymentOutbox(
  env: WorkerEnv,
  options?: { organizationId?: string; limit?: number }
): Promise<{ processed: number; dispatched: number; failed: number }> {
  const runRecovery = async (): Promise<{ processed: number; dispatched: number; failed: number }> => {
    const limit = Math.max(1, Math.min(100, options?.limit ?? 50));
    const query = options?.organizationId
      ? env.DB.prepare(
          `SELECT id, organization_id, deployment_id, payload_json, attempts
           FROM deployment_outbox
           WHERE organization_id = ? AND status = 'pending' AND attempts < 10
           ORDER BY created_at ASC
           LIMIT ?`
        ).bind(options.organizationId, limit)
      : env.DB.prepare(
          `SELECT id, organization_id, deployment_id, payload_json, attempts
           FROM deployment_outbox
           WHERE status = 'pending' AND attempts < 10
           ORDER BY created_at ASC
           LIMIT ?`
        ).bind(limit);

    const rows = await query.all<{
      id: string;
      organization_id: string;
      deployment_id: string;
      payload_json: string;
      attempts: number;
    }>();

    let dispatched = 0;
    let failed = 0;

    for (const row of rows.results) {
      const dep = await env.DB.prepare(
        `SELECT status, lease_expires_at FROM deployments WHERE id = ? AND organization_id = ?`
      )
        .bind(row.deployment_id, row.organization_id)
        .first<{ status: DeploymentStatus; lease_expires_at: string | null }>();

      if (!dep || dep.status === 'Success' || dep.status === 'Cancelled' || dep.status === 'Failed') {
        await env.DB.prepare(
          `UPDATE deployment_outbox
           SET status = 'dispatched', dispatched_at = ?, last_error = NULL
           WHERE id = ? AND status = 'pending'`
        )
          .bind(new Date().toISOString(), row.id)
          .run();
        dispatched++;
        continue;
      }

      if (
        (dep.status === 'Validating' || dep.status === 'Running') &&
        dep.lease_expires_at &&
        new Date(dep.lease_expires_at).getTime() > Date.now()
      ) {
        // Active unexpired lease is already running; skip duplicate dispatch
        continue;
      }

      let payload: DeployQueueMessage;
      try {
        payload = JSON.parse(row.payload_json) as DeployQueueMessage;
      } catch {
        await env.DB.prepare(
          `UPDATE deployment_outbox SET status = 'failed', last_error = 'Malformed outbox payload' WHERE id = ?`
        )
          .bind(row.id)
          .run();
        failed++;
        continue;
      }

      const ok = await dispatchOutboxEntry(env, row.id, payload, row.attempts);
      if (ok) dispatched++;
      else failed++;
    }

    return { processed: rows.results.length, dispatched, failed };
  };

  if (options?.organizationId) {
    return runRecovery();
  }

  const lockKey = env.DB as unknown as object;
  const existing = inFlightOutboxRecovery.get(lockKey);
  if (existing) {
    return existing;
  }

  const promise = runRecovery();
  inFlightOutboxRecovery.set(lockKey, promise);
  try {
    return await promise;
  } finally {
    inFlightOutboxRecovery.delete(lockKey);
  }
}

export interface SelfHostedRecoverySummary {
  expiredLeasesChecked: number;
  expiredLeasesRequeued: number;
  expiredLeasesDeadLettered: number;
  outboxProcessed: number;
  outboxDispatched: number;
  outboxFailed: number;
  strandedRequeued: number;
}

/**
 * Runs idempotent self-hosted deployment recovery on startup:
 * 1. Reclaims expired worker leases (respecting max_attempts and DLQ limits).
 * 2. Dispatches pending transactional outbox records.
 * 3. Re-enqueues stranded Queued/Retrying deployments that lost in-memory queue state.
 */
export async function recoverSelfHostedDeploymentState(
  env: WorkerEnv,
  options?: { batchLimit?: number; maxBatches?: number }
): Promise<SelfHostedRecoverySummary> {
  const lockKey = env.DB as unknown as object;
  const existing = inFlightSelfHostedRecovery.get(lockKey);
  if (existing) {
    return existing;
  }

  const run = async (): Promise<SelfHostedRecoverySummary> => {
    const batchLimit = Math.max(1, Math.min(100, options?.batchLimit ?? 50));
    const maxBatches = Math.max(1, Math.min(20, options?.maxBatches ?? 10));

    const summary: SelfHostedRecoverySummary = {
      expiredLeasesChecked: 0,
      expiredLeasesRequeued: 0,
      expiredLeasesDeadLettered: 0,
      outboxProcessed: 0,
      outboxDispatched: 0,
      outboxFailed: 0,
      strandedRequeued: 0,
    };

    // Snapshot Queued/Retrying deployments that have no lease and no pending outbox entry
    // BEFORE Steps 1 & 2 run so newly-requeued leases and newly-dispatched outbox rows are not double-dispatched.
    const stranded = await env.DB.prepare(
      `SELECT d.id, d.organization_id, d.attempt_count, d.max_attempts, d.next_retry_at
       FROM deployments d
       WHERE d.status IN ('Queued', 'Retrying')
         AND d.lease_owner IS NULL
         AND d.attempt_count < d.max_attempts
         AND NOT EXISTS (
           SELECT 1 FROM deployment_outbox o
           WHERE o.deployment_id = d.id AND o.status = 'pending'
         )
       ORDER BY d.created_at ASC
       LIMIT ?`
    )
      .bind(batchLimit)
      .all<{
        id: string;
        organization_id: string;
        attempt_count: number;
        max_attempts: number;
        next_retry_at: string | null;
      }>();

    for (let i = 0; i < maxBatches; i++) {
      const leaseRes = await recoverExpiredDeploymentLeases(env, { limit: batchLimit });
      summary.expiredLeasesChecked += leaseRes.checked;
      summary.expiredLeasesRequeued += leaseRes.requeued;
      summary.expiredLeasesDeadLettered += leaseRes.deadLettered;
      if (leaseRes.checked < batchLimit) break;
    }

    for (let i = 0; i < maxBatches; i++) {
      const outboxRes = await recoverPendingDeploymentOutbox(env, { limit: batchLimit });
      summary.outboxProcessed += outboxRes.processed;
      summary.outboxDispatched += outboxRes.dispatched;
      summary.outboxFailed += outboxRes.failed;
      if (outboxRes.processed < batchLimit || (outboxRes.dispatched === 0 && outboxRes.failed === 0)) break;
    }

    const nowMs = Date.now();
    for (const row of stranded.results) {
      const retryMs = row.next_retry_at ? new Date(row.next_retry_at).getTime() : 0;
      const delaySeconds = Number.isFinite(retryMs) && retryMs > nowMs ? Math.ceil((retryMs - nowMs) / 1000) : 0;
      await dispatchDeploymentJob(
        env,
        {
          type: 'deploy_worker',
          deploymentId: row.id,
          organizationId: row.organization_id,
          attempt: Math.max(1, row.attempt_count + 1),
        },
        delaySeconds > 0 ? delaySeconds : undefined
      ).catch(() => undefined);
      summary.strandedRequeued += 1;
    }

    return summary;
  };

  const promise = run();
  inFlightSelfHostedRecovery.set(lockKey, promise);
  try {
    return await promise;
  } finally {
    inFlightSelfHostedRecovery.delete(lockKey);
  }
}

/**
 * Creates a bulk deployment batch atomically inside D1 (batch + jobs + idempotency + outbox)
 * and dispatches queued jobs post-commit with transactional outbox fallback.
 */
export async function createDeploymentBatch(
  env: WorkerEnv,
  params: {
    organizationId: string;
    userId: string;
    projectId: string;
    environmentName: string;
    mode: 'create-new' | 'update-existing';
    targets: DeploymentTargetInput[];
    revisionId?: string;
    isRollback?: boolean;
    rollbackFromBatchId?: string;
    batchIdempotencyKey?: string;
    commitMessage?: string;
    allowPreviewDeploy?: boolean;
  }
): Promise<{
  batchId: string;
  deploymentIds: string[];
  revisionId: string;
  idempotentReplay?: boolean;
  pendingOutboxCount?: number;
}> {
  if (params.targets.length === 0) {
    throw new Error('At least one target Cloudflare account is required');
  }

  if (params.batchIdempotencyKey !== undefined) {
    validateBatchIdempotencyKey(params.batchIdempotencyKey);
  }

  // Ensure each (cloudflareAccountId, targetScriptName) pair appears at most once in a batch
  const seenTargets = new Set<string>();
  const normalizedTargets: DeploymentTargetInput[] = [];
  for (const target of params.targets) {
    const cleanAccountId = target.cloudflareAccountId.trim();
    const cleanScriptName = target.targetScriptName.trim();
    const key = `${cleanAccountId}:${cleanScriptName}`;
    if (seenTargets.has(key)) {
      throw new Error(`Duplicate deployment target "${cleanScriptName}" for account ${cleanAccountId} in batch`);
    }
    seenTargets.add(key);
    normalizedTargets.push({
      cloudflareAccountId: cleanAccountId,
      targetScriptName: cleanScriptName,
      mode: target.mode,
    });
  }

  const fingerprint = computeDeploymentRequestFingerprint({
    ...params,
    targets: normalizedTargets,
  });

  // Exact per-organization idempotency lookup (no LIKE prefix scanning)
  if (params.batchIdempotencyKey) {
    const existingIdem = await env.DB.prepare(
      `SELECT batch_id, request_fingerprint, response_json
       FROM deployment_idempotency
       WHERE organization_id = ? AND idempotency_key = ?`
    )
      .bind(params.organizationId, params.batchIdempotencyKey)
      .first<{ batch_id: string; request_fingerprint: string; response_json: string }>();

    if (existingIdem) {
      if (existingIdem.request_fingerprint !== fingerprint) {
        throw new DeploymentConflictError(
          'Idempotency key has already been used with a different deployment configuration'
        );
      }
      const stored = JSON.parse(existingIdem.response_json) as {
        batchId: string;
        deploymentIds: string[];
        revisionId: string;
      };
      return { ...stored, idempotentReplay: true };
    }
  }

  // Verify project belongs to organization
  const project = await env.DB.prepare(
    `SELECT id, name, slug, current_revision_id FROM worker_projects WHERE id = ? AND organization_id = ?`
  )
    .bind(params.projectId, params.organizationId)
    .first<{ id: string; name: string; slug: string; current_revision_id: string | null }>();

  if (!project) {
    throw new Error('Worker project not found');
  }

  if (!params.allowPreviewDeploy) {
    if (/^preview-/i.test(params.environmentName.trim())) {
      throw new Error(
        'Preview environments must be deployed through /api/previews so confirmation and isolation controls are enforced.'
      );
    }
    for (const target of normalizedTargets) {
      const [activePreviewTarget, activePreviewScript] = await Promise.all([
        env.DB.prepare(
          `SELECT id, slug FROM preview_environments
           WHERE organization_id = ? AND cloudflare_account_id = ? AND LOWER(target_script_name) = LOWER(?)
             AND deleted_at IS NULL AND status != 'deleted'
           LIMIT 1`
        )
          .bind(params.organizationId, target.cloudflareAccountId, target.targetScriptName)
          .first<{ id: string; slug: string }>(),
        env.DB.prepare(
          `SELECT pe.id, pe.slug
           FROM preview_environment_resources per
           JOIN preview_environments pe ON pe.id = per.preview_environment_id
           WHERE per.organization_id = ? AND per.cloudflare_account_id = ?
             AND per.binding_type = 'worker_script' AND per.cleanup_status = 'active'
             AND LOWER(COALESCE(per.resource_name, per.resource_id)) = LOWER(?)
             AND pe.deleted_at IS NULL AND pe.status != 'deleted'
           LIMIT 1`
        )
          .bind(params.organizationId, target.cloudflareAccountId, target.targetScriptName)
          .first<{ id: string; slug: string }>(),
      ]);
      const matched = activePreviewTarget || activePreviewScript;
      if (matched) {
        throw new DeploymentConflictError(
          `Script "${target.targetScriptName}" is reserved for preview "${matched.slug}". Deploy previews via /api/previews.`
        );
      }
    }
  } else {
    for (const target of normalizedTargets) {
      try {
        await assertDeploymentIsolationBeforeRemoteCall(env, {
          organizationId: params.organizationId,
          projectId: params.projectId,
          cloudflareAccountId: target.cloudflareAccountId,
          environmentName: params.environmentName,
          targetScriptName: target.targetScriptName,
        });
      } catch (err) {
        throw new DeploymentConflictError(err instanceof Error ? err.message : 'Preview deployment isolation conflict');
      }
    }
  }

  // Verify all target accounts belong to the same organization and are connected
  const accountIds = Array.from(new Set(normalizedTargets.map((t) => t.cloudflareAccountId)));
  const placeholders = accountIds.map(() => '?').join(',');
  const accountRows = await env.DB.prepare(
    `SELECT id, account_name, status FROM cloudflare_accounts
     WHERE organization_id = ? AND id IN (${placeholders})`
  )
    .bind(params.organizationId, ...accountIds)
    .all<{ id: string; account_name: string; status: string }>();

  if (accountRows.results.length !== accountIds.length) {
    throw new Error('One or more selected Cloudflare accounts were not found in your organization');
  }

  const disconnected = accountRows.results.filter((a) => a.status !== 'connected');
  if (disconnected.length > 0) {
    throw new Error(
      `Account(s) not connected: ${disconnected.map((d) => `${d.account_name} (${d.status})`).join(', ')}`
    );
  }

  // Create immutable snapshot unless an existing revisionId (e.g. rollback) was explicitly provided
  let revisionId = params.revisionId;
  let createdRevision: {
    revisionId: string;
    r2SnapshotKey: string;
    previousRevisionId: string | null;
  } | null = null;

  if (revisionId) {
    const rev = await env.DB.prepare(
      `SELECT id FROM project_revisions WHERE id = ? AND project_id = ? AND organization_id = ?`
    )
      .bind(revisionId, params.projectId, params.organizationId)
      .first<{ id: string }>();
    if (!rev) {
      throw new Error('Specified project revision snapshot was not found');
    }
  } else {
    const snap = await createProjectRevisionSnapshot(env, {
      organizationId: params.organizationId,
      projectId: params.projectId,
      userId: params.userId,
      message: params.commitMessage || `Deploy ${params.environmentName} (${params.mode})`,
    });
    revisionId = snap.revisionId;
    createdRevision = {
      revisionId: snap.revisionId,
      r2SnapshotKey: snap.r2SnapshotKey,
      previousRevisionId: project.current_revision_id,
    };
  }

  const cleanupOrphanRevision = async () => {
    if (!createdRevision) return;
    try {
      await env.DB.prepare(`DELETE FROM project_revisions WHERE id = ?`)
        .bind(createdRevision.revisionId)
        .run();
      const latestRemaining = await env.DB.prepare(
        `SELECT id FROM project_revisions WHERE project_id = ? ORDER BY revision_number DESC LIMIT 1`
      )
        .bind(params.projectId)
        .first<{ id: string }>();
      await env.DB.prepare(
        `UPDATE worker_projects SET current_revision_id = ? WHERE id = ? AND current_revision_id = ?`
      )
        .bind(latestRemaining?.id ?? createdRevision.previousRevisionId, params.projectId, createdRevision.revisionId)
        .run();
      await env.SOURCE_BUCKET.delete(createdRevision.r2SnapshotKey);
    } catch {
      // Best-effort cleanup of unreferenced snapshot
    }
  };

  const batchId = generateUuid();
  const now = new Date().toISOString();
  const maxAttempts = Number(env.DEPLOY_MAX_RETRIES || '3') || 3;

  const deploymentIds: string[] = [];
  const outboxEntries: Array<{ outboxId: string; payload: DeployQueueMessage }> = [];
  const statements: D1PreparedStatementLike[] = [];

  statements.push(
    env.DB.prepare(
      `INSERT INTO deployment_batches (
        id, organization_id, project_id, revision_id, environment_name,
        mode, status, is_rollback, rollback_from_batch_id,
        total_jobs, succeeded_jobs, failed_jobs, cancelled_jobs,
        initiated_by, started_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'Queued', ?, ?, ?, 0, 0, 0, ?, ?, ?, ?)`
    ).bind(
      batchId,
      params.organizationId,
      params.projectId,
      revisionId,
      params.environmentName.trim(),
      params.mode,
      params.isRollback ? 1 : 0,
      params.rollbackFromBatchId ?? null,
      normalizedTargets.length,
      params.userId,
      now,
      now,
      now
    )
  );

  for (const target of normalizedTargets) {
    const deploymentId = generateUuid();
    const outboxId = generateUuid();
    const jobMode = target.mode || params.mode;
    const idempotencyKey = params.batchIdempotencyKey
      ? `${params.organizationId}:${params.batchIdempotencyKey}:${target.cloudflareAccountId}:${target.targetScriptName}`
      : `${params.organizationId}:${batchId}:${target.cloudflareAccountId}:${target.targetScriptName}`;

    const initialLog = JSON.stringify([
      {
        timestamp: now,
        level: 'info',
        message: `Queued ${jobMode} deployment for script "${target.targetScriptName}" (env: ${params.environmentName}).`,
      },
    ]);

    statements.push(
      env.DB.prepare(
        `INSERT INTO deployments (
          id, organization_id, batch_id, project_id, revision_id,
          cloudflare_account_id, target_script_name, environment_name, mode,
          status, queue_status, idempotency_key, attempt_count, max_attempts,
          logs_json, initiated_by, queued_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Queued', 'queued', ?, 0, ?, ?, ?, ?, ?, ?)`
      ).bind(
        deploymentId,
        params.organizationId,
        batchId,
        params.projectId,
        revisionId,
        target.cloudflareAccountId,
        target.targetScriptName,
        params.environmentName.trim(),
        jobMode,
        idempotencyKey,
        maxAttempts,
        initialLog,
        params.userId,
        now,
        now,
        now
      )
    );

    const queuePayload: DeployQueueMessage = {
      type: 'deploy_worker',
      deploymentId,
      organizationId: params.organizationId,
      attempt: 1,
    };

    statements.push(
      env.DB.prepare(
        `INSERT INTO deployment_outbox (
          id, organization_id, batch_id, deployment_id, payload_json, status, attempts, created_at
        ) VALUES (?, ?, ?, ?, ?, 'pending', 0, ?)`
      ).bind(
        outboxId,
        params.organizationId,
        batchId,
        deploymentId,
        JSON.stringify(queuePayload),
        now
      )
    );

    deploymentIds.push(deploymentId);
    outboxEntries.push({ outboxId, payload: queuePayload });
  }

  const canonicalResponse = {
    batchId,
    deploymentIds,
    revisionId,
  };

  if (params.batchIdempotencyKey) {
    statements.push(
      env.DB.prepare(
        `INSERT INTO deployment_idempotency (
          id, organization_id, idempotency_key, request_fingerprint, batch_id, response_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)`
      ).bind(
        generateUuid(),
        params.organizationId,
        params.batchIdempotencyKey,
        fingerprint,
        batchId,
        JSON.stringify(canonicalResponse),
        now
      )
    );
  }

  try {
    await env.DB.batch(statements);
  } catch (err) {
    await cleanupOrphanRevision();

    const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
    if (params.batchIdempotencyKey && (msg.includes('unique') || msg.includes('constraint'))) {
      const winner = await env.DB.prepare(
        `SELECT batch_id, request_fingerprint, response_json
         FROM deployment_idempotency
         WHERE organization_id = ? AND idempotency_key = ?`
      )
        .bind(params.organizationId, params.batchIdempotencyKey)
        .first<{ batch_id: string; request_fingerprint: string; response_json: string }>();

      if (winner) {
        if (winner.request_fingerprint !== fingerprint) {
          throw new DeploymentConflictError(
            'Idempotency key has already been used with a different deployment configuration'
          );
        }
        const stored = JSON.parse(winner.response_json) as {
          batchId: string;
          deploymentIds: string[];
          revisionId: string;
        };
        return { ...stored, idempotentReplay: true };
      }
    }
    throw err;
  }

  // Dispatch queue jobs post-commit from transactional outbox records
  let pendingOutboxCount = 0;
  for (const entry of outboxEntries) {
    const dispatched = await dispatchOutboxEntry(env, entry.outboxId, entry.payload, 0);
    if (!dispatched) {
      pendingOutboxCount++;
    }
  }

  return pendingOutboxCount > 0 ? { ...canonicalResponse, pendingOutboxCount } : canonicalResponse;
}

/**
 * Recomputes the parent batch status from all child deployment jobs.
 */
export async function refreshBatchStatus(env: WorkerEnv, batchId: string): Promise<void> {
  const rows = await env.DB.prepare(
    `SELECT status FROM deployments WHERE batch_id = ?`
  )
    .bind(batchId)
    .all<{ status: DeploymentStatus }>();

  const total = rows.results.length;
  let succeeded = 0;
  let failed = 0;
  let cancelled = 0;
  let active = 0;

  for (const r of rows.results) {
    if (r.status === 'Success') succeeded++;
    else if (r.status === 'Failed') failed++;
    else if (r.status === 'Cancelled') cancelled++;
    else active++;
  }

  let status: BatchStatus = 'Running';
  if (active === 0) {
    if (succeeded === total) status = 'Success';
    else if (cancelled === total) status = 'Cancelled';
    else if (failed === total) status = 'Failed';
    else if (succeeded > 0) status = 'Partial';
    else status = 'Failed';
  }

  const now = new Date().toISOString();
  await env.DB.prepare(
    `UPDATE deployment_batches SET
      status = ?,
      succeeded_jobs = ?,
      failed_jobs = ?,
      cancelled_jobs = ?,
      completed_at = CASE WHEN ? = 0 THEN ? ELSE completed_at END,
      updated_at = ?
    WHERE id = ?`
  )
    .bind(status, succeeded, failed, cancelled, active, now, now, batchId)
    .run();
}

function isRetryableError(err: unknown): boolean {
  if (err instanceof CloudflareApiException) {
    if (err.status === 429 || err.status >= 500) return true;
    return false;
  }
  return true;
}

interface ClaimedDeploymentRow {
  id: string;
  organization_id: string;
  batch_id: string;
  project_id: string;
  revision_id: string;
  cloudflare_account_id: string;
  target_script_name: string;
  environment_name: string;
  mode: 'create-new' | 'update-existing';
  status: DeploymentStatus;
  idempotency_key: string;
  attempt_count: number;
  max_attempts: number;
  logs_json: string;
  initiated_by: string | null;
  lease_owner: string | null;
  lease_expires_at: string | null;
}

interface EffectiveRollbackManifest {
  mainModule?: string;
  compatibilityDate?: string;
  compatibilityFlags?: string[];
  observabilityEnabled?: boolean;
  secretBindingNames?: string[];
}

/**
 * Independent queue consumer handler for a single account deployment job.
 * Uses atomic lease acquisition so duplicate queue deliveries cannot run concurrently.
 * A failure on Account A will never block or fail sibling jobs for Accounts B and C.
 */
export async function processDeploymentJob(
  env: WorkerEnv,
  message: DeployQueueMessage,
  options?: ProcessDeploymentJobOptions
): Promise<ProcessDeploymentJobResult> {
  const nowFn = options?.nowFn ?? (() => Date.now());
  const leaseDurationMs = Math.max(50, options?.leaseDurationMs ?? DEPLOYMENT_LEASE_DURATION_MS);
  const heartbeatIntervalMs = Math.max(
    10,
    options?.leaseHeartbeatIntervalMs ?? DEFAULT_DEPLOYMENT_LEASE_HEARTBEAT_INTERVAL_MS
  );

  const existing = await env.DB.prepare(
    `SELECT id, status, lease_owner, lease_expires_at FROM deployments WHERE id = ? AND organization_id = ?`
  )
    .bind(message.deploymentId, message.organizationId)
    .first<{
      id: string;
      status: DeploymentStatus;
      lease_owner: string | null;
      lease_expires_at: string | null;
    }>();

  if (!existing) {
    return { finalStatus: 'Failed' };
  }

  // Idempotency guard: do not re-execute completed or cancelled jobs
  if (existing.status === 'Success' || existing.status === 'Cancelled') {
    return { finalStatus: existing.status };
  }

  const leaseOwner = `worker-${generateUuid()}`;
  const claimNowMs = nowFn();
  const claimNowIso = new Date(claimNowMs).toISOString();
  const leaseExpiresIso = new Date(claimNowMs + leaseDurationMs).toISOString();

  // Atomic lease claim: only one worker may claim a Queued/Retrying job or recover an expired lease
  const claimed = await env.DB.prepare(
    `UPDATE deployments SET
      status = 'Validating',
      attempt_count = attempt_count + 1,
      lease_owner = ?,
      lease_expires_at = ?,
      queue_status = 'processing',
      started_at = COALESCE(started_at, ?),
      updated_at = ?
     WHERE id = ? AND organization_id = ?
       AND (
         status IN ('Queued', 'Retrying')
         OR (status IN ('Validating', 'Running') AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
       )
       AND (lease_expires_at IS NULL OR lease_expires_at <= ?)
     RETURNING id, organization_id, batch_id, project_id, revision_id, cloudflare_account_id,
               target_script_name, environment_name, mode, status, idempotency_key,
               attempt_count, max_attempts, logs_json, initiated_by, lease_owner, lease_expires_at`
  )
    .bind(
      leaseOwner,
      leaseExpiresIso,
      claimNowIso,
      claimNowIso,
      message.deploymentId,
      message.organizationId,
      claimNowIso,
      claimNowIso
    )
    .first<ClaimedDeploymentRow>();

  if (!claimed) {
    const refreshed = await env.DB.prepare(
      `SELECT status, lease_expires_at FROM deployments WHERE id = ? AND organization_id = ?`
    )
      .bind(message.deploymentId, message.organizationId)
      .first<{ status: DeploymentStatus; lease_expires_at: string | null }>();
    const resolvedStatus = refreshed?.status ?? existing.status;
    const leaseExpMs = refreshed?.lease_expires_at ? Date.parse(refreshed.lease_expires_at) : NaN;
    const leaseActiveHeld =
      (resolvedStatus === 'Validating' || resolvedStatus === 'Running') &&
      Number.isFinite(leaseExpMs) &&
      leaseExpMs > nowFn();
    return {
      finalStatus: resolvedStatus,
      ...(leaseActiveHeld ? { leaseActiveHeld: true, leaseExpiresAt: refreshed?.lease_expires_at ?? null } : {}),
    };
  }

  const job = claimed;
  const startMs = nowFn();
  const attemptNumber = job.attempt_count;
  const attemptId = generateUuid();
  let logsJson = appendLog(
    job.logs_json,
    'info',
    `Attempt #${attemptNumber} (lease ${leaseOwner.slice(0, 15)}): Validating account credentials and source snapshot.`
  );

  const heartbeat = new DeploymentLeaseHeartbeat({
    env,
    deploymentId: job.id,
    organizationId: job.organization_id,
    leaseOwner,
    leaseDurationMs,
    heartbeatIntervalMs,
    nowFn,
  });

  await env.DB.prepare(
    `UPDATE deployments SET logs_json = ?, updated_at = ? WHERE id = ? AND lease_owner = ?`
  )
    .bind(logsJson, claimNowIso, job.id, leaseOwner)
    .run();

  await env.DB.prepare(
    `INSERT OR IGNORE INTO deployment_attempts (id, organization_id, deployment_id, attempt_number, status, started_at)
     VALUES (?, ?, ?, ?, 'Running', ?)`
  )
    .bind(attemptId, job.organization_id, job.id, attemptNumber, claimNowIso)
    .run();

  heartbeat.start();

  const knownSecretPlaintexts: string[] = [];
  const decryptedSecrets: Array<{ name: string; plaintext: string }> = [];

  try {
    const account = await env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
    )
      .bind(job.cloudflare_account_id, job.organization_id)
      .first<CloudflareAccountRow>();

    if (!account) {
      throw new CloudflareApiException('Target Cloudflare account no longer exists', 404);
    }
    if (account.status !== 'connected') {
      throw new CloudflareApiException(
        `Target Cloudflare account "${account.account_name}" is ${account.status}`,
        400
      );
    }

    const revision = await env.DB.prepare(
      `SELECT * FROM project_revisions WHERE id = ? AND organization_id = ?`
    )
      .bind(job.revision_id, job.organization_id)
      .first<{
        id: string;
        r2_snapshot_key: string;
        main_module: string;
        compatibility_date: string;
        compatibility_flags_json: string;
      }>();

    if (!revision) {
      throw new CloudflareApiException('Project revision snapshot not found', 404);
    }

    const snapshotObj = await env.SOURCE_BUCKET.get(revision.r2_snapshot_key);
    if (!snapshotObj) {
      throw new CloudflareApiException('Source package missing in R2 object storage', 500);
    }
    const snapshot = JSON.parse(await snapshotObj.text()) as SnapshotPackage;

    // Resolve credential strictly on backend
    const token = await resolveAccountToken(env, account);
    const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

    // Revalidate preview vs production isolation before any remote inspection or upload
    await assertDeploymentIsolationBeforeRemoteCall(env, {
      organizationId: job.organization_id,
      projectId: job.project_id,
      cloudflareAccountId: account.id,
      environmentName: job.environment_name,
      targetScriptName: job.target_script_name,
    });

    await heartbeat.ensureFreshOrThrow();
    // Check create-new vs update-existing mode against live Cloudflare account
    const exists = await cf.scriptExists(token, account.cf_account_id, job.target_script_name, {
      signal: heartbeat.signal,
    });
    heartbeat.assertOwned();
    if (job.mode === 'create-new' && exists) {
      throw new CloudflareApiException(
        `Worker "${job.target_script_name}" already exists on account "${account.account_name}". Switch mode to "update-existing" to overwrite.`,
        409
      );
    }

    const parentBatch = await env.DB.prepare(
      `SELECT is_rollback FROM deployment_batches WHERE id = ? AND organization_id = ?`
    )
      .bind(job.batch_id, job.organization_id)
      .first<{ is_rollback: number }>();

    // F-21: For rollback batches, prefer the preserved effective_manifest_json from deployment_versions
    // so drifted live worker_configurations do not overwrite historical configuration.
    let preservedManifest: EffectiveRollbackManifest | null = null;
    if (parentBatch?.is_rollback === 1) {
      const priorVer = await env.DB.prepare(
        `SELECT effective_manifest_json FROM deployment_versions
         WHERE project_id = ? AND organization_id = ? AND revision_id = ? AND cloudflare_account_id = ?
         ORDER BY created_at DESC LIMIT 1`
      )
        .bind(job.project_id, job.organization_id, job.revision_id, account.id)
        .first<{ effective_manifest_json: string | null }>();

      if (priorVer?.effective_manifest_json) {
        try {
          preservedManifest = JSON.parse(priorVer.effective_manifest_json) as EffectiveRollbackManifest;
        } catch {
          preservedManifest = null;
        }
      }
    }

    // Load environment / account-specific overrides when deploying forward (or when no historical manifest exists)
    const envConfig = preservedManifest
      ? null
      : await env.DB.prepare(
          `SELECT * FROM worker_configurations
           WHERE project_id = ? AND organization_id = ? AND environment_name = ?
             AND (cloudflare_account_id = ? OR cloudflare_account_id IS NULL)
           ORDER BY CASE WHEN cloudflare_account_id IS NOT NULL THEN 0 ELSE 1 END
           LIMIT 1`
        )
          .bind(job.project_id, job.organization_id, job.environment_name, account.id)
          .first<{
            compatibility_date: string | null;
            compatibility_flags_json: string | null;
            observability_enabled: number | null;
            do_migrations_json: string | null;
          }>();

    const compatDate =
      preservedManifest?.compatibilityDate || envConfig?.compatibility_date || snapshot.compatibilityDate;
    const compatFlags: string[] = preservedManifest?.compatibilityFlags
      ? preservedManifest.compatibilityFlags
      : envConfig?.compatibility_flags_json
        ? JSON.parse(envConfig.compatibility_flags_json)
        : snapshot.compatibilityFlags;
    const obsEnabled =
      preservedManifest?.observabilityEnabled !== undefined
        ? preservedManifest.observabilityEnabled
        : envConfig?.observability_enabled !== null && envConfig?.observability_enabled !== undefined
          ? envConfig.observability_enabled === 1
          : snapshot.observabilityEnabled;

    // Build Cloudflare bindings metadata (secrets are pushed separately via PUT /secrets)
    const applicableBindings = new Map<string, SnapshotPackage['bindingsSummary'][number]>();
    for (const b of snapshot.bindingsSummary) {
      if (b.environmentName !== job.environment_name) continue;
      if (b.cloudflareAccountId && b.cloudflareAccountId !== account.id) continue;
      const prev = applicableBindings.get(b.bindingName);
      if (!prev || b.cloudflareAccountId) {
        applicableBindings.set(b.bindingName, b);
      }
    }

    const cfBindings: Array<Record<string, unknown>> = [];
    const secretBindings: Array<{ name: string; encryptedValue: string; valueIv: string }> = [];

    for (const b of applicableBindings.values()) {
      const meta = JSON.parse(b.metadataJson || '{}') as Record<string, unknown>;
      if (b.bindingType === 'plain_text') {
        cfBindings.push({ type: 'plain_text', name: b.bindingName, text: b.plainValue || '' });
      } else if (b.bindingType === 'secret_text') {
        if (b.encryptedValue && b.valueIv) {
          secretBindings.push({
            name: b.bindingName,
            encryptedValue: b.encryptedValue,
            valueIv: b.valueIv,
          });
        }
      } else if (b.bindingType === 'kv_namespace') {
        cfBindings.push({ type: 'kv_namespace', name: b.bindingName, namespace_id: b.resourceId || '' });
      } else if (b.bindingType === 'r2_bucket') {
        cfBindings.push({ type: 'r2_bucket', name: b.bindingName, bucket_name: b.resourceId || '' });
      } else if (b.bindingType === 'd1') {
        cfBindings.push({ type: 'd1', name: b.bindingName, id: b.resourceId || '' });
      } else if (b.bindingType === 'durable_object_namespace') {
        cfBindings.push({
          type: 'durable_object_namespace',
          name: b.bindingName,
          class_name: meta.class_name || b.resourceId || '',
          script_name: meta.script_name,
        });
      } else if (b.bindingType === 'service') {
        cfBindings.push({
          type: 'service',
          name: b.bindingName,
          service: b.resourceId || '',
          environment: meta.environment || 'production',
        });
      } else if (b.bindingType === 'queue') {
        cfBindings.push({
          type: 'queue',
          name: b.bindingName,
          queue_name: b.resourceId || '',
        });
      }
    }

    for (const sec of secretBindings) {
      try {
        const plaintext = await decryptSecretWithEnv(sec.encryptedValue, sec.valueIv, env);
        knownSecretPlaintexts.push(plaintext);
        decryptedSecrets.push({ name: sec.name, plaintext });
      } catch (decErr) {
        throw decErr;
      }
    }

    let resolvedMigrations: Record<string, unknown> | undefined;
    if (envConfig?.do_migrations_json) {
      try {
        const parsedMigs = JSON.parse(envConfig.do_migrations_json);
        if (Array.isArray(parsedMigs) && parsedMigs.length > 0 && parsedMigs[parsedMigs.length - 1] && typeof parsedMigs[parsedMigs.length - 1] === 'object') {
          resolvedMigrations = parsedMigs[parsedMigs.length - 1] as Record<string, unknown>;
        } else if (parsedMigs && typeof parsedMigs === 'object' && !Array.isArray(parsedMigs)) {
          resolvedMigrations = parsedMigs as Record<string, unknown>;
        }
      } catch {
        resolvedMigrations = undefined;
      }
    }

    const metadata: WorkerMetadataPayload = {
      main_module: snapshot.mainModule,
      compatibility_date: compatDate,
      compatibility_flags: compatFlags,
      observability: { enabled: obsEnabled },
      bindings: cfBindings,
      ...(resolvedMigrations ? { migrations: resolvedMigrations } : {}),
    };

    logsJson = appendLog(
      logsJson,
      'info',
      `Uploading ${snapshot.files.length} module(s) to Cloudflare account ${account.cf_account_id} (${account.account_name}) as "${job.target_script_name}".`
    );

    const runStartNowMs = nowFn();
    const nextLeaseIso = new Date(runStartNowMs + leaseDurationMs).toISOString();
    const runStartRes = await env.DB.prepare(
      `UPDATE deployments SET status = 'Running', lease_expires_at = ?, logs_json = ?, updated_at = ?
       WHERE id = ? AND lease_owner = ? AND status IN ('Validating', 'Running')`
    )
      .bind(nextLeaseIso, logsJson, new Date(runStartNowMs).toISOString(), job.id, leaseOwner)
      .run();
    if (Number(runStartRes.meta?.changes ?? 0) === 0) {
      throw new DeploymentLeaseLostError(
        `Lease ownership lost before transitioning deployment ${job.id} to Running.`
      );
    }
    heartbeat.markBaselineRenewed();

    // Revalidate ownership immediately before destructive/mutating remote script upload
    await assertDeploymentIsolationBeforeRemoteCall(env, {
      organizationId: job.organization_id,
      projectId: job.project_id,
      cloudflareAccountId: account.id,
      environmentName: job.environment_name,
      targetScriptName: job.target_script_name,
    });

    await heartbeat.ensureFreshOrThrow();
    const uploadResult = await cf.uploadWorkerModule(
      token,
      account.cf_account_id,
      job.target_script_name,
      metadata,
      snapshot.files.map((f) => ({
        filePath: f.filePath,
        content: f.contentText,
        contentType: f.contentType || inferModuleContentType(f.filePath),
      })),
      { signal: heartbeat.signal }
    );
    await heartbeat.ensureFreshOrThrow();

    // Push encrypted secrets separately after script exists
    for (const sec of decryptedSecrets) {
      await heartbeat.ensureFreshOrThrow();
      try {
        await cf.putWorkerSecret(token, account.cf_account_id, job.target_script_name, sec.name, sec.plaintext, {
          signal: heartbeat.signal,
        });
      } catch (secErr) {
        if (secErr instanceof DeploymentLeaseLostError || heartbeat.isLost) {
          throw new DeploymentLeaseLostError(
            secErr instanceof Error ? secErr.message : 'Deployment lease lost during secret sync'
          );
        }
        const rawMsg = secErr instanceof Error ? secErr.message : String(secErr);
        throw new CloudflareApiException(
          redactKnownSecrets(rawMsg, knownSecretPlaintexts),
          secErr instanceof CloudflareApiException ? secErr.status : 500,
          secErr instanceof CloudflareApiException
            ? {
                cfCode: secErr.cfCode,
                rayId: secErr.rayId,
                retryAfterSeconds: secErr.retryAfterSeconds,
              }
            : undefined
        );
      }
      heartbeat.assertOwned();
      logsJson = appendLog(logsJson, 'info', `Applied encrypted secret binding "${sec.name}".`);
    }

    await heartbeat.ensureFreshOrThrow();
    // F-20: Strictly separate immutable cf_version_id from upload ETag (never fallback cf_version_id to etag)
    const [versions, cfDeploys, accountSubdomain, scriptSubdomain] = await Promise.all([
      cf.getWorkerVersions(token, account.cf_account_id, job.target_script_name, { signal: heartbeat.signal }).catch(() => []),
      cf.getWorkerDeployments(token, account.cf_account_id, job.target_script_name, { signal: heartbeat.signal }).catch(() => []),
      cf.getAccountWorkersSubdomain(token, account.cf_account_id, { signal: heartbeat.signal }).catch(() => null),
      cf.getScriptSubdomain(token, account.cf_account_id, job.target_script_name, { signal: heartbeat.signal }).catch(() => ({ enabled: false })),
    ]);
    await heartbeat.ensureFreshOrThrow();
    const cfVersionId = versions[0]?.id ?? null;
    const cfEtag = uploadResult.etag ?? null;
    const cfDeploymentId = cfDeploys[0]?.id ?? null;

    if (!cfVersionId && cfEtag) {
      logsJson = appendLog(
        logsJson,
        'warn',
        `Cloudflare did not return an immutable version ID yet (etag ${cfEtag} recorded separately); canary rollouts require an immutable version ID.`
      );
    }

    const workersDevEnabled = Boolean(accountSubdomain && scriptSubdomain.enabled);
    const workersDevUrl = workersDevEnabled
      ? `https://${job.target_script_name}.${accountSubdomain}.workers.dev`
      : null;

    if (workersDevUrl) {
      try {
        const probeValidation = validateUpstreamUrl(workersDevUrl);
        if (!probeValidation.valid || !probeValidation.hostname || !probeValidation.normalizedUrl) {
          throw new Error(probeValidation.error || 'Invalid workers.dev probe URL');
        }
        const { response: probeRes } = await safeOutboundFetch(probeValidation.normalizedUrl, {
          method: 'HEAD',
          timeoutMs: 5000,
          allowRedirects: false,
          fetchImpl: env.fetchImpl,
          dnsLookup: env.dnsLookup,
          validateUrl: (u) => validateUpstreamUrl(u),
        });
        logsJson = appendLog(
          logsJson,
          'info',
          `Verified workers.dev URL ${workersDevUrl} (HTTP ${probeRes.status}).`
        );
      } catch (probeErr) {
        logsJson = appendLog(
          logsJson,
          'warn',
          `Workers.dev URL ${workersDevUrl} registered; initial reachability probe inconclusive (${probeErr instanceof Error ? probeErr.message : 'network error'}).`
        );
      }
    } else if (accountSubdomain) {
      logsJson = appendLog(
        logsJson,
        'info',
        `workers.dev route is currently disabled on "${job.target_script_name}". Enable it in Cloudflare or Worker Proxy before proxying via workers.dev.`
      );
    }

    if (accountSubdomain) {
      await env.DB.prepare(
        `UPDATE cloudflare_accounts SET workers_dev_subdomain = ?, updated_at = ? WHERE id = ?`
      )
        .bind(accountSubdomain, new Date().toISOString(), account.id)
        .run();
    }

    await heartbeat.ensureFreshOrThrow();
    const durationMs = Math.max(0, nowFn() - startMs);
    const completedAt = new Date(nowFn()).toISOString();

    logsJson = appendLog(
      logsJson,
      'info',
      `Cloudflare confirmed deployment in ${durationMs}ms${cfVersionId ? ` (version ${cfVersionId})` : ''}.`
    );

    const effectiveManifestJson = JSON.stringify({
      mainModule: snapshot.mainModule,
      compatibilityDate: compatDate,
      compatibilityFlags: compatFlags,
      observabilityEnabled: obsEnabled,
      bindings: cfBindings,
      secretBindingNames: secretBindings.map((s) => s.name),
      files: snapshot.files.map((f) => ({ filePath: f.filePath, checksumSha256: f.checksumSha256 })),
    });

    const configSnapshotJson = JSON.stringify({
      environmentName: job.environment_name,
      compatibilityDate: compatDate,
      compatibilityFlags: compatFlags,
      bindingsCount: cfBindings.length + secretBindings.length,
      secretBindingNames: secretBindings.map((s) => s.name),
      workersDevUrl,
    });

    heartbeat.stop();
    await heartbeat.waitForPendingRenewal();
    heartbeat.assertOwned();

    const successRes = await env.DB.prepare(
      `UPDATE deployments SET
        status = 'Success',
        queue_status = 'completed',
        lease_owner = NULL,
        lease_expires_at = NULL,
        next_retry_at = NULL,
        cf_version_id = ?,
        cf_etag = ?,
        cf_deployment_id = ?,
        workers_dev_url = ?,
        error_code = NULL,
        error_message = NULL,
        duration_ms = ?,
        logs_json = ?,
        completed_at = ?,
        updated_at = ?
      WHERE id = ? AND lease_owner = ?`
    )
      .bind(
        cfVersionId,
        cfEtag,
        cfDeploymentId,
        workersDevUrl,
        durationMs,
        logsJson,
        completedAt,
        completedAt,
        job.id,
        leaseOwner
      )
      .run();

    if (Number(successRes.meta?.changes ?? 0) === 0) {
      const refreshed = await env.DB.prepare(
        `SELECT status FROM deployments WHERE id = ? AND organization_id = ?`
      )
        .bind(job.id, job.organization_id)
        .first<{ status: DeploymentStatus }>();
      return { finalStatus: refreshed?.status ?? 'Validating' };
    }

    await env.DB.prepare(
      `UPDATE deployment_attempts SET
        status = 'Success',
        http_status = ?,
        cf_ray_id = ?,
        duration_ms = ?,
        completed_at = ?
      WHERE id = ?`
    )
      .bind(uploadResult.status, uploadResult.rayId ?? null, durationMs, completedAt, attemptId)
      .run();

    // Mark previous active version rows for this script on this account inactive, and insert new active version
    await env.DB.prepare(
      `UPDATE deployment_versions SET is_active = 0
       WHERE cloudflare_account_id = ? AND script_name = ? AND organization_id = ?`
    )
      .bind(account.id, job.target_script_name, job.organization_id)
      .run();

    await env.DB.prepare(
      `INSERT INTO deployment_versions (
        id, organization_id, project_id, revision_id, deployment_id,
        cloudflare_account_id, script_name, cf_version_id, cf_etag, cf_deployment_id,
        r2_snapshot_key, config_snapshot_json, effective_manifest_json, is_active, created_by, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
    )
      .bind(
        generateUuid(),
        job.organization_id,
        job.project_id,
        job.revision_id,
        job.id,
        account.id,
        job.target_script_name,
        cfVersionId,
        cfEtag,
        cfDeploymentId,
        revision.r2_snapshot_key,
        configSnapshotJson,
        effectiveManifestJson,
        job.initiated_by,
        completedAt
      )
      .run();

    // Update worker_configurations deployed snapshot tracking (Saved vs Deployed separation)
    await env.DB.prepare(
      `UPDATE worker_configurations
       SET last_deployed_snapshot_json = ?, last_deployed_at = ?, sync_status = 'deployed', updated_at = ?
       WHERE project_id = ? AND organization_id = ? AND environment_name = ?
         AND (cloudflare_account_id = ? OR cloudflare_account_id IS NULL)`
    )
      .bind(
        effectiveManifestJson,
        completedAt,
        completedAt,
        job.project_id,
        job.organization_id,
        job.environment_name,
        account.id
      )
      .run()
      .catch(() => undefined);

    // Update synchronized inventory entry so dashboard immediately reflects managed deployment
    const invExisting = await env.DB.prepare(
      `SELECT id FROM account_worker_inventory WHERE cloudflare_account_id = ? AND script_name = ?`
    )
      .bind(account.id, job.target_script_name)
      .first<{ id: string }>();

    if (invExisting) {
      await env.DB.prepare(
        `UPDATE account_worker_inventory SET
          etag = COALESCE(?, etag),
          compatibility_date = ?,
          compatibility_flags_json = ?,
          latest_version_id = COALESCE(?, latest_version_id),
          latest_deployment_id = COALESCE(?, latest_deployment_id),
          workers_dev_url = ?,
          workers_dev_enabled = ?,
          managed_project_id = ?,
          is_deleted_remote = 0,
          external_change_detected = 0,
          last_synced_at = ?,
          updated_at = ?
        WHERE id = ?`
      )
        .bind(
          cfEtag,
          compatDate,
          JSON.stringify(compatFlags),
          cfVersionId,
          cfDeploymentId,
          workersDevUrl,
          workersDevEnabled ? 1 : 0,
          job.project_id,
          completedAt,
          completedAt,
          invExisting.id
        )
        .run();
    } else {
      await env.DB.prepare(
        `INSERT INTO account_worker_inventory (
          id, organization_id, cloudflare_account_id, script_name, etag,
          compatibility_date, compatibility_flags_json, latest_version_id,
          latest_deployment_id, bindings_summary_json, handlers_json,
          modified_on_cf, workers_dev_url, workers_dev_enabled,
          is_deleted_remote, external_change_detected,
          managed_project_id, last_synced_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', '["fetch"]', ?, ?, ?, 0, 0, ?, ?, ?, ?)`
      )
        .bind(
          generateUuid(),
          job.organization_id,
          account.id,
          job.target_script_name,
          cfEtag,
          compatDate,
          JSON.stringify(compatFlags),
          cfVersionId,
          cfDeploymentId,
          completedAt,
          workersDevUrl,
          workersDevEnabled ? 1 : 0,
          job.project_id,
          completedAt,
          completedAt,
          completedAt
        )
        .run();
    }

    await refreshBatchStatus(env, job.batch_id);
    return { finalStatus: 'Success' };
  } catch (err) {
    heartbeat.stop();
    await heartbeat.waitForPendingRenewal();

    if (err instanceof DeploymentLeaseLostError || heartbeat.isLost) {
      console.warn(
        '[Deployment Lease Lost]',
        redactSecrets(err instanceof Error ? err.message : 'Lease ownership lost during deployment execution')
      );
      const refreshed = await env.DB.prepare(
        `SELECT status FROM deployments WHERE id = ? AND organization_id = ?`
      )
        .bind(job.id, job.organization_id)
        .first<{ status: DeploymentStatus }>()
        .catch(() => null);
      return {
        finalStatus: refreshed?.status ?? 'Running',
        leaseLost: true,
      };
    }

    const durationMs = Math.max(0, nowFn() - startMs);
    const completedAt = new Date(nowFn()).toISOString();
    try {
      const extraSecretRows = await env.DB.prepare(
        `SELECT encrypted_value, value_iv FROM worker_bindings
         WHERE organization_id = ? AND project_id = ? AND binding_type = 'secret_text'
           AND encrypted_value IS NOT NULL AND value_iv IS NOT NULL`
      )
        .bind(job.organization_id, job.project_id)
        .all<{ encrypted_value: string; value_iv: string }>();
      for (const row of extraSecretRows.results || []) {
        try {
          const plaintext = await decryptSecretWithEnv(row.encrypted_value, row.value_iv, env);
          if (plaintext && !knownSecretPlaintexts.includes(plaintext)) {
            knownSecretPlaintexts.push(plaintext);
          }
        } catch {
          // ignore
        }
      }
      const stagedRows = await env.DB.prepare(
        `SELECT s.encrypted_value, s.value_iv
         FROM application_installation_secrets s
         JOIN application_installations i ON i.id = s.installation_id AND i.organization_id = s.organization_id
         WHERE i.organization_id = ? AND (i.deployment_id = ? OR i.project_id = ?)`
      )
        .bind(job.organization_id, job.id, job.project_id)
        .all<{ encrypted_value: string; value_iv: string }>();
      for (const row of stagedRows.results || []) {
        try {
          const plaintext = await decryptSecretWithEnv(row.encrypted_value, row.value_iv, env);
          if (plaintext && !knownSecretPlaintexts.includes(plaintext)) {
            knownSecretPlaintexts.push(plaintext);
          }
        } catch {
          // ignore
        }
      }
    } catch {
      // Best-effort additional secret loading for scrubbing
    }
    const errorMsg = redactKnownSecrets(
      err instanceof Error ? err.message : 'Deployment failed',
      knownSecretPlaintexts
    );
    const httpStatus = err instanceof CloudflareApiException ? err.status : 500;
    const cfCode = err instanceof CloudflareApiException && err.cfCode ? String(err.cfCode) : String(httpStatus);
    const cfRayId = err instanceof CloudflareApiException ? err.rayId ?? null : null;

    const canRetry = isRetryableError(err) && attemptNumber < job.max_attempts;

    if (canRetry) {
      const backoffSec = Math.min(30, Math.pow(2, attemptNumber) + Math.floor(Math.random() * 2));
      const nextRetryIso = new Date(Date.now() + backoffSec * 1000).toISOString();
      logsJson = appendLog(
        logsJson,
        'warn',
        `Attempt #${attemptNumber} failed (${errorMsg}). Retrying in ${backoffSec}s...`
      );

      const retryRes = await env.DB.prepare(
        `UPDATE deployments SET
          status = 'Retrying',
          queue_status = 'retrying',
          lease_owner = NULL,
          lease_expires_at = NULL,
          last_error_at = ?,
          next_retry_at = ?,
          error_code = ?,
          error_message = ?,
          duration_ms = ?,
          logs_json = ?,
          updated_at = ?
        WHERE id = ? AND lease_owner = ?`
      )
        .bind(completedAt, nextRetryIso, cfCode, errorMsg, durationMs, logsJson, completedAt, job.id, leaseOwner)
        .run();

      if (Number(retryRes.meta?.changes ?? 0) === 0) {
        const refreshed = await env.DB.prepare(
          `SELECT status FROM deployments WHERE id = ? AND organization_id = ?`
        )
          .bind(job.id, job.organization_id)
          .first<{ status: DeploymentStatus }>();
        return { finalStatus: refreshed?.status ?? 'Running' };
      }

      await env.DB.prepare(
        `UPDATE deployment_attempts SET
          status = 'Retrying',
          http_status = ?,
          cf_ray_id = ?,
          error_message = ?,
          duration_ms = ?,
          completed_at = ?
        WHERE id = ?`
      )
        .bind(httpStatus, cfRayId, errorMsg, durationMs, completedAt, attemptId)
        .run();

      const nextMsg: DeployQueueMessage = {
        type: 'deploy_worker',
        deploymentId: job.id,
        organizationId: job.organization_id,
        attempt: attemptNumber + 1,
      };
      if (env.DEPLOY_QUEUE) {
        await env.DEPLOY_QUEUE.send(nextMsg, { delaySeconds: backoffSec });
      } else {
        await dispatchDeploymentJob(env, nextMsg);
      }

      await refreshBatchStatus(env, job.batch_id);
      return { finalStatus: 'Retrying' };
    }

    logsJson = appendLog(logsJson, 'error', `Deployment failed permanently: ${errorMsg}`);

    const failRes = await env.DB.prepare(
      `UPDATE deployments SET
        status = 'Failed',
        queue_status = 'dead_lettered',
        lease_owner = NULL,
        lease_expires_at = NULL,
        last_error_at = ?,
        next_retry_at = NULL,
        error_code = ?,
        error_message = ?,
        duration_ms = ?,
        logs_json = ?,
        completed_at = ?,
        updated_at = ?
      WHERE id = ? AND lease_owner = ?`
    )
      .bind(completedAt, cfCode, errorMsg, durationMs, logsJson, completedAt, completedAt, job.id, leaseOwner)
      .run();

    if (Number(failRes.meta?.changes ?? 0) === 0) {
      const refreshed = await env.DB.prepare(
        `SELECT status FROM deployments WHERE id = ? AND organization_id = ?`
      )
        .bind(job.id, job.organization_id)
        .first<{ status: DeploymentStatus }>();
      return { finalStatus: refreshed?.status ?? 'Running' };
    }

    await env.DB.prepare(
      `UPDATE deployment_attempts SET
        status = 'Failed',
        http_status = ?,
        cf_ray_id = ?,
        error_message = ?,
        duration_ms = ?,
        completed_at = ?
      WHERE id = ?`
    )
      .bind(httpStatus, cfRayId, errorMsg, durationMs, completedAt, attemptId)
      .run();

    const dlqPayload: DeployQueueMessage = {
      type: 'deploy_worker',
      deploymentId: job.id,
      organizationId: job.organization_id,
      attempt: attemptNumber,
    };

    await env.DB.prepare(
      `INSERT INTO deployment_dlq (
        id, organization_id, deployment_id, batch_id, attempt_count,
        error_code, error_message, payload_json, status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'dead_lettered', ?)
      ON CONFLICT(deployment_id) DO UPDATE SET
        attempt_count = excluded.attempt_count,
        error_code = excluded.error_code,
        error_message = excluded.error_message,
        payload_json = excluded.payload_json,
        status = 'dead_lettered',
        replayed_at = NULL,
        replayed_by = NULL,
        created_at = excluded.created_at`
    )
      .bind(
        generateUuid(),
        job.organization_id,
        job.id,
        job.batch_id,
        attemptNumber,
        cfCode,
        errorMsg,
        JSON.stringify(dlqPayload),
        completedAt
      )
      .run();

    await refreshBatchStatus(env, job.batch_id);
    await dispatchAlertEvent(env, {
      organizationId: job.organization_id,
      eventType: 'deployment.failed',
      severity: 'critical',
      title: `Deployment failed: ${job.target_script_name}`,
      summary: errorMsg,
      details: {
        deploymentId: job.id,
        scriptName: job.target_script_name,
        environment: job.environment_name,
        httpStatus,
        cfCode,
      },
    });
    return { finalStatus: 'Failed' };
  } finally {
    heartbeat.stop();
    await heartbeat.waitForPendingRenewal();
    for (const sec of decryptedSecrets) {
      sec.plaintext = '';
    }
    decryptedSecrets.length = 0;
    knownSecretPlaintexts.length = 0;
  }
}

export async function recoverExpiredDeploymentLeases(
  env: WorkerEnv,
  options?: { organizationId?: string; limit?: number }
): Promise<{ checked: number; requeued: number; deadLettered: number }> {
  const nowIso = new Date().toISOString();
  const limit = Math.max(1, Math.min(100, options?.limit ?? 50));

  const stmt = options?.organizationId
    ? env.DB.prepare(
        `SELECT id, organization_id, batch_id, attempt_count, max_attempts, logs_json
         FROM deployments
         WHERE organization_id = ? AND status IN ('Validating', 'Running')
           AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?
         ORDER BY lease_expires_at ASC
         LIMIT ?`
      ).bind(options.organizationId, nowIso, limit)
    : env.DB.prepare(
        `SELECT id, organization_id, batch_id, attempt_count, max_attempts, logs_json
         FROM deployments
         WHERE status IN ('Validating', 'Running')
           AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?
         ORDER BY lease_expires_at ASC
         LIMIT ?`
      ).bind(nowIso, limit);

  const stale = await stmt.all<{
    id: string;
    organization_id: string;
    batch_id: string;
    attempt_count: number;
    max_attempts: number;
    logs_json: string;
  }>();

  let requeued = 0;
  let deadLettered = 0;

  for (const row of stale.results) {
    if (row.attempt_count < row.max_attempts) {
      const logsJson = appendLog(
        row.logs_json,
        'warn',
        `Worker lease expired after attempt #${row.attempt_count}; scheduling recovery retry.`
      );
      const upd = await env.DB.prepare(
        `UPDATE deployments SET
          status = 'Retrying',
          queue_status = 'retrying',
          lease_owner = NULL,
          lease_expires_at = NULL,
          last_error_at = ?,
          next_retry_at = ?,
          logs_json = ?,
          updated_at = ?
         WHERE id = ? AND status IN ('Validating', 'Running') AND lease_expires_at <= ?`
      )
        .bind(nowIso, nowIso, logsJson, nowIso, row.id, nowIso)
        .run();

      if (Number(upd.meta?.changes ?? 0) > 0) {
        requeued++;
        const msg: DeployQueueMessage = {
          type: 'deploy_worker',
          deploymentId: row.id,
          organizationId: row.organization_id,
          attempt: row.attempt_count + 1,
        };
        await dispatchDeploymentJob(env, msg).catch(() => undefined);
      }
    } else {
      const msg = 'Worker lease expired after exhausting maximum retry attempts';
      const logsJson = appendLog(row.logs_json, 'error', msg);
      const upd = await env.DB.prepare(
        `UPDATE deployments SET
          status = 'Failed',
          queue_status = 'dead_lettered',
          lease_owner = NULL,
          lease_expires_at = NULL,
          last_error_at = ?,
          next_retry_at = NULL,
          error_code = 'LEASE_EXPIRED',
          error_message = ?,
          logs_json = ?,
          completed_at = ?,
          updated_at = ?
         WHERE id = ? AND status IN ('Validating', 'Running') AND lease_expires_at <= ?`
      )
        .bind(nowIso, msg, logsJson, nowIso, nowIso, row.id, nowIso)
        .run();

      if (Number(upd.meta?.changes ?? 0) > 0) {
        deadLettered++;
        await env.DB.prepare(
          `INSERT INTO deployment_dlq (
            id, organization_id, deployment_id, batch_id, attempt_count,
            error_code, error_message, payload_json, status, created_at
          ) VALUES (?, ?, ?, ?, ?, 'LEASE_EXPIRED', ?, ?, 'dead_lettered', ?)
          ON CONFLICT(deployment_id) DO UPDATE SET
            attempt_count = excluded.attempt_count,
            error_code = excluded.error_code,
            error_message = excluded.error_message,
            status = 'dead_lettered',
            created_at = excluded.created_at`
        )
          .bind(
            generateUuid(),
            row.organization_id,
            row.id,
            row.batch_id,
            row.attempt_count,
            msg,
            JSON.stringify({
              type: 'deploy_worker',
              deploymentId: row.id,
              organizationId: row.organization_id,
              attempt: row.attempt_count,
            }),
            nowIso
          )
          .run();
        await refreshBatchStatus(env, row.batch_id);
      }
    }
  }

  return { checked: stale.results.length, requeued, deadLettered };
}

export async function listDeploymentDlq(
  env: WorkerEnv,
  organizationId: string,
  options?: { status?: 'dead_lettered' | 'replayed'; limit?: number }
) {
  const limit = Math.max(1, Math.min(100, options?.limit ?? 50));
  const statusFilter = options?.status;
  const rows = statusFilter
    ? await env.DB.prepare(
        `SELECT dlq.*, d.target_script_name, d.environment_name, p.name AS project_name, a.account_name
         FROM deployment_dlq dlq
         JOIN deployments d ON d.id = dlq.deployment_id
         JOIN worker_projects p ON p.id = d.project_id
         JOIN cloudflare_accounts a ON a.id = d.cloudflare_account_id
         WHERE dlq.organization_id = ? AND dlq.status = ?
         ORDER BY dlq.created_at DESC
         LIMIT ?`
      )
        .bind(organizationId, statusFilter, limit)
        .all<Record<string, unknown>>()
    : await env.DB.prepare(
        `SELECT dlq.*, d.target_script_name, d.environment_name, p.name AS project_name, a.account_name
         FROM deployment_dlq dlq
         JOIN deployments d ON d.id = dlq.deployment_id
         JOIN worker_projects p ON p.id = d.project_id
         JOIN cloudflare_accounts a ON a.id = d.cloudflare_account_id
         WHERE dlq.organization_id = ?
         ORDER BY dlq.created_at DESC
         LIMIT ?`
      )
        .bind(organizationId, limit)
        .all<Record<string, unknown>>();

  return rows.results;
}

export async function replayDeploymentDlqEntry(
  env: WorkerEnv,
  organizationId: string,
  dlqId: string,
  actorUserId: string
): Promise<{ deploymentId: string }> {
  const entry = await env.DB.prepare(
    `SELECT * FROM deployment_dlq WHERE id = ? AND organization_id = ?`
  )
    .bind(dlqId, organizationId)
    .first<{ id: string; deployment_id: string; status: string }>();

  if (!entry) {
    throw new Error('DLQ entry not found');
  }

  await retryDeploymentJob(env, organizationId, entry.deployment_id);

  await env.DB.prepare(
    `UPDATE deployment_dlq SET status = 'replayed', replayed_at = ?, replayed_by = ? WHERE id = ?`
  )
    .bind(new Date().toISOString(), actorUserId, entry.id)
    .run();

  return { deploymentId: entry.deployment_id };
}

export async function getDeploymentQueueHealth(env: WorkerEnv, organizationId?: string) {
  const nowIso = new Date().toISOString();
  const [queueCounts, outboxCounts, dlqCount, expiredLeases] = await Promise.all([
    organizationId
      ? env.DB.prepare(
          `SELECT queue_status, COUNT(*) AS count
           FROM deployments WHERE organization_id = ?
           GROUP BY queue_status`
        )
          .bind(organizationId)
          .all<{ queue_status: string; count: number }>()
      : env.DB.prepare(
          `SELECT queue_status, COUNT(*) AS count
           FROM deployments
           GROUP BY queue_status`
        ).all<{ queue_status: string; count: number }>(),
    organizationId
      ? env.DB.prepare(
          `SELECT status, COUNT(*) AS count
           FROM deployment_outbox WHERE organization_id = ?
           GROUP BY status`
        )
          .bind(organizationId)
          .all<{ status: string; count: number }>()
      : env.DB.prepare(
          `SELECT status, COUNT(*) AS count
           FROM deployment_outbox
           GROUP BY status`
        ).all<{ status: string; count: number }>(),
    organizationId
      ? env.DB.prepare(
          `SELECT COUNT(*) AS count FROM deployment_dlq WHERE organization_id = ? AND status = 'dead_lettered'`
        )
          .bind(organizationId)
          .first<{ count: number }>()
      : env.DB.prepare(
          `SELECT COUNT(*) AS count FROM deployment_dlq WHERE status = 'dead_lettered'`
        ).first<{ count: number }>(),
    organizationId
      ? env.DB.prepare(
          `SELECT COUNT(*) AS count FROM deployments
           WHERE organization_id = ? AND status IN ('Validating', 'Running')
             AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?`
        )
          .bind(organizationId, nowIso)
          .first<{ count: number }>()
      : env.DB.prepare(
          `SELECT COUNT(*) AS count FROM deployments
           WHERE status IN ('Validating', 'Running')
             AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?`
        )
          .bind(nowIso)
          .first<{ count: number }>(),
  ]);

  const mode = resolveDeploymentDispatchMode(env);
  return {
    mode,
    durable: mode === 'durable',
    queueBindingConfigured: Boolean(env.DEPLOY_QUEUE),
    nonDurableOverride: env.ALLOW_NON_DURABLE_QUEUE === 'true',
    deploymentsByQueueStatus: Object.fromEntries(queueCounts.results.map((r) => [r.queue_status, r.count])),
    outboxByStatus: Object.fromEntries(outboxCounts.results.map((r) => [r.status, r.count])),
    deadLetterCount: dlqCount?.count ?? 0,
    expiredLeaseCount: expiredLeases?.count ?? 0,
  };
}

export async function retryDeploymentJob(
  env: WorkerEnv,
  organizationId: string,
  deploymentId: string
): Promise<void> {
  const job = await env.DB.prepare(
    `SELECT id, batch_id, project_id, cloudflare_account_id, target_script_name, environment_name, status, logs_json, max_attempts
     FROM deployments WHERE id = ? AND organization_id = ?`
  )
    .bind(deploymentId, organizationId)
    .first<{
      id: string;
      batch_id: string;
      project_id: string;
      cloudflare_account_id: string;
      target_script_name: string;
      environment_name: string;
      status: DeploymentStatus;
      logs_json: string;
      max_attempts: number;
    }>();

  if (!job) {
    throw new Error('Deployment job not found');
  }
  if (job.status !== 'Failed' && job.status !== 'Cancelled') {
    throw new Error(`Cannot retry deployment in "${job.status}" state`);
  }

  try {
    await assertDeploymentIsolationBeforeRemoteCall(env, {
      organizationId,
      projectId: job.project_id,
      cloudflareAccountId: job.cloudflare_account_id,
      environmentName: job.environment_name,
      targetScriptName: job.target_script_name,
    });
  } catch (err) {
    throw new DeploymentConflictError(err instanceof Error ? err.message : 'Deployment isolation conflict');
  }

  const now = new Date().toISOString();
  const logsJson = appendLog(job.logs_json, 'info', 'Manual retry triggered by operator.');

  const retryRes = await env.DB.prepare(
    `UPDATE deployments SET
      status = 'Queued',
      queue_status = 'queued',
      lease_owner = NULL,
      lease_expires_at = NULL,
      next_retry_at = NULL,
      attempt_count = 0,
      error_code = NULL,
      error_message = NULL,
      completed_at = NULL,
      logs_json = ?,
      updated_at = ?
    WHERE id = ? AND organization_id = ? AND status IN ('Failed', 'Cancelled')`
  )
    .bind(logsJson, now, job.id, organizationId)
    .run();

  if (Number(retryRes.meta?.changes ?? 0) === 0) {
    throw new Error('Deployment is no longer in a retryable state');
  }

  await env.DB.prepare(
    `UPDATE deployment_batches SET status = 'Running', completed_at = NULL, updated_at = ? WHERE id = ?`
  )
    .bind(now, job.batch_id)
    .run();

  await dispatchDeploymentJob(env, {
    type: 'deploy_worker',
    deploymentId: job.id,
    organizationId,
    attempt: 1,
  });
}

export async function cancelDeploymentJob(
  env: WorkerEnv,
  organizationId: string,
  deploymentId: string
): Promise<void> {
  const job = await env.DB.prepare(
    `SELECT id, batch_id, status, logs_json, lease_owner, lease_expires_at
     FROM deployments WHERE id = ? AND organization_id = ?`
  )
    .bind(deploymentId, organizationId)
    .first<{
      id: string;
      batch_id: string;
      status: DeploymentStatus;
      logs_json: string;
      lease_owner: string | null;
      lease_expires_at: string | null;
    }>();

  if (!job) {
    throw new Error('Deployment job not found');
  }
  if (job.status === 'Success') {
    throw new Error('Deployment has already succeeded. Trigger a rollback from Versions & Rollbacks instead.');
  }
  if (job.status === 'Validating' || job.status === 'Running') {
    throw new Error(
      `Deployment is currently ${job.status} and actively uploading to Cloudflare, so it cannot be cancelled.`
    );
  }
  if (!['Draft', 'Queued', 'Retrying'].includes(job.status)) {
    throw new Error(`Cannot cancel deployment already in "${job.status}" state`);
  }

  const now = new Date().toISOString();
  const logsJson = appendLog(job.logs_json, 'warn', 'Deployment cancelled before execution.');

  const res = await env.DB.prepare(
    `UPDATE deployments SET
      status = 'Cancelled',
      queue_status = 'cancelled',
      lease_owner = NULL,
      lease_expires_at = NULL,
      next_retry_at = NULL,
      logs_json = ?,
      completed_at = ?,
      updated_at = ?
     WHERE id = ? AND organization_id = ?
       AND status IN ('Draft', 'Queued', 'Retrying')
       AND (lease_expires_at IS NULL OR lease_expires_at <= ?)`
  )
    .bind(logsJson, now, now, job.id, organizationId, now)
    .run();

  if (Number(res.meta?.changes ?? 0) === 0) {
    throw new Error('Deployment was already claimed by an active worker and cannot be cancelled');
  }

  await refreshBatchStatus(env, job.batch_id);
}

export interface PreflightRequirementCheck {
  id: string;
  label: string;
  category: 'source' | 'bindings' | 'accounts' | 'runtime';
  status: 'pass' | 'warn' | 'fail';
  detail: string;
  remediation?: string;
}

export interface PreflightTargetAssessment {
  cloudflareAccountId: string;
  accountName: string;
  alias: string | null;
  cfAccountId: string;
  targetScriptName: string;
  resolvedMode: 'create-new' | 'update-existing';
  ready: boolean;
  issue?: string;
}

export interface DeploymentPreflightResult {
  projectId: string;
  projectName: string;
  environmentName: string;
  ready: boolean;
  canAutoApproveBindings: boolean;
  checks: PreflightRequirementCheck[];
  targets: PreflightTargetAssessment[];
  summary: {
    totalTargets: number;
    readyTargets: number;
    blockedTargets: number;
    passedChecks: number;
    warningChecks: number;
    failedChecks: number;
  };
}

export async function runDeploymentPreflight(
  env: WorkerEnv,
  params: {
    organizationId: string;
    projectId: string;
    environmentName?: string;
    accountIds?: string[];
    scriptOverrides?: Record<string, string>;
  }
): Promise<DeploymentPreflightResult> {
  const environmentName = (params.environmentName || 'production').trim() || 'production';

  const project = await env.DB.prepare(
    `SELECT id, name, slug, main_module, compatibility_date
     FROM worker_projects
     WHERE id = ? AND organization_id = ?`
  )
    .bind(params.projectId, params.organizationId)
    .first<{
      id: string;
      name: string;
      slug: string;
      main_module: string;
      compatibility_date: string;
    }>();

  if (!project) {
    throw new Error('Worker project not found');
  }

  const checks: PreflightRequirementCheck[] = [];

  // 1. Source module validation
  const fileRows = await env.DB.prepare(
    `SELECT file_path, content_text, r2_key
     FROM project_files
     WHERE project_id = ? AND organization_id = ?
     ORDER BY file_path ASC`
  )
    .bind(project.id, params.organizationId)
    .all<{ file_path: string; content_text: string | null; r2_key: string | null }>();

  const resolvedFiles: Array<{ filePath: string; contentText: string }> = [];
  for (const row of fileRows.results) {
    let text = row.content_text ?? '';
    if (!text && row.r2_key && env.SOURCE_BUCKET) {
      const obj = await env.SOURCE_BUCKET.get(row.r2_key);
      if (obj) {
        text = await obj.text();
      }
    }
    resolvedFiles.push({ filePath: row.file_path, contentText: text });
  }

  const sourceVal = validateProjectSource(project.main_module, resolvedFiles);
  if (!sourceVal.valid) {
    checks.push({
      id: 'source-validation',
      label: 'Source Modules & Entry Point',
      category: 'source',
      status: 'fail',
      detail: sourceVal.errors.join(' '),
      remediation: 'Open Worker Projects and ensure the main module exists and contains valid Worker code.',
    });
  } else if (sourceVal.warnings.length > 0) {
    checks.push({
      id: 'source-validation',
      label: 'Source Modules & Entry Point',
      category: 'source',
      status: 'warn',
      detail: `${resolvedFiles.length} file(s) validated with notice: ${sourceVal.warnings[0]}`,
      remediation: 'Verify your entry module exports a default Worker fetch/scheduled/queue handler.',
    });
  } else {
    checks.push({
      id: 'source-validation',
      label: 'Source Modules & Entry Point',
      category: 'source',
      status: 'pass',
      detail: `${resolvedFiles.length} module(s) validated · entry ${project.main_module}`,
    });
  }

  // 2. Compatibility date check
  if (/^\d{4}-\d{2}-\d{2}$/.test(project.compatibility_date)) {
    checks.push({
      id: 'compatibility-date',
      label: 'Worker Runtime Compatibility',
      category: 'source',
      status: 'pass',
      detail: `Compatibility date ${project.compatibility_date} configured`,
    });
  } else {
    checks.push({
      id: 'compatibility-date',
      label: 'Worker Runtime Compatibility',
      category: 'source',
      status: 'fail',
      detail: `Invalid compatibility date "${project.compatibility_date}"`,
      remediation: 'Set a YYYY-MM-DD compatibility date under Project Runtime Configuration.',
    });
  }

  // 3. Bindings & encrypted secrets readiness
  const bindingRows = await env.DB.prepare(
    `SELECT binding_type, binding_name, environment_name, cloudflare_account_id, plain_value,
            encrypted_value, value_iv, resource_id, requires_remote_approval, approved_at
     FROM worker_bindings
     WHERE project_id = ? AND organization_id = ?`
  )
    .bind(project.id, params.organizationId)
    .all<{
      binding_type: string;
      binding_name: string;
      environment_name: string;
      cloudflare_account_id: string | null;
      plain_value: string | null;
      encrypted_value: string | null;
      value_iv: string | null;
      resource_id: string | null;
      requires_remote_approval: number;
      approved_at: string | null;
    }>();

  const targetAccountSet =
    params.accountIds && params.accountIds.length > 0 ? new Set(params.accountIds) : null;
  const relevantBindings = bindingRows.results.filter(
    (b) =>
      (b.environment_name === environmentName || b.environment_name === 'all') &&
      (!targetAccountSet || !b.cloudflare_account_id || targetAccountSet.has(b.cloudflare_account_id))
  );
  const missingResourceBindings = relevantBindings.filter(
    (b) => ['d1', 'r2_bucket', 'kv_namespace', 'durable_object_namespace'].includes(b.binding_type) && !b.resource_id
  );
  const brokenSecretBindings = relevantBindings.filter(
    (b) => b.binding_type === 'secret_text' && (!b.encrypted_value || !b.value_iv)
  );
  const unapprovedBindings = relevantBindings.filter(
    (b) => b.requires_remote_approval === 1 && !b.approved_at
  );

  const canAutoApproveBindings = unapprovedBindings.length > 0;
  if (missingResourceBindings.length > 0 || brokenSecretBindings.length > 0) {
    const names = [...missingResourceBindings, ...brokenSecretBindings].map((b) => b.binding_name).join(', ');
    checks.push({
      id: 'bindings-secrets',
      label: 'Bindings & Encrypted Secrets',
      category: 'bindings',
      status: 'fail',
      detail: `Incomplete binding configuration for: ${names}`,
      remediation: 'Provide resource IDs or re-save secret values in Project Bindings & Secrets.',
    });
  } else if (unapprovedBindings.length > 0) {
    checks.push({
      id: 'bindings-secrets',
      label: 'Bindings & Encrypted Secrets',
      category: 'bindings',
      status: 'warn',
      detail: `${unapprovedBindings.length} remote binding(s) awaiting approval (${unapprovedBindings.map((b) => b.binding_name).join(', ')})`,
      remediation: 'Enable auto-approval on One-Click Deploy or approve bindings in the project.',
    });
  } else {
    checks.push({
      id: 'bindings-secrets',
      label: 'Bindings & Encrypted Secrets',
      category: 'bindings',
      status: 'pass',
      detail:
        relevantBindings.length > 0
          ? `${relevantBindings.length} binding(s)/secret(s) ready for ${environmentName}`
          : `Stateless Worker (no required bindings for ${environmentName})`,
    });
  }

  // 4. Runtime encryption & dispatch readiness
  let encryptionOk = false;
  try {
    getEncryptionKey(env);
    encryptionOk = true;
    checks.push({
      id: 'runtime-encryption',
      label: 'AES-256-GCM Secret Vault',
      category: 'runtime',
      status: 'pass',
      detail: 'Encryption key initialized for credential & secret decryption',
    });
  } catch (err) {
    checks.push({
      id: 'runtime-encryption',
      label: 'AES-256-GCM Secret Vault',
      category: 'runtime',
      status: 'fail',
      detail: redactSecrets(err instanceof Error ? err.message : 'Encryption key unavailable'),
      remediation: 'Configure ENCRYPTION_KEY in runtime secrets before deploying.',
    });
  }

  const dispatchMode = resolveDeploymentDispatchMode(env);
  if (dispatchMode === 'durable') {
    checks.push({
      id: 'runtime-queue',
      label: 'Deployment Dispatch Queue',
      category: 'runtime',
      status: 'pass',
      detail: 'Dedicated Cloudflare Queue (DEPLOY_QUEUE) active',
    });
  } else if (dispatchMode === 'misconfigured') {
    checks.push({
      id: 'runtime-queue',
      label: 'Deployment Dispatch Queue',
      category: 'runtime',
      status: 'fail',
      detail:
        'DEPLOY_QUEUE is unbound and ALLOW_NON_DURABLE_QUEUE is not enabled in production; deployments cannot dispatch until resolved.',
      remediation: 'Bind [[queues.producers]] DEPLOY_QUEUE in wrangler.toml or set ALLOW_NON_DURABLE_QUEUE=true for Workers Free.',
    });
  } else if (env.ALLOW_NON_DURABLE_QUEUE === 'true' || isProductionRuntime(env)) {
    checks.push({
      id: 'runtime-queue',
      label: 'Deployment Dispatch Queue',
      category: 'runtime',
      status: 'warn',
      detail:
        'Non-durable Worker dispatch mode (ctx.waitUntil + transactional outbox recovery). Configure DEPLOY_QUEUE for durable queue retries.',
      remediation: 'Bind [[queues.producers]] DEPLOY_QUEUE in wrangler.toml on Workers Paid for durable queue execution.',
    });
  } else {
    checks.push({
      id: 'runtime-queue',
      label: 'Deployment Dispatch Queue',
      category: 'runtime',
      status: 'pass',
      detail: 'Local/test async Worker dispatch active',
    });
  }

  // 5. Target Cloudflare accounts & mode auto-detection
  const allAccountsRows = await env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE organization_id = ? ORDER BY created_at ASC`
  )
    .bind(params.organizationId)
    .all<CloudflareAccountRow & { alias?: string | null }>();

  const filterIds = params.accountIds && params.accountIds.length > 0 ? new Set(params.accountIds) : null;
  const candidateAccounts = filterIds
    ? allAccountsRows.results.filter((a) => filterIds.has(a.id))
    : allAccountsRows.results;

  const remoteWorkersRows = await env.DB.prepare(
    `SELECT cloudflare_account_id, script_name, is_deleted_remote
     FROM account_worker_inventory
     WHERE organization_id = ?`
  )
    .bind(params.organizationId)
    .all<{ cloudflare_account_id: string; script_name: string; is_deleted_remote: number }>();

  const existingScripts = new Set(
    remoteWorkersRows.results
      .filter((w) => w.is_deleted_remote === 0)
      .map((w) => `${w.cloudflare_account_id}:${w.script_name.toLowerCase()}`)
  );

  const targets: PreflightTargetAssessment[] = [];
  for (const acct of candidateAccounts) {
    const rawScript = params.scriptOverrides?.[acct.id] || project.slug;
    const targetScriptName = rawScript.trim().toLowerCase();
    const validScriptName = /^[a-z0-9-]{1,63}$/.test(targetScriptName);
    const existsRemotely = existingScripts.has(`${acct.id}:${targetScriptName}`);
    const resolvedMode: 'create-new' | 'update-existing' = existsRemotely ? 'update-existing' : 'create-new';

    let ready = true;
    let issue: string | undefined;

    if (acct.status !== 'connected') {
      ready = false;
      issue = `Account status is "${acct.status}"`;
    } else if (!validScriptName) {
      ready = false;
      issue = `Invalid script name "${targetScriptName}" (must be lowercase alphanumeric and hyphens)`;
    } else if (!/^preview-/i.test(environmentName)) {
      const previewConflict = await env.DB.prepare(
        `SELECT slug FROM preview_environments
         WHERE organization_id = ? AND cloudflare_account_id = ? AND LOWER(target_script_name) = LOWER(?)
           AND deleted_at IS NULL AND status != 'deleted'
         LIMIT 1`
      )
        .bind(params.organizationId, acct.id, targetScriptName)
        .first<{ slug: string }>();
      if (previewConflict) {
        ready = false;
        issue = `Script "${targetScriptName}" is reserved for active preview "${previewConflict.slug}"`;
      }
    }

    if (ready && !encryptionOk) {
      ready = false;
      issue = 'Encryption vault unavailable to decrypt account credentials';
    } else if (ready) {
      try {
        await resolveAccountToken(env, acct);
      } catch (err) {
        ready = false;
        issue = redactSecrets(err instanceof Error ? err.message : 'Unable to decrypt account token');
      }
    }

    targets.push({
      cloudflareAccountId: acct.id,
      accountName: acct.account_name,
      alias: acct.alias ?? null,
      cfAccountId: acct.cf_account_id,
      targetScriptName,
      resolvedMode,
      ready,
      issue,
    });
  }

  const readyTargets = targets.filter((t) => t.ready).length;
  const blockedTargets = targets.length - readyTargets;

  if (targets.length === 0) {
    checks.push({
      id: 'target-accounts',
      label: 'Connected Cloudflare Accounts',
      category: 'accounts',
      status: 'fail',
      detail: 'No Cloudflare accounts connected to this organization.',
      remediation: 'Connect at least one Cloudflare account via API Token or OAuth 2.0 first.',
    });
  } else if (readyTargets === 0) {
    checks.push({
      id: 'target-accounts',
      label: 'Connected Cloudflare Accounts',
      category: 'accounts',
      status: 'fail',
      detail: `0 of ${targets.length} account(s) ready for deployment.`,
      remediation: targets[0]?.issue || 'Reconnect or re-verify your Cloudflare account credentials.',
    });
  } else if (blockedTargets > 0) {
    checks.push({
      id: 'target-accounts',
      label: 'Connected Cloudflare Accounts',
      category: 'accounts',
      status: 'warn',
      detail: `${readyTargets} of ${targets.length} account(s) ready (${blockedTargets} skipped due to status/token issues).`,
    });
  } else {
    checks.push({
      id: 'target-accounts',
      label: 'Connected Cloudflare Accounts',
      category: 'accounts',
      status: 'pass',
      detail: `All ${readyTargets} target account(s) connected with verified credentials`,
    });
  }

  const passedChecks = checks.filter((c) => c.status === 'pass').length;
  const warningChecks = checks.filter((c) => c.status === 'warn').length;
  const failedChecks = checks.filter((c) => c.status === 'fail').length;
  const ready = failedChecks === 0 && readyTargets > 0;

  return {
    projectId: project.id,
    projectName: project.name,
    environmentName,
    ready,
    canAutoApproveBindings,
    checks,
    targets,
    summary: {
      totalTargets: targets.length,
      readyTargets,
      blockedTargets,
      passedChecks,
      warningChecks,
      failedChecks,
    },
  };
}

