import { CloudflareApiClient } from '../cloudflare-api';
import { generateUuid, redactSecrets } from '../crypto';
import { recordAuditLog } from '../security';
import type { WorkerEnv } from '../types';
import { dispatchAlertEvent } from './alerts';
import { resolveAccountToken, type CloudflareAccountRow } from './credentials';

export interface CanaryRolloutRow {
  id: string;
  organization_id: string;
  project_id: string | null;
  cloudflare_account_id: string;
  script_name: string;
  stable_version_id: string;
  canary_version_id: string;
  canary_percentage: number;
  status: 'active' | 'promoted' | 'rolled_back' | 'failed';
  auto_rollback_enabled: number;
  error_threshold_percent: number;
  linked_proxy_mapping_id: string | null;
  cf_deployment_id: string | null;
  last_evaluated_at: string | null;
  rollback_reason: string | null;
  evaluation_lock_id?: string | null;
  evaluation_lock_until?: string | null;
  last_metric_source?: string | null;
  last_error_rate_percent?: number | null;
  last_sample_count?: number;
  health_state?: 'healthy' | 'degraded' | 'insufficient_data' | 'rolled_back' | null;
  degradation_alert_sent_at?: string | null;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export const DEFAULT_CANARY_MIN_SAMPLES = 20;

export class CanaryConflictError extends Error {
  public readonly status = 409;
  constructor(message: string) {
    super(message);
    this.name = 'CanaryConflictError';
  }
}

async function assertCanaryScriptNotPreview(
  env: WorkerEnv,
  organizationId: string,
  cloudflareAccountId: string,
  scriptName: string
): Promise<void> {
  const cleanName = scriptName.trim();
  const [previewEnv, previewRes] = await Promise.all([
    env.DB.prepare(
      `SELECT slug FROM preview_environments
       WHERE organization_id = ? AND cloudflare_account_id = ? AND LOWER(target_script_name) = LOWER(?)
         AND deleted_at IS NULL AND status != 'deleted'
       LIMIT 1`
    )
      .bind(organizationId, cloudflareAccountId, cleanName)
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
      .bind(organizationId, cloudflareAccountId, cleanName)
      .first<{ slug: string }>(),
  ]);
  const ownerSlug = previewEnv?.slug || previewRes?.slug;
  if (ownerSlug) {
    throw new CanaryConflictError(
      `Worker script "${cleanName}" is reserved for active preview environment "${ownerSlug}" and cannot be targeted by canary rollouts.`
    );
  }
}

export async function listCanaryRollouts(env: WorkerEnv, organizationId: string) {
  const rows = await env.DB.prepare(
    `SELECT c.*,
      a.account_name,
      a.cf_account_id,
      p.name AS project_name,
      pm.public_hostname AS linked_proxy_hostname
     FROM worker_canary_rollouts c
     JOIN cloudflare_accounts a ON a.id = c.cloudflare_account_id
     LEFT JOIN worker_projects p ON p.id = c.project_id
     LEFT JOIN worker_proxy_mappings pm ON pm.id = c.linked_proxy_mapping_id
     WHERE c.organization_id = ?
     ORDER BY c.created_at DESC
     LIMIT 50`
  )
    .bind(organizationId)
    .all<Record<string, unknown>>();

  return rows.results;
}

export async function listScriptVersionsForCanary(
  env: WorkerEnv,
  organizationId: string,
  cloudflareAccountId: string,
  scriptName: string
) {
  const account = await env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(cloudflareAccountId, organizationId)
    .first<CloudflareAccountRow>();

  if (!account) {
    throw new Error('Cloudflare account not found');
  }

  const token = await resolveAccountToken(env, account);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

  const [cfVersions, cfDeployments, localVersions] = await Promise.all([
    cf.getWorkerVersions(token, account.cf_account_id, scriptName).catch(() => []),
    cf.getWorkerDeployments(token, account.cf_account_id, scriptName).catch(() => []),
    env.DB.prepare(
      `SELECT dv.id, dv.cf_version_id, dv.cf_deployment_id, dv.created_at, pr.revision_number, pr.message
       FROM deployment_versions dv
       LEFT JOIN project_revisions pr ON pr.id = dv.revision_id
       WHERE dv.organization_id = ? AND dv.cloudflare_account_id = ? AND dv.script_name = ? AND dv.cf_version_id IS NOT NULL
       ORDER BY dv.created_at DESC
       LIMIT 20`
    )
      .bind(organizationId, cloudflareAccountId, scriptName)
      .all<Record<string, unknown>>(),
  ]);

  const seen = new Set<string>();
  const versions: Array<{
    versionId: string;
    number?: number;
    createdOn?: string;
    message?: string;
    source: 'cloudflare' | 'clareos';
  }> = [];

  for (const v of cfVersions) {
    if (v.id && !seen.has(v.id)) {
      seen.add(v.id);
      versions.push({
        versionId: v.id,
        number: v.number,
        createdOn: typeof v.metadata?.created_on === 'string' ? v.metadata.created_on : undefined,
        source: 'cloudflare',
      });
    }
  }

  for (const l of localVersions.results) {
    const vid = String(l.cf_version_id || '').trim();
    if (vid && !vid.startsWith('etag-') && !vid.startsWith('W/') && !vid.startsWith('"') && !seen.has(vid)) {
      seen.add(vid);
      versions.push({
        versionId: vid,
        number: l.revision_number ? Number(l.revision_number) : undefined,
        createdOn: String(l.created_at || ''),
        message: typeof l.message === 'string' ? l.message : undefined,
        source: 'clareos',
      });
    }
  }

  return { versions, activeDeployment: cfDeployments[0] || null };
}

function assertValidVersionId(candidate: string, label: string, knownEtags: Set<string>): string {
  const trimmed = candidate.trim();
  if (!trimmed) {
    throw new Error(`${label} version ID is required`);
  }
  if (trimmed.startsWith('W/') || trimmed.startsWith('"') || /^etag[-_:]/i.test(trimmed) || knownEtags.has(trimmed)) {
    throw new Error(
      `${label} version ID "${trimmed}" appears to be an upload ETag rather than an immutable Cloudflare Worker version ID.`
    );
  }
  return trimmed;
}

export async function startCanaryRollout(
  env: WorkerEnv,
  params: {
    organizationId: string;
    userId: string;
    cloudflareAccountId: string;
    scriptName: string;
    projectId?: string | null;
    stableVersionId: string;
    canaryVersionId: string;
    canaryPercentage: number;
    autoRollbackEnabled: boolean;
    errorThresholdPercent: number;
    linkedProxyMappingId?: string | null;
  }
) {
  const etagRows = await env.DB.prepare(
    `SELECT cf_etag FROM deployment_versions
     WHERE organization_id = ? AND cloudflare_account_id = ? AND script_name = ? AND cf_etag IS NOT NULL`
  )
    .bind(params.organizationId, params.cloudflareAccountId, params.scriptName.trim())
    .all<{ cf_etag: string }>();

  const knownEtags = new Set(etagRows.results.map((r) => r.cf_etag.trim()).filter(Boolean));
  const stableVersionId = assertValidVersionId(params.stableVersionId, 'Stable', knownEtags);
  const canaryVersionId = assertValidVersionId(params.canaryVersionId, 'Canary', knownEtags);

  if (stableVersionId === canaryVersionId) {
    throw new Error('Stable and canary version IDs must be different');
  }
  if (params.canaryPercentage < 1 || params.canaryPercentage > 99) {
    throw new Error('Initial canary percentage must be between 1 and 99');
  }

  const account = await env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(params.cloudflareAccountId, params.organizationId)
    .first<CloudflareAccountRow>();

  if (!account) {
    throw new Error('Target Cloudflare account not found');
  }

  await assertCanaryScriptNotPreview(env, params.organizationId, params.cloudflareAccountId, params.scriptName);

  const token = await resolveAccountToken(env, account);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

  const stablePercentage = 100 - params.canaryPercentage;
  const deployment = await cf.createPercentageWorkerDeployment(
    token,
    account.cf_account_id,
    params.scriptName.trim(),
    [
      { version_id: stableVersionId, percentage: stablePercentage },
      { version_id: canaryVersionId, percentage: params.canaryPercentage },
    ],
    `ClareOS Canary ${params.canaryPercentage}% -> ${canaryVersionId.slice(0, 8)}`
  );

  const id = generateUuid();
  const now = new Date().toISOString();

  await env.DB.prepare(
    `INSERT INTO worker_canary_rollouts (
      id, organization_id, project_id, cloudflare_account_id, script_name,
      stable_version_id, canary_version_id, canary_percentage, status,
      auto_rollback_enabled, error_threshold_percent, linked_proxy_mapping_id,
      cf_deployment_id, created_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      id,
      params.organizationId,
      params.projectId ?? null,
      params.cloudflareAccountId,
      params.scriptName.trim(),
      params.stableVersionId.trim(),
      params.canaryVersionId.trim(),
      params.canaryPercentage,
      params.autoRollbackEnabled ? 1 : 0,
      params.errorThresholdPercent,
      params.linkedProxyMappingId ?? null,
      deployment.id || null,
      params.userId,
      now,
      now
    )
    .run();

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.userId,
    action: 'canary.started',
    resourceType: 'worker_canary_rollout',
    resourceId: id,
    status: 'success',
    details: {
      scriptName: params.scriptName,
      canaryPercentage: params.canaryPercentage,
      stableVersionId: params.stableVersionId,
      canaryVersionId: params.canaryVersionId,
    },
  });

  return { id, cfDeploymentId: deployment.id };
}

export async function updateCanaryRollout(
  env: WorkerEnv,
  params: {
    organizationId: string;
    userId?: string;
    rolloutId: string;
    action: 'split' | 'promote' | 'rollback';
    canaryPercentage?: number;
    reason?: string;
  }
) {
  const rollout = await env.DB.prepare(
    `SELECT * FROM worker_canary_rollouts WHERE id = ? AND organization_id = ?`
  )
    .bind(params.rolloutId, params.organizationId)
    .first<CanaryRolloutRow>();

  if (!rollout) {
    throw new Error('Canary rollout not found');
  }
  if (rollout.status !== 'active') {
    throw new Error(`Canary rollout is already ${rollout.status}`);
  }

  const account = await env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(rollout.cloudflare_account_id, params.organizationId)
    .first<CloudflareAccountRow>();

  if (!account) {
    throw new Error('Cloudflare account not found');
  }

  await assertCanaryScriptNotPreview(env, params.organizationId, rollout.cloudflare_account_id, rollout.script_name);

  const token = await resolveAccountToken(env, account);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

  let nextPercentage = rollout.canary_percentage;
  let nextStatus: CanaryRolloutRow['status'] = 'active';
  let nextHealthState: 'healthy' | 'degraded' | 'insufficient_data' | 'rolled_back' =
    rollout.health_state || 'healthy';
  let clearDegradationAlert = false;
  let versions: Array<{ version_id: string; percentage: number }> = [];
  let message = '';
  let rollbackReason: string | null = rollout.rollback_reason;

  if (params.action === 'split') {
    const pct = Number(params.canaryPercentage);
    if (!Number.isFinite(pct) || pct < 1 || pct > 99) {
      throw new Error('Canary split percentage must be between 1 and 99');
    }
    nextPercentage = Math.round(pct);
    versions = [
      { version_id: rollout.stable_version_id, percentage: 100 - nextPercentage },
      { version_id: rollout.canary_version_id, percentage: nextPercentage },
    ];
    message = `ClareOS Canary traffic adjusted to ${nextPercentage}%`;
  } else if (params.action === 'promote') {
    nextPercentage = 100;
    nextStatus = 'promoted';
    nextHealthState = 'healthy';
    clearDegradationAlert = true;
    versions = [{ version_id: rollout.canary_version_id, percentage: 100 }];
    message = `ClareOS Canary promoted 100% -> ${rollout.canary_version_id.slice(0, 8)}`;
  } else {
    nextPercentage = 0;
    nextStatus = 'rolled_back';
    nextHealthState = 'rolled_back';
    rollbackReason = params.reason || 'Manual rollback triggered by operator';
    versions = [{ version_id: rollout.stable_version_id, percentage: 100 }];
    message = `ClareOS Canary rolled back 100% -> ${rollout.stable_version_id.slice(0, 8)}`;
  }

  const deployment = await cf.createPercentageWorkerDeployment(
    token,
    account.cf_account_id,
    rollout.script_name,
    versions,
    message
  );

  const now = new Date().toISOString();
  const updateRes = await env.DB.prepare(
    `UPDATE worker_canary_rollouts SET
      canary_percentage = ?,
      status = ?,
      health_state = ?,
      degradation_alert_sent_at = CASE WHEN ? = 1 THEN NULL ELSE degradation_alert_sent_at END,
      cf_deployment_id = ?,
      rollback_reason = ?,
      evaluation_lock_id = NULL,
      evaluation_lock_until = NULL,
      updated_at = ?
     WHERE id = ? AND status = 'active'`
  )
    .bind(
      nextPercentage,
      nextStatus,
      nextHealthState,
      clearDegradationAlert ? 1 : 0,
      deployment.id || rollout.cf_deployment_id,
      rollbackReason,
      now,
      rollout.id
    )
    .run();

  if (Number(updateRes.meta?.changes ?? 0) === 0) {
    throw new Error('Canary rollout state changed concurrently; retry if rollout is still active');
  }

  await recordAuditLog(env, {
    organizationId: params.organizationId,
    actorUserId: params.userId || undefined,
    action: `canary.${params.action}`,
    resourceType: 'worker_canary_rollout',
    resourceId: rollout.id,
    status: 'success',
    details: {
      scriptName: rollout.script_name,
      canaryPercentage: nextPercentage,
      reason: rollbackReason,
      automated: !params.userId,
    },
  });

  return {
    id: rollout.id,
    status: nextStatus,
    canaryPercentage: nextPercentage,
    cfDeploymentId: deployment.id,
  };
}

export interface CanaryHealthEvaluationResult {
  rolloutId: string;
  source: 'simulation' | 'proxy_logs' | 'analytics';
  totalRequests: number;
  errorCount: number;
  errorRatePercent: number;
  thresholdPercent: number;
  minSamples: number;
  healthState: 'healthy' | 'degraded' | 'insufficient_data' | 'rolled_back';
  autoRolledBack: boolean;
  degradationAlertSent?: boolean;
  recoveredAlertSent?: boolean;
  skippedReason?: 'analytics_unavailable' | 'insufficient_samples';
  attributionNote?: string;
  reason?: string;
}

export async function evaluateCanaryHealth(
  env: WorkerEnv,
  params: {
    organizationId: string;
    userId?: string;
    rolloutId: string;
    simulatedErrorRate?: number;
    minSamples?: number;
  }
): Promise<CanaryHealthEvaluationResult> {
  const rollout = await env.DB.prepare(
    `SELECT * FROM worker_canary_rollouts WHERE id = ? AND organization_id = ?`
  )
    .bind(params.rolloutId, params.organizationId)
    .first<CanaryRolloutRow>();

  if (!rollout) {
    throw new Error('Canary rollout not found');
  }

  const account = await env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(rollout.cloudflare_account_id, params.organizationId)
    .first<CloudflareAccountRow>();

  if (!account) {
    throw new Error('Cloudflare account not found');
  }

  let totalRequests = 0;
  let errorCount = 0;
  let source: 'simulation' | 'proxy_logs' | 'analytics' = 'analytics';
  let metricsUnavailable = false;
  let attributionNote: string | undefined;

  if (typeof params.simulatedErrorRate === 'number') {
    source = 'simulation';
    totalRequests = 100;
    errorCount = Math.round(Math.max(0, Math.min(100, params.simulatedErrorRate)));
  } else if (rollout.linked_proxy_mapping_id) {
    source = 'proxy_logs';
    attributionNote = 'Evaluated from worker_proxy_logs recorded since rollout start for the linked proxy mapping.';
    const row = await env.DB.prepare(
      `SELECT
        COUNT(*) AS total,
        SUM(CASE WHEN response_status >= 500 THEN 1 ELSE 0 END) AS errors
       FROM worker_proxy_logs
       WHERE organization_id = ? AND mapping_id = ? AND created_at >= ?`
    )
      .bind(params.organizationId, rollout.linked_proxy_mapping_id, rollout.created_at)
      .first<{ total: number; errors: number }>();
    totalRequests = row?.total ?? 0;
    errorCount = row?.errors ?? 0;
  } else {
    source = 'analytics';
    attributionNote =
      'Cloudflare Worker Analytics aggregates error counts across script versions rather than per-version splits when no proxy mapping is linked.';
    try {
      const token = await resolveAccountToken(env, account);
      const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });
      const until = new Date();
      const rolloutCreatedMs = Date.parse(rollout.created_at);
      const windowStartMs = Number.isFinite(rolloutCreatedMs)
        ? Math.max(rolloutCreatedMs, until.getTime() - 60 * 60 * 1000)
        : until.getTime() - 60 * 60 * 1000;
      const since = new Date(Math.min(windowStartMs, until.getTime() - 1000));
      const analytics = await cf.queryWorkerAnalytics(token, account.cf_account_id, {
        scriptName: rollout.script_name,
        sinceIso: since.toISOString(),
        untilIso: until.toISOString(),
      });
      for (const b of analytics.buckets) {
        totalRequests += b.requests;
        errorCount += b.errors;
      }
    } catch {
      metricsUnavailable = true;
      totalRequests = 0;
      errorCount = 0;
    }
  }

  const minSamples =
    source === 'simulation'
      ? 1
      : Math.max(1, Number.isFinite(params.minSamples) ? Number(params.minSamples) : DEFAULT_CANARY_MIN_SAMPLES);
  const errorRatePercent =
    totalRequests > 0 ? Number(((errorCount / totalRequests) * 100).toFixed(2)) : 0;
  const now = new Date().toISOString();

  if (metricsUnavailable || totalRequests < minSamples) {
    await env.DB.prepare(
      `UPDATE worker_canary_rollouts SET
        last_evaluated_at = ?,
        last_metric_source = ?,
        last_error_rate_percent = ?,
        last_sample_count = ?,
        health_state = 'insufficient_data',
        updated_at = ?
       WHERE id = ?`
    )
      .bind(now, source, metricsUnavailable ? null : errorRatePercent, totalRequests, now, rollout.id)
      .run();

    return {
      rolloutId: rollout.id,
      source,
      totalRequests,
      errorCount,
      errorRatePercent,
      thresholdPercent: rollout.error_threshold_percent,
      minSamples,
      healthState: 'insufficient_data',
      autoRolledBack: false,
      skippedReason: metricsUnavailable ? 'analytics_unavailable' : 'insufficient_samples',
      attributionNote,
    };
  }

  const exceeded =
    rollout.status === 'active' &&
    rollout.auto_rollback_enabled === 1 &&
    errorRatePercent >= rollout.error_threshold_percent;

  if (exceeded) {
    const reason = `Auto-rollback triggered: observed ${errorRatePercent}% error rate (${errorCount}/${totalRequests} via ${source}) exceeded threshold ${rollout.error_threshold_percent}%`;
    try {
      await updateCanaryRollout(env, {
        organizationId: params.organizationId,
        userId: params.userId,
        rolloutId: rollout.id,
        action: 'rollback',
        reason,
      });
    } catch (err) {
      throw new Error(redactSecrets(err instanceof Error ? err.message : 'Auto-rollback failed'));
    }

    await env.DB.prepare(
      `UPDATE worker_canary_rollouts SET
        last_evaluated_at = ?,
        last_metric_source = ?,
        last_error_rate_percent = ?,
        last_sample_count = ?,
        health_state = 'rolled_back',
        updated_at = ?
       WHERE id = ?`
    )
      .bind(now, source, errorRatePercent, totalRequests, now, rollout.id)
      .run();

    await dispatchAlertEvent(env, {
      organizationId: params.organizationId,
      eventType: 'canary.auto_rollback',
      severity: 'critical',
      title: `Canary Auto-Rollback: ${rollout.script_name}`,
      summary: reason,
      details: {
        scriptName: rollout.script_name,
        accountName: account.account_name,
        source,
        totalRequests,
        errorCount,
        errorRatePercent,
        thresholdPercent: rollout.error_threshold_percent,
        restoredVersion: rollout.stable_version_id,
      },
    });

    return {
      rolloutId: rollout.id,
      source,
      totalRequests,
      errorCount,
      errorRatePercent,
      thresholdPercent: rollout.error_threshold_percent,
      minSamples,
      healthState: 'rolled_back',
      autoRolledBack: true,
      attributionNote,
      reason,
    };
  }

  const warningThreshold = Number((rollout.error_threshold_percent * 0.5).toFixed(2));
  const isDegraded = rollout.status === 'active' && errorRatePercent >= warningThreshold;

  if (isDegraded) {
    const shouldEmitWarning = !rollout.degradation_alert_sent_at;
    await env.DB.prepare(
      `UPDATE worker_canary_rollouts SET
        last_evaluated_at = ?,
        last_metric_source = ?,
        last_error_rate_percent = ?,
        last_sample_count = ?,
        health_state = 'degraded',
        degradation_alert_sent_at = COALESCE(degradation_alert_sent_at, ?),
        updated_at = ?
       WHERE id = ?`
    )
      .bind(now, source, errorRatePercent, totalRequests, now, now, rollout.id)
      .run();

    if (shouldEmitWarning) {
      await dispatchAlertEvent(env, {
        organizationId: params.organizationId,
        eventType: 'canary.degraded',
        severity: 'warning',
        title: `Canary Elevated Errors: ${rollout.script_name}`,
        summary: `Observed ${errorRatePercent}% error rate (${errorCount}/${totalRequests} via ${source}), approaching ${rollout.error_threshold_percent}% auto-rollback threshold.`,
        details: {
          scriptName: rollout.script_name,
          accountName: account.account_name,
          source,
          totalRequests,
          errorCount,
          errorRatePercent,
          warningThresholdPercent: warningThreshold,
          thresholdPercent: rollout.error_threshold_percent,
        },
      });
    }

    return {
      rolloutId: rollout.id,
      source,
      totalRequests,
      errorCount,
      errorRatePercent,
      thresholdPercent: rollout.error_threshold_percent,
      minSamples,
      healthState: 'degraded',
      autoRolledBack: false,
      degradationAlertSent: shouldEmitWarning,
      attributionNote,
    };
  }

  const wasDegraded = Boolean(rollout.degradation_alert_sent_at) || rollout.health_state === 'degraded';
  await env.DB.prepare(
    `UPDATE worker_canary_rollouts SET
      last_evaluated_at = ?,
      last_metric_source = ?,
      last_error_rate_percent = ?,
      last_sample_count = ?,
      health_state = 'healthy',
      degradation_alert_sent_at = NULL,
      updated_at = ?
     WHERE id = ?`
  )
    .bind(now, source, errorRatePercent, totalRequests, now, rollout.id)
    .run();

  if (wasDegraded) {
    await dispatchAlertEvent(env, {
      organizationId: params.organizationId,
      eventType: 'canary.recovered',
      severity: 'info',
      title: `Canary Recovered: ${rollout.script_name}`,
      summary: `Canary error rate returned to healthy range (${errorRatePercent}% across ${totalRequests} requests via ${source}).`,
      details: {
        scriptName: rollout.script_name,
        accountName: account.account_name,
        source,
        totalRequests,
        errorCount,
        errorRatePercent,
      },
    });
  }

  return {
    rolloutId: rollout.id,
    source,
    totalRequests,
    errorCount,
    errorRatePercent,
    thresholdPercent: rollout.error_threshold_percent,
    minSamples,
    healthState: 'healthy',
    autoRolledBack: false,
    recoveredAlertSent: wasDegraded,
    attributionNote,
  };
}

export async function evaluateActiveCanaryRollouts(
  env: WorkerEnv,
  options?: { limit?: number; cooldownSeconds?: number; minSamples?: number }
): Promise<{
  checked: number;
  evaluated: number;
  rolledBack: number;
  degraded: number;
  recovered: number;
  skippedLowSample: number;
  skippedLocked: number;
  failed: number;
}> {
  const limit = Math.max(1, Math.min(20, options?.limit ?? 20));
  const cooldownSeconds = Math.max(0, options?.cooldownSeconds ?? 120);
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const cutoffIso = new Date(nowMs - cooldownSeconds * 1000).toISOString();

  const candidates = await env.DB.prepare(
    `SELECT id, organization_id
     FROM worker_canary_rollouts
     WHERE status = 'active'
       AND (last_evaluated_at IS NULL OR last_evaluated_at <= ?)
       AND (evaluation_lock_until IS NULL OR evaluation_lock_until <= ?)
     ORDER BY COALESCE(last_evaluated_at, '') ASC, created_at ASC
     LIMIT ?`
  )
    .bind(cutoffIso, nowIso, limit)
    .all<{ id: string; organization_id: string }>();

  const summary = {
    checked: candidates.results.length,
    evaluated: 0,
    rolledBack: 0,
    degraded: 0,
    recovered: 0,
    skippedLowSample: 0,
    skippedLocked: 0,
    failed: 0,
  };

  for (const candidate of candidates.results) {
    const lockId = generateUuid();
    const lockNowIso = new Date().toISOString();
    const lockUntilIso = new Date(Date.now() + 90_000).toISOString();

    const lockRes = await env.DB.prepare(
      `UPDATE worker_canary_rollouts
       SET evaluation_lock_id = ?, evaluation_lock_until = ?, updated_at = ?
       WHERE id = ? AND status = 'active'
         AND (evaluation_lock_until IS NULL OR evaluation_lock_until <= ?)`
    )
      .bind(lockId, lockUntilIso, lockNowIso, candidate.id, lockNowIso)
      .run();

    if (Number(lockRes.meta?.changes ?? 0) === 0) {
      summary.skippedLocked++;
      continue;
    }

    try {
      const outcome = await evaluateCanaryHealth(env, {
        organizationId: candidate.organization_id,
        rolloutId: candidate.id,
        minSamples: options?.minSamples,
      });
      summary.evaluated++;
      if (outcome.autoRolledBack) summary.rolledBack++;
      else if (outcome.healthState === 'degraded') summary.degraded++;
      else if (outcome.recoveredAlertSent) summary.recovered++;
      else if (outcome.healthState === 'insufficient_data') summary.skippedLowSample++;
    } catch (err) {
      summary.failed++;
      console.error(
        '[Scheduled Canary Evaluation Error]',
        candidate.id,
        redactSecrets(err instanceof Error ? err.message : String(err))
      );
    } finally {
      await env.DB.prepare(
        `UPDATE worker_canary_rollouts
         SET evaluation_lock_id = NULL, evaluation_lock_until = NULL
         WHERE id = ? AND evaluation_lock_id = ?`
      )
        .bind(candidate.id, lockId)
        .run()
        .catch(() => undefined);
    }
  }

  return summary;
}
