import { redactSecrets } from '../crypto';
import type { WorkerEnv } from '../types';

export interface AuthCleanupOptions {
  now?: Date;
  batchSize?: number;
  maxBatchesPerTable?: number;
  loginHistoryRetentionDays?: number;
}

export interface AuthCleanupTableResult {
  table: string;
  deleted: number;
  batches: number;
  error?: string;
}

export interface AuthCleanupReport {
  ranAt: string;
  batchSize: number;
  loginHistoryRetentionDays: number;
  totalDeleted: number;
  tables: AuthCleanupTableResult[];
}

function resolveRetentionDays(env: WorkerEnv, override?: number): number {
  if (typeof override === 'number' && Number.isFinite(override)) {
    return Math.max(7, Math.min(3650, Math.floor(override)));
  }
  const procVal = typeof process !== 'undefined' ? process.env?.AUTH_LOGIN_HISTORY_RETENTION_DAYS : undefined;
  const raw = env.AUTH_LOGIN_HISTORY_RETENTION_DAYS ?? procVal;
  if (raw !== undefined && String(raw).trim() !== '') {
    const parsed = Number(raw);
    if (Number.isFinite(parsed)) {
      return Math.max(7, Math.min(3650, Math.floor(parsed)));
    }
  }
  return 90;
}

async function deleteInBoundedBatches(
  runBatch: () => Promise<number>,
  batchSize: number,
  maxBatches: number
): Promise<{ deleted: number; batches: number }> {
  let total = 0;
  let batches = 0;
  for (let i = 0; i < maxBatches; i++) {
    const changes = await runBatch();
    batches += 1;
    total += changes;
    if (changes < batchSize) {
      break;
    }
  }
  return { deleted: total, batches };
}

/**
 * Performs bounded, index-friendly retention cleanup across transient auth, session,
 * challenge, token, rate-limit, and aged login-history tables.
 * Preserves active unexpired/unconsumed records and tolerates isolated table failures.
 */
export async function cleanupExpiredAuthRecords(
  env: WorkerEnv,
  options?: AuthCleanupOptions
): Promise<AuthCleanupReport> {
  const nowDate = options?.now ?? new Date();
  const nowMs = nowDate.getTime();
  const nowIso = nowDate.toISOString();
  const nowEpochSec = Math.floor(nowMs / 1000);

  const batchSize = Math.max(1, Math.min(2000, Math.floor(options?.batchSize ?? 500)));
  const maxBatches = Math.max(1, Math.min(50, Math.floor(options?.maxBatchesPerTable ?? 10)));
  const loginHistoryRetentionDays = resolveRetentionDays(env, options?.loginHistoryRetentionDays);
  if (!env?.DB) {
    return {
      ranAt: nowIso,
      batchSize,
      loginHistoryRetentionDays,
      totalDeleted: 0,
      tables: [],
    };
  }
  const loginHistoryCutoffIso = new Date(nowMs - loginHistoryRetentionDays * 24 * 60 * 60 * 1000).toISOString();

  const jobs: Array<{ table: string; executeBatch: () => Promise<number> }> = [
    {
      table: 'webauthn_challenges',
      executeBatch: async () => {
        const res = await env.DB.prepare(
          `DELETE FROM webauthn_challenges
           WHERE id IN (
             SELECT id FROM webauthn_challenges
             WHERE expires_at <= ? OR consumed_at IS NOT NULL
             ORDER BY expires_at ASC
             LIMIT ?
           )`
        )
          .bind(nowIso, batchSize)
          .run();
        return Number(res.meta?.changes ?? 0);
      },
    },
    {
      table: 'email_verifications',
      executeBatch: async () => {
        const res = await env.DB.prepare(
          `DELETE FROM email_verifications
           WHERE id IN (
             SELECT id FROM email_verifications
             WHERE expires_at <= ? OR verified_at IS NOT NULL
             ORDER BY expires_at ASC
             LIMIT ?
           )`
        )
          .bind(nowIso, batchSize)
          .run();
        return Number(res.meta?.changes ?? 0);
      },
    },
    {
      table: 'password_resets',
      executeBatch: async () => {
        const res = await env.DB.prepare(
          `DELETE FROM password_resets
           WHERE id IN (
             SELECT id FROM password_resets
             WHERE expires_at <= ? OR used_at IS NOT NULL
             ORDER BY expires_at ASC
             LIMIT ?
           )`
        )
          .bind(nowIso, batchSize)
          .run();
        return Number(res.meta?.changes ?? 0);
      },
    },
    {
      table: 'sessions',
      executeBatch: async () => {
        const res = await env.DB.prepare(
          `DELETE FROM sessions
           WHERE id IN (
             SELECT id FROM sessions
             WHERE expires_at <= ?
                OR (idle_expires_at IS NOT NULL AND idle_expires_at <= ?)
                OR revoked_at IS NOT NULL
             ORDER BY expires_at ASC
             LIMIT ?
           )`
        )
          .bind(nowIso, nowIso, batchSize)
          .run();
        return Number(res.meta?.changes ?? 0);
      },
    },
    {
      table: 'oauth_states',
      executeBatch: async () => {
        const res = await env.DB.prepare(
          `DELETE FROM oauth_states
           WHERE id IN (
             SELECT id FROM oauth_states
             WHERE expires_at <= ? OR consumed_at IS NOT NULL
             ORDER BY expires_at ASC
             LIMIT ?
           )`
        )
          .bind(nowIso, batchSize)
          .run();
        return Number(res.meta?.changes ?? 0);
      },
    },
    {
      table: 'user_oauth_states',
      executeBatch: async () => {
        const res = await env.DB.prepare(
          `DELETE FROM user_oauth_states
           WHERE id IN (
             SELECT id FROM user_oauth_states
             WHERE expires_at <= ? OR consumed_at IS NOT NULL
             ORDER BY expires_at ASC
             LIMIT ?
           )`
        )
          .bind(nowIso, batchSize)
          .run();
        return Number(res.meta?.changes ?? 0);
      },
    },
    {
      table: 'rate_limits',
      executeBatch: async () => {
        const res = await env.DB.prepare(
          `DELETE FROM rate_limits
           WHERE rowid IN (
             SELECT rowid FROM rate_limits
             WHERE expires_at <= ?
             ORDER BY expires_at ASC
             LIMIT ?
           )`
        )
          .bind(nowEpochSec, batchSize)
          .run();
        return Number(res.meta?.changes ?? 0);
      },
    },
    {
      table: 'login_history',
      executeBatch: async () => {
        const res = await env.DB.prepare(
          `DELETE FROM login_history
           WHERE id IN (
             SELECT id FROM login_history
             WHERE created_at < ?
             ORDER BY created_at ASC
             LIMIT ?
           )`
        )
          .bind(loginHistoryCutoffIso, batchSize)
          .run();
        return Number(res.meta?.changes ?? 0);
      },
    },
  ];

  const tables: AuthCleanupTableResult[] = [];
  let totalDeleted = 0;

  for (const job of jobs) {
    try {
      const outcome = await deleteInBoundedBatches(job.executeBatch, batchSize, maxBatches);
      totalDeleted += outcome.deleted;
      tables.push({ table: job.table, deleted: outcome.deleted, batches: outcome.batches });
    } catch (err) {
      tables.push({
        table: job.table,
        deleted: 0,
        batches: 0,
        error: redactSecrets(err instanceof Error ? err.message : 'Cleanup failed'),
      });
    }
  }

  return {
    ranAt: nowIso,
    batchSize,
    loginHistoryRetentionDays,
    totalDeleted,
    tables,
  };
}

export interface OperationalCleanupOptions {
  now?: Date;
  batchSize?: number;
  maxBatchesPerTable?: number;
  operationalRetentionDays?: number;
  webhookRetentionDays?: number;
  proxyLogRetentionDays?: number;
}

export interface OperationalCleanupReport {
  ranAt: string;
  skippedDueToIncidentHold: boolean;
  batchSize: number;
  operationalRetentionDays: number;
  webhookRetentionDays: number;
  proxyLogRetentionDays: number;
  totalDeleted: number;
  tables: AuthCleanupTableResult[];
}

function resolveEnvIntDays(
  envValue: string | undefined,
  procKey: string,
  override: number | undefined,
  defaultDays: number,
  minDays = 1
): number {
  if (typeof override === 'number' && Number.isFinite(override)) {
    return Math.max(minDays, Math.min(3650, Math.floor(override)));
  }
  const procVal = typeof process !== 'undefined' ? process.env?.[procKey] : undefined;
  const raw = envValue ?? procVal;
  if (raw !== undefined && String(raw).trim() !== '') {
    const parsed = Number(raw);
    if (Number.isFinite(parsed)) {
      return Math.max(minDays, Math.min(3650, Math.floor(parsed)));
    }
  }
  return defaultDays;
}

/**
 * Bounded retention cleanup for operational logs, webhook deliveries, completed deployment
 * attempts, proxy logs, expired tail sessions, and read notifications (F-24).
 * Refuses deletions while INCIDENT_RETENTION_HOLD='true'.
 */
export async function cleanupExpiredOperationalRecords(
  env: WorkerEnv,
  options?: OperationalCleanupOptions
): Promise<OperationalCleanupReport> {
  const nowDate = options?.now ?? new Date();
  const nowMs = nowDate.getTime();
  const nowIso = nowDate.toISOString();
  const batchSize = Math.max(1, Math.min(2000, Math.floor(options?.batchSize ?? 500)));
  const maxBatches = Math.max(1, Math.min(50, Math.floor(options?.maxBatchesPerTable ?? 10)));

  const operationalRetentionDays = resolveEnvIntDays(
    env.OPERATIONAL_RETENTION_DAYS,
    'OPERATIONAL_RETENTION_DAYS',
    options?.operationalRetentionDays,
    30,
    7
  );
  const webhookRetentionDays = resolveEnvIntDays(
    env.WEBHOOK_RETENTION_DAYS,
    'WEBHOOK_RETENTION_DAYS',
    options?.webhookRetentionDays,
    14,
    1
  );
  const proxyLogRetentionDays = resolveEnvIntDays(
    env.PROXY_LOG_RETENTION_DAYS,
    'PROXY_LOG_RETENTION_DAYS',
    options?.proxyLogRetentionDays,
    30,
    1
  );

  const procHold = typeof process !== 'undefined' ? process.env?.INCIDENT_RETENTION_HOLD : undefined;
  const incidentHold =
    (env.INCIDENT_RETENTION_HOLD ?? procHold)?.trim().toLowerCase() === 'true';

  if (incidentHold || !env?.DB) {
    return {
      ranAt: nowIso,
      skippedDueToIncidentHold: incidentHold,
      batchSize,
      operationalRetentionDays,
      webhookRetentionDays,
      proxyLogRetentionDays,
      totalDeleted: 0,
      tables: [],
    };
  }

  const operationalCutoffIso = new Date(nowMs - operationalRetentionDays * 86_400_000).toISOString();
  const webhookCutoffIso = new Date(nowMs - webhookRetentionDays * 86_400_000).toISOString();
  const proxyLogCutoffIso = new Date(nowMs - proxyLogRetentionDays * 86_400_000).toISOString();

  const jobs: Array<{ table: string; executeBatch: () => Promise<number> }> = [
    {
      table: 'git_webhook_deliveries',
      executeBatch: async () => {
        const res = await env.DB.prepare(
          `DELETE FROM git_webhook_deliveries
           WHERE id IN (
             SELECT id FROM git_webhook_deliveries
             WHERE processed_at < ?
             ORDER BY processed_at ASC
             LIMIT ?
           )`
        )
          .bind(webhookCutoffIso, batchSize)
          .run();
        return Number(res.meta?.changes ?? 0);
      },
    },
    {
      table: 'alert_deliveries',
      executeBatch: async () => {
        const res = await env.DB.prepare(
          `DELETE FROM alert_deliveries
           WHERE id IN (
             SELECT id FROM alert_deliveries
             WHERE created_at < ?
             ORDER BY created_at ASC
             LIMIT ?
           )`
        )
          .bind(operationalCutoffIso, batchSize)
          .run();
        return Number(res.meta?.changes ?? 0);
      },
    },
    {
      table: 'worker_proxy_logs',
      executeBatch: async () => {
        const res = await env.DB.prepare(
          `DELETE FROM worker_proxy_logs
           WHERE id IN (
             SELECT id FROM worker_proxy_logs
             WHERE created_at < ?
             ORDER BY created_at ASC
             LIMIT ?
           )`
        )
          .bind(proxyLogCutoffIso, batchSize)
          .run();
        return Number(res.meta?.changes ?? 0);
      },
    },
    {
      table: 'deployment_attempts',
      executeBatch: async () => {
        const res = await env.DB.prepare(
          `DELETE FROM deployment_attempts
           WHERE id IN (
             SELECT da.id FROM deployment_attempts da
             JOIN deployments d ON d.id = da.deployment_id
             WHERE da.started_at < ?
               AND d.status IN ('Success', 'Failed', 'Cancelled')
             ORDER BY da.started_at ASC
             LIMIT ?
           )`
        )
          .bind(operationalCutoffIso, batchSize)
          .run();
        return Number(res.meta?.changes ?? 0);
      },
    },
    {
      table: 'worker_tail_sessions',
      executeBatch: async () => {
        const res = await env.DB.prepare(
          `DELETE FROM worker_tail_sessions
           WHERE id IN (
             SELECT id FROM worker_tail_sessions
             WHERE expires_at <= ? OR (status = 'closed' AND created_at < ?)
             ORDER BY expires_at ASC
             LIMIT ?
           )`
        )
          .bind(nowIso, operationalCutoffIso, batchSize)
          .run();
        return Number(res.meta?.changes ?? 0);
      },
    },
    {
      table: 'notifications',
      executeBatch: async () => {
        const res = await env.DB.prepare(
          `DELETE FROM notifications
           WHERE id IN (
             SELECT id FROM notifications
             WHERE read_at IS NOT NULL AND created_at < ?
             ORDER BY created_at ASC
             LIMIT ?
           )`
        )
          .bind(operationalCutoffIso, batchSize)
          .run();
        return Number(res.meta?.changes ?? 0);
      },
    },
    {
      table: 'application_health_checks',
      executeBatch: async () => {
        const res = await env.DB.prepare(
          `DELETE FROM application_health_checks
           WHERE id IN (
             SELECT id FROM application_health_checks
             WHERE checked_at < ?
             ORDER BY checked_at ASC
             LIMIT ?
           )`
        )
          .bind(operationalCutoffIso, batchSize)
          .run();
        return Number(res.meta?.changes ?? 0);
      },
    },
    {
      table: 'monitoring_incidents',
      executeBatch: async () => {
        const res = await env.DB.prepare(
          `DELETE FROM monitoring_incidents
           WHERE id IN (
             SELECT id FROM monitoring_incidents
             WHERE status = 'resolved' AND COALESCE(resolved_at, updated_at) < ?
             ORDER BY COALESCE(resolved_at, updated_at) ASC
             LIMIT ?
           )`
        )
          .bind(operationalCutoffIso, batchSize)
          .run();
        return Number(res.meta?.changes ?? 0);
      },
    },
  ];

  const tables: AuthCleanupTableResult[] = [];
  let totalDeleted = 0;

  for (const job of jobs) {
    try {
      const outcome = await deleteInBoundedBatches(job.executeBatch, batchSize, maxBatches);
      totalDeleted += outcome.deleted;
      tables.push({ table: job.table, deleted: outcome.deleted, batches: outcome.batches });
    } catch (err) {
      tables.push({
        table: job.table,
        deleted: 0,
        batches: 0,
        error: redactSecrets(err instanceof Error ? err.message : 'Operational cleanup failed'),
      });
    }
  }

  return {
    ranAt: nowIso,
    skippedDueToIncidentHold: false,
    batchSize,
    operationalRetentionDays,
    webhookRetentionDays,
    proxyLogRetentionDays,
    totalDeleted,
    tables,
  };
}
