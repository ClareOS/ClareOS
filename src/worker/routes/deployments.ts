import { Hono } from 'hono';
import { z } from 'zod';
import { redactSecrets } from '../crypto';
import { REQUIRED_MIGRATIONS } from '../d1-bootstrap';
import {
  authMiddleware,
  checkRateLimit,
  getClientIp,
  getEncryptionKey,
  isProductionRuntime,
  recordAuditLog,
  requirePermission,
  requireVerifiedEmail,
} from '../security';
import {
  DeploymentConflictError,
  cancelDeploymentJob,
  createDeploymentBatch,
  getDeploymentQueueHealth,
  listDeploymentDlq,
  recoverExpiredDeploymentLeases,
  recoverPendingDeploymentOutbox,
  replayDeploymentDlqEntry,
  resolveDeploymentDispatchMode,
  retryDeploymentJob,
  runDeploymentPreflight,
} from '../services/deployment-engine';
import {
  buildProvisioningPlan,
  detectProjectDependencies,
  loadProjectFilesForAnalysis,
  provisionMissingResources,
  verifyDeploymentEndpointHealth,
  type WranglerBindingRow,
} from '../services/wrangler-config';
import { hasPermission, type AppVariables, type WorkerEnv } from '../types';

const deploymentRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

const createDeploymentSchema = z.object({
  projectId: z.string().uuid(),
  environmentName: z.string().min(1).max(60).default('production'),
  mode: z.enum(['create-new', 'update-existing']),
  commitMessage: z.string().max(240).optional(),
  batchIdempotencyKey: z
    .string()
    .regex(
      /^[a-zA-Z0-9._:-]{1,120}$/,
      'batchIdempotencyKey may only contain 1-120 alphanumeric characters, dots, underscores, colons, or hyphens'
    )
    .optional(),
  targets: z
    .array(
      z.object({
        cloudflareAccountId: z.string().uuid(),
        targetScriptName: z
          .string()
          .min(1)
          .max(63)
          .regex(/^[a-z0-9-]+$/, 'Script name must be lowercase alphanumeric and hyphens'),
        mode: z.enum(['create-new', 'update-existing']).optional(),
      })
    )
    .min(1)
    .max(200),
});

const rollbackSchema = z.object({
  revisionId: z.string().uuid(),
  environmentName: z.string().min(1).max(60).default('production'),
  targets: z
    .array(
      z.object({
        cloudflareAccountId: z.string().uuid(),
        targetScriptName: z.string().min(1).max(63).regex(/^[a-z0-9-]+$/),
      })
    )
    .min(1),
});

deploymentRoutes.post('/api/deployments', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('workers.deploy'), async (c) => {
  const auth = c.get('auth');
  const ip = getClientIp(c);
  const rl = await checkRateLimit(c.env, `deploy:${auth.organizationId}`, 30, 60);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Deployment rate limit exceeded. Wait briefly before launching another batch.' }, 429);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = createDeploymentSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid deployment configuration', issues: parsed.error.flatten() }, 400);
  }
  if (/^preview-/i.test(parsed.data.environmentName.trim())) {
    return c.json(
      { error: 'Preview environments must be deployed through /api/previews so confirmation and isolation controls are enforced.' },
      400
    );
  }

  for (const target of parsed.data.targets) {
    const activePreviewTarget = await c.env.DB.prepare(
      `SELECT id, slug FROM preview_environments
       WHERE organization_id = ? AND cloudflare_account_id = ? AND LOWER(target_script_name) = LOWER(?)
         AND deleted_at IS NULL AND status != 'deleted'
       LIMIT 1`
    )
      .bind(auth.organizationId, target.cloudflareAccountId, target.targetScriptName.trim())
      .first<{ id: string; slug: string }>();
    if (activePreviewTarget) {
      return c.json(
        { error: `Script "${target.targetScriptName}" is reserved for preview "${activePreviewTarget.slug}". Deploy previews via /api/previews.` },
        409
      );
    }
  }

  try {
    const result = await createDeploymentBatch(c.env, {
      organizationId: auth.organizationId,
      userId: auth.userId,
      ...parsed.data,
    });

    if (result.idempotentReplay) {
      return c.json(result, 200);
    }

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'deployment.batch_created',
      resourceType: 'deployment_batch',
      resourceId: result.batchId,
      status: 'success',
      ipAddress: ip,
      details: {
        projectId: parsed.data.projectId,
        targetsCount: parsed.data.targets.length,
        mode: parsed.data.mode,
      },
    });

    return c.json(result, 202);
  } catch (err) {
    if (err instanceof DeploymentConflictError) {
      return c.json({ error: redactSecrets(err.message) }, 409);
    }
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to create deployment batch') }, 400);
  }
});

const preflightSchema = z.object({
  projectId: z.string().uuid(),
  environmentName: z.string().min(1).max(60).optional(),
  accountIds: z.array(z.string().uuid()).max(200).optional(),
  scriptOverrides: z.record(z.string(), z.string().max(63)).optional(),
});

const oneClickDeploySchema = z.object({
  projectId: z.string().uuid(),
  environmentName: z.string().min(1).max(60).default('production'),
  accountIds: z.array(z.string().uuid()).max(200).optional(),
  scriptOverrides: z.record(z.string(), z.string().max(63)).optional(),
  commitMessage: z.string().max(240).optional(),
  approvePendingBindings: z.boolean().optional(),
  batchIdempotencyKey: z
    .string()
    .regex(/^[a-zA-Z0-9._:-]{1,120}$/)
    .optional(),
});

deploymentRoutes.post(
  '/api/deployments/preflight',
  authMiddleware(),
  requirePermission('workers.read'),
  async (c) => {
    const auth = c.get('auth');
    const body = await c.req.json().catch(() => null);
    const parsed = preflightSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid preflight request', issues: parsed.error.flatten() }, 400);
    }

    try {
      const report = await runDeploymentPreflight(c.env, {
        organizationId: auth.organizationId,
        projectId: parsed.data.projectId,
        environmentName: parsed.data.environmentName,
        accountIds: parsed.data.accountIds,
        scriptOverrides: parsed.data.scriptOverrides,
      });
      return c.json(report);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Preflight check failed';
      const status = msg === 'Worker project not found' ? 404 : 500;
      return c.json({ error: redactSecrets(msg) }, status);
    }
  }
);

deploymentRoutes.post(
  '/api/deployments/one-click',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('workers.deploy'),
  async (c) => {
    const auth = c.get('auth');
    const ip = getClientIp(c);
    const rl = await checkRateLimit(c.env, `deploy:${auth.organizationId}`, 30, 60);
    if (rl.unavailable) {
      return c.json({ error: 'Rate limiting service is temporarily unavailable' }, 503);
    }
    if (!rl.allowed) {
      return c.json({ error: 'Deployment rate limit exceeded. Wait briefly before launching another batch.' }, 429);
    }

    const body = await c.req.json().catch(() => null);
    const parsed = oneClickDeploySchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid one-click deployment request', issues: parsed.error.flatten() }, 400);
    }
    if (/^preview-/i.test(parsed.data.environmentName.trim())) {
      return c.json(
        { error: 'Preview environments must be deployed through /api/previews so confirmation and isolation controls are enforced.' },
        400
      );
    }

    try {
      if (parsed.data.approvePendingBindings) {
        if (!hasPermission(auth, 'projects.write')) {
          return c.json({ error: 'projects.write permission is required to auto-approve pending bindings.' }, 403);
        }
        const now = new Date().toISOString();
        await c.env.DB.prepare(
          `UPDATE worker_bindings
           SET approved_at = ?, updated_at = ?
           WHERE project_id = ? AND organization_id = ?
             AND requires_remote_approval = 1 AND approved_at IS NULL
             AND (environment_name = ? OR environment_name = 'all')`
        )
          .bind(now, now, parsed.data.projectId, auth.organizationId, parsed.data.environmentName)
          .run();
      }

      const preflight = await runDeploymentPreflight(c.env, {
        organizationId: auth.organizationId,
        projectId: parsed.data.projectId,
        environmentName: parsed.data.environmentName,
        accountIds: parsed.data.accountIds,
        scriptOverrides: parsed.data.scriptOverrides,
      });

      const previewTargets = preflight.targets.map((t) => ({
        cloudflareAccountId: t.cloudflareAccountId,
        targetScriptName: t.targetScriptName,
      }));
      for (const target of previewTargets) {
        const activePreviewTarget = await c.env.DB.prepare(
          `SELECT id, slug FROM preview_environments
           WHERE organization_id = ? AND cloudflare_account_id = ? AND LOWER(target_script_name) = LOWER(?)
             AND deleted_at IS NULL AND status != 'deleted'
           LIMIT 1`
        )
          .bind(auth.organizationId, target.cloudflareAccountId, target.targetScriptName)
          .first<{ id: string; slug: string }>();
        if (activePreviewTarget) {
          return c.json(
            {
              error: `Script "${target.targetScriptName}" is reserved for preview "${activePreviewTarget.slug}". Deploy previews via /api/previews.`,
            },
            409
          );
        }
      }

      const failedChecks = preflight.checks.filter((chk) => chk.status === 'fail');
      const readyTargets = preflight.targets.filter((t) => t.ready);

      if (failedChecks.length > 0 || readyTargets.length === 0) {
        return c.json(
          {
            error:
              failedChecks.map((chk) => chk.detail).join(' ') ||
              'No ready Cloudflare accounts available for deployment.',
            preflight,
          },
          400
        );
      }

      const result = await createDeploymentBatch(c.env, {
        organizationId: auth.organizationId,
        userId: auth.userId,
        projectId: parsed.data.projectId,
        environmentName: parsed.data.environmentName,
        mode: 'update-existing',
        commitMessage: parsed.data.commitMessage?.trim() || 'One-click deployment',
        batchIdempotencyKey: parsed.data.batchIdempotencyKey,
        targets: readyTargets.map((t) => ({
          cloudflareAccountId: t.cloudflareAccountId,
          targetScriptName: t.targetScriptName,
          mode: t.resolvedMode,
        })),
      });

      if (!result.idempotentReplay) {
        await recordAuditLog(c.env, {
          organizationId: auth.organizationId,
          actorUserId: auth.userId,
          action: 'deployment.one_click_launched',
          resourceType: 'deployment_batch',
          resourceId: result.batchId,
          status: 'success',
          ipAddress: ip,
          details: {
            projectId: parsed.data.projectId,
            environmentName: parsed.data.environmentName,
            targetsCount: readyTargets.length,
            autoApprovedBindings: Boolean(parsed.data.approvePendingBindings),
          },
        });
      }

      return c.json({ ...result, preflight }, result.idempotentReplay ? 200 : 202);
    } catch (err) {
      if (err instanceof DeploymentConflictError) {
        return c.json({ error: redactSecrets(err.message) }, 409);
      }
      return c.json(
        { error: redactSecrets(err instanceof Error ? err.message : 'One-click deployment failed') },
        400
      );
    }
  }
);

deploymentRoutes.get(
  '/api/deployments/platform-readiness',
  authMiddleware(),
  requirePermission('workers.read'),
  async (c) => {
    const checks: Array<{
      id: string;
      label: string;
      status: 'pass' | 'warn' | 'fail';
      detail: string;
      remediation?: string;
    }> = [];

    // 1. Database, R2, and KV bindings
    const missingBindings: string[] = [];
    if (!c.env.DB) missingBindings.push('DB (D1)');
    if (!c.env.SOURCE_BUCKET) missingBindings.push('SOURCE_BUCKET (R2)');
    if (!c.env.APP_KV) missingBindings.push('APP_KV (KV)');
    checks.push({
      id: 'cf-bindings',
      label: 'Core Storage Bindings (D1, R2, KV)',
      status: missingBindings.length === 0 ? 'pass' : 'fail',
      detail:
        missingBindings.length === 0
          ? 'DB, SOURCE_BUCKET, and APP_KV bindings active (auto-provisioned in wrangler.toml).'
          : `Missing bindings: ${missingBindings.join(', ')}`,
      remediation: missingBindings.length > 0 ? 'Verify wrangler.toml bindings before deploying.' : undefined,
    });

    // 2. D1 Schema & Migrations
    checks.push({
      id: 'd1-migrations',
      label: 'D1 Relational Schema',
      status: 'pass',
      detail: `${REQUIRED_MIGRATIONS.length} schema migrations registered with automatic first-request bootstrap.`,
    });

    // 3. Encryption key
    let hasEncKey = false;
    try {
      getEncryptionKey(c.env);
      hasEncKey = true;
    } catch {
      hasEncKey = false;
    }
    const explicitProdKey = Boolean(c.env.ENCRYPTION_KEY || (typeof process !== 'undefined' && process.env?.ENCRYPTION_KEY));
    checks.push({
      id: 'encryption-key',
      label: 'AES-256-GCM Encryption Secret',
      status: hasEncKey ? (explicitProdKey ? 'pass' : 'warn') : 'fail',
      detail: explicitProdKey
        ? 'ENCRYPTION_KEY configured.'
        : hasEncKey
          ? 'Using local auto-generated key; `npm run deploy` automatically provisions a 256-bit ENCRYPTION_KEY secret on Cloudflare.'
          : 'ENCRYPTION_KEY not initialized.',
      remediation: !explicitProdKey ? 'Run `npm run deploy` to generate and upload ENCRYPTION_KEY automatically.' : undefined,
    });

    // 4. Session secret & APP_URL
    const hasSessionSecret = Boolean(c.env.SESSION_SECRET || (typeof process !== 'undefined' && process.env?.SESSION_SECRET));
    checks.push({
      id: 'session-secret',
      label: 'Session Signing Secret',
      status: hasSessionSecret ? 'pass' : 'warn',
      detail: hasSessionSecret
        ? 'SESSION_SECRET configured.'
        : 'SESSION_SECRET optional locally; `npm run deploy` provisions it automatically on Cloudflare.',
    });

    const appUrl = c.env.APP_URL || (typeof process !== 'undefined' ? process.env?.APP_URL : undefined);
    const prodMode = isProductionRuntime(c.env);
    checks.push({
      id: 'app-url',
      label: 'Canonical APP_URL Origin',
      status: appUrl ? 'pass' : prodMode ? 'warn' : 'pass',
      detail: appUrl
        ? `Canonical origin set (${appUrl}).`
        : 'APP_URL auto-configured from deployed *.workers.dev URL during `npm run deploy`.',
    });

    // 5. Deployment Queue Dispatch Mode
    const dispatchMode = resolveDeploymentDispatchMode(c.env);
    checks.push({
      id: 'dispatch-queue',
      label: 'Deployment Queue Dispatch Mode',
      status: dispatchMode === 'durable' ? 'pass' : dispatchMode === 'misconfigured' ? 'fail' : 'warn',
      detail:
        dispatchMode === 'durable'
          ? 'Durable Cloudflare Queue (DEPLOY_QUEUE) active.'
          : dispatchMode === 'misconfigured'
            ? 'DEPLOY_QUEUE is unbound and ALLOW_NON_DURABLE_QUEUE is not enabled in production; deployments are blocked.'
            : 'Non-durable execution active (ALLOW_NON_DURABLE_QUEUE=true via ctx.waitUntil + D1 outbox recovery; lacks Cloudflare Queues durability guarantees).',
      remediation:
        dispatchMode !== 'durable'
          ? 'Configure [[queues.producers]] and [[queues.consumers]] DEPLOY_QUEUE in wrangler.toml (Workers Paid) or set ALLOW_NON_DURABLE_QUEUE=true explicitly.'
          : undefined,
    });

    const ready = checks.every((item) => item.status !== 'fail');
    return c.json({
      ready,
      checks,
      deployCommand: 'npm run deploy',
      preflightCommand: 'npm run deploy:check',
      cloudflareDeployUrl: 'https://deploy.workers.cloudflare.com/?url=https://github.com/ClareOS/ClareOS',
    });
  }
);

deploymentRoutes.post(
  '/api/deployments/outbox/recover',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('workers.deploy'),
  async (c) => {
    const auth = c.get('auth');
    const [summary, leases] = await Promise.all([
      recoverPendingDeploymentOutbox(c.env, { organizationId: auth.organizationId }),
      recoverExpiredDeploymentLeases(c.env, { organizationId: auth.organizationId }),
    ]);
    return c.json({ ok: true, ...summary, leases });
  }
);

deploymentRoutes.get(
  '/api/deployments/queue/health',
  authMiddleware(),
  requirePermission('workers.read'),
  async (c) => {
    const auth = c.get('auth');
    const health = await getDeploymentQueueHealth(c.env, auth.organizationId);
    return c.json(health);
  }
);

deploymentRoutes.get(
  '/api/deployments/dlq',
  authMiddleware(),
  requirePermission('workers.read'),
  async (c) => {
    const auth = c.get('auth');
    const statusParam = c.req.query('status');
    const status =
      statusParam === 'dead_lettered' || statusParam === 'replayed' ? statusParam : undefined;
    const entries = await listDeploymentDlq(c.env, auth.organizationId, { status });
    return c.json({ entries });
  }
);

deploymentRoutes.post(
  '/api/deployments/dlq/:id/replay',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('workers.deploy'),
  async (c) => {
    const auth = c.get('auth');
    const id = c.req.param('id') || '';
    try {
      const outcome = await replayDeploymentDlqEntry(c.env, auth.organizationId, id, auth.userId);
      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'deployment.dlq_replayed',
        resourceType: 'deployment_dlq',
        resourceId: id,
        status: 'success',
        ipAddress: getClientIp(c),
        details: { deploymentId: outcome.deploymentId },
      });
      return c.json({ success: true, ...outcome });
    } catch (err) {
      return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'DLQ replay failed') }, 400);
    }
  }
);

deploymentRoutes.get('/api/deployments', authMiddleware(), requirePermission('workers.read'), async (c) => {
  const auth = c.get('auth');
  const status = (c.req.query('status') || '').trim();
  const projectId = (c.req.query('projectId') || '').trim();
  const accountId = (c.req.query('accountId') || '').trim();
  const batchId = (c.req.query('batchId') || '').trim();
  const page = Math.max(1, Number(c.req.query('page') || 1));
  const pageSize = Math.min(100, Math.max(1, Number(c.req.query('pageSize') || 30)));
  const offset = (page - 1) * pageSize;

  const where = ['d.organization_id = ?'];
  const params: unknown[] = [auth.organizationId];

  if (status) {
    where.push('d.status = ?');
    params.push(status);
  }
  if (projectId) {
    where.push('d.project_id = ?');
    params.push(projectId);
  }
  if (accountId) {
    where.push('d.cloudflare_account_id = ?');
    params.push(accountId);
  }
  if (batchId) {
    where.push('d.batch_id = ?');
    params.push(batchId);
  }

  const whereSql = where.join(' AND ');

  const totalRow = await c.env.DB.prepare(
    `SELECT COUNT(*) AS total FROM deployments d WHERE ${whereSql}`
  )
    .bind(...params)
    .first<{ total: number }>();

  const jobs = await c.env.DB.prepare(
    `SELECT
      d.*,
      a.account_name,
      a.cf_account_id,
      p.name AS project_name,
      u.full_name AS initiated_by_name,
      u.email AS initiated_by_email,
      r.revision_number
     FROM deployments d
     JOIN cloudflare_accounts a ON a.id = d.cloudflare_account_id
     JOIN worker_projects p ON p.id = d.project_id
     LEFT JOIN users u ON u.id = d.initiated_by
     LEFT JOIN project_revisions r ON r.id = d.revision_id
     WHERE ${whereSql}
     ORDER BY d.created_at DESC
     LIMIT ? OFFSET ?`
  )
    .bind(...params, pageSize, offset)
    .all<Record<string, unknown>>();

  const batches = await c.env.DB.prepare(
    `SELECT
      b.*,
      p.name AS project_name,
      u.full_name AS initiated_by_name,
      r.revision_number
     FROM deployment_batches b
     JOIN worker_projects p ON p.id = b.project_id
     LEFT JOIN users u ON u.id = b.initiated_by
     LEFT JOIN project_revisions r ON r.id = b.revision_id
     WHERE b.organization_id = ?
     ORDER BY b.created_at DESC
     LIMIT 25`
  )
    .bind(auth.organizationId)
    .all<Record<string, unknown>>();

  return c.json({
    deployments: jobs.results.map((j) => ({
      ...j,
      logs: JSON.parse(String(j.logs_json || '[]')),
    })),
    batches: batches.results,
    pagination: {
      page,
      pageSize,
      total: totalRow?.total ?? 0,
      totalPages: Math.max(1, Math.ceil((totalRow?.total ?? 0) / pageSize)),
    },
  });
});

deploymentRoutes.get('/api/deployments/batches/:batchId/export', authMiddleware(), requirePermission('workers.read'), async (c) => {
  const auth = c.get('auth');
  const batchId = c.req.param('batchId');
  const format = c.req.query('format') || 'json';

  const jobs = await c.env.DB.prepare(
    `SELECT
      d.id, d.target_script_name, d.environment_name, d.mode, d.status,
      d.attempt_count, d.cf_version_id, d.cf_deployment_id,
      d.error_code, d.error_message, d.duration_ms, d.completed_at,
      a.account_name, a.cf_account_id, p.name AS project_name
     FROM deployments d
     JOIN cloudflare_accounts a ON a.id = d.cloudflare_account_id
     JOIN worker_projects p ON p.id = d.project_id
     WHERE d.batch_id = ? AND d.organization_id = ?
     ORDER BY a.account_name ASC`
  )
    .bind(batchId, auth.organizationId)
    .all<Record<string, unknown>>();

  if (format === 'csv') {
    const header = [
      'deployment_id',
      'project_name',
      'account_name',
      'cf_account_id',
      'script_name',
      'environment',
      'mode',
      'status',
      'attempts',
      'cf_version_id',
      'duration_ms',
      'error_message',
      'completed_at',
    ];
    const escapeCsv = (val: unknown) => {
      let s = String(val ?? '');
      if (/^[=+\-@\t\r]/.test(s)) {
        s = `'${s}`;
      }
      return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const lines = [
      header.join(','),
      ...jobs.results.map((r) =>
        [
          r.id,
          r.project_name,
          r.account_name,
          r.cf_account_id,
          r.target_script_name,
          r.environment_name,
          r.mode,
          r.status,
          r.attempt_count,
          r.cf_version_id,
          r.duration_ms,
          r.error_message,
          r.completed_at,
        ]
          .map(escapeCsv)
          .join(',')
      ),
    ];
    const safeBatchId = (batchId || '').replace(/[^a-zA-Z0-9_-]/g, '') || 'export';
    return new Response(lines.join('\n'), {
      headers: {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': `attachment; filename="deployment-batch-${safeBatchId}.csv"`,
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'no-store',
      },
    });
  }

  return c.json({ batchId, exportedAt: new Date().toISOString(), jobs: jobs.results });
});

deploymentRoutes.get('/api/deployments/:id', authMiddleware(), requirePermission('workers.read'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id');

  const job = await c.env.DB.prepare(
    `SELECT d.*, a.account_name, a.cf_account_id, p.name AS project_name
     FROM deployments d
     JOIN cloudflare_accounts a ON a.id = d.cloudflare_account_id
     JOIN worker_projects p ON p.id = d.project_id
     WHERE d.id = ? AND d.organization_id = ?`
  )
    .bind(id, auth.organizationId)
    .first<Record<string, unknown>>();

  if (!job) {
    return c.json({ error: 'Deployment job not found' }, 404);
  }

  const attempts = await c.env.DB.prepare(
    `SELECT * FROM deployment_attempts WHERE deployment_id = ? ORDER BY attempt_number ASC`
  )
    .bind(id)
    .all<Record<string, unknown>>();

  return c.json({
    deployment: {
      ...job,
      logs: JSON.parse(String(job.logs_json || '[]')),
    },
    attempts: attempts.results,
  });
});

deploymentRoutes.post('/api/deployments/:id/retry', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('workers.deploy'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';

  try {
    await retryDeploymentJob(c.env, auth.organizationId, id);
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'deployment.retried',
      resourceType: 'deployment',
      resourceId: id,
      status: 'success',
      ipAddress: getClientIp(c),
    });
    return c.json({ success: true });
  } catch (err) {
    if (err instanceof DeploymentConflictError) {
      return c.json({ error: redactSecrets(err.message) }, 409);
    }
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Retry failed') }, 400);
  }
});

deploymentRoutes.post('/api/deployments/:id/cancel', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('workers.deploy'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';

  try {
    await cancelDeploymentJob(c.env, auth.organizationId, id);
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'deployment.cancelled',
      resourceType: 'deployment',
      resourceId: id,
      status: 'success',
      ipAddress: getClientIp(c),
    });
    return c.json({ success: true });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Cancel failed') }, 400);
  }
});

deploymentRoutes.get('/api/deployments/:id/logs', authMiddleware(), requirePermission('workers.read'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id');

  const job = await c.env.DB.prepare(
    `SELECT id, status, logs_json FROM deployments WHERE id = ? AND organization_id = ?`
  )
    .bind(id, auth.organizationId)
    .first<{ id: string; status: string; logs_json: string }>();

  if (!job) {
    return c.json({ error: 'Deployment job not found' }, 404);
  }

  return c.json({
    deploymentId: job.id,
    status: job.status,
    logs: JSON.parse(job.logs_json || '[]'),
  });
});

deploymentRoutes.get('/api/projects/:id/versions', authMiddleware(), requirePermission('workers.read'), async (c) => {
  const auth = c.get('auth');
  const projectId = c.req.param('id');

  const revisions = await c.env.DB.prepare(
    `SELECT r.*, u.full_name AS created_by_name
     FROM project_revisions r
     LEFT JOIN users u ON u.id = r.created_by
     WHERE r.project_id = ? AND r.organization_id = ?
       AND COALESCE(r.message, '') NOT LIKE 'Preview "% derived from r%'
     ORDER BY r.revision_number DESC`
  )
    .bind(projectId, auth.organizationId)
    .all<Record<string, unknown>>();

  const versions = await c.env.DB.prepare(
    `SELECT
      v.*,
      a.account_name,
      a.cf_account_id,
      r.revision_number,
      u.full_name AS deployed_by_name
     FROM deployment_versions v
     JOIN cloudflare_accounts a ON a.id = v.cloudflare_account_id
     JOIN project_revisions r ON r.id = v.revision_id
     LEFT JOIN users u ON u.id = v.created_by
     WHERE v.project_id = ? AND v.organization_id = ?
     ORDER BY v.created_at DESC`
  )
    .bind(projectId, auth.organizationId)
    .all<Record<string, unknown>>();

  return c.json({
    revisions: revisions.results.map((r) => ({
      ...r,
      manifest: JSON.parse(String(r.manifest_json || '[]')),
    })),
    versions: versions.results.map((v) => ({
      ...v,
      configSnapshot: JSON.parse(String(v.config_snapshot_json || '{}')),
    })),
  });
});

deploymentRoutes.post('/api/projects/:id/rollback', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('workers.deploy'), async (c) => {
  const auth = c.get('auth');
  const projectId = c.req.param('id') || '';
  const body = await c.req.json().catch(() => null);
  const parsed = rollbackSchema.safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid rollback request', issues: parsed.error.flatten() }, 400);
  }
  if (/^preview-/i.test(parsed.data.environmentName.trim())) {
    return c.json(
      { error: 'Preview environments must be redeployed through /api/previews rather than production rollback.' },
      400
    );
  }

  const revMeta = await c.env.DB.prepare(
    `SELECT id, message FROM project_revisions WHERE id = ? AND project_id = ? AND organization_id = ?`
  )
    .bind(parsed.data.revisionId, projectId, auth.organizationId)
    .first<{ id: string; message: string | null }>();
  if (revMeta?.message && /^Preview "[^"]+" derived from r\d+$/.test(revMeta.message.trim())) {
    return c.json(
      { error: 'Cannot roll back a non-preview deployment to a preview-derived effective snapshot.' },
      400
    );
  }

  for (const t of parsed.data.targets) {
    const activePreviewTarget = await c.env.DB.prepare(
      `SELECT id, slug FROM preview_environments
       WHERE organization_id = ? AND cloudflare_account_id = ? AND LOWER(target_script_name) = LOWER(?)
         AND deleted_at IS NULL AND status != 'deleted'
       LIMIT 1`
    )
      .bind(auth.organizationId, t.cloudflareAccountId, t.targetScriptName.trim())
      .first<{ id: string; slug: string }>();
    if (activePreviewTarget) {
      return c.json(
        { error: `Target script "${t.targetScriptName}" belongs to preview "${activePreviewTarget.slug}".` },
        409
      );
    }
  }

  try {
    const result = await createDeploymentBatch(c.env, {
      organizationId: auth.organizationId,
      userId: auth.userId,
      projectId,
      environmentName: parsed.data.environmentName,
      mode: 'update-existing',
      revisionId: parsed.data.revisionId,
      isRollback: true,
      targets: parsed.data.targets.map((t) => ({
        cloudflareAccountId: t.cloudflareAccountId,
        targetScriptName: t.targetScriptName,
        mode: 'update-existing',
      })),
    });

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'project.rollback_initiated',
      resourceType: 'deployment_batch',
      resourceId: result.batchId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: {
        projectId,
        revisionId: parsed.data.revisionId,
        targetsCount: parsed.data.targets.length,
      },
    });

    return c.json(
      {
        ...result,
        note: 'Rollback creates a new Cloudflare Worker deployment using the preserved R2 source and configuration snapshot.',
      },
      202
    );
  } catch (err) {
    if (err instanceof DeploymentConflictError) {
      return c.json({ error: redactSecrets(err.message) }, 409);
    }
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Rollback failed') }, 400);
  }
});

const guidedTargetSchema = z.object({
  cloudflareAccountId: z.string().uuid(),
  targetScriptName: z
    .string()
    .min(1)
    .max(63)
    .regex(/^[a-z0-9-]+$/, 'Script name must be lowercase alphanumeric and hyphens')
    .optional(),
});

const deploymentPreviewSchema = z.object({
  projectId: z.string().uuid(),
  environmentName: z.string().min(1).max(60).optional().default('production'),
  targets: z.array(guidedTargetSchema).min(1).max(200),
});

const deploymentProvisionSchema = z.object({
  projectId: z.string().uuid(),
  environmentName: z.string().min(1).max(60).optional().default('production'),
  confirm: z.literal(true),
  targets: z.array(guidedTargetSchema).min(1).max(200),
});

deploymentRoutes.post('/api/deployments/preview', authMiddleware(), requirePermission('workers.read'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = deploymentPreviewSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid deployment preview request', issues: parsed.error.flatten() }, 400);
  }

  const { projectId, environmentName, targets } = parsed.data;
  const project = await c.env.DB.prepare(
    `SELECT id FROM worker_projects WHERE id = ? AND organization_id = ?`
  )
    .bind(projectId, auth.organizationId)
    .first<{ id: string }>();

  if (!project) {
    return c.json({ error: 'Worker project not found' }, 404);
  }

  const [files, bindingsRes] = await Promise.all([
    loadProjectFilesForAnalysis(c.env, auth.organizationId, projectId),
    c.env.DB.prepare(
      `SELECT id, environment_name, cloudflare_account_id, binding_type, binding_name, plain_value, resource_id, metadata_json
       FROM worker_bindings WHERE project_id = ? AND organization_id = ?`
    )
      .bind(projectId, auth.organizationId)
      .all<WranglerBindingRow>(),
  ]);

  const dependencies = detectProjectDependencies(files, bindingsRes.results, environmentName);

  try {
    const plans = await Promise.all(
      targets.map(async (target) => {
        const { plan } = await buildProvisioningPlan(c.env, {
          organizationId: auth.organizationId,
          cloudflareAccountId: target.cloudflareAccountId,
          projectId,
          environmentName,
          targetScriptName: target.targetScriptName,
          userId: auth.userId,
          recordRun: false,
        });
        return plan;
      })
    );

    const totalMissingResources = plans.reduce((sum, p) => sum + p.missingCount, 0);
    const readyToDeploy =
      totalMissingResources === 0 && plans.every((p) => p.missingPermissions.length === 0);

    return c.json({
      projectId,
      environmentName,
      dependencies,
      plans,
      summary: {
        totalMissingResources,
        readyToDeploy,
      },
    });
  } catch (err) {
    return c.json(
      { error: redactSecrets(err instanceof Error ? err.message : 'Failed to preview deployment') },
      400
    );
  }
});

deploymentRoutes.post(
  '/api/deployments/provision',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('workers.deploy'),
  async (c) => {
    const auth = c.get('auth');
    const body = await c.req.json().catch(() => null);
    const parsed = deploymentProvisionSchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: 'Provisioning requires confirm: true and valid targets', issues: parsed.error.flatten() },
        400
      );
    }

    const { projectId, environmentName, targets } = parsed.data;
    if (/^preview-/i.test(environmentName.trim())) {
      return c.json(
        {
          error:
            'Preview environments must be provisioned through /api/previews rather than non-preview provisioning.',
        },
        400
      );
    }

    const project = await c.env.DB.prepare(
      `SELECT id FROM worker_projects WHERE id = ? AND organization_id = ?`
    )
      .bind(projectId, auth.organizationId)
      .first<{ id: string }>();

    if (!project) {
      return c.json({ error: 'Worker project not found' }, 404);
    }

    for (const target of targets) {
      if (target.targetScriptName) {
        const previewConflict = await c.env.DB.prepare(
          `SELECT id, slug FROM preview_environments
           WHERE organization_id = ? AND cloudflare_account_id = ? AND LOWER(target_script_name) = LOWER(?)
             AND deleted_at IS NULL AND status != 'deleted'
           LIMIT 1`
        )
          .bind(auth.organizationId, target.cloudflareAccountId, target.targetScriptName.trim())
          .first<{ id: string; slug: string }>();
        if (previewConflict) {
          return c.json(
            {
              error: `Target script "${target.targetScriptName}" is actively owned by preview "${previewConflict.slug}". Non-preview provisioning cannot target active preview scripts.`,
            },
            409
          );
        }
      }
    }

    try {
      const results = await Promise.all(
        targets.map((target) =>
          provisionMissingResources(c.env, {
            organizationId: auth.organizationId,
            userId: auth.userId,
            cloudflareAccountId: target.cloudflareAccountId,
            projectId,
            environmentName,
            targetScriptName: target.targetScriptName,
            ipAddress: getClientIp(c),
          })
        )
      );

      return c.json({ results });
    } catch (err) {
      return c.json(
        { error: redactSecrets(err instanceof Error ? err.message : 'Failed to provision resources') },
        400
      );
    }
  }
);

deploymentRoutes.post(
  '/api/deployments/:id/verify-health',
  authMiddleware(),
  requirePermission('workers.read'),
  async (c) => {
    const auth = c.get('auth');
    const deploymentId = c.req.param('id') || '';
    const body = (await c.req.json().catch(() => null)) as { url?: string } | null;

    const row = await c.env.DB.prepare(
      `SELECT id, workers_dev_url FROM deployments WHERE id = ? AND organization_id = ?`
    )
      .bind(deploymentId, auth.organizationId)
      .first<{ id: string; workers_dev_url: string | null }>();

    if (!row) {
      return c.json({ error: 'Deployment not found' }, 404);
    }

    const endpointUrl = (typeof body?.url === 'string' && body.url.trim()) || row.workers_dev_url || '';
    if (!endpointUrl) {
      return c.json({ error: 'Deployment has no endpoint URL to verify' }, 400);
    }

    const result = await verifyDeploymentEndpointHealth(c.env, endpointUrl);
    return c.json({
      reachable: result.ok,
      statusCode: result.status,
      latencyMs: result.latencyMs,
      checkedUrl: result.checkedUrl,
      error: result.error,
    });
  }
);

export { deploymentRoutes };
