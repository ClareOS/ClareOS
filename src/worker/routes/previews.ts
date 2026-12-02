import { Hono, type Context, type Next } from 'hono';
import { z } from 'zod';
import { redactSecrets } from '../crypto';
import {
  authMiddleware,
  checkRateLimit,
  getClientIp,
  recordAuditLog,
  requireDelegatedAccessLevel,
  requirePermission,
  requireVerifiedEmail,
} from '../security';
import {
  canAuthorizePreviewSecretReuse,
  confirmPreviewPlan,
  createPreviewEnvironment,
  deleteOrCleanupPreviewEnvironment,
  deployPreviewEnvironment,
  expirePreviewEnvironment,
  getPreviewEnvironmentDetail,
  getPreviewLogsAndDiagnostics,
  listPreviewEnvironments,
  PreviewServiceError,
  runPreviewHealthCheck,
  selectPreviewRevision,
  setPreviewSecretValue,
  syncPreviewDeploymentStatus,
  updatePreviewConfiguration,
} from '../services/preview-environments-service';
import { hasPermission, type AppVariables, type WorkerEnv } from '../types';

const previewRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();
type PreviewRouteContext = Context<{ Bindings: WorkerEnv; Variables: AppVariables }, any, any>;

const sharedApprovalSchema = z.object({
  mode: z.enum(['preview_owned', 'shared_approved']),
  approved: z.boolean(),
  resourceId: z.string().max(200).nullable().optional(),
  resourceName: z.string().max(200).nullable().optional(),
  reason: z.string().max(500).nullable().optional(),
});

const configOverridesSchema = z.object({
  compatibilityDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).nullable().optional(),
  compatibilityFlags: z.array(z.string().min(1).max(80)).max(32).nullable().optional(),
  observabilityEnabled: z.boolean().nullable().optional(),
  vars: z.record(z.string().min(1).max(64), z.string().max(5000)).optional(),
  removedVars: z.array(z.string().min(1).max(64)).max(64).optional(),
  buildCommand: z.string().max(300).nullable().optional(),
  outputDirectory: z.string().max(200).nullable().optional(),
});

const createPreviewSchema = z.object({
  projectId: z.string().min(1).max(120).optional(),
  slug: z.string().min(2).max(40).optional(),
  name: z.string().min(1).max(80).optional(),
  cloudflareAccountId: z.string().min(1).max(120).optional(),
  sourceRevisionId: z.string().min(1).max(120).optional(),
  snapshotCurrentFiles: z.boolean().optional(),
  gitRef: z.string().max(120).nullable().optional(),
  gitCommitSha: z.string().max(64).nullable().optional(),
  ttlHours: z.number().int().min(1).max(720).optional(),
  routingMode: z.enum(['workers_dev', 'custom_domain', 'worker_route']).optional().default('workers_dev'),
  previewHostname: z.string().max(255).nullable().optional(),
  previewRoutePattern: z.string().max(320).nullable().optional(),
  cfZoneId: z.string().max(120).nullable().optional(),
  configOverrides: configOverridesSchema.optional(),
  sharedResourceApprovals: z.record(z.string(), sharedApprovalSchema).optional(),
  authorizedSecretReuse: z.array(z.string().min(1).max(64)).max(50).optional(),
  idempotencyKey: z.string().min(1).max(120).optional(),
});

const updateConfigSchema = z.object({
  name: z.string().min(1).max(80).optional(),
  ttlHours: z.number().int().min(1).max(720).optional(),
  routingMode: z.enum(['workers_dev', 'custom_domain', 'worker_route']).optional(),
  previewHostname: z.string().max(255).nullable().optional(),
  previewRoutePattern: z.string().max(320).nullable().optional(),
  cfZoneId: z.string().max(120).nullable().optional(),
  configOverrides: configOverridesSchema.optional(),
  sharedResourceApprovals: z.record(z.string(), sharedApprovalSchema).optional(),
  authorizedSecretReuse: z.array(z.string().min(1).max(64)).max(50).optional(),
});

const selectRevisionSchema = z.object({
  sourceRevisionId: z.string().min(1).max(120).optional(),
  snapshotCurrentFiles: z.boolean().optional(),
  gitRef: z.string().max(120).nullable().optional(),
  gitCommitSha: z.string().max(64).nullable().optional(),
});

const confirmSchema = z.object({
  confirmationDigest: z.string().min(16).max(128).optional(),
});

const deploySchema = z.object({
  confirmed: z.boolean().optional().default(false),
  confirmationDigest: z.string().min(16).max(128).optional(),
  sourceRevisionId: z.string().min(1).max(120).optional(),
  idempotencyKey: z.string().min(1).max(120).optional(),
});

const secretValueSchema = z.object({
  secretName: z.string().min(1).max(64),
  secretValue: z.string().min(1).max(16384),
});

const secretReuseSchema = z.object({
  authorizedSecretReuse: z.array(z.string().min(1).max(64)).max(50),
});

const healthCheckSchema = z.object({
  targetUrl: z.string().max(500).nullable().optional(),
});

const expireSchema = z.object({
  cleanupNow: z.boolean().optional().default(false),
});

function handleErrorResponse(err: unknown) {
  if (err instanceof PreviewServiceError) {
    return {
      status: err.status as 400 | 403 | 404 | 409 | 422 | 500,
      body: {
        error: redactSecrets(err.message),
        ...(err.code ? { code: err.code } : {}),
        ...(err.details ? { details: err.details } : {}),
      },
    };
  }
  const msg = redactSecrets(err instanceof Error ? err.message : 'Preview environment error');
  const status: 404 | 400 | 500 = /not found/i.test(msg) ? 404 : /invalid|required|collide|block/i.test(msg) ? 400 : 500;
  return { status, body: { error: msg } };
}

function requirePreviewDeletePermission() {
  return async (c: PreviewRouteContext, next: Next) => {
    const auth = c.get('auth');
    const allowed = auth?.agencyContext?.isDelegatedContext
      ? hasPermission(auth, 'workers.deploy') && hasPermission(auth, 'resources.write')
      : hasPermission(auth, 'workers.delete') && hasPermission(auth, 'projects.write');
    if (!allowed) {
      await recordAuditLog(c.env, {
        organizationId: auth?.organizationId || 'unknown',
        actorUserId: auth?.userId,
        action: 'authorization.permission_denied',
        resourceType: 'route',
        resourceId: c.req.path,
        status: 'denied',
        ipAddress: getClientIp(c),
        details: {
          required: auth?.agencyContext?.isDelegatedContext ? ['workers.deploy', 'resources.write'] : ['workers.delete', 'projects.write'],
        },
      });
      return c.json({ error: 'Forbidden: insufficient permission to expire or delete preview environments' }, 403);
    }
    await next();
  };
}

// List previews across organization or filtered by projectId
previewRoutes.get(
  '/api/previews',
  authMiddleware(),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const projectId = (c.req.query('projectId') || '').trim() || undefined;
    const includeDeleted = c.req.query('includeDeleted') === 'true';
    try {
      const previews = await listPreviewEnvironments(c.env, auth.organizationId, {
        projectId,
        includeDeleted,
      });
      return c.json({ previews });
    } catch (err) {
      const { status, body } = handleErrorResponse(err);
      return c.json(body, status);
    }
  }
);

previewRoutes.get(
  '/api/sites-apps/:projectId/previews',
  authMiddleware(),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const includeDeleted = c.req.query('includeDeleted') === 'true';
    try {
      const previews = await listPreviewEnvironments(c.env, auth.organizationId, {
        projectId,
        includeDeleted,
      });
      return c.json({ previews });
    } catch (err) {
      const { status, body } = handleErrorResponse(err);
      return c.json(body, status);
    }
  }
);

async function handleCreatePreview(
  c: PreviewRouteContext,
  projectIdFromParam?: string
) {
  const auth = c.get('auth');
  const rl = await checkRateLimit(c.env, `preview-create:${auth.organizationId}`, 25, 60);
  if (!rl.allowed) {
    return c.json({ error: 'Too many preview creation requests. Please slow down.' }, rl.unavailable ? 503 : 429);
  }

  const rawBody = await c.req.json().catch(() => null);
  const parsed = createPreviewSchema.safeParse(rawBody);
  if (!parsed.success) {
    return c.json({ error: 'Invalid preview environment payload', issues: parsed.error.flatten() }, 400);
  }

  const targetProjectId = projectIdFromParam || parsed.data.projectId;
  if (!targetProjectId) {
    return c.json({ error: 'projectId is required' }, 400);
  }

  try {
    const result = await createPreviewEnvironment(c.env, {
      organizationId: auth.organizationId,
      projectId: targetProjectId,
      actorUserId: auth.userId,
      slug: parsed.data.slug,
      name: parsed.data.name,
      cloudflareAccountId: parsed.data.cloudflareAccountId,
      sourceRevisionId: parsed.data.sourceRevisionId,
      snapshotCurrentFiles: parsed.data.snapshotCurrentFiles,
      gitRef: parsed.data.gitRef,
      gitCommitSha: parsed.data.gitCommitSha,
      ttlHours: parsed.data.ttlHours,
      routingMode: parsed.data.routingMode,
      previewHostname: parsed.data.previewHostname,
      previewRoutePattern: parsed.data.previewRoutePattern,
      cfZoneId: parsed.data.cfZoneId,
      configOverrides: parsed.data.configOverrides,
      sharedResourceApprovals: parsed.data.sharedResourceApprovals,
      authorizedSecretReuse: parsed.data.authorizedSecretReuse,
      canAuthorizeSecrets: canAuthorizePreviewSecretReuse(auth),
      idempotencyKey: parsed.data.idempotencyKey,
      ipAddress: getClientIp(c),
    });
    return c.json(result, result.idempotentReplay ? 200 : 201);
  } catch (err) {
    const { status, body } = handleErrorResponse(err);
    return c.json(body, status);
  }
}

previewRoutes.post(
  '/api/previews',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => handleCreatePreview(c)
);

previewRoutes.post(
  '/api/sites-apps/:projectId/previews',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => handleCreatePreview(c, c.req.param('projectId'))
);

previewRoutes.get(
  '/api/previews/:previewId',
  authMiddleware(),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const previewId = c.req.param('previewId') || '';
    try {
      const detail = await getPreviewEnvironmentDetail(c.env, auth.organizationId, previewId);
      return c.json(detail);
    } catch (err) {
      const { status, body } = handleErrorResponse(err);
      return c.json(body, status);
    }
  }
);

previewRoutes.get(
  '/api/previews/:previewId/plan',
  authMiddleware(),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const previewId = c.req.param('previewId') || '';
    try {
      const detail = await getPreviewEnvironmentDetail(c.env, auth.organizationId, previewId);
      return c.json({ preview: detail.preview, plan: detail.plan, diff: detail.diff });
    } catch (err) {
      const { status, body } = handleErrorResponse(err);
      return c.json(body, status);
    }
  }
);

previewRoutes.get(
  '/api/previews/:previewId/diff',
  authMiddleware(),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const previewId = c.req.param('previewId') || '';
    try {
      const detail = await getPreviewEnvironmentDetail(c.env, auth.organizationId, previewId);
      return c.json({ preview: detail.preview, diff: detail.diff });
    } catch (err) {
      const { status, body } = handleErrorResponse(err);
      return c.json(body, status);
    }
  }
);

previewRoutes.get(
  '/api/previews/:previewId/logs',
  authMiddleware(),
  requirePermission('projects.read'),
  requirePermission('workers.read'),
  requireDelegatedAccessLevel(['deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const previewId = c.req.param('previewId') || '';
    try {
      const logs = await getPreviewLogsAndDiagnostics(c.env, auth, previewId);
      return c.json(logs);
    } catch (err) {
      const { status, body } = handleErrorResponse(err);
      return c.json(body, status);
    }
  }
);

previewRoutes.patch(
  '/api/previews/:previewId/config',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const previewId = c.req.param('previewId') || '';
    const rawBody = await c.req.json().catch(() => null);
    const parsed = updateConfigSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: 'Invalid preview configuration update payload', issues: parsed.error.flatten() }, 400);
    }
    try {
      const preview = await updatePreviewConfiguration(c.env, {
        organizationId: auth.organizationId,
        previewId,
        actorUserId: auth.userId,
        name: parsed.data.name,
        ttlHours: parsed.data.ttlHours,
        routingMode: parsed.data.routingMode,
        previewHostname: parsed.data.previewHostname,
        previewRoutePattern: parsed.data.previewRoutePattern,
        cfZoneId: parsed.data.cfZoneId,
        configOverrides: parsed.data.configOverrides,
        sharedResourceApprovals: parsed.data.sharedResourceApprovals,
        authorizedSecretReuse: parsed.data.authorizedSecretReuse,
        canAuthorizeSecrets: canAuthorizePreviewSecretReuse(auth),
        ipAddress: getClientIp(c),
      });
      return c.json({ preview });
    } catch (err) {
      const { status, body } = handleErrorResponse(err);
      return c.json(body, status);
    }
  }
);

previewRoutes.put(
  '/api/previews/:previewId/secrets',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.secrets'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['admin']),
  async (c) => {
    const auth = c.get('auth');
    const previewId = c.req.param('previewId') || '';
    const rawBody = await c.req.json().catch(() => null);
    const parsed = secretValueSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: 'Invalid preview secret payload', issues: parsed.error.flatten() }, 400);
    }
    try {
      const preview = await setPreviewSecretValue(c.env, {
        organizationId: auth.organizationId,
        previewId,
        actorUserId: auth.userId,
        secretName: parsed.data.secretName,
        secretValue: parsed.data.secretValue,
        ipAddress: getClientIp(c),
      });
      return c.json({ preview });
    } catch (err) {
      const { status, body } = handleErrorResponse(err);
      return c.json(body, status);
    }
  }
);

previewRoutes.put(
  '/api/previews/:previewId/secrets/reuse',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.secrets'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['admin']),
  async (c) => {
    const auth = c.get('auth');
    const previewId = c.req.param('previewId') || '';
    const rawBody = await c.req.json().catch(() => null);
    const parsed = secretReuseSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: 'Invalid secret reuse payload', issues: parsed.error.flatten() }, 400);
    }
    try {
      const preview = await updatePreviewConfiguration(c.env, {
        organizationId: auth.organizationId,
        previewId,
        actorUserId: auth.userId,
        authorizedSecretReuse: parsed.data.authorizedSecretReuse,
        canAuthorizeSecrets: true,
        ipAddress: getClientIp(c),
      });
      return c.json({ preview });
    } catch (err) {
      const { status, body } = handleErrorResponse(err);
      return c.json(body, status);
    }
  }
);

previewRoutes.post(
  '/api/previews/:previewId/revision',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const previewId = c.req.param('previewId') || '';
    const rawBody = await c.req.json().catch(() => null);
    const parsed = selectRevisionSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: 'Invalid preview revision selection payload', issues: parsed.error.flatten() }, 400);
    }
    try {
      const preview = await selectPreviewRevision(c.env, {
        organizationId: auth.organizationId,
        previewId,
        actorUserId: auth.userId,
        sourceRevisionId: parsed.data.sourceRevisionId,
        snapshotCurrentFiles: parsed.data.snapshotCurrentFiles,
        gitRef: parsed.data.gitRef,
        gitCommitSha: parsed.data.gitCommitSha,
        ipAddress: getClientIp(c),
      });
      return c.json({ preview });
    } catch (err) {
      const { status, body } = handleErrorResponse(err);
      return c.json(body, status);
    }
  }
);

previewRoutes.post(
  '/api/previews/:previewId/confirm',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const previewId = c.req.param('previewId') || '';
    const rawBody = await c.req.json().catch(() => ({}));
    const parsed = confirmSchema.safeParse(rawBody ?? {});
    if (!parsed.success) {
      return c.json({ error: 'Invalid confirmation payload', issues: parsed.error.flatten() }, 400);
    }
    try {
      const result = await confirmPreviewPlan(c.env, {
        organizationId: auth.organizationId,
        previewId,
        actorUserId: auth.userId,
        confirmationDigest: parsed.data.confirmationDigest,
        ipAddress: getClientIp(c),
      });
      return c.json(result);
    } catch (err) {
      const { status, body } = handleErrorResponse(err);
      return c.json(body, status);
    }
  }
);

async function handleDeployPreview(c: PreviewRouteContext) {
  const auth = c.get('auth');
  const previewId = c.req.param('previewId') || '';
  const rl = await checkRateLimit(c.env, `preview-deploy:${auth.organizationId}`, 25, 60);
  if (!rl.allowed) {
    return c.json({ error: 'Rate limit exceeded for preview deployments.' }, rl.unavailable ? 503 : 429);
  }

  const rawBody = await c.req.json().catch(() => ({}));
  const parsed = deploySchema.safeParse(rawBody ?? {});
  if (!parsed.success) {
    return c.json({ error: 'Invalid preview deploy payload', issues: parsed.error.flatten() }, 400);
  }

  try {
    const result = await deployPreviewEnvironment(c.env, {
      organizationId: auth.organizationId,
      previewId,
      actorUserId: auth.userId,
      confirmed: parsed.data.confirmed,
      confirmationDigest: parsed.data.confirmationDigest,
      sourceRevisionId: parsed.data.sourceRevisionId,
      idempotencyKey: parsed.data.idempotencyKey,
      ipAddress: getClientIp(c),
    });
    return c.json(result);
  } catch (err) {
    const { status, body } = handleErrorResponse(err);
    return c.json(body, status);
  }
}

previewRoutes.post(
  '/api/previews/:previewId/deploy',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requirePermission('workers.deploy'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  handleDeployPreview
);

previewRoutes.post(
  '/api/previews/:previewId/redeploy',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requirePermission('workers.deploy'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  handleDeployPreview
);

previewRoutes.post(
  '/api/previews/:previewId/sync',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requirePermission('workers.deploy'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const previewId = c.req.param('previewId') || '';
    try {
      const preview = await syncPreviewDeploymentStatus(c.env, auth.organizationId, previewId, auth.userId, {
        allowBuildResume: true,
      });
      return c.json({ preview });
    } catch (err) {
      const { status, body } = handleErrorResponse(err);
      return c.json(body, status);
    }
  }
);

previewRoutes.post(
  '/api/previews/:previewId/health-check',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('monitoring.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const previewId = c.req.param('previewId') || '';
    const rl = await checkRateLimit(c.env, `preview-hc:${auth.organizationId}:${previewId}`, 15, 60);
    if (!rl.allowed) {
      return c.json({ error: 'Health check rate limit exceeded.' }, rl.unavailable ? 503 : 429);
    }

    const rawBody = await c.req.json().catch(() => ({}));
    const parsed = healthCheckSchema.safeParse(rawBody ?? {});
    if (!parsed.success) {
      return c.json({ error: 'Invalid preview health check payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const res = await runPreviewHealthCheck(c.env, {
        organizationId: auth.organizationId,
        previewId,
        actorUserId: auth.userId,
        targetUrl: parsed.data.targetUrl ?? null,
        ipAddress: getClientIp(c),
      });
      return c.json(res);
    } catch (err) {
      const { status, body } = handleErrorResponse(err);
      return c.json(body, status);
    }
  }
);

previewRoutes.post(
  '/api/previews/:previewId/expire',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  requirePreviewDeletePermission(),
  async (c) => {
    const auth = c.get('auth');
    const previewId = c.req.param('previewId') || '';
    const rawBody = await c.req.json().catch(() => ({}));
    const parsed = expireSchema.safeParse(rawBody ?? {});
    if (!parsed.success) {
      return c.json({ error: 'Invalid expire preview payload' }, 400);
    }
    try {
      const preview = await expirePreviewEnvironment(c.env, {
        organizationId: auth.organizationId,
        previewId,
        actorUserId: auth.userId,
        cleanupNow: parsed.data.cleanupNow,
        ipAddress: getClientIp(c),
      });
      return c.json({ preview });
    } catch (err) {
      const { status, body } = handleErrorResponse(err);
      return c.json(body, status);
    }
  }
);

previewRoutes.post(
  '/api/previews/:previewId/cleanup',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  requirePreviewDeletePermission(),
  async (c) => {
    const auth = c.get('auth');
    const previewId = c.req.param('previewId') || '';
    try {
      const res = await deleteOrCleanupPreviewEnvironment(c.env, {
        organizationId: auth.organizationId,
        previewId,
        actorUserId: auth.userId,
        ipAddress: getClientIp(c),
      });
      return c.json(res, res.failedCount > 0 ? 502 : 200);
    } catch (err) {
      const { status, body } = handleErrorResponse(err);
      return c.json(body, status);
    }
  }
);

previewRoutes.delete(
  '/api/previews/:previewId',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  requirePreviewDeletePermission(),
  async (c) => {
    const auth = c.get('auth');
    const previewId = c.req.param('previewId') || '';
    try {
      const res = await deleteOrCleanupPreviewEnvironment(c.env, {
        organizationId: auth.organizationId,
        previewId,
        actorUserId: auth.userId,
        ipAddress: getClientIp(c),
      });
      return c.json(res, res.failedCount > 0 ? 502 : 200);
    } catch (err) {
      const { status, body } = handleErrorResponse(err);
      return c.json(body, status);
    }
  }
);

export { previewRoutes };
