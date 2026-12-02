import { Hono } from 'hono';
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
  cancelInstallation,
  executeInstallation,
  getInstallationDetail,
  InstallationServiceError,
  listInstallations,
  prepareInstallationReview,
  retryInstallation,
  startInstallation,
  updateInstallationConfig,
  verifyInstallationHealth,
} from '../services/installation-service';
import { TemplateServiceError } from '../services/templates-service';
import { hasDelegatedAccessLevel, hasPermission, type AppVariables, type WorkerEnv } from '../types';
import type { InstallationLifecycleStatus } from '../../types/api';

const installationRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

const startInstallationSchema = z.object({
  templateId: z.string().min(1).max(120),
  versionId: z.string().max(120).nullable().optional(),
  projectMode: z.enum(['create_new', 'existing']).optional().default('create_new'),
  projectId: z.string().max(120).nullable().optional(),
  cloudflareAccountId: z.string().max(120).nullable().optional(),
  environmentName: z.string().max(64).optional(),
  appName: z.string().max(100).optional(),
  appDescription: z.string().max(1000).optional(),
});

const resourceOverrideSchema = z.object({
  action: z.enum(['create_new', 'use_existing', 'skip']),
  desiredName: z.string().max(120).optional(),
  selectedResourceId: z.string().max(200).optional(),
  approvedUseExisting: z.boolean().optional(),
});

const updateConfigSchema = z.object({
  currentStep: z.number().int().min(1).max(8).optional(),
  appName: z.string().max(100).optional(),
  appDescription: z.string().max(1000).optional(),
  projectMode: z.enum(['create_new', 'existing']).optional(),
  projectId: z.string().max(120).nullable().optional(),
  cloudflareAccountId: z.string().max(120).nullable().optional(),
  environmentName: z.string().max(64).optional(),
  targetScriptName: z.string().max(64).nullable().optional(),
  parameters: z.record(z.string(), z.union([z.string(), z.boolean()])).optional(),
  envVars: z.record(z.string(), z.string().max(5000)).optional(),
  resourceOverrides: z.record(z.string(), resourceOverrideSchema).optional(),
  gitRepository: z
    .object({
      repoFullName: z.string().max(200).optional(),
      branch: z.string().max(120).optional(),
      subdir: z.string().max(200).optional(),
      syncNow: z.boolean().optional(),
    })
    .nullable()
    .optional(),
  secrets: z.record(z.string(), z.string().max(10_000)).optional(),
  clearSecrets: z.array(z.string().min(1).max(64)).max(50).optional(),
  deferMissingSecrets: z.boolean().optional(),
  provisionResources: z.boolean().optional(),
  deployNow: z.boolean().optional(),
  skipHealthCheck: z.boolean().optional(),
  markAwaitingConfirmation: z.boolean().optional(),
});

const executeSchema = z.object({
  confirm: z.boolean(),
  confirmationDigest: z.string().min(16).max(128),
  idempotencyKey: z.string().max(120).optional(),
});

const verifySchema = z.object({
  targetUrl: z.string().max(500).nullable().optional(),
});

const retrySchema = z.object({
  confirmationDigest: z.string().max(128).optional(),
  idempotencyKey: z.string().max(120).optional(),
});

const cancelSchema = z.object({
  reason: z.string().max(500).optional(),
});

const VALID_LIFECYCLE_STATUSES = new Set<InstallationLifecycleStatus>([
  'draft',
  'configuring',
  'validation_pending',
  'ready_for_review',
  'awaiting_confirmation',
  'provisioning',
  'building',
  'deploying',
  'verifying',
  'installed',
  'partially_installed',
  'failed',
  'cancelled',
]);

function handleInstallationError(err: unknown) {
  if (err instanceof InstallationServiceError || err instanceof TemplateServiceError) {
    const status = (err.status || 400) as 400 | 403 | 404 | 409 | 500;
    const code = err instanceof InstallationServiceError ? err.code : 'TEMPLATE_ERROR';
    return {
      status,
      body: {
        error: redactSecrets(err.message),
        code,
        ...(err.details ? { details: err.details } : {}),
      },
    };
  }
  const msg = redactSecrets(err instanceof Error ? err.message : 'Guided installation operation failed');
  const status: 404 | 400 | 500 = /not found/i.test(msg)
    ? 404
    : /invalid|required|cannot|conflict|blocked/i.test(msg)
      ? 400
      : 500;
  return { status, body: { error: msg } };
}

installationRoutes.get(
  '/api/installations',
  authMiddleware(),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const projectId = (c.req.query('projectId') || '').trim() || undefined;
    const statusParam = (c.req.query('status') || '').trim() as InstallationLifecycleStatus;
    const status = VALID_LIFECYCLE_STATUSES.has(statusParam) ? statusParam : undefined;
    const limitParam = Number(c.req.query('limit') || '40');
    const limit = Number.isFinite(limitParam) ? limitParam : 40;

    try {
      const installations = await listInstallations(c.env, auth.organizationId, {
        projectId,
        status,
        limit,
        canAutoVerify: false,
        actorUserId: auth.userId,
      });
      return c.json({ installations });
    } catch (err) {
      const { status: httpStatus, body } = handleInstallationError(err);
      return c.json(body, httpStatus);
    }
  }
);

installationRoutes.post(
  '/api/installations',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'deployments', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const rl = await checkRateLimit(c.env, `inst-start:${auth.organizationId}`, 30, 60);
    if (!rl.allowed) {
      return c.json(
        { error: 'Too many installation requests. Please wait briefly before retrying.' },
        rl.unavailable ? 503 : 429
      );
    }

    const body = await c.req.json().catch(() => null);
    const parsed = startInstallationSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid installation start payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const detail = await startInstallation(
        c.env,
        auth,
        {
          templateId: parsed.data.templateId,
          versionId: parsed.data.versionId ?? null,
          projectMode: parsed.data.projectMode,
          projectId: parsed.data.projectId ?? null,
          cloudflareAccountId: parsed.data.cloudflareAccountId ?? null,
          environmentName: parsed.data.environmentName,
          appName: parsed.data.appName,
          appDescription: parsed.data.appDescription,
        },
        getClientIp(c)
      );
      return c.json(detail, 201);
    } catch (err) {
      const { status, body: errBody } = handleInstallationError(err);
      return c.json(errBody, status);
    }
  }
);

installationRoutes.get(
  '/api/installations/:installationId',
  authMiddleware(),
  requirePermission('projects.read'),
  requireDelegatedAccessLevel(['deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const installationId = c.req.param('installationId') || '';

    try {
      const canAutoVerify =
        hasPermission(auth, 'monitoring.write') &&
        hasDelegatedAccessLevel(auth, ['monitoring', 'deployments', 'infrastructure', 'admin']);
      const detail = await getInstallationDetail(c.env, auth.organizationId, installationId, {
        canAutoVerify,
        actorUserId: auth.userId,
      });
      return c.json(detail);
    } catch (err) {
      const { status, body } = handleInstallationError(err);
      return c.json(body, status);
    }
  }
);

installationRoutes.patch(
  '/api/installations/:installationId/config',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'deployments', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const installationId = c.req.param('installationId') || '';
    const body = await c.req.json().catch(() => null);
    const parsed = updateConfigSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid installation configuration payload', issues: parsed.error.flatten() }, 400);
    }

    const hasSecretChange =
      Object.values(parsed.data.secrets || {}).some((v) => typeof v === 'string' && v.trim().length > 0) ||
      (parsed.data.clearSecrets || []).length > 0;

    if (hasSecretChange && (!hasPermission(auth, 'projects.secrets') || !hasDelegatedAccessLevel(auth, ['admin']))) {
      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'authorization.permission_denied',
        resourceType: 'application_installation',
        resourceId: installationId,
        status: 'denied',
        ipAddress: getClientIp(c),
        details: { reason: 'Staging installation secrets requires projects.secrets permission and admin delegation access.' },
      }).catch(() => undefined);
      return c.json(
        {
          error:
            'Forbidden: setting or clearing installation secrets requires projects.secrets permission and admin delegation access.',
        },
        403
      );
    }

    try {
      const detail = await updateInstallationConfig(
        c.env,
        auth,
        installationId,
        parsed.data,
        getClientIp(c)
      );
      return c.json(detail);
    } catch (err) {
      const { status, body: errBody } = handleInstallationError(err);
      return c.json(errBody, status);
    }
  }
);

installationRoutes.post(
  '/api/installations/:installationId/review',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'deployments', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const installationId = c.req.param('installationId') || '';

    try {
      const detail = await prepareInstallationReview(c.env, auth, installationId, getClientIp(c));
      return c.json(detail);
    } catch (err) {
      const { status, body: errBody } = handleInstallationError(err);
      return c.json(errBody, status);
    }
  }
);

installationRoutes.post(
  '/api/installations/:installationId/execute',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'deployments', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const installationId = c.req.param('installationId') || '';

    const rl = await checkRateLimit(c.env, `inst-exec:${auth.organizationId}`, 20, 60);
    if (!rl.allowed) {
      return c.json({ error: 'Too many installation execution requests. Please slow down.' }, rl.unavailable ? 503 : 429);
    }

    const body = await c.req.json().catch(() => null);
    const parsed = executeSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid installation confirmation payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const result = await executeInstallation(
        c.env,
        auth,
        installationId,
        parsed.data,
        getClientIp(c)
      );
      return c.json(result, 200);
    } catch (err) {
      const { status, body: errBody } = handleInstallationError(err);
      return c.json(errBody, status);
    }
  }
);

installationRoutes.post(
  '/api/installations/:installationId/verify',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('monitoring.write'),
  requireDelegatedAccessLevel(['monitoring', 'deployments', 'infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const installationId = c.req.param('installationId') || '';

    const rl = await checkRateLimit(c.env, `inst-ver:${auth.organizationId}:${installationId}`, 15, 60);
    if (!rl.allowed) {
      return c.json({ error: 'Verification rate limit exceeded. Please wait briefly.' }, rl.unavailable ? 503 : 429);
    }

    const body = await c.req.json().catch(() => ({}));
    const parsed = verifySchema.safeParse(body ?? {});
    if (!parsed.success) {
      return c.json({ error: 'Invalid verification request payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const detail = await verifyInstallationHealth(
        c.env,
        auth,
        installationId,
        { targetUrl: parsed.data.targetUrl ?? null },
        getClientIp(c)
      );
      return c.json(detail);
    } catch (err) {
      const { status, body: errBody } = handleInstallationError(err);
      return c.json(errBody, status);
    }
  }
);

installationRoutes.post(
  '/api/installations/:installationId/retry',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'deployments', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const installationId = c.req.param('installationId') || '';

    const rl = await checkRateLimit(c.env, `inst-retry:${auth.organizationId}:${installationId}`, 15, 60);
    if (!rl.allowed) {
      return c.json({ error: 'Retry rate limit exceeded. Please wait briefly.' }, rl.unavailable ? 503 : 429);
    }

    const body = await c.req.json().catch(() => ({}));
    const parsed = retrySchema.safeParse(body ?? {});
    if (!parsed.success) {
      return c.json({ error: 'Invalid retry payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const result = await retryInstallation(
        c.env,
        auth,
        installationId,
        parsed.data,
        getClientIp(c)
      );
      return c.json(result);
    } catch (err) {
      const { status, body: errBody } = handleInstallationError(err);
      return c.json(errBody, status);
    }
  }
);

installationRoutes.post(
  '/api/installations/:installationId/cancel',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  requireDelegatedAccessLevel(['infrastructure', 'deployments', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const installationId = c.req.param('installationId') || '';
    const body = await c.req.json().catch(() => ({}));
    const parsed = cancelSchema.safeParse(body ?? {});
    if (!parsed.success) {
      return c.json({ error: 'Invalid cancellation payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const detail = await cancelInstallation(
        c.env,
        auth,
        installationId,
        parsed.data,
        getClientIp(c)
      );
      return c.json(detail);
    } catch (err) {
      const { status, body: errBody } = handleInstallationError(err);
      return c.json(errBody, status);
    }
  }
);

export { installationRoutes };
