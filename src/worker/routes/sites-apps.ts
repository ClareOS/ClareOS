import { Hono } from 'hono';
import { z } from 'zod';
import { redactSecrets } from '../crypto';
import {
  authMiddleware,
  checkRateLimit,
  getClientIp,
  requirePermission,
  requireVerifiedEmail,
} from '../security';
import {
  diagnoseApplication,
  upsertApplicationMonitoringConfig,
} from '../services/monitoring-incidents-service';
import {
  connectInventoryWorkerAsProject,
  deleteOnboardingState,
  evaluateApplicationReadiness,
  getApplicationActivity,
  getApplicationHealthSummary,
  getProjectOnboardingState,
  getSiteAppOverview,
  listOnboardingStates,
  listSitesAndApps,
  runApplicationHealthCheck,
  translateTechnicalError,
  upsertOnboardingState,
  type OnboardingStepKey,
} from '../services/sites-apps-service';
import type { AppVariables, WorkerEnv } from '../types';

const sitesAppsRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

const ONBOARDING_STEP_KEYS: [OnboardingStepKey, ...OnboardingStepKey[]] = [
  'create_connect_app',
  'git_repository',
  'cloudflare_account',
  'inspect_config',
  'resources_bindings',
  'domain_routing',
  'validate_readiness',
  'review_plan',
  'confirm_deployment',
  'verify_deployment',
];

const upsertOnboardingSchema = z.object({
  id: z.string().max(120).nullable().optional(),
  projectId: z.string().max(120).nullable().optional(),
  appName: z.string().max(120).nullable().optional(),
  status: z.enum(['in_progress', 'completed', 'paused']).optional().default('in_progress'),
  currentStep: z.number().int().min(1).max(10).optional().default(1),
  skippedSteps: z.array(z.enum(ONBOARDING_STEP_KEYS)).optional().default([]),
  stepData: z.record(z.string(), z.unknown()).optional().default({}),
  lastError: z.string().max(2000).nullable().optional(),
});

const connectWorkerSchema = z.object({
  inventoryId: z.string().min(1).max(120),
  projectName: z.string().min(1).max(120).optional(),
});

const runHealthCheckSchema = z.object({
  targetUrl: z.string().max(500).nullable().optional(),
  sourceType: z.enum(['custom_domain', 'workers_dev', 'proxy', 'route', 'manual']).nullable().optional(),
});

const appMonitorUpdateSchema = z.object({
  enabled: z.boolean(),
  intervalSeconds: z.number().int().min(60).max(86400).default(300),
  targetUrl: z.string().max(500).nullable().optional(),
  sourceType: z.enum(['custom_domain', 'workers_dev', 'proxy', 'route', 'manual']).optional(),
  expectedStatusMin: z.number().int().min(100).max(599).optional().default(200),
  expectedStatusMax: z.number().int().min(100).max(599).optional().default(399),
  expectedBodySubstring: z.string().max(240).nullable().optional(),
  latencyDegradedMs: z.number().int().min(100).max(30000).optional().default(2500),
  failureThreshold: z.number().int().min(1).max(10).optional().default(2),
  recoveryThreshold: z.number().int().min(1).max(5).optional().default(1),
  notifyOnFailure: z.boolean().optional().default(true),
  notifyOnRecovery: z.boolean().optional().default(true),
  notifyEmail: z.string().max(240).nullable().optional(),
});

function statusForServiceError(msg: string): 404 | 400 {
  return /not found/i.test(msg) ? 404 : 400;
}

sitesAppsRoutes.get(
  '/api/sites-apps',
  authMiddleware(),
  requirePermission('projects.read'),
  async (c) => {
    const auth = c.get('auth');
    try {
      const payload = await listSitesAndApps(c.env, auth.organizationId);
      return c.json(payload);
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to list Sites & Apps');
      return c.json({ error: msg }, 500);
    }
  }
);

sitesAppsRoutes.get(
  '/api/sites-apps/onboarding/states',
  authMiddleware(),
  requirePermission('projects.read'),
  async (c) => {
    const auth = c.get('auth');
    try {
      const states = await listOnboardingStates(c.env, auth.organizationId);
      return c.json({ states });
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to load onboarding drafts');
      return c.json({ error: msg }, 500);
    }
  }
);

sitesAppsRoutes.post(
  '/api/sites-apps/onboarding/states',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  async (c) => {
    const auth = c.get('auth');
    const body = await c.req.json().catch(() => null);
    const parsed = upsertOnboardingSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid onboarding state payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const state = await upsertOnboardingState(c.env, {
        id: parsed.data.id ?? null,
        organizationId: auth.organizationId,
        projectId: parsed.data.projectId ?? null,
        appName: parsed.data.appName ?? null,
        status: parsed.data.status,
        currentStep: parsed.data.currentStep,
        skippedSteps: parsed.data.skippedSteps,
        stepData: parsed.data.stepData,
        lastError: parsed.data.lastError ?? null,
        actorUserId: auth.userId,
        ipAddress: getClientIp(c),
      });
      return c.json({ state }, 200);
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to save onboarding progress');
      return c.json({ error: msg, translated: translateTechnicalError(msg) }, statusForServiceError(msg));
    }
  }
);

sitesAppsRoutes.delete(
  '/api/sites-apps/onboarding/states/:onboardingId',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  async (c) => {
    const auth = c.get('auth');
    const onboardingId = c.req.param('onboardingId') || '';
    const deleted = await deleteOnboardingState(c.env, auth.organizationId, onboardingId);
    if (!deleted) {
      return c.json({ error: 'Onboarding state not found' }, 404);
    }
    return c.json({ success: true });
  }
);

sitesAppsRoutes.post(
  '/api/sites-apps/connect-worker',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  async (c) => {
    const auth = c.get('auth');
    const body = await c.req.json().catch(() => null);
    const parsed = connectWorkerSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid connect worker payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const result = await connectInventoryWorkerAsProject(c.env, {
        organizationId: auth.organizationId,
        inventoryId: parsed.data.inventoryId,
        projectName: parsed.data.projectName ?? null,
        actorUserId: auth.userId,
        ipAddress: getClientIp(c),
      });
      return c.json(result, 201);
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to connect Cloudflare Worker');
      return c.json({ error: msg, translated: translateTechnicalError(msg) }, statusForServiceError(msg));
    }
  }
);

sitesAppsRoutes.get(
  '/api/sites-apps/:projectId',
  authMiddleware(),
  requirePermission('projects.read'),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const environmentName = (c.req.query('environment') || 'production').trim() || 'production';
    const accountId = (c.req.query('accountId') || '').trim() || null;

    try {
      const overview = await getSiteAppOverview(c.env, auth, projectId, {
        environmentName,
        accountId,
      });
      return c.json(overview);
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to load application overview');
      return c.json({ error: msg }, statusForServiceError(msg));
    }
  }
);

sitesAppsRoutes.get(
  '/api/sites-apps/:projectId/readiness',
  authMiddleware(),
  requirePermission('projects.read'),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const environmentName = (c.req.query('environment') || 'production').trim() || 'production';
    const accountId = (c.req.query('accountId') || '').trim() || null;

    try {
      const readiness = await evaluateApplicationReadiness(c.env, auth.organizationId, projectId, {
        environmentName,
        accountId,
      });
      return c.json({ readiness });
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to evaluate application readiness');
      return c.json({ error: msg }, statusForServiceError(msg));
    }
  }
);

sitesAppsRoutes.get(
  '/api/sites-apps/:projectId/health',
  authMiddleware(),
  requirePermission('monitoring.read'),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    try {
      const healthSummary = await getApplicationHealthSummary(c.env, auth.organizationId, projectId);
      return c.json({ healthSummary });
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to load website health summary');
      return c.json({ error: msg }, statusForServiceError(msg));
    }
  }
);

sitesAppsRoutes.post(
  '/api/sites-apps/:projectId/health-check',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('monitoring.write'),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';

    const rl = await checkRateLimit(c.env, `app-hc:${auth.organizationId}:${projectId}`, 12, 60);
    if (!rl.allowed) {
      return c.json({ error: 'Health check rate limit exceeded. Please wait briefly before retrying.' }, 429);
    }

    const body = await c.req.json().catch(() => ({}));
    const parsed = runHealthCheckSchema.safeParse(body ?? {});
    if (!parsed.success) {
      return c.json({ error: 'Invalid health check request payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const result = await runApplicationHealthCheck(c.env, {
        organizationId: auth.organizationId,
        projectId,
        actorUserId: auth.userId,
        targetUrl: parsed.data.targetUrl ?? null,
        sourceType: parsed.data.sourceType ?? null,
        ipAddress: getClientIp(c),
      });
      return c.json(result, 200);
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Website health check failed');
      return c.json({ error: msg, translated: translateTechnicalError(msg) }, statusForServiceError(msg));
    }
  }
);

sitesAppsRoutes.put(
  '/api/sites-apps/:projectId/monitoring',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('monitoring.write'),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const body = await c.req.json().catch(() => null);
    const parsed = appMonitorUpdateSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid monitoring configuration', issues: parsed.error.flatten() }, 400);
    }
    try {
      const config = await upsertApplicationMonitoringConfig(c.env, {
        organizationId: auth.organizationId,
        projectId,
        actorUserId: auth.userId,
        ipAddress: getClientIp(c),
        ...parsed.data,
      });
      return c.json({ config });
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to update application monitor');
      return c.json({ error: msg }, statusForServiceError(msg));
    }
  }
);

sitesAppsRoutes.get(
  '/api/sites-apps/:projectId/diagnose',
  authMiddleware(),
  requirePermission('monitoring.read'),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    try {
      const diagnosis = await diagnoseApplication(c.env, auth, projectId);
      return c.json({ diagnosis });
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to diagnose application');
      return c.json({ error: msg }, statusForServiceError(msg));
    }
  }
);

sitesAppsRoutes.get(
  '/api/sites-apps/:projectId/activity',
  authMiddleware(),
  requirePermission('projects.read'),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const limitParam = Number(c.req.query('limit') || '60');
    const limit = Number.isFinite(limitParam) ? limitParam : 60;

    try {
      const result = await getApplicationActivity(c.env, auth, projectId, limit);
      return c.json(result);
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to load application activity');
      return c.json({ error: msg }, statusForServiceError(msg));
    }
  }
);

sitesAppsRoutes.get(
  '/api/sites-apps/:projectId/onboarding',
  authMiddleware(),
  requirePermission('projects.read'),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';

    try {
      const onboarding = await getProjectOnboardingState(c.env, auth.organizationId, projectId);
      return c.json({ onboarding });
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to load application onboarding state');
      return c.json({ error: msg }, statusForServiceError(msg));
    }
  }
);

sitesAppsRoutes.put(
  '/api/sites-apps/:projectId/onboarding',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('projects.write'),
  async (c) => {
    const auth = c.get('auth');
    const projectId = c.req.param('projectId') || '';
    const body = await c.req.json().catch(() => null);
    const parsed = upsertOnboardingSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid onboarding update payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const state = await upsertOnboardingState(c.env, {
        id: parsed.data.id ?? null,
        organizationId: auth.organizationId,
        projectId,
        appName: parsed.data.appName ?? null,
        status: parsed.data.status,
        currentStep: parsed.data.currentStep,
        skippedSteps: parsed.data.skippedSteps,
        stepData: parsed.data.stepData,
        lastError: parsed.data.lastError ?? null,
        actorUserId: auth.userId,
        ipAddress: getClientIp(c),
      });
      const onboarding = await getProjectOnboardingState(c.env, auth.organizationId, projectId);
      return c.json({ state, onboarding });
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to update onboarding progress');
      return c.json({ error: msg, translated: translateTechnicalError(msg) }, statusForServiceError(msg));
    }
  }
);

export { sitesAppsRoutes };
