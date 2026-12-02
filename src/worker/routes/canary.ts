import { Hono } from 'hono';
import { z } from 'zod';
import { redactSecrets } from '../crypto';
import { authMiddleware, requirePermission, requireVerifiedEmail } from '../security';
import {
  CanaryConflictError,
  evaluateCanaryHealth,
  listCanaryRollouts,
  listScriptVersionsForCanary,
  startCanaryRollout,
  updateCanaryRollout,
} from '../services/canary';
import type { AppVariables, WorkerEnv } from '../types';

const canaryRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

const startCanarySchema = z.object({
  cloudflareAccountId: z.string().uuid(),
  scriptName: z.string().min(1).max(63).regex(/^[a-z0-9-]+$/),
  projectId: z.string().uuid().nullable().optional(),
  stableVersionId: z.string().min(1).max(120),
  canaryVersionId: z.string().min(1).max(120),
  canaryPercentage: z.number().int().min(1).max(99).default(10),
  autoRollbackEnabled: z.boolean().default(true),
  errorThresholdPercent: z.number().min(0.1).max(100).default(5),
  linkedProxyMappingId: z.string().uuid().nullable().optional(),
});

const patchCanarySchema = z.object({
  action: z.enum(['split', 'promote', 'rollback']),
  canaryPercentage: z.number().int().min(1).max(99).optional(),
  reason: z.string().max(300).optional(),
});

const evaluateSchema = z.object({
  simulatedErrorRate: z.number().min(0).max(100).optional(),
});

canaryRoutes.get('/api/canary/rollouts', authMiddleware(), requirePermission('workers.read'), async (c) => {
  const auth = c.get('auth');
  const rollouts = await listCanaryRollouts(c.env, auth.organizationId);
  return c.json({ rollouts });
});

canaryRoutes.get('/api/canary/versions', authMiddleware(), requirePermission('workers.read'), async (c) => {
  const auth = c.get('auth');
  const accountId = (c.req.query('accountId') || '').trim();
  const scriptName = (c.req.query('scriptName') || '').trim();

  if (!accountId || !scriptName) {
    return c.json({ error: 'accountId and scriptName query parameters are required' }, 400);
  }

  try {
    const data = await listScriptVersionsForCanary(c.env, auth.organizationId, accountId, scriptName);
    return c.json(data);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to list worker versions') }, 400);
  }
});

canaryRoutes.post('/api/canary/rollouts', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('workers.deploy'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = startCanarySchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid canary rollout configuration', issues: parsed.error.flatten() }, 400);
  }

  try {
    const result = await startCanaryRollout(c.env, {
      organizationId: auth.organizationId,
      userId: auth.userId,
      ...parsed.data,
    });
    return c.json(result, 201);
  } catch (err) {
    if (err instanceof CanaryConflictError) {
      return c.json({ error: redactSecrets(err.message) }, 409);
    }
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to start canary rollout') }, 400);
  }
});

canaryRoutes.patch('/api/canary/rollouts/:id', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('workers.deploy'), async (c) => {
  const auth = c.get('auth');
  const rolloutId = c.req.param('id') || '';
  const body = await c.req.json().catch(() => null);
  const parsed = patchCanarySchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid canary update payload', issues: parsed.error.flatten() }, 400);
  }

  try {
    const result = await updateCanaryRollout(c.env, {
      organizationId: auth.organizationId,
      userId: auth.userId,
      rolloutId,
      ...parsed.data,
    });
    return c.json(result);
  } catch (err) {
    if (err instanceof CanaryConflictError) {
      return c.json({ error: redactSecrets(err.message) }, 409);
    }
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to update canary rollout') }, 400);
  }
});

canaryRoutes.post('/api/canary/rollouts/:id/evaluate', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('workers.deploy'), async (c) => {
  const auth = c.get('auth');
  const rolloutId = c.req.param('id') || '';
  const body = await c.req.json().catch(() => ({}));
  const parsed = evaluateSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid evaluation payload' }, 400);
  }

  try {
    const result = await evaluateCanaryHealth(c.env, {
      organizationId: auth.organizationId,
      userId: auth.userId,
      rolloutId,
      simulatedErrorRate: parsed.data.simulatedErrorRate,
    });
    return c.json(result);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to evaluate canary health') }, 400);
  }
});

export { canaryRoutes };
