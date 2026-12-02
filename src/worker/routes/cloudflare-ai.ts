import { Hono } from 'hono';
import { z } from 'zod';
import {
  AI_PROVIDER_IDS,
  auditCloudflareAction,
  checkWorkersAiAvailability,
  CloudflareApiException,
  discoverWorkersAiCatalog,
  getWorkersAiModelDetail,
  listAiGatewayLogs,
  redactSecrets,
  resolveOrgCloudflareAccount,
  runWorkersAiInference,
  SUPPORTED_AI_GATEWAY_PROVIDERS,
} from '../../integrations/cloudflare';
import {
  authMiddleware,
  checkRateLimit,
  getClientIp,
  requireDelegatedAccessLevel,
  requirePermission,
  requireVerifiedEmail,
} from '../security';
import {
  createOrSaveAiGateway,
  getAiGatewayAnalytics,
  getCloudflareAiOverview,
  getManagedAiGatewayDetail,
  listAiProviderCredentials,
  listManagedAiGateways,
  removeAiProviderCredential,
  removeManagedAiGateway,
  runControlledPlayground,
  syncSavedAiGatewayToCloudflare,
  updateManagedAiGateway,
  upsertAiProviderCredential,
  verifyAiProviderCredential,
} from '../services/cloudflare-ai-service';
import type { AppVariables, WorkerEnv } from '../types';

const cloudflareAiRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

const MAX_PLAYGROUND_INPUT_BYTES = 32_768;

function handleAiError(
  c: { json: (body: unknown, status?: number) => Response },
  err: unknown,
  fallback: string
) {
  if (err instanceof CloudflareApiException) {
    const status = err.status >= 400 && err.status < 600 ? err.status : 400;
    return c.json({ error: redactSecrets(err.message), rayId: err.rayId, cfCode: err.cfCode }, status);
  }
  return c.json({ error: redactSecrets(err instanceof Error ? err.message : fallback) }, 400);
}

async function consumeDailyOrgAiQuota(
  env: WorkerEnv,
  organizationId: string,
  payloadChars: number
): Promise<{ allowed: true } | { allowed: false; status: 403 | 429; error: string }> {
  const org = await env.DB.prepare(`SELECT ai_enabled FROM organizations WHERE id = ?`)
    .bind(organizationId)
    .first<{ ai_enabled?: number }>();

  if (!org || Number(org.ai_enabled ?? 1) !== 1) {
    return { allowed: false, status: 403, error: 'AI features are disabled by organization policy.' };
  }

  const reqLimit = Math.max(1, Number(env.AI_DAILY_ORG_REQUEST_LIMIT || 200));
  const charLimit = Math.max(100, Number(env.AI_DAILY_ORG_CHAR_LIMIT || 500_000));
  const safeChars = Math.max(1, Math.floor(payloadChars));
  const dayUtc = new Date().toISOString().slice(0, 10);
  const nowIso = new Date().toISOString();

  const quotaOk = await env.DB.prepare(
    `INSERT INTO ai_usage_daily (organization_id, day_utc, request_count, char_count, updated_at)
     VALUES (?, ?, 1, ?, ?)
     ON CONFLICT(organization_id, day_utc) DO UPDATE SET
       request_count = ai_usage_daily.request_count + 1,
       char_count = ai_usage_daily.char_count + excluded.char_count,
       updated_at = excluded.updated_at
     WHERE ai_usage_daily.request_count < ?
       AND ai_usage_daily.char_count + excluded.char_count <= ?
     RETURNING request_count, char_count`
  )
    .bind(organizationId, dayUtc, safeChars, nowIso, reqLimit, charLimit)
    .first<{ request_count: number; char_count: number }>();

  if (!quotaOk) {
    return { allowed: false, status: 429, error: 'Organization daily AI usage quota exceeded.' };
  }
  return { allowed: true };
}

cloudflareAiRoutes.get(
  '/api/ai/cloudflare/:accountId/overview',
  authMiddleware(),
  requirePermission('ai.use'),
  async (c) => {
    const auth = c.get('auth');
    const accountId = c.req.param('accountId') || '';
    try {
      const overview = await getCloudflareAiOverview(c.env, auth.organizationId, accountId);
      return c.json({ overview });
    } catch (err) {
      return handleAiError(c, err, 'Failed to load AI overview');
    }
  }
);

cloudflareAiRoutes.get(
  '/api/ai/cloudflare/:accountId/availability',
  authMiddleware(),
  requirePermission('ai.use'),
  async (c) => {
    const auth = c.get('auth');
    const accountId = c.req.param('accountId') || '';
    try {
      const ctx = await resolveOrgCloudflareAccount(c.env, auth.organizationId, accountId);
      const availability = await checkWorkersAiAvailability(c.env, ctx.token, ctx.cfAccountId);
      return c.json({ availability });
    } catch (err) {
      return handleAiError(c, err, 'Failed to check Workers AI availability');
    }
  }
);

cloudflareAiRoutes.get(
  '/api/ai/cloudflare/:accountId/models',
  authMiddleware(),
  requirePermission('ai.use'),
  async (c) => {
    const auth = c.get('auth');
    const accountId = c.req.param('accountId') || '';
    const search = (c.req.query('search') || '').trim() || undefined;
    const task = (c.req.query('task') || '').trim() || undefined;
    try {
      const ctx = await resolveOrgCloudflareAccount(c.env, auth.organizationId, accountId);
      const catalog = await discoverWorkersAiCatalog(c.env, ctx.token, ctx.cfAccountId, { search, task });
      return c.json({
        models: catalog.models,
        taskCategories: catalog.taskCategories,
        totalCount: catalog.totalCount,
        available: catalog.available,
        status: catalog.status,
        reason: catalog.reason,
      });
    } catch (err) {
      return handleAiError(c, err, 'Failed to load Workers AI model catalog');
    }
  }
);

cloudflareAiRoutes.get(
  '/api/ai/cloudflare/:accountId/models/detail',
  authMiddleware(),
  requirePermission('ai.use'),
  async (c) => {
    const auth = c.get('auth');
    const accountId = c.req.param('accountId') || '';
    const model = (c.req.query('model') || '').trim();
    if (!model) {
      return c.json({ error: 'Query parameter "model" is required.' }, 400);
    }
    try {
      const ctx = await resolveOrgCloudflareAccount(c.env, auth.organizationId, accountId);
      const detail = await getWorkersAiModelDetail(c.env, ctx.token, ctx.cfAccountId, model);
      return c.json(detail);
    } catch (err) {
      return handleAiError(c, err, 'Failed to inspect Workers AI model details');
    }
  }
);

cloudflareAiRoutes.post(
  '/api/ai/cloudflare/:accountId/run',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('ai.use'),
  async (c) => {
    const auth = c.get('auth');
    const accountId = c.req.param('accountId') || '';

    const rl = await checkRateLimit(c.env, `cf-ai:${auth.organizationId}:${auth.userId}`, 25, 60);
    if (rl.unavailable) {
      return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
    }
    if (!rl.allowed) {
      return c.json({ error: 'Workers AI test rate limit exceeded. Wait a minute and retry.' }, 429);
    }

    const body = await c.req.json().catch(() => null);
    const parsed = z
      .object({
        model: z.string().min(3).max(160),
        input: z.record(z.string(), z.unknown()),
      })
      .safeParse(body);

    if (!parsed.success) {
      return c.json({ error: 'Invalid Workers AI inference payload', issues: parsed.error.flatten() }, 400);
    }

    const payloadBytes = new TextEncoder().encode(JSON.stringify(parsed.data.input)).byteLength;
    if (payloadBytes > MAX_PLAYGROUND_INPUT_BYTES) {
      return c.json(
        { error: `Inference input payload exceeds maximum size of ${MAX_PLAYGROUND_INPUT_BYTES} bytes.` },
        413
      );
    }

    const quota = await consumeDailyOrgAiQuota(c.env, auth.organizationId, payloadBytes);
    if (!quota.allowed) {
      return c.json({ error: quota.error }, quota.status);
    }

    try {
      const ctx = await resolveOrgCloudflareAccount(c.env, auth.organizationId, accountId);
      const result = await runWorkersAiInference(c.env, ctx.token, ctx.cfAccountId, parsed.data.model, parsed.data.input);
      await auditCloudflareAction(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'ai.workers_ai.run',
        resourceType: 'workers_ai_model',
        resourceId: parsed.data.model,
        status: 'success',
        ipAddress: getClientIp(c),
        details: { accountId, inputBytes: payloadBytes },
      });
      return c.json({ model: parsed.data.model, result });
    } catch (err) {
      return handleAiError(c, err, 'Workers AI inference failed');
    }
  }
);

cloudflareAiRoutes.post(
  '/api/ai/cloudflare/:accountId/playground/run',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('ai.use'),
  async (c) => {
    const auth = c.get('auth');
    const accountId = c.req.param('accountId') || '';

    const rl = await checkRateLimit(c.env, `cf-ai:${auth.organizationId}:${auth.userId}`, 25, 60);
    if (rl.unavailable) {
      return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
    }
    if (!rl.allowed) {
      return c.json({ error: 'AI Playground rate limit exceeded. Wait a minute and retry.' }, 429);
    }

    const body = await c.req.json().catch(() => null);
    const parsed = z
      .object({
        gatewayId: z.string().max(64).optional(),
        provider: z.enum(AI_PROVIDER_IDS).default('workers-ai'),
        credentialId: z.string().max(80).optional(),
        model: z.string().min(2).max(160),
        input: z.record(z.string(), z.unknown()),
        timeoutMs: z.number().int().min(2000).max(30000).optional(),
      })
      .safeParse(body);

    if (!parsed.success) {
      return c.json({ error: 'Invalid AI Playground request payload', issues: parsed.error.flatten() }, 400);
    }

    const payloadBytes = new TextEncoder().encode(JSON.stringify(parsed.data.input)).byteLength;
    if (payloadBytes > MAX_PLAYGROUND_INPUT_BYTES) {
      return c.json(
        { error: `Playground input payload exceeds maximum allowed size (${MAX_PLAYGROUND_INPUT_BYTES} bytes).` },
        413
      );
    }

    const quota = await consumeDailyOrgAiQuota(c.env, auth.organizationId, payloadBytes);
    if (!quota.allowed) {
      return c.json({ error: quota.error }, quota.status);
    }

    try {
      const output = await runControlledPlayground(
        c.env,
        auth.organizationId,
        accountId,
        auth.userId,
        {
          gatewayId: parsed.data.gatewayId,
          provider: parsed.data.provider,
          credentialId: parsed.data.credentialId,
          model: parsed.data.model,
          payload: parsed.data.input,
          timeoutMs: parsed.data.timeoutMs,
        },
        getClientIp(c)
      );
      return c.json(output);
    } catch (err) {
      return handleAiError(c, err, 'AI Playground inference failed');
    }
  }
);

cloudflareAiRoutes.get(
  '/api/ai/cloudflare/:accountId/gateways',
  authMiddleware(),
  requirePermission('ai.use'),
  async (c) => {
    const auth = c.get('auth');
    const accountId = c.req.param('accountId') || '';
    try {
      const data = await listManagedAiGateways(c.env, auth.organizationId, accountId);
      const flatGateways = data.gateways.map((item) => ({
        ...(item.cloudflare || {
          id: item.id,
          collect_logs: item.savedConfig?.collectLogs ?? true,
          cache_invalidate_on_update: item.savedConfig?.cacheInvalidateOnUpdate ?? true,
          cache_ttl: item.savedConfig?.cacheTtl ?? 0,
          rate_limiting_interval: item.savedConfig?.rateLimitingInterval ?? 0,
          rate_limiting_limit: item.savedConfig?.rateLimitingLimit ?? 0,
          rate_limiting_technique: item.savedConfig?.rateLimitingTechnique ?? 'fixed',
        }),
        id: item.id,
        syncStatus: item.syncStatus,
        source: item.source,
        savedConfig: item.savedConfig,
        appliedConfig: item.appliedConfig,
        lastAppliedAt: item.lastAppliedAt,
        lastVerifiedAt: item.lastVerifiedAt,
        lastError: item.lastError,
      }));
      return c.json({
        gateways: flatGateways,
        managedGateways: data.gateways,
        cloudflareAvailable: data.cloudflareAvailable,
        cloudflareError: data.cloudflareError,
      });
    } catch (err) {
      return handleAiError(c, err, 'Failed to list AI Gateways');
    }
  }
);

cloudflareAiRoutes.get(
  '/api/ai/cloudflare/:accountId/gateways/:gatewayId',
  authMiddleware(),
  requirePermission('ai.use'),
  async (c) => {
    const auth = c.get('auth');
    const { accountId, gatewayId } = c.req.param();
    try {
      const gateway = await getManagedAiGatewayDetail(c.env, auth.organizationId, accountId, gatewayId);
      return c.json({ gateway });
    } catch (err) {
      return handleAiError(c, err, 'Failed to fetch AI Gateway details');
    }
  }
);

const gatewayConfigSchema = z.object({
  collectLogs: z.boolean().optional(),
  cacheInvalidateOnUpdate: z.boolean().optional(),
  cacheTtl: z.number().int().min(0).max(2592000).nullable().optional(),
  rateLimitingInterval: z.number().int().min(0).max(86400).nullable().optional(),
  rateLimitingLimit: z.number().int().min(0).max(100000).nullable().optional(),
  rateLimitingTechnique: z.enum(['fixed', 'sliding']).optional(),
  authentication: z.boolean().optional(),
  retryPolicy: z
    .object({
      maxRetries: z.number().int().min(0).max(5),
      backoffMs: z.number().int().min(50).max(10000),
    })
    .optional(),
  routingNotes: z.string().max(500).optional(),
  applyToCloudflare: z.boolean().optional(),
});

cloudflareAiRoutes.post(
  '/api/ai/cloudflare/:accountId/gateways',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('resources.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const accountId = c.req.param('accountId') || '';
    const body = await c.req.json().catch(() => null);
    const parsed = gatewayConfigSchema.extend({ id: z.string().min(2).max(63) }).safeParse(body);

    if (!parsed.success) {
      return c.json({ error: 'Invalid AI Gateway payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const managed = await createOrSaveAiGateway(
        c.env,
        auth.organizationId,
        accountId,
        auth.userId,
        parsed.data,
        getClientIp(c)
      );
      return c.json(
        {
          gateway: {
            ...(managed.cloudflare || { id: managed.id }),
            id: managed.id,
            syncStatus: managed.syncStatus,
            savedConfig: managed.savedConfig,
            appliedConfig: managed.appliedConfig,
          },
          managedGateway: managed,
        },
        201
      );
    } catch (err) {
      return handleAiError(c, err, 'Failed to create AI Gateway');
    }
  }
);

async function handleGatewayUpdate(
  c: {
    get: (k: 'auth') => AppVariables['auth'];
    req: { param: () => Record<string, string>; json: () => Promise<unknown> };
    env: WorkerEnv;
    json: (b: unknown, s?: number) => Response;
  }
) {
  const auth = c.get('auth');
  const { accountId, gatewayId } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = gatewayConfigSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid AI Gateway update payload', issues: parsed.error.flatten() }, 400);
  }
  try {
    const managed = await updateManagedAiGateway(
      c.env,
      auth.organizationId,
      accountId,
      gatewayId,
      auth.userId,
      parsed.data,
      getClientIp(c as Parameters<typeof getClientIp>[0])
    );
    return c.json({
      gateway: {
        ...(managed.cloudflare || { id: managed.id }),
        id: managed.id,
        syncStatus: managed.syncStatus,
        savedConfig: managed.savedConfig,
        appliedConfig: managed.appliedConfig,
      },
      managedGateway: managed,
    });
  } catch (err) {
    return handleAiError(c, err, 'Failed to update AI Gateway');
  }
}

cloudflareAiRoutes.put(
  '/api/ai/cloudflare/:accountId/gateways/:gatewayId',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('resources.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  (c) => handleGatewayUpdate(c)
);

cloudflareAiRoutes.patch(
  '/api/ai/cloudflare/:accountId/gateways/:gatewayId',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('resources.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  (c) => handleGatewayUpdate(c)
);

cloudflareAiRoutes.post(
  '/api/ai/cloudflare/:accountId/gateways/:gatewayId/sync',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('resources.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const { accountId, gatewayId } = c.req.param();
    try {
      const managed = await syncSavedAiGatewayToCloudflare(
        c.env,
        auth.organizationId,
        accountId,
        gatewayId,
        auth.userId,
        getClientIp(c)
      );
      return c.json({ managedGateway: managed });
    } catch (err) {
      return handleAiError(c, err, 'Failed to sync AI Gateway settings to Cloudflare');
    }
  }
);

cloudflareAiRoutes.delete(
  '/api/ai/cloudflare/:accountId/gateways/:gatewayId',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('resources.destructive'),
  async (c) => {
    const auth = c.get('auth');
    const { accountId, gatewayId } = c.req.param();
    const body = await c.req.json().catch(() => null);
    const confirmed = body?.confirm === true || c.req.query('confirm') === 'true';
    if (!confirmed) {
      return c.json({ error: 'Deleting an AI Gateway requires explicit confirmation (confirm: true).' }, 400);
    }

    try {
      await removeManagedAiGateway(
        c.env,
        auth.organizationId,
        accountId,
        gatewayId,
        auth.userId,
        getClientIp(c)
      );
      return c.json({ success: true });
    } catch (err) {
      return handleAiError(c, err, 'Failed to delete AI Gateway');
    }
  }
);

cloudflareAiRoutes.get(
  '/api/ai/cloudflare/:accountId/gateways/:gatewayId/logs',
  authMiddleware(),
  requirePermission('ai.use'),
  async (c) => {
    const auth = c.get('auth');
    const { accountId, gatewayId } = c.req.param();
    const search = (c.req.query('search') || '').trim() || undefined;
    const provider = (c.req.query('provider') || '').trim() || undefined;
    const model = (c.req.query('model') || '').trim() || undefined;
    const cachedParam = c.req.query('cached');
    const successParam = c.req.query('success');
    const perPage = Number(c.req.query('perPage') || 50);

    try {
      const ctx = await resolveOrgCloudflareAccount(c.env, auth.organizationId, accountId);
      const logs = await listAiGatewayLogs(c.env, ctx.token, ctx.cfAccountId, gatewayId, {
        search,
        provider,
        model,
        perPage: Number.isFinite(perPage) ? perPage : 50,
        cached: cachedParam === 'true' ? true : cachedParam === 'false' ? false : undefined,
        success: successParam === 'true' ? true : successParam === 'false' ? false : undefined,
      });
      return c.json({ logs });
    } catch (err) {
      return handleAiError(c, err, 'Failed to load AI Gateway logs');
    }
  }
);

cloudflareAiRoutes.get(
  '/api/ai/cloudflare/:accountId/gateways/:gatewayId/analytics',
  authMiddleware(),
  requirePermission('ai.use'),
  async (c) => {
    const auth = c.get('auth');
    const { accountId, gatewayId } = c.req.param();
    const hours = Number(c.req.query('hours') || 24);
    const provider = (c.req.query('provider') || '').trim() || undefined;
    const model = (c.req.query('model') || '').trim() || undefined;

    try {
      const analytics = await getAiGatewayAnalytics(c.env, auth.organizationId, accountId, gatewayId, {
        hours: Number.isFinite(hours) ? hours : 24,
        provider,
        model,
      });
      return c.json({ analytics });
    } catch (err) {
      return handleAiError(c, err, 'Failed to load AI Gateway analytics');
    }
  }
);

cloudflareAiRoutes.get(
  '/api/ai/cloudflare/:accountId/providers/catalog',
  authMiddleware(),
  requirePermission('ai.use'),
  (c) => {
    return c.json({ providers: SUPPORTED_AI_GATEWAY_PROVIDERS });
  }
);

cloudflareAiRoutes.get(
  '/api/ai/cloudflare/:accountId/providers',
  authMiddleware(),
  requirePermission('ai.use'),
  async (c) => {
    const auth = c.get('auth');
    const accountId = c.req.param('accountId') || '';
    try {
      const credentials = await listAiProviderCredentials(c.env, auth.organizationId, accountId);
      return c.json({
        providers: SUPPORTED_AI_GATEWAY_PROVIDERS,
        credentials,
      });
    } catch (err) {
      return handleAiError(c, err, 'Failed to list AI provider credentials');
    }
  }
);

const providerCredentialSchema = z.object({
  provider: z.enum(AI_PROVIDER_IDS),
  label: z.string().min(2).max(80),
  secret: z.string().min(8).max(4096),
  gatewayId: z.string().max(63).nullable().optional(),
  authMethod: z.enum(['api_key', 'cf_account_token', 'header_token']).optional(),
  baseUrl: z.string().max(500).nullable().optional(),
});

cloudflareAiRoutes.post(
  '/api/ai/cloudflare/:accountId/providers',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('resources.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const accountId = c.req.param('accountId') || '';
    const body = await c.req.json().catch(() => null);
    const parsed = providerCredentialSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid provider credential payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const credential = await upsertAiProviderCredential(
        c.env,
        auth.organizationId,
        accountId,
        auth.userId,
        parsed.data,
        getClientIp(c)
      );
      return c.json({ credential }, 201);
    } catch (err) {
      return handleAiError(c, err, 'Failed to store AI provider credential');
    }
  }
);

cloudflareAiRoutes.put(
  '/api/ai/cloudflare/:accountId/providers/:credentialId',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('resources.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const { accountId, credentialId } = c.req.param();
    const body = await c.req.json().catch(() => null);
    const parsed = providerCredentialSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid provider credential payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const credential = await upsertAiProviderCredential(
        c.env,
        auth.organizationId,
        accountId,
        auth.userId,
        { ...parsed.data, credentialId },
        getClientIp(c)
      );
      return c.json({ credential });
    } catch (err) {
      return handleAiError(c, err, 'Failed to rotate AI provider credential');
    }
  }
);

cloudflareAiRoutes.post(
  '/api/ai/cloudflare/:accountId/providers/:credentialId/verify',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('resources.write'),
  requireDelegatedAccessLevel(['infrastructure', 'admin']),
  async (c) => {
    const auth = c.get('auth');
    const { accountId, credentialId } = c.req.param();
    try {
      const credential = await verifyAiProviderCredential(
        c.env,
        auth.organizationId,
        accountId,
        credentialId,
        auth.userId,
        getClientIp(c)
      );
      return c.json({ credential });
    } catch (err) {
      return handleAiError(c, err, 'Failed to verify AI provider credential');
    }
  }
);

cloudflareAiRoutes.delete(
  '/api/ai/cloudflare/:accountId/providers/:credentialId',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('resources.destructive'),
  async (c) => {
    const auth = c.get('auth');
    const { accountId, credentialId } = c.req.param();
    const body = await c.req.json().catch(() => null);
    const confirmed = body?.confirm === true || c.req.query('confirm') === 'true';
    if (!confirmed) {
      return c.json({ error: 'Removing a provider credential requires explicit confirmation (confirm: true).' }, 400);
    }

    try {
      await removeAiProviderCredential(
        c.env,
        auth.organizationId,
        accountId,
        credentialId,
        auth.userId,
        getClientIp(c)
      );
      return c.json({ success: true });
    } catch (err) {
      return handleAiError(c, err, 'Failed to remove AI provider credential');
    }
  }
);

export { cloudflareAiRoutes };
