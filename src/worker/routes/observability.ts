import { Hono } from 'hono';
import { z } from 'zod';
import { CloudflareApiException, queryAnalyticsEngineSql } from '../../integrations/cloudflare';
import { CloudflareApiClient } from '../cloudflare-api';
import { redactSecrets } from '../crypto';
import { authMiddleware, checkRateLimit, getClientIp, recordAuditLog, requirePermission, requireVerifiedEmail } from '../security';
import {
  ALL_ALERT_EVENTS,
  createAlertWebhook,
  testAlertWebhook,
  type AlertEventType,
} from '../services/alerts';
import { resolveAccountToken, type CloudflareAccountRow } from '../services/credentials';
import {
  closeLiveTailSession,
  createLiveTailSession,
  createTailSseStreamResponse,
  listTailSessions,
  MAX_TAIL_DURATION_SECONDS,
  MIN_TAIL_DURATION_SECONDS,
} from '../services/live-tail-service';
import type { AppVariables, WorkerEnv } from '../types';

const observabilityRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

const createTailSchema = z.object({
  cloudflareAccountId: z.string().uuid(),
  scriptName: z.string().min(1).max(63).regex(/^[a-z0-9-]+$/),
  projectId: z.string().uuid().nullable().optional(),
  maxDurationSeconds: z.number().int().min(MIN_TAIL_DURATION_SECONDS).max(MAX_TAIL_DURATION_SECONDS).optional(),
  filters: z
    .object({
      status: z.enum(['all', 'ok', 'error']).optional(),
      level: z.enum(['all', 'error', 'warn', 'info']).optional(),
      search: z.string().max(120).optional(),
    })
    .optional(),
});

const ALERT_EVENT_ZOD_ENUM = z.enum([
  'deployment.failed',
  'worker.drift_detected',
  'proxy.unhealthy',
  'proxy.recovered',
  'canary.auto_rollback',
  'canary.degraded',
  'canary.recovered',
  'git.deploy_triggered',
  'git.sync_failed',
  'account.token_expiring',
  'app.health_failed',
  'app.health_degraded',
  'app.health_recovered',
  'incident.opened',
  'incident.acknowledged',
  'incident.resolved',
]);

const createAlertSchema = z.object({
  name: z.string().min(2).max(100),
  provider: z.enum(['slack', 'discord', 'webhook']),
  targetUrl: z.string().url().max(500),
  signingSecret: z.string().min(8).max(256).optional(),
  events: z.array(ALERT_EVENT_ZOD_ENUM).default([]),
});

const patchAlertSchema = z.object({
  enabled: z.boolean().optional(),
  name: z.string().min(2).max(100).optional(),
  events: z.array(ALERT_EVENT_ZOD_ENUM).optional(),
});

// --- Edge Analytics (Cloudflare GraphQL + FlareOS proxy & deployment telemetry) ---

observabilityRoutes.get('/api/observability/analytics', authMiddleware(), requirePermission('monitoring.read'), async (c) => {
  const auth = c.get('auth');
  let accountId = (c.req.query('accountId') || '').trim();
  const scriptName = (c.req.query('scriptName') || '').trim() || undefined;
  const hours = Math.min(168, Math.max(1, Number(c.req.query('hours') || 24)));

  if (!accountId) {
    const first = await c.env.DB.prepare(
      `SELECT id FROM cloudflare_accounts WHERE organization_id = ? AND status = 'connected' ORDER BY account_name ASC LIMIT 1`
    )
      .bind(auth.organizationId)
      .first<{ id: string }>();
    accountId = first?.id || '';
  }

  const until = new Date();
  const since = new Date(until.getTime() - hours * 60 * 60 * 1000);
  let buckets: Array<{
    datetimeHour: string;
    scriptName: string;
    status: string;
    requests: number;
    errors: number;
    subrequests: number;
    cpuTimeP50Us: number;
    cpuTimeP99Us: number;
    durationP50Us: number;
    durationP99Us: number;
  }> = [];
  let graphqlError: string | null = null;
  let accountInfo: { id: string; accountName: string; cfAccountId: string } | null = null;

  if (accountId) {
    const account = await c.env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
    )
      .bind(accountId, auth.organizationId)
      .first<CloudflareAccountRow>();

    if (account) {
      accountInfo = {
        id: account.id,
        accountName: account.account_name,
        cfAccountId: account.cf_account_id,
      };
      try {
        const token = await resolveAccountToken(c.env, account);
        const cf = new CloudflareApiClient({ fetchFn: c.env.fetchImpl });
        const result = await cf.queryWorkerAnalytics(token, account.cf_account_id, {
          scriptName,
          sinceIso: since.toISOString(),
          untilIso: until.toISOString(),
        });
        buckets = result.buckets;
      } catch (err) {
        graphqlError = redactSecrets(err instanceof Error ? err.message : 'GraphQL analytics query failed');
      }
    }
  }

  const totalRequests = buckets.reduce((acc, b) => acc + b.requests, 0);
  const totalErrors = buckets.reduce((acc, b) => acc + b.errors, 0);
  const totalSubrequests = buckets.reduce((acc, b) => acc + b.subrequests, 0);
  const maxCpuP99Us = buckets.reduce((acc, b) => Math.max(acc, b.cpuTimeP99Us), 0);
  const maxDurationP99Us = buckets.reduce((acc, b) => Math.max(acc, b.durationP99Us), 0);

  const proxySummary = await c.env.DB.prepare(
    `SELECT
      COUNT(*) AS total_requests,
      SUM(CASE WHEN response_status < 500 THEN 1 ELSE 0 END) AS ok_requests,
      SUM(CASE WHEN response_status >= 500 THEN 1 ELSE 0 END) AS error_requests,
      AVG(latency_ms) AS avg_latency_ms
     FROM worker_proxy_logs
     WHERE organization_id = ? AND created_at >= ?`
  )
    .bind(auth.organizationId, since.toISOString())
    .first<Record<string, number>>();

  return c.json({
    account: accountInfo,
    scriptName: scriptName || null,
    hours,
    sinceIso: since.toISOString(),
    untilIso: until.toISOString(),
    summary: {
      requests: totalRequests,
      errors: totalErrors,
      errorRatePercent: totalRequests > 0 ? Number(((totalErrors / totalRequests) * 100).toFixed(2)) : 0,
      subrequests: totalSubrequests,
      cpuTimeP99Us: maxCpuP99Us,
      durationP99Us: maxDurationP99Us,
    },
    proxyTelemetry: {
      totalRequests: proxySummary?.total_requests ?? 0,
      okRequests: proxySummary?.ok_requests ?? 0,
      errorRequests: proxySummary?.error_requests ?? 0,
      avgLatencyMs: Math.round(proxySummary?.avg_latency_ms ?? 0),
    },
    buckets,
    graphqlError,
  });
});

// --- Cloudflare Workers Live Tail Sessions ---

observabilityRoutes.get('/api/observability/tails', authMiddleware(), requirePermission('monitoring.read'), async (c) => {
  const auth = c.get('auth');
  const projectId = (c.req.query('projectId') || '').trim() || undefined;
  const scriptName = (c.req.query('scriptName') || '').trim() || undefined;
  const sessions = await listTailSessions(c.env, auth.organizationId, { projectId, scriptName, limit: 30 });
  return c.json({ sessions });
});

observabilityRoutes.post('/api/observability/tails', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('monitoring.write'), async (c) => {
  const auth = c.get('auth');
  const rl = await checkRateLimit(c.env, `tail-create:${auth.organizationId}:${auth.userId}`, 20, 60);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many Live Tail session requests. Please wait a minute and retry.' }, 429);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = createTailSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid tail session request', issues: parsed.error.flatten() }, 400);
  }

  try {
    const session = await createLiveTailSession(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      cloudflareAccountId: parsed.data.cloudflareAccountId,
      scriptName: parsed.data.scriptName,
      projectId: parsed.data.projectId ?? null,
      maxDurationSeconds: parsed.data.maxDurationSeconds,
      filters: parsed.data.filters,
      ipAddress: getClientIp(c),
    });

    return c.json({ session }, 201);
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to start live tail session');
    const status = /not found/i.test(msg)
      ? 404
      : /permission|unauthorized|forbidden|401|403/i.test(msg)
        ? 403
        : /concurrent|maximum/i.test(msg)
          ? 429
          : /currently (?:disconnected|error|expired)|reconnect the account/i.test(msg)
            ? 409
            : 400;
    return c.json({ error: msg }, status as 400);
  }
});

observabilityRoutes.get('/api/observability/tails/:id/stream', authMiddleware(), requirePermission('monitoring.read'), async (c) => {
  const auth = c.get('auth');
  const rl = await checkRateLimit(c.env, `tail-stream:${auth.organizationId}:${auth.userId}`, 30, 60);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Live Tail stream connection rate limit exceeded. Please wait briefly and reconnect.' }, 429);
  }

  const id = c.req.param('id') || '';
  return createTailSseStreamResponse(c.env, auth.organizationId, id, c.req.raw.signal);
});

observabilityRoutes.delete('/api/observability/tails/:id', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('monitoring.write'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';

  const closed = await closeLiveTailSession(c.env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    sessionId: id,
    ipAddress: getClientIp(c),
  });

  if (!closed) {
    return c.json({ error: 'Tail session not found' }, 404);
  }

  return c.json({ success: true });
});

// --- Alert Webhooks & Delivery Logs ---

observabilityRoutes.get('/api/observability/alerts', authMiddleware(), requirePermission('monitoring.read'), async (c) => {
  const auth = c.get('auth');
  const [hooks, deliveries] = await Promise.all([
    c.env.DB.prepare(
      `SELECT id, organization_id, name, provider, target_url,
              CASE WHEN encrypted_signing_secret IS NOT NULL THEN 1 ELSE 0 END AS signing_secret_configured,
              events_json, enabled, last_triggered_at, last_status_code, last_error, created_at, updated_at
       FROM alert_webhooks
       WHERE organization_id = ?
       ORDER BY created_at DESC`
    )
      .bind(auth.organizationId)
      .all<Record<string, unknown>>(),
    c.env.DB.prepare(
      `SELECT d.*, w.name AS webhook_name, w.provider
       FROM alert_deliveries d
       JOIN alert_webhooks w ON w.id = d.webhook_id
       WHERE d.organization_id = ?
       ORDER BY d.created_at DESC
       LIMIT 40`
    )
      .bind(auth.organizationId)
      .all<Record<string, unknown>>(),
  ]);

  return c.json({
    availableEvents: ALL_ALERT_EVENTS,
    webhooks: hooks.results.map((h) => ({
      ...h,
      enabled: h.enabled === 1,
      signingSecretConfigured: h.signing_secret_configured === 1,
      events: JSON.parse(String(h.events_json || '[]')),
    })),
    deliveries: deliveries.results,
  });
});

observabilityRoutes.post('/api/observability/alerts', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = createAlertSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid alert webhook payload', issues: parsed.error.flatten() }, 400);
  }

  try {
    const created = await createAlertWebhook(c.env, {
      organizationId: auth.organizationId,
      userId: auth.userId,
      name: parsed.data.name,
      provider: parsed.data.provider,
      targetUrl: parsed.data.targetUrl,
      signingSecret: parsed.data.signingSecret,
      events: parsed.data.events as AlertEventType[],
    });

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'alert_webhook.created',
      resourceType: 'alert_webhook',
      resourceId: created.id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { name: parsed.data.name, provider: parsed.data.provider },
    });

    return c.json(created, 201);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to create alert webhook') }, 400);
  }
});

observabilityRoutes.patch('/api/observability/alerts/:id', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';
  const body = await c.req.json().catch(() => null);
  const parsed = patchAlertSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid alert webhook update' }, 400);
  }

  const res = await c.env.DB.prepare(
    `UPDATE alert_webhooks SET
      enabled = COALESCE(?, enabled),
      name = COALESCE(?, name),
      events_json = COALESCE(?, events_json),
      updated_at = ?
     WHERE id = ? AND organization_id = ?`
  )
    .bind(
      parsed.data.enabled === undefined ? null : parsed.data.enabled ? 1 : 0,
      parsed.data.name?.trim() ?? null,
      parsed.data.events ? JSON.stringify(parsed.data.events) : null,
      new Date().toISOString(),
      id,
      auth.organizationId
    )
    .run();

  if (!res.meta?.changes) {
    return c.json({ error: 'Alert webhook not found' }, 404);
  }
  return c.json({ success: true });
});

observabilityRoutes.post('/api/observability/alerts/:id/test', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';
  try {
    const result = await testAlertWebhook(c.env, auth.organizationId, id);
    return c.json(result);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to test alert webhook') }, 404);
  }
});

observabilityRoutes.delete('/api/observability/alerts/:id', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';
  const res = await c.env.DB.prepare(
    `DELETE FROM alert_webhooks WHERE id = ? AND organization_id = ?`
  )
    .bind(id, auth.organizationId)
    .run();

  if (!res.meta?.changes) {
    return c.json({ error: 'Alert webhook not found' }, 404);
  }
  return c.json({ success: true });
});

observabilityRoutes.post('/api/observability/analytics-engine/query', authMiddleware(), requirePermission('monitoring.read'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      accountId: z.string().uuid(),
      sql: z.string().min(1).max(16000),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid Analytics Engine SQL query payload', issues: parsed.error.flatten() }, 400);
  }

  const account = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(parsed.data.accountId, auth.organizationId)
    .first<CloudflareAccountRow>();

  if (!account) {
    return c.json({ error: 'Cloudflare account not found' }, 404);
  }

  try {
    const token = await resolveAccountToken(c.env, account);
    const result = await queryAnalyticsEngineSql(c.env, token, account.cf_account_id, parsed.data.sql);
    return c.json(result);
  } catch (err) {
    const status = err instanceof CloudflareApiException && err.status >= 400 && err.status < 500 ? err.status : 400;
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Analytics Engine query failed') }, status as 400);
  }
});

export { observabilityRoutes };
