import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { generateUuid, redactSecrets } from './crypto';
import { getSchemaMigrationStatus, REQUIRED_MIGRATIONS } from './d1-bootstrap';
import { logWorkerEvent, toSafePublicError } from './logger';
import { isEmailDeliveryConfigured } from './services/email';
import { isBrokerIntegrationEnabled } from './services/broker-installation';
import { accountRoutes } from './routes/accounts';
import { agencyRoutes } from './routes/agency';
import { aiRoutes } from './routes/ai';
import { authRoutes } from './routes/auth';
import { brokerRoutes } from './routes/broker';
import { canaryRoutes } from './routes/canary';
import { catalogRoutes } from './routes/catalog';
import { cloudflareAiRoutes } from './routes/cloudflare-ai';
import { cloudflareIntegrationsRoutes } from './routes/cloudflare-integrations';
import { deploymentRoutes } from './routes/deployments';
import { dnsRoutes } from './routes/dns';
import { domainRoutes } from './routes/domains';
import { gitRoutes } from './routes/git';
import { installationRoutes } from './routes/installations';
import { monitoringRoutes } from './routes/monitoring';
import { observabilityRoutes } from './routes/observability';
import { projectRoutes } from './routes/projects';
import { previewRoutes } from './routes/previews';
import { proxyRoutes } from './routes/proxy';
import { resourceRoutes } from './routes/resources';
import { securityCenterRoutes } from './routes/security-center';
import { sitesAppsRoutes } from './routes/sites-apps';
import { templateRoutes } from './routes/templates';
import { workerRoutes } from './routes/workers';
import { wranglerConfigRoutes } from './routes/wrangler-config';
import {
  processDeploymentJob,
  recoverExpiredDeploymentLeases,
  recoverPendingDeploymentOutbox,
} from './services/deployment-engine';
import { syncAllConnectedAccounts } from './services/inventory';
import { evaluateActiveCanaryRollouts } from './services/canary';
import { runScheduledApplicationHealthChecks } from './services/monitoring-incidents-service';
import {
  cleanupExpiredPreviewEnvironments,
  syncPreviewAfterQueueJob,
} from './services/preview-environments-service';
import { runScheduledProxyHealthChecks } from './services/proxy-service';
import { syncCatalogDiscoverySource } from './services/catalog-discovery-service';
import { runScheduledCatalogEvaluation } from './services/catalog-evaluation-service';
import { cleanupExpiredAuthRecords, cleanupExpiredOperationalRecords } from './services/auth-cleanup';
import { ensureAutoEncryptionKey, getClientIp, isProductionRuntime, recordAuditLog } from './security';
import { applySecurityHeadersToHonoContext } from './security-headers';
import { getAllowedHosts, isHostAllowed, resolveRequestTransport } from './trusted-proxy';
import type { AppVariables, DeployQueueMessage, WorkerEnv } from './types';

function parseAllowedCorsOrigins(env: Partial<WorkerEnv> | undefined): Set<string> {
  const procVal = typeof process !== 'undefined' ? process.env?.ALLOWED_CORS_ORIGINS : undefined;
  const raw = env?.ALLOWED_CORS_ORIGINS || procVal || '';
  const origins = new Set<string>();
  for (const part of raw.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    try {
      origins.add(new URL(trimmed).origin);
    } catch {
      // Ignore malformed origin entries
    }
  }
  return origins;
}

export function createWorkerApp() {
  const app = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

  // Strict CORS (same-origin, configured APP_URL / ALLOWED_CORS_ORIGINS, and dev-only localhost)
  app.use(
    '/api/*',
    cors({
      origin: (origin, c) => {
        if (!origin) return origin;
        try {
          if (origin === new URL(c.req.url).origin) {
            return origin;
          }
        } catch {
          // ignore malformed req url
        }
        const procAppUrl = typeof process !== 'undefined' ? process.env?.APP_URL : undefined;
        const appUrl = c.env?.APP_URL || procAppUrl;
        if (appUrl) {
          try {
            if (origin === new URL(appUrl).origin) return origin;
          } catch {
            // ignore malformed APP_URL
          }
        }
        if (parseAllowedCorsOrigins(c.env).has(origin)) {
          return origin;
        }
        if (!isProductionRuntime(c.env)) {
          try {
            const parsedOrigin = new URL(origin);
            if (parsedOrigin.hostname === 'localhost' || parsedOrigin.hostname === '127.0.0.1') {
              return origin;
            }
          } catch {
            return '';
          }
        }
        return '';
      },
      allowMethods: ['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'OPTIONS'],
      allowHeaders: ['Content-Type', 'Authorization', 'X-CSRF-Token', 'X-Requested-With', 'X-ClareOS-Client-Org'],
      credentials: true,
      maxAge: 86400,
    })
  );

  // Ensure ALLOWED_HOSTS validation, request IDs, fail-closed encryption key initialization, & consistent browser security headers
  app.use('*', async (c, next) => {
    const requestId = c.req.header('X-Request-Id')?.trim().slice(0, 64) || generateUuid();
    c.set('requestId', requestId);

    if (c.env && getAllowedHosts(c.env).length > 0) {
      const transport = resolveRequestTransport({
        request: c.req.raw,
        url: c.req.url,
        headers: c.req.raw.headers,
        env: c.env,
      });
      if (!isHostAllowed(transport.host, c.env)) {
        applySecurityHeadersToHonoContext(c, { isApiOrDynamic: true });
        c.header('X-Request-Id', requestId);
        return c.json({ error: 'Host not permitted by ALLOWED_HOSTS policy' }, 403);
      }
    }
    if (c.env) {
      try {
        await ensureAutoEncryptionKey(c.env);
      } catch (err) {
        applySecurityHeadersToHonoContext(c, { isApiOrDynamic: true });
        c.header('X-Request-Id', requestId);
        if (c.req.path.startsWith('/api/auth/')) {
          c.header('Cache-Control', 'no-store');
        }
        const safeMsg = redactSecrets(err instanceof Error ? err.message : 'Encryption configuration error');
        return c.json({ error: safeMsg, code: 'ENCRYPTION_NOT_READY', requestId }, 503);
      }
    }
    await next();
    const authAfter = c.get('auth');
    if (
      authAfter?.agencyContext?.isDelegatedContext &&
      ['POST', 'PUT', 'PATCH', 'DELETE'].includes(c.req.method.toUpperCase()) &&
      !c.req.path.startsWith('/api/agency/context/') &&
      !c.req.path.startsWith('/api/auth/')
    ) {
      const status = c.res.status >= 400 ? (c.res.status === 403 ? 'denied' : 'failure') : 'success';
      await recordAuditLog(c.env, {
        organizationId: authAfter.agencyContext.homeOrganizationId,
        actorUserId: authAfter.userId,
        action: 'agency.delegated_action',
        resourceType: 'api_route',
        resourceId: c.req.path,
        status,
        ipAddress: getClientIp(c),
        details: {
          method: c.req.method.toUpperCase(),
          path: c.req.path,
          statusCode: c.res.status,
          relationshipId: authAfter.agencyContext.relationshipId,
          clientOrganizationId: authAfter.agencyContext.clientOrganizationId,
          clientOrganizationName: authAfter.agencyContext.clientOrganizationName,
          effectiveLevels: authAfter.agencyContext.effectiveLevels,
        },
      });
    }
    applySecurityHeadersToHonoContext(c, { isApiOrDynamic: true });
    c.header('X-Request-Id', requestId);
    if (c.req.path.startsWith('/api/auth/') && !c.res.headers.has('Cache-Control')) {
      c.header('Cache-Control', 'no-store');
    }
  });

  app.get('/api/health', async (c) => {
    const requestId = c.get('requestId');
    let dbOk = false;
    let appliedCount = 0;
    let requiredCount: number = REQUIRED_MIGRATIONS.length;
    let missingCount: number = requiredCount;
    let migrationsReady = false;
    try {
      await c.env.DB.prepare('SELECT 1 AS ok').first();
      const migrationStatus = await getSchemaMigrationStatus(c.env.DB);
      requiredCount = migrationStatus.required.length;
      appliedCount = migrationStatus.applied.length;
      missingCount = migrationStatus.missing.length;
      migrationsReady = missingCount === 0;
      dbOk = true;
    } catch (err) {
      logWorkerEvent(
        {
          level: 'error',
          event: 'health.database_check_failed',
          requestId,
          method: c.req.method,
          path: c.req.path,
          status: 503,
          error: err instanceof Error ? err.message : String(err),
        },
        c.env
      );
      return c.json(
        {
          ok: false,
          service: 'clareos',
          status: 'unhealthy',
          database: 'unavailable',
          requestId,
          timestamp: new Date().toISOString(),
        },
        503
      );
    }

    const procEnv = typeof process !== 'undefined' ? process.env : undefined;
    const aiConfigured = Boolean(c.env.GEMINI_API_KEY?.trim() || procEnv?.GEMINI_API_KEY?.trim());
    const oauthConfigured = Boolean(
      (c.env.CLOUDFLARE_OAUTH_CLIENT_ID?.trim() || procEnv?.CLOUDFLARE_OAUTH_CLIENT_ID?.trim()) ||
        (c.env.AUTH_GOOGLE_CLIENT_ID?.trim() || procEnv?.AUTH_GOOGLE_CLIENT_ID?.trim()) ||
        (c.env.AUTH_GITHUB_CLIENT_ID?.trim() || procEnv?.AUTH_GITHUB_CLIENT_ID?.trim()) ||
        (c.env.AUTH_MICROSOFT_CLIENT_ID?.trim() || procEnv?.AUTH_MICROSOFT_CLIENT_ID?.trim())
    );
    const sessionSecretConfigured = Boolean(
      c.env.SESSION_SECRET?.trim() || procEnv?.SESSION_SECRET?.trim()
    );

    if (!dbOk || !migrationsReady) {
      return c.json(
        {
          ok: false,
          service: 'clareos',
          status: 'degraded',
          database: 'migrations_pending',
          migrations: { required: requiredCount, applied: appliedCount, missingCount },
          requestId,
          timestamp: new Date().toISOString(),
        },
        503
      );
    }

    return c.json({
      ok: true,
      service: 'clareos',
      status: 'healthy',
      database: 'ready',
      migrations: { required: requiredCount, applied: appliedCount },
      encryption: 'ready',
      sessionSecretConfigured,
      optionalServices: {
        ai: aiConfigured,
        email: isEmailDeliveryConfigured(c.env),
        oauth: oauthConfigured,
        broker: isBrokerIntegrationEnabled(c.env),
      },
      requestId,
      timestamp: new Date().toISOString(),
    });
  });

  app.route('/', authRoutes);
  app.route('/', agencyRoutes);
  app.route('/', accountRoutes);
  app.route('/', cloudflareIntegrationsRoutes);
  app.route('/', brokerRoutes);
  app.route('/', workerRoutes);
  app.route('/', projectRoutes);
  app.route('/', deploymentRoutes);
  app.route('/', monitoringRoutes);
  app.route('/', proxyRoutes);
  app.route('/', resourceRoutes);
  app.route('/', dnsRoutes);
  app.route('/', domainRoutes);
  app.route('/', securityCenterRoutes);
  app.route('/', gitRoutes);
  app.route('/', canaryRoutes);
  app.route('/', observabilityRoutes);
  app.route('/', aiRoutes);
  app.route('/', cloudflareAiRoutes);
  app.route('/', wranglerConfigRoutes);
  app.route('/', sitesAppsRoutes);
  app.route('/', templateRoutes);
  app.route('/', previewRoutes);
  app.route('/', catalogRoutes);
  app.route('/', installationRoutes);

  app.onError((err, c) => {
    const requestId = c.get('requestId') || generateUuid();
    logWorkerEvent(
      {
        level: 'error',
        event: 'api.unhandled_error',
        requestId,
        method: c.req.method,
        path: c.req.path,
        status: 500,
        error: err.message || 'Internal server error',
      },
      c.env
    );
    const safePublic = toSafePublicError(err, { requestId, env: c.env });
    applySecurityHeadersToHonoContext(c, { isApiOrDynamic: true });
    c.header('X-Request-Id', requestId);
    if (c.req.path.startsWith('/api/auth/')) {
      c.header('Cache-Control', 'no-store');
    }
    return c.json(safePublic, 500);
  });

  return app;
}

export async function handleQueueBatch(
  batch: {
    messages: Array<{
      body: DeployQueueMessage;
      ack?: () => void;
      retry?: (options?: { delaySeconds?: number }) => void;
      defer?: (options?: { delaySeconds?: number; availableAtMs?: number }) => void;
    }>;
  },
  env: WorkerEnv
): Promise<void> {
  await ensureAutoEncryptionKey(env);
  const maxConcurrency = Math.max(1, Math.min(20, Number(env.DEPLOY_MAX_CONCURRENCY || '5')));

  for (let i = 0; i < batch.messages.length; i += maxConcurrency) {
    const slice = batch.messages.slice(i, i + maxConcurrency);
    await Promise.all(
      slice.map(async (msg) => {
        if (
          !msg.body ||
          msg.body.type !== 'deploy_worker' ||
          typeof msg.body.deploymentId !== 'string' ||
          typeof msg.body.organizationId !== 'string'
        ) {
          console.warn('[Queue Consumer] Acknowledging malformed or unknown queue message payload.');
          msg.ack?.();
          return;
        }
        try {
          const outcome = await processDeploymentJob(env, msg.body);
          if (outcome.leaseActiveHeld) {
            const expiresMs = outcome.leaseExpiresAt ? Date.parse(outcome.leaseExpiresAt) : NaN;
            const delaySeconds = Number.isFinite(expiresMs)
              ? Math.max(1, Math.ceil((expiresMs - Date.now()) / 1000))
              : 5;
            if (msg.defer) {
              msg.defer({
                delaySeconds,
                ...(Number.isFinite(expiresMs) ? { availableAtMs: expiresMs + 250 } : {}),
              });
            } else if (msg.retry) {
              msg.retry({ delaySeconds });
            }
            return;
          }
          await syncPreviewAfterQueueJob(env, msg.body.organizationId, msg.body.deploymentId).catch(() => undefined);
          msg.ack?.();
        } catch (err) {
          console.error('[Queue Consumer Error]', redactSecrets(err instanceof Error ? err.message : String(err)));
          msg.retry?.();
        }
      })
    );
  }
}

export interface ScheduledSyncSummary {
  accountSyncOk: boolean;
  authCleanupOk: boolean;
  operationalCleanupOk: boolean;
  leaseRecoveryOk: boolean;
  outboxRecoveryOk: boolean;
  canaryEvaluation: Awaited<ReturnType<typeof evaluateActiveCanaryRollouts>> | null;
  proxyHealthChecks: Awaited<ReturnType<typeof runScheduledProxyHealthChecks>> | null;
  appHealthMonitoring: Awaited<ReturnType<typeof runScheduledApplicationHealthChecks>> | null;
  previewCleanup: Awaited<ReturnType<typeof cleanupExpiredPreviewEnvironments>> | null;
  catalogDiscovery: Awaited<ReturnType<typeof syncCatalogDiscoverySource>> | null;
  catalogEvaluation: Awaited<ReturnType<typeof runScheduledCatalogEvaluation>> | null;
  taskDurationsMs?: Record<string, number>;
}

export async function runScheduledSyncTasks(env: WorkerEnv): Promise<ScheduledSyncSummary> {
  await ensureAutoEncryptionKey(env);
  const taskDurationsMs: Record<string, number> = {};
  const summary: ScheduledSyncSummary = {
    accountSyncOk: false,
    authCleanupOk: false,
    operationalCleanupOk: false,
    leaseRecoveryOk: false,
    outboxRecoveryOk: false,
    canaryEvaluation: null,
    proxyHealthChecks: null,
    appHealthMonitoring: null,
    previewCleanup: null,
    catalogDiscovery: null,
    catalogEvaluation: null,
    taskDurationsMs,
  };

  const runTimed = async (name: string, fn: () => Promise<void>) => {
    const start = Date.now();
    try {
      await fn();
    } finally {
      taskDurationsMs[name] = Date.now() - start;
    }
  };

  try {
    await runTimed('accountSync', async () => {
      await syncAllConnectedAccounts(env);
      summary.accountSyncOk = true;
    });
  } catch (err) {
    console.error(
      '[Scheduled Account Sync Error]',
      redactSecrets(err instanceof Error ? err.message : String(err))
    );
  }
  try {
    await runTimed('authCleanup', async () => {
      await cleanupExpiredAuthRecords(env);
      summary.authCleanupOk = true;
    });
  } catch (err) {
    console.error(
      '[Scheduled Auth Cleanup Error]',
      redactSecrets(err instanceof Error ? err.message : String(err))
    );
  }
  try {
    await runTimed('operationalCleanup', async () => {
      await cleanupExpiredOperationalRecords(env);
      summary.operationalCleanupOk = true;
    });
  } catch (err) {
    console.error(
      '[Scheduled Operational Cleanup Error]',
      redactSecrets(err instanceof Error ? err.message : String(err))
    );
  }
  try {
    await runTimed('leaseRecovery', async () => {
      await recoverExpiredDeploymentLeases(env);
      summary.leaseRecoveryOk = true;
    });
  } catch (err) {
    console.error(
      '[Scheduled Lease Recovery Error]',
      redactSecrets(err instanceof Error ? err.message : String(err))
    );
  }
  try {
    await runTimed('outboxRecovery', async () => {
      await recoverPendingDeploymentOutbox(env);
      summary.outboxRecoveryOk = true;
    });
  } catch (err) {
    console.error(
      '[Scheduled Outbox Recovery Error]',
      redactSecrets(err instanceof Error ? err.message : String(err))
    );
  }
  try {
    await runTimed('canaryEvaluation', async () => {
      summary.canaryEvaluation = await evaluateActiveCanaryRollouts(env);
    });
  } catch (err) {
    console.error(
      '[Scheduled Canary Evaluation Error]',
      redactSecrets(err instanceof Error ? err.message : String(err))
    );
  }
  try {
    await runTimed('proxyHealthChecks', async () => {
      summary.proxyHealthChecks = await runScheduledProxyHealthChecks(env);
    });
  } catch (err) {
    console.error(
      '[Scheduled Proxy Health Check Error]',
      redactSecrets(err instanceof Error ? err.message : String(err))
    );
  }
  try {
    await runTimed('appHealthMonitoring', async () => {
      summary.appHealthMonitoring = await runScheduledApplicationHealthChecks(env);
    });
  } catch (err) {
    console.error(
      '[Scheduled App Health Monitoring Error]',
      redactSecrets(err instanceof Error ? err.message : String(err))
    );
  }
  try {
    await runTimed('previewCleanup', async () => {
      summary.previewCleanup = await cleanupExpiredPreviewEnvironments(env, {
        batchSize: 10,
        maxBatches: 3,
      });
    });
  } catch (err) {
    console.error(
      '[Scheduled Preview Cleanup Error]',
      redactSecrets(err instanceof Error ? err.message : String(err))
    );
  }
  if (env.GITHUB_CATALOG_AUTO_DISCOVER === 'true') {
    try {
      await runTimed('catalogDiscovery', async () => {
        summary.catalogDiscovery = await syncCatalogDiscoverySource(env, {
          sourceType: 'cloudflare_org',
          maxPages: 1,
          perPage: 10,
          discoverMonorepoSubdirs: true,
          githubToken: env.GITHUB_CATALOG_TOKEN || null,
        });
      });
    } catch (err) {
      console.error(
        '[Scheduled Catalog Discovery Error]',
        redactSecrets(err instanceof Error ? err.message : String(err))
      );
    }
  }
  try {
    await runTimed('catalogEvaluation', async () => {
      summary.catalogEvaluation = await runScheduledCatalogEvaluation(env, {
        batchLimit: 5,
        githubToken: env.GITHUB_CATALOG_TOKEN || null,
      });
    });
  } catch (err) {
    console.error(
      '[Scheduled Catalog Evaluation Error]',
      redactSecrets(err instanceof Error ? err.message : String(err))
    );
  }

  return summary;
}

export async function handleScheduledSync(env: WorkerEnv): Promise<void> {
  await runScheduledSyncTasks(env);
}
