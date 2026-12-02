import { Hono } from 'hono';
import { z } from 'zod';
import { handleProxyRequest } from '../../proxy-worker/proxy-router';
import {
  isPrivateOrLoopbackHost,
  isValidPublicHostname,
  normalizeHostname,
  validateCorsAllowOrigin,
} from '../../proxy-worker/proxy-config';
import { buildPrimaryProxyDeploymentManifest } from '../../proxy-worker/bundle-builder';
import { CloudflareApiClient, CloudflareApiException } from '../cloudflare-api';
import { generateUuid, redactSecrets } from '../crypto';
import {
  MAX_UPLOAD_BYTES,
  authMiddleware,
  checkRateLimit,
  getClientIp,
  recordAuditLog,
  requirePermission,
  requireRole,
  requireVerifiedEmail,
} from '../security';
import { resolveAccountToken, type CloudflareAccountRow } from '../services/credentials';
import {
  createProxiedDnsRecord,
  createProxyMapping,
  deleteProxyMapping,
  enableSecondaryScriptSubdomain,
  getProxyMappingDetails,
  inspectSecondaryWorkerUrl,
  inspectZoneDnsForHostname,
  listPrimaryAccountZones,
  listPrimaryZoneRoutes,
  listSecondaryAccountWorkers,
  retryFailedProxyMapping,
  sanitizeGatewayPolicyForApi,
  testProxyMapping,
  updateProxyMapping,
} from '../services/proxy-service';
import type { AppVariables, WorkerEnv } from '../types';

const proxyRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

const gatewayPolicySchema = z
  .object({
    rateLimitPerMinute: z.number().int().min(1).max(10000).nullable().optional(),
    strictRateLimit: z.boolean().optional(),
    requireApiKey: z.boolean().optional(),
    apiKey: z.string().max(256).nullable().optional(),
    requireJwt: z.boolean().optional(),
    jwtSecret: z.string().max(512).nullable().optional(),
    rotateJwtSecret: z.boolean().optional(),
    clearPreviousJwtSecret: z.boolean().optional(),
    jwtIssuer: z.string().max(255).nullable().optional(),
    jwtAudience: z.string().max(255).nullable().optional(),
    corsEnabled: z.boolean().optional(),
    corsAllowOrigin: z.string().max(255).nullable().optional(),
    ipAllowlist: z.array(z.string().max(64)).max(50).optional(),
  })
  .optional();

const createMappingSchema = z.object({
  primaryCloudflareAccountId: z.string().uuid(),
  primaryZoneId: z.string().min(1).max(64),
  proxyWorkerScriptName: z
    .string()
    .min(1)
    .max(63)
    .regex(/^[a-z0-9-]+$/, 'Proxy script name must be lowercase alphanumeric and hyphens')
    .default('clareos-proxy'),
  publicHostname: z.string().min(3).max(253),
  routePattern: z.string().min(3).max(255).optional(),
  secondaryCloudflareAccountId: z.string().uuid(),
  secondaryWorkerScriptName: z.string().min(1).max(63),
  workerProjectId: z.string().uuid().nullable().optional(),
  upstreamWorkerUrl: z.string().url().optional(),
  allowCustomHttpsOrigin: z.boolean().optional(),
  healthCheckPath: z.string().max(200).optional(),
  headerPolicy: z
    .object({
      forwardAuthorization: z.boolean().optional(),
      forwardCookies: z.boolean().optional(),
      addForwardedHost: z.boolean().optional(),
    })
    .optional(),
  gatewayPolicy: gatewayPolicySchema,
  allowTakeoverExistingRoute: z.boolean().optional(),
  autoCreateDnsRecord: z.boolean().optional(),
  confirmRemoteChanges: z.literal(true, {
    error: 'Explicit confirmation is required before deploying the Primary Proxy Worker and Zone Route.',
  }),
});

const updateMappingSchema = z.object({
  status: z.enum(['active', 'disabled']).optional(),
  publicHostname: z.string().min(3).max(253).optional(),
  secondaryCloudflareAccountId: z.string().uuid().optional(),
  secondaryWorkerScriptName: z.string().min(1).max(63).optional(),
  upstreamWorkerUrl: z.string().url().optional(),
  allowCustomHttpsOrigin: z.boolean().optional(),
  healthCheckPath: z.string().max(200).optional(),
  headerPolicy: z
    .object({
      forwardAuthorization: z.boolean().optional(),
      forwardCookies: z.boolean().optional(),
      addForwardedHost: z.boolean().optional(),
    })
    .optional(),
  gatewayPolicy: gatewayPolicySchema,
});

// Overview KPIs, performance metrics, recent operations, and recent errors
proxyRoutes.get('/api/proxy/overview', authMiddleware(), requirePermission('proxy.read'), async (c) => {
  const auth = c.get('auth');

  const [counts, routesCount, requestStats, recentErrors, recentOperations] = await Promise.all([
    c.env.DB.prepare(
      `SELECT
        COUNT(*) AS totalMappings,
        SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS activeMappings,
        SUM(CASE WHEN status = 'disabled' THEN 1 ELSE 0 END) AS disabledMappings,
        SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END) AS errorMappings,
        SUM(CASE WHEN health_status = 'healthy' THEN 1 ELSE 0 END) AS healthyMappings,
        SUM(CASE WHEN health_status = 'unhealthy' THEN 1 ELSE 0 END) AS unhealthyMappings,
        COUNT(DISTINCT primary_cloudflare_account_id) AS primaryAccountsCount,
        COUNT(DISTINCT secondary_cloudflare_account_id) AS secondaryAccountsCount
       FROM worker_proxy_mappings
       WHERE organization_id = ?`
    )
      .bind(auth.organizationId)
      .first<Record<string, number>>(),
    c.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM worker_proxy_routes WHERE organization_id = ? AND status = 'active'`
    )
      .bind(auth.organizationId)
      .first<{ cnt: number }>(),
    c.env.DB.prepare(
      `SELECT
        COUNT(*) AS totalRequests,
        SUM(CASE WHEN response_status < 400 AND error_category IS NULL THEN 1 ELSE 0 END) AS successfulRequests,
        SUM(CASE WHEN response_status >= 400 OR error_category IS NOT NULL THEN 1 ELSE 0 END) AS failedRequests,
        AVG(latency_ms) AS avgLatencyMs
       FROM worker_proxy_logs
       WHERE organization_id = ?`
    )
      .bind(auth.organizationId)
      .first<Record<string, number | null>>(),
    c.env.DB.prepare(
      `SELECT id, correlation_id, public_hostname, http_method, request_path, upstream_hostname,
              response_status, latency_ms, error_category, error_message, created_at
       FROM worker_proxy_logs
       WHERE organization_id = ? AND (response_status >= 400 OR error_category IS NOT NULL)
       ORDER BY created_at DESC
       LIMIT 10`
    )
      .bind(auth.organizationId)
      .all<Record<string, unknown>>(),
    c.env.DB.prepare(
      `SELECT o.id, o.mapping_id, o.action, o.operation_status, o.error_message, o.started_at, o.completed_at,
              m.public_hostname, m.secondary_worker_script_name
       FROM worker_proxy_operations o
       JOIN worker_proxy_mappings m ON m.id = o.mapping_id
       WHERE o.organization_id = ?
       ORDER BY o.created_at DESC
       LIMIT 10`
    )
      .bind(auth.organizationId)
      .all<Record<string, unknown>>(),
  ]);

  const totalReq = requestStats?.totalRequests ?? 0;
  const failedReq = requestStats?.failedRequests ?? 0;
  const upstreamErrorRate = totalReq > 0 ? Number(((failedReq / totalReq) * 100).toFixed(1)) : 0;

  return c.json({
    overview: {
      totalMappings: counts?.totalMappings ?? 0,
      activeMappings: counts?.activeMappings ?? 0,
      disabledMappings: counts?.disabledMappings ?? 0,
      errorMappings: counts?.errorMappings ?? 0,
      healthyMappings: counts?.healthyMappings ?? 0,
      unhealthyMappings: counts?.unhealthyMappings ?? 0,
      primaryAccountsCount: counts?.primaryAccountsCount ?? 0,
      secondaryAccountsCount: counts?.secondaryAccountsCount ?? 0,
      activeWildcardRoutes: routesCount?.cnt ?? 0,
      totalRequests: totalReq,
      successfulRequests: requestStats?.successfulRequests ?? 0,
      failedRequests: failedReq,
      avgLatencyMs: requestStats?.avgLatencyMs ? Math.round(requestStats.avgLatencyMs) : 0,
      upstreamErrorRate,
    },
    recentErrors: recentErrors.results,
    recentOperations: recentOperations.results,
  });
});

// Standalone Primary Proxy Worker deployment configuration (DO bindings, migrations, Wrangler TOML)
proxyRoutes.get('/api/proxy/deployment-config', authMiddleware(), requirePermission('proxy.read'), async (c) => {
  const rawScript = (c.req.query('scriptName') || 'clareos-proxy').trim().toLowerCase();
  if (!/^[a-z0-9-]+$/.test(rawScript) || rawScript.length > 63) {
    return c.json({ error: 'Proxy script name must be lowercase alphanumeric and hyphens (max 63 chars)' }, 400);
  }
  return c.json(buildPrimaryProxyDeploymentManifest(rawScript));
});

// List available upstreams across connected accounts
proxyRoutes.get('/api/proxy/upstreams', authMiddleware(), requirePermission('proxy.read'), async (c) => {
  const auth = c.get('auth');
  const rows = await c.env.DB.prepare(
    `SELECT
      i.id, i.cloudflare_account_id, i.script_name, i.workers_dev_url, i.workers_dev_enabled,
      i.proxy_status, i.last_synced_at,
      a.account_name, a.cf_account_id, a.workers_dev_subdomain
     FROM account_worker_inventory i
     JOIN cloudflare_accounts a ON a.id = i.cloudflare_account_id
     WHERE i.organization_id = ? AND i.is_deleted_remote = 0
     ORDER BY a.account_name ASC, i.script_name ASC`
  )
    .bind(auth.organizationId)
    .all<Record<string, unknown>>();

  return c.json({ upstreams: rows.results });
});

// Browse Workers deployed in a specific Secondary Cloudflare account (live Cloudflare API)
proxyRoutes.get('/api/proxy/accounts/:accountId/workers', authMiddleware(), requirePermission('proxy.read'), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId') || '';

  try {
    const data = await listSecondaryAccountWorkers(c.env, auth.organizationId, accountId);
    return c.json(data);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to list account workers') }, 400);
  }
});

// List Cloudflare zones for a Primary Account
proxyRoutes.get('/api/proxy/accounts/:accountId/zones', authMiddleware(), requirePermission('proxy.read'), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId') || '';

  try {
    const data = await listPrimaryAccountZones(c.env, auth.organizationId, accountId);
    return c.json(data);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to list zones') }, 400);
  }
});

// List Cloudflare Worker Routes & Custom Domains for a Primary Zone
proxyRoutes.get('/api/proxy/accounts/:accountId/zones/:zoneId/routes', authMiddleware(), requirePermission('proxy.read'), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId') || '';
  const zoneId = c.req.param('zoneId') || '';

  try {
    const data = await listPrimaryZoneRoutes(c.env, auth.organizationId, accountId, zoneId);
    return c.json(data);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to list zone routes') }, 400);
  }
});

// Inspect DNS readiness for a hostname in Primary Zone
proxyRoutes.get('/api/proxy/accounts/:accountId/zones/:zoneId/dns-check', authMiddleware(), requirePermission('proxy.read'), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId') || '';
  const zoneId = c.req.param('zoneId') || '';
  const hostname = (c.req.query('hostname') || '').trim();

  if (!hostname) {
    return c.json({ error: 'Query parameter "hostname" is required' }, 400);
  }

  try {
    const data = await inspectZoneDnsForHostname(c.env, auth.organizationId, accountId, zoneId, hostname);
    return c.json(data);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to inspect DNS') }, 400);
  }
});

// Optional: create proxied DNS record if API token has DNS:Edit permission
proxyRoutes.post(
  '/api/proxy/accounts/:accountId/zones/:zoneId/dns-records',
  authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('proxy.write'),
  async (c) => {
    const auth = c.get('auth');
    const accountId = c.req.param('accountId') || '';
    const zoneId = c.req.param('zoneId') || '';
    const body = await c.req.json().catch(() => null);
    const parsed = z
      .object({
        hostname: z.string().min(3).max(253),
        type: z.enum(['A', 'AAAA', 'CNAME']).optional(),
        content: z.string().max(253).optional(),
      })
      .safeParse(body);

    if (!parsed.success) {
      return c.json({ error: 'Invalid DNS record request', issues: parsed.error.flatten() }, 400);
    }

    try {
      const result = await createProxiedDnsRecord(c.env, auth.organizationId, accountId, zoneId, parsed.data);
      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'proxy.dns_record_created',
        resourceType: 'cloudflare_dns_record',
        resourceId: result.record.id,
        status: 'success',
        ipAddress: getClientIp(c),
        details: { zoneId, hostname: parsed.data.hostname, type: result.record.type },
      });
      return c.json(result, 201);
    } catch (err) {
      return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to create DNS record') }, 400);
    }
  }
);

// Route registry collection endpoints (/api/proxy/routes)
proxyRoutes.get('/api/proxy/routes', authMiddleware(), requirePermission('proxy.read'), async (c) => {
  const auth = c.get('auth');
  const rows = await c.env.DB.prepare(
    `SELECT
      r.*,
      a.account_name AS primary_account_name,
      (SELECT COUNT(*) FROM worker_proxy_mappings m
       WHERE m.organization_id = r.organization_id
         AND m.primary_zone_id = r.zone_id
         AND (m.route_pattern = r.pattern OR m.route_id = r.cf_route_id)) AS dependent_mappings_count
     FROM worker_proxy_routes r
     JOIN cloudflare_accounts a ON a.id = r.primary_cloudflare_account_id
     WHERE r.organization_id = ?
     ORDER BY r.created_at DESC`
  )
    .bind(auth.organizationId)
    .all<Record<string, unknown>>();

  return c.json({ routes: rows.results });
});

proxyRoutes.post('/api/proxy/routes', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('proxy.write'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      primaryCloudflareAccountId: z.string().uuid(),
      zoneId: z.string().min(1).max(64),
      pattern: z.string().min(3).max(255),
      scriptName: z.string().min(1).max(63).default('clareos-proxy'),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid route payload', issues: parsed.error.flatten() }, 400);
  }

  const acct = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ? AND status = 'connected'`
  )
    .bind(parsed.data.primaryCloudflareAccountId, auth.organizationId)
    .first<CloudflareAccountRow>();

  if (!acct) return c.json({ error: 'Connected Primary account not found' }, 404);

  try {
    const token = await resolveAccountToken(c.env, acct);
    const cf = new CloudflareApiClient({ fetchFn: c.env.fetchImpl });
    const zone = await cf.getZone(token, parsed.data.zoneId);
    const created = await cf.createWorkerRoute(
      token,
      parsed.data.zoneId,
      parsed.data.pattern.trim().toLowerCase(),
      parsed.data.scriptName
    );
    const now = new Date().toISOString();
    const id = generateUuid();

    await c.env.DB.prepare(
      `INSERT INTO worker_proxy_routes (
        id, organization_id, primary_cloudflare_account_id, zone_id, zone_name,
        cf_route_id, pattern, script_name, status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)
      ON CONFLICT(organization_id, zone_id, pattern) DO UPDATE SET
        cf_route_id = excluded.cf_route_id,
        script_name = excluded.script_name,
        status = 'active',
        updated_at = excluded.updated_at`
    )
      .bind(
        id,
        auth.organizationId,
        acct.id,
        zone.id,
        zone.name,
        created.id,
        created.pattern,
        created.script || parsed.data.scriptName,
        now,
        now
      )
      .run();

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'proxy.route_created',
      resourceType: 'worker_proxy_route',
      resourceId: created.id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { zoneId: zone.id, pattern: created.pattern, script: parsed.data.scriptName },
    });

    return c.json({ id, cfRouteId: created.id, pattern: created.pattern, zoneName: zone.name }, 201);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to create route') }, 400);
  }
});

proxyRoutes.delete('/api/proxy/routes/:id', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('proxy.write'), requireRole('org_admin'), async (c) => {
  const auth = c.get('auth');
  const routeRecordId = c.req.param('id') || '';

  const routeRow = await c.env.DB.prepare(
    `SELECT * FROM worker_proxy_routes WHERE organization_id = ? AND (id = ? OR cf_route_id = ?) LIMIT 1`
  )
    .bind(auth.organizationId, routeRecordId, routeRecordId)
    .first<{
      id: string;
      primary_cloudflare_account_id: string;
      zone_id: string;
      cf_route_id: string;
      pattern: string;
    }>();

  if (!routeRow) {
    return c.json({ error: 'Proxy route not found' }, 404);
  }

  const dependents = await c.env.DB.prepare(
    `SELECT COUNT(*) AS cnt FROM worker_proxy_mappings
     WHERE organization_id = ? AND primary_zone_id = ? AND (route_id = ? OR route_pattern = ?)`
  )
    .bind(auth.organizationId, routeRow.zone_id, routeRow.cf_route_id, routeRow.pattern)
    .first<{ cnt: number }>();

  if ((dependents?.cnt ?? 0) > 0) {
    return c.json(
      {
        error: `Cannot delete route "${routeRow.pattern}" while ${dependents?.cnt} Worker Proxy mapping(s) depend on it.`,
      },
      409
    );
  }

  const acct = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(routeRow.primary_cloudflare_account_id, auth.organizationId)
    .first<CloudflareAccountRow>();

  if (acct) {
    const token = await resolveAccountToken(c.env, acct);
    const cf = new CloudflareApiClient({ fetchFn: c.env.fetchImpl });
    try {
      await cf.deleteWorkerRoute(token, routeRow.zone_id, routeRow.cf_route_id);
    } catch (err) {
      if (!(err instanceof CloudflareApiException && err.status === 404)) {
        throw err;
      }
    }
  }

  await c.env.DB.prepare(`DELETE FROM worker_proxy_routes WHERE id = ? AND organization_id = ?`)
    .bind(routeRow.id, auth.organizationId)
    .run();

  await recordAuditLog(c.env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'proxy.route_deleted',
    resourceType: 'worker_proxy_route',
    resourceId: routeRow.cf_route_id,
    status: 'success',
    ipAddress: getClientIp(c),
    details: { zoneId: routeRow.zone_id, pattern: routeRow.pattern },
  });

  return c.json({ deleted: true });
});

// Delete a Zone Worker Route directly (protected if active mappings depend on it)
proxyRoutes.delete(
  '/api/proxy/accounts/:accountId/zones/:zoneId/routes/:routeId',
  authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('proxy.write'),
  requireRole('org_admin'),
  async (c) => {
    const auth = c.get('auth');
    const accountId = c.req.param('accountId') || '';
    const zoneId = c.req.param('zoneId') || '';
    const routeId = c.req.param('routeId') || '';

    const dependents = await c.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM worker_proxy_mappings
       WHERE organization_id = ? AND primary_zone_id = ? AND route_id = ?`
    )
      .bind(auth.organizationId, zoneId, routeId)
      .first<{ cnt: number }>();

    if ((dependents?.cnt ?? 0) > 0) {
      return c.json(
        {
          error: `Cannot delete route while ${dependents?.cnt} Worker Proxy mapping(s) still depend on it.`,
        },
        409
      );
    }

    const acct = await c.env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
    )
      .bind(accountId, auth.organizationId)
      .first<CloudflareAccountRow>();

    if (!acct) return c.json({ error: 'Primary account not found' }, 404);

    const token = await resolveAccountToken(c.env, acct);
    const cf = new CloudflareApiClient({ fetchFn: c.env.fetchImpl });
    try {
      await cf.deleteWorkerRoute(token, zoneId, routeId);
    } catch (err) {
      if (!(err instanceof CloudflareApiException && err.status === 404)) {
        throw err;
      }
    }
    await c.env.DB.prepare(
      `DELETE FROM worker_proxy_routes WHERE organization_id = ? AND zone_id = ? AND cf_route_id = ?`
    )
      .bind(auth.organizationId, zoneId, routeId)
      .run();

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'proxy.route_deleted',
      resourceType: 'worker_proxy_route',
      resourceId: routeId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { zoneId, routeId },
    });

    return c.json({ deleted: true });
  }
);

// Inspect Secondary Worker verified workers.dev URL
proxyRoutes.get('/api/proxy/accounts/:accountId/workers/:scriptName/url', authMiddleware(), requirePermission('proxy.read'), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId') || '';
  const scriptName = c.req.param('scriptName') || '';

  try {
    const info = await inspectSecondaryWorkerUrl(c.env, auth.organizationId, accountId, scriptName);
    return c.json(info);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to inspect worker URL') }, 400);
  }
});

// Enable workers.dev subdomain route on Secondary Worker
proxyRoutes.post(
  '/api/proxy/accounts/:accountId/workers/:scriptName/enable-subdomain',
  authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('proxy.write'),
  async (c) => {
    const auth = c.get('auth');
    const accountId = c.req.param('accountId') || '';
    const scriptName = c.req.param('scriptName') || '';

    try {
      const result = await enableSecondaryScriptSubdomain(
        c.env,
        auth.organizationId,
        accountId,
        scriptName
      );
      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'proxy.secondary_subdomain_enabled',
        resourceType: 'cloudflare_worker',
        resourceId: `${accountId}:${scriptName}`,
        status: 'success',
        ipAddress: getClientIp(c),
        details: { scriptName, workersDevUrl: result.workersDevUrl },
      });
      return c.json(result);
    } catch (err) {
      return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to enable workers.dev route') }, 400);
    }
  }
);

// List all proxy mappings
proxyRoutes.get('/api/proxy/mappings', authMiddleware(), requirePermission('proxy.read'), async (c) => {
  const auth = c.get('auth');
  const status = (c.req.query('status') || '').trim();
  const search = (c.req.query('search') || '').trim();

  const where = ['m.organization_id = ?'];
  const params: unknown[] = [auth.organizationId];

  if (status) {
    where.push('m.status = ?');
    params.push(status);
  }
  if (search) {
    where.push('(m.public_hostname LIKE ? OR m.secondary_worker_script_name LIKE ? OR m.primary_zone_name LIKE ?)');
    params.push(`%${search}%`, `%${search}%`, `%${search}%`);
  }

  const rows = await c.env.DB.prepare(
    `SELECT
      m.*,
      pa.account_name AS primary_account_name,
      pa.cf_account_id AS primary_cf_account_id,
      sa.account_name AS secondary_account_name,
      sa.cf_account_id AS secondary_cf_account_id,
      p.name AS project_name
     FROM worker_proxy_mappings m
     JOIN cloudflare_accounts pa ON pa.id = m.primary_cloudflare_account_id
     JOIN cloudflare_accounts sa ON sa.id = m.secondary_cloudflare_account_id
     LEFT JOIN worker_projects p ON p.id = m.worker_project_id
     WHERE ${where.join(' AND ')}
     ORDER BY m.created_at DESC`
  )
    .bind(...params)
    .all<Record<string, unknown>>();

  return c.json({
    mappings: rows.results.map((r) => {
      const {
        jwt_secret_encrypted: encJwt,
        jwt_secret_iv: _iv,
        jwt_prev_secret_encrypted: encPrevJwt,
        jwt_prev_secret_iv: _prevIv,
        ...safeRow
      } = r;
      return {
        ...safeRow,
        headerPolicy: JSON.parse(String(r.header_policy_json || '{}')),
        gatewayPolicy: sanitizeGatewayPolicyForApi(
          typeof r.gateway_policy_json === 'string' ? r.gateway_policy_json : null,
          Boolean(encJwt),
          Boolean(encPrevJwt)
        ),
      };
    }),
  });
});

// Single proxy mapping details + operation history + health check history + metrics
proxyRoutes.get('/api/proxy/mappings/:id', authMiddleware(), requirePermission('proxy.read'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';

  try {
    const details = await getProxyMappingDetails(c.env, auth.organizationId, id);
    return c.json(details);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Proxy mapping not found') }, 404);
  }
});

// Create new proxy mapping
proxyRoutes.post('/api/proxy/mappings', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('proxy.write'), async (c) => {
  const auth = c.get('auth');
  const ip = getClientIp(c);
  const rl = await checkRateLimit(c.env, `proxy:create:${auth.organizationId}`, 25, 60);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Rate limit exceeded for proxy changes.' }, 429);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = createMappingSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid proxy mapping configuration', issues: parsed.error.flatten() }, 400);
  }

  if (
    parsed.data.gatewayPolicy?.corsAllowOrigin &&
    parsed.data.gatewayPolicy.corsAllowOrigin.trim() &&
    validateCorsAllowOrigin(parsed.data.gatewayPolicy.corsAllowOrigin) === null
  ) {
    return c.json({ error: 'Invalid CORS allow-origin URL' }, 400);
  }

  try {
    const result = await createProxyMapping(c.env, {
      organizationId: auth.organizationId,
      userId: auth.userId,
      ...parsed.data,
    });

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'proxy.mapping_created',
      resourceType: 'worker_proxy_mapping',
      resourceId: result.mappingId,
      status: 'success',
      ipAddress: ip,
      details: {
        publicHostname: result.publicHostname,
        routePattern: result.routePattern,
        upstreamWorkerUrl: result.upstreamWorkerUrl,
      },
    });

    return c.json(result, 201);
  } catch (err) {
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'proxy.mapping_create_failed',
      resourceType: 'worker_proxy_mapping',
      status: 'failure',
      ipAddress: ip,
      details: { error: redactSecrets(err instanceof Error ? err.message : 'Unknown error') },
    });
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to create proxy mapping') }, 400);
  }
});

// Update mapping (hostname, secondary account/worker, upstream, health path, header policy, status)
proxyRoutes.patch('/api/proxy/mappings/:id', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('proxy.write'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';
  const body = await c.req.json().catch(() => null);
  const parsed = updateMappingSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid proxy mapping update', issues: parsed.error.flatten() }, 400);
  }

  if (
    parsed.data.gatewayPolicy?.corsAllowOrigin &&
    parsed.data.gatewayPolicy.corsAllowOrigin.trim() &&
    validateCorsAllowOrigin(parsed.data.gatewayPolicy.corsAllowOrigin) === null
  ) {
    return c.json({ error: 'Invalid CORS allow-origin URL' }, 400);
  }

  try {
    const result = await updateProxyMapping(c.env, auth.organizationId, id, {
      ...parsed.data,
      userId: auth.userId,
    });
    const auditDetails = {
      ...parsed.data,
      gatewayPolicy: parsed.data.gatewayPolicy
        ? {
            ...parsed.data.gatewayPolicy,
            apiKey: parsed.data.gatewayPolicy.apiKey ? '[REDACTED]' : undefined,
            jwtSecret: parsed.data.gatewayPolicy.jwtSecret ? '[REDACTED]' : undefined,
          }
        : undefined,
    };
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'proxy.mapping_updated',
      resourceType: 'worker_proxy_mapping',
      resourceId: id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: auditDetails,
    });
    return c.json(result);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to update proxy mapping') }, 400);
  }
});

// Dedicated Enable / Disable / Retry endpoints
proxyRoutes.post('/api/proxy/mappings/:id/enable', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('proxy.write'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';
  try {
    const result = await updateProxyMapping(c.env, auth.organizationId, id, {
      status: 'active',
      userId: auth.userId,
    });
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'proxy.mapping_enabled',
      resourceType: 'worker_proxy_mapping',
      resourceId: id,
      status: 'success',
      ipAddress: getClientIp(c),
    });
    return c.json(result);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to enable proxy mapping') }, 400);
  }
});

proxyRoutes.post('/api/proxy/mappings/:id/disable', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('proxy.write'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';
  try {
    const result = await updateProxyMapping(c.env, auth.organizationId, id, {
      status: 'disabled',
      userId: auth.userId,
    });
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'proxy.mapping_disabled',
      resourceType: 'worker_proxy_mapping',
      resourceId: id,
      status: 'success',
      ipAddress: getClientIp(c),
    });
    return c.json(result);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to disable proxy mapping') }, 400);
  }
});

proxyRoutes.post('/api/proxy/mappings/:id/retry', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('proxy.write'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';
  try {
    const result = await retryFailedProxyMapping(c.env, auth.organizationId, id, auth.userId);
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'proxy.mapping_retried',
      resourceType: 'worker_proxy_mapping',
      resourceId: id,
      status: 'success',
      ipAddress: getClientIp(c),
    });
    return c.json(result);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Retry failed') }, 400);
  }
});

// Test upstream health or full proxy request simulation (with rate limit protection)
proxyRoutes.post('/api/proxy/mappings/:id/test', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('proxy.write'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';
  const rl = await checkRateLimit(c.env, `proxy:health:${auth.organizationId}:${id}`, 20, 60);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Health check rate limit exceeded. Wait briefly before testing again.' }, 429);
  }

  const body = await c.req.json().catch(() => ({}));
  const parsed = z
    .object({
      path: z.string().max(200).optional(),
      method: z.enum(['GET', 'HEAD', 'POST']).optional(),
      testE2EForward: z.boolean().optional(),
      testPublicEdge: z.boolean().optional(),
    })
    .safeParse(body);

  try {
    const result = await testProxyMapping(
      c.env,
      auth.organizationId,
      id,
      parsed.success ? parsed.data : undefined
    );
    return c.json(result);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Proxy test failed') }, 400);
  }
});

// Delete proxy mapping (preserves shared wildcard route when other mappings still use it)
proxyRoutes.delete('/api/proxy/mappings/:id', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('proxy.write'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';
  const deleteUnusedRoute = c.req.query('deleteUnusedRoute') === 'true';

  try {
    const result = await deleteProxyMapping(c.env, auth.organizationId, id, {
      deleteCloudflareRouteIfUnused: deleteUnusedRoute,
    });
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'proxy.mapping_deleted',
      resourceType: 'worker_proxy_mapping',
      resourceId: id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: result,
    });
    return c.json(result);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to delete mapping') }, 400);
  }
});

// Proxy Request Logs & per-hostname / per-upstream aggregated metrics
proxyRoutes.get('/api/proxy/logs', authMiddleware(), requirePermission('proxy.read'), async (c) => {
  const auth = c.get('auth');
  const hostname = (c.req.query('hostname') || '').trim();
  const statusFilter = (c.req.query('status') || '').trim();
  const limit = Math.min(200, Math.max(10, Number(c.req.query('limit') || 100)));

  const where = ['organization_id = ?'];
  const params: unknown[] = [auth.organizationId];

  if (hostname) {
    where.push('public_hostname LIKE ?');
    params.push(`%${hostname}%`);
  }
  if (statusFilter === 'errors') {
    where.push('(response_status >= 400 OR error_category IS NOT NULL)');
  } else if (statusFilter === 'ok') {
    where.push('response_status < 400 AND error_category IS NULL');
  }

  const [rows, byHostname, byUpstream] = await Promise.all([
    c.env.DB.prepare(
      `SELECT id, mapping_id, correlation_id, public_hostname, http_method,
              request_path, upstream_hostname, response_status, latency_ms,
              error_category, error_message, created_at
       FROM worker_proxy_logs
       WHERE ${where.join(' AND ')}
       ORDER BY created_at DESC
       LIMIT ?`
    )
      .bind(...params, limit)
      .all<Record<string, unknown>>(),
    c.env.DB.prepare(
      `SELECT
        public_hostname,
        COUNT(*) AS totalRequests,
        SUM(CASE WHEN response_status < 400 AND error_category IS NULL THEN 1 ELSE 0 END) AS successfulRequests,
        SUM(CASE WHEN response_status >= 400 OR error_category IS NOT NULL THEN 1 ELSE 0 END) AS failedRequests,
        ROUND(AVG(latency_ms)) AS avgLatencyMs
       FROM worker_proxy_logs
       WHERE organization_id = ?
       GROUP BY public_hostname
       ORDER BY totalRequests DESC
       LIMIT 20`
    )
      .bind(auth.organizationId)
      .all<Record<string, unknown>>(),
    c.env.DB.prepare(
      `SELECT
        COALESCE(upstream_hostname, 'unresolved') AS upstream_hostname,
        COUNT(*) AS totalRequests,
        SUM(CASE WHEN response_status < 400 AND error_category IS NULL THEN 1 ELSE 0 END) AS successfulRequests,
        SUM(CASE WHEN response_status >= 400 OR error_category IS NOT NULL THEN 1 ELSE 0 END) AS failedRequests,
        ROUND(AVG(latency_ms)) AS avgLatencyMs
       FROM worker_proxy_logs
       WHERE organization_id = ?
       GROUP BY COALESCE(upstream_hostname, 'unresolved')
       ORDER BY totalRequests DESC
       LIMIT 20`
    )
      .bind(auth.organizationId)
      .all<Record<string, unknown>>(),
  ]);

  return c.json({
    logs: rows.results,
    metricsByHostname: byHostname.results,
    metricsByUpstream: byUpstream.results,
  });
});

// Local/embedded Proxy Gateway endpoint for testing live routing inside ClareOS
proxyRoutes.all('/_proxy-gateway/*', authMiddleware(), requirePermission('proxy.read'), async (c) => {
  const auth = c.get('auth');
  const rawTargetHost = c.req.header('x-proxy-target-host') || c.req.query('host') || '';
  if (!rawTargetHost) {
    return c.json({ error: 'Missing X-Proxy-Target-Host header or host query parameter' }, 400);
  }
  const targetHost = normalizeHostname(rawTargetHost);
  if (!isValidPublicHostname(targetHost) || isPrivateOrLoopbackHost(targetHost)) {
    return c.json({ error: 'Invalid or disallowed proxy target hostname' }, 400);
  }

  const ownedMapping = await c.env.DB.prepare(
    `SELECT id FROM worker_proxy_mappings WHERE organization_id = ? AND public_hostname = ? LIMIT 1`
  )
    .bind(auth.organizationId, targetHost)
    .first<{ id: string }>();

  if (!ownedMapping) {
    return c.json({ error: 'No proxy mapping found for host in your organization' }, 404);
  }

  let bodyBuf: ArrayBuffer | undefined;
  if (c.req.method !== 'GET' && c.req.method !== 'HEAD') {
    const contentLength = Number(c.req.header('content-length') || 0);
    if (Number.isFinite(contentLength) && contentLength > MAX_UPLOAD_BYTES) {
      return c.json({ error: `Proxy payload exceeds maximum allowed size (${MAX_UPLOAD_BYTES} bytes)` }, 413);
    }
    bodyBuf = await c.req.raw.arrayBuffer();
    if (bodyBuf.byteLength > MAX_UPLOAD_BYTES) {
      return c.json({ error: `Proxy payload exceeds maximum allowed size (${MAX_UPLOAD_BYTES} bytes)` }, 413);
    }
  }

  const url = new URL(c.req.url);
  const strippedPath = url.pathname.replace(/^\/_proxy-gateway/, '') || '/';
  const proxiedUrl = `https://${targetHost}${strippedPath}${url.search}`;
  const forwardedReq = new Request(proxiedUrl, {
    method: c.req.method,
    headers: c.req.raw.headers,
    body: bodyBuf,
  });

  let resolvedEncKey = c.env.ENCRYPTION_KEY;
  if (!resolvedEncKey) {
    try {
      const { getEncryptionKey } = await import('../security');
      resolvedEncKey = getEncryptionKey(c.env);
    } catch {
      resolvedEncKey = undefined;
    }
  }

  return handleProxyRequest(
    forwardedReq,
    {
      DB: c.env.DB,
      APP_KV: c.env.APP_KV,
      ENCRYPTION_KEY: resolvedEncKey,
      ENCRYPTION_KEY_PREVIOUS: c.env.ENCRYPTION_KEY_PREVIOUS,
      RATE_LIMITER_DO: c.env.RATE_LIMITER_DO,
      RATE_LIMIT_STRICT: c.env.RATE_LIMIT_STRICT,
      PROXY_STRICT_RATE_LIMIT: c.env.PROXY_STRICT_RATE_LIMIT,
      ENVIRONMENT: c.env.ENVIRONMENT,
      fetchImpl: c.env.fetchImpl,
    },
    {
      overrideHostname: targetHost,
      organizationIdHint: auth.organizationId,
    }
  );
});

export { proxyRoutes };
