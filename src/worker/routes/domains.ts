import { Hono } from 'hono';
import { z } from 'zod';
import {
  auditCloudflareAction,
  CloudflareApiException,
  createZone,
  redactSecrets,
  resolveOrgCloudflareAccount,
  SUPPORTED_DNS_RECORD_TYPES,
  type DnsRecordInput,
} from '../../integrations/cloudflare';
import { authMiddleware, checkRateLimit, getClientIp, requirePermission, requireVerifiedEmail } from '../security';
import {
  applyDomainConnection,
  createAppDomainMapping,
  deleteDomainMapping,
  getDomainDetails,
  listDomainMappings,
  listOrganizationDomains,
  planDomainConnection,
  runDomainHealthDiagnostics,
  verifyDomainActivation,
} from '../services/domains-service';
import type { AppVariables, WorkerEnv } from '../types';

const domainRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

function handleDomainError(c: { json: (body: unknown, status?: number) => Response }, err: unknown, fallback: string) {
  if (err instanceof CloudflareApiException) {
    const status = err.status >= 400 && err.status < 600 ? err.status : 400;
    return c.json({ error: redactSecrets(err.message), rayId: err.rayId, cfCode: err.cfCode }, status);
  }
  return c.json({ error: redactSecrets(err instanceof Error ? err.message : fallback) }, 400);
}

const wizardDnsRecordSchema = z.object({
  type: z.enum(SUPPORTED_DNS_RECORD_TYPES),
  name: z.string().min(1).max(255),
  content: z.string().max(4096).optional().default(''),
  ttl: z.number().int().min(1).max(86400).optional(),
  proxied: z.boolean().optional(),
  priority: z.number().int().min(0).max(65535).optional(),
  weight: z.number().int().min(0).max(65535).optional(),
  port: z.number().int().min(1).max(65535).optional(),
  target: z.string().max(255).optional(),
  flags: z.number().int().min(0).max(255).optional(),
  tag: z.string().max(64).optional(),
  value: z.string().max(512).optional(),
  comment: z.string().max(300).optional(),
});

const wizardPlanSchema = z.object({
  accountId: z.string().min(1),
  zoneId: z.string().min(1).optional(),
  newDomainName: z.string().min(3).max(253).optional(),
  hostname: z.string().min(1).max(253),
  destinationType: z.enum(['clareos_app', 'external_origin', 'dns_only']),
  projectId: z.string().min(1).optional(),
  targetAccountId: z.string().min(1).optional(),
  targetScriptName: z.string().min(1).max(128).optional(),
  connectionMode: z.enum(['custom_domain', 'cname_workers_dev', 'worker_route']).optional(),
  routePattern: z.string().max(255).optional(),
  originType: z.enum(['A', 'AAAA', 'CNAME']).optional(),
  originTarget: z.string().max(255).optional(),
  proxied: z.boolean().optional(),
  ttl: z.number().int().min(1).max(86400).optional(),
  dnsRecords: z.array(wizardDnsRecordSchema).max(20).optional(),
});

const wizardApplySchema = wizardPlanSchema.extend({
  confirm: z.boolean(),
  allowOverwrite: z.boolean().optional().default(false),
  replaceExistingRecordIds: z.array(z.string().min(1)).max(25).optional(),
});

// Unified multi-account domains discovery
domainRoutes.get('/api/domains', authMiddleware(), requirePermission('resources.read'), async (c) => {
  const auth = c.get('auth');
  const accountId = (c.req.query('accountId') || '').trim() || undefined;
  try {
    const result = await listOrganizationDomains(c.env, auth.organizationId, accountId);
    return c.json(result);
  } catch (err) {
    return handleDomainError(c, err, 'Failed to list domains across connected Cloudflare accounts');
  }
});

// Create / add domain zone to selected Cloudflare account
domainRoutes.post('/api/domains', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.write'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      accountId: z.string().min(1),
      domainName: z.string().min(3).max(253),
      jumpStart: z.boolean().optional().default(false),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid domain creation payload', issues: parsed.error.flatten() }, 400);
  }

  try {
    const ctx = await resolveOrgCloudflareAccount(c.env, auth.organizationId, parsed.data.accountId);
    const zone = await createZone(c.env, ctx.token, ctx.cfAccountId, parsed.data.domainName, parsed.data.jumpStart);
    if (!zone || typeof zone !== 'object') {
      throw new CloudflareApiException('Cloudflare returned an empty zone payload', 502);
    }
    const zoneId = String((zone as { id?: unknown }).id || '');
    const zoneName = String((zone as { name?: unknown }).name || parsed.data.domainName);

    await auditCloudflareAction(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'domain.zone.created',
      resourceType: 'dns_zone',
      resourceId: zoneId || zoneName,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId: ctx.id, domainName: zoneName },
    });

    return c.json({ zone, accountId: ctx.id }, 201);
  } catch (err) {
    return handleDomainError(c, err, 'Failed to add domain zone');
  }
});

// Safe Domain Connection Wizard (Plan / Dry Run)
domainRoutes.post('/api/domains/wizard/plan', authMiddleware(), requirePermission('resources.read'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = wizardPlanSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid domain connection plan payload', issues: parsed.error.flatten() }, 400);
  }
  try {
    const plan = await planDomainConnection(c.env, auth.organizationId, {
      ...parsed.data,
      dnsRecords: parsed.data.dnsRecords as DnsRecordInput[] | undefined,
    });
    return c.json({ plan });
  } catch (err) {
    return handleDomainError(c, err, 'Failed to plan domain connection');
  }
});

// Safe Domain Connection Wizard (Confirmed Apply)
domainRoutes.post('/api/domains/wizard/apply', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.write'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = wizardApplySchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid domain connection apply payload', issues: parsed.error.flatten() }, 400);
  }
  if (!parsed.data.confirm) {
    return c.json({ error: 'Explicit confirmation (confirm: true) is required before applying DNS or domain changes.' }, 400);
  }
  try {
    const result = await applyDomainConnection(
      c.env,
      auth.organizationId,
      auth.userId,
      {
        ...parsed.data,
        dnsRecords: parsed.data.dnsRecords as DnsRecordInput[] | undefined,
      },
      getClientIp(c)
    );
    if (!result.applied) {
      return c.json(
        {
          error: result.conflictError,
          code: 'DOMAIN_CONNECTION_CONFLICT',
          conflicts: result.plan.conflicts,
          plan: result.plan,
        },
        409
      );
    }
    return c.json(result, 201);
  } catch (err) {
    return handleDomainError(c, err, 'Failed to apply domain connection');
  }
});

// Application Domain Mappings
domainRoutes.get('/api/domains/mappings', authMiddleware(), requirePermission('resources.read'), async (c) => {
  const auth = c.get('auth');
  const zoneId = (c.req.query('zoneId') || '').trim() || undefined;
  try {
    const mappings = await listDomainMappings(c.env, auth.organizationId, zoneId);
    return c.json({ mappings });
  } catch (err) {
    return handleDomainError(c, err, 'Failed to load application domain mappings');
  }
});

domainRoutes.post('/api/domains/mappings', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.write'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      accountId: z.string().min(1),
      zoneId: z.string().min(1),
      hostname: z.string().min(1).max(253),
      routePattern: z.string().max(255).optional(),
      projectId: z.string().min(1).optional(),
      targetAccountId: z.string().min(1).optional(),
      targetScriptName: z.string().min(1).max(128).optional(),
      connectionMode: z.enum(['custom_domain', 'cname_workers_dev', 'worker_route']).optional(),
      proxied: z.boolean().optional(),
      confirm: z.boolean().default(true),
      allowOverwrite: z.boolean().optional().default(false),
      replaceExistingRecordIds: z.array(z.string().min(1)).max(25).optional(),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid domain mapping payload', issues: parsed.error.flatten() }, 400);
  }
  if (!parsed.data.confirm) {
    return c.json({ error: 'Explicit confirmation (confirm: true) is required to attach an application domain.' }, 400);
  }

  try {
    const result = await createAppDomainMapping(c.env, auth.organizationId, auth.userId, parsed.data, getClientIp(c));
    if (!result.applied) {
      return c.json(
        {
          error: result.conflictError,
          code: 'DOMAIN_MAPPING_CONFLICT',
          conflicts: result.plan.conflicts,
          plan: result.plan,
        },
        409
      );
    }
    return c.json(result, 201);
  } catch (err) {
    return handleDomainError(c, err, 'Failed to attach application domain mapping');
  }
});

domainRoutes.delete('/api/domains/mappings/:mappingId', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.destructive'), async (c) => {
  const auth = c.get('auth');
  const mappingId = c.req.param('mappingId') || '';
  const body = await c.req.json().catch(() => null);
  const confirm = body?.confirm === true || c.req.query('confirm') === 'true';
  const removeDnsRecord = body?.removeDnsRecord === true || c.req.query('removeDnsRecord') === 'true';

  if (!confirm) {
    return c.json({ error: 'Removing an application domain mapping requires explicit confirmation (confirm: true).' }, 400);
  }

  try {
    const res = await deleteDomainMapping(
      c.env,
      auth.organizationId,
      auth.userId,
      mappingId,
      { confirm: true, removeDnsRecord },
      getClientIp(c)
    );
    return c.json(res);
  } catch (err) {
    return handleDomainError(c, err, 'Failed to remove domain mapping');
  }
});

// Zone Detailed View (nameservers, SSL/TLS, records, routes, mappings, setup instructions)
domainRoutes.get('/api/domains/:accountId/zones/:zoneId', authMiddleware(), requirePermission('resources.read'), async (c) => {
  const auth = c.get('auth');
  const { accountId, zoneId } = c.req.param();
  try {
    const details = await getDomainDetails(c.env, auth.organizationId, accountId, zoneId);
    return c.json(details);
  } catch (err) {
    return handleDomainError(c, err, 'Failed to load domain details');
  }
});

// Zone Activation Verification Check
domainRoutes.post('/api/domains/:accountId/zones/:zoneId/verify', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.write'), async (c) => {
  const auth = c.get('auth');
  const { accountId, zoneId } = c.req.param();
  try {
    const result = await verifyDomainActivation(
      c.env,
      auth.organizationId,
      accountId,
      zoneId,
      auth.userId,
      getClientIp(c)
    );
    return c.json(result);
  } catch (err) {
    return handleDomainError(c, err, 'Failed to check zone activation');
  }
});

// Domain Health & DNS Diagnostics
domainRoutes.post('/api/domains/:accountId/zones/:zoneId/diagnostics', authMiddleware(), requirePermission('resources.read'), async (c) => {
  const auth = c.get('auth');
  const { accountId, zoneId } = c.req.param();

  const rl = await checkRateLimit(
    c.env,
    `domain_diag:${auth.organizationId}:${auth.userId}`,
    30,
    60
  );
  if (!rl.allowed) {
    return c.json({ error: 'Too many diagnostic requests. Try again shortly.' }, 429);
  }

  const body = await c.req.json().catch(() => ({}));
  const parsed = z
    .object({
      hostname: z.string().max(253).optional(),
      mappingId: z.string().optional(),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid diagnostics request payload', issues: parsed.error.flatten() }, 400);
  }

  try {
    const diagnostics = await runDomainHealthDiagnostics(
      c.env,
      auth.organizationId,
      accountId,
      zoneId,
      parsed.data.hostname,
      parsed.data.mappingId
    );
    return c.json({ diagnostics });
  } catch (err) {
    return handleDomainError(c, err, 'Failed to run domain health diagnostics');
  }
});

export { domainRoutes };
