import { Hono } from 'hono';
import { z } from 'zod';
import {
  CloudflareApiException,
  bulkDeleteKvKeys,
  bulkPutKvPairs,
  exportD1SchemaAndData,
  getKvNamespaceStats,
  getQueueDetails,
  getR2BucketCors,
  getR2BucketLifecycle,
  getR2BucketMetrics,
  listDurableObjectNamespaces,
  updateR2BucketCors,
  updateR2BucketLifecycle,
} from '../../integrations/cloudflare';
import { CloudflareApiClient } from '../cloudflare-api';
import { redactSecrets } from '../crypto';
import {
  MAX_UPLOAD_BYTES,
  authMiddleware,
  evaluateEmailVerificationPolicy,
  getClientIp,
  recordAuditLog,
  requireDelegatedAccessLevel,
  requirePermission,
  requireVerifiedEmail,
  validateMimeContentType,
  validateR2BucketName,
  validateR2ObjectKey,
  validateUploadedContentMatch,
} from '../security';
import { resolveAccountToken, type CloudflareAccountRow } from '../services/credentials';
import { saveProjectBinding } from '../services/projects';
import { hasPermission, type AppVariables, type WorkerEnv } from '../types';

const resourceRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

const createD1Schema = z.object({
  name: z.string().min(2).max(64).regex(/^[a-zA-Z0-9_-]+$/),
  primaryLocationHint: z.string().max(16).optional(),
});

const createR2Schema = z.object({
  name: z.string().min(3).max(63).regex(/^[a-z0-9-]+$/),
  locationHint: z.string().max(16).optional(),
});

const createKvSchema = z.object({
  title: z.string().min(2).max(64),
});

const createQueueSchema = z.object({
  queueName: z.string().min(2).max(63).regex(/^[a-z0-9-]+$/),
});

const bindResourceSchema = z.object({
  projectId: z.string().uuid(),
  environmentName: z.string().min(1).max(60).default('production'),
  bindingType: z.enum(['d1', 'r2_bucket', 'kv_namespace', 'queue']),
  bindingName: z.string().regex(/^[A-Za-z_][A-Za-z0-9_]*$/, 'Binding name must be a valid JS identifier'),
  resourceId: z.string().min(1).max(200),
  resourceName: z.string().max(200).optional(),
});

async function loadAccountAndClient(env: WorkerEnv, organizationId: string, accountId: string) {
  const account = await env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(accountId, organizationId)
    .first<CloudflareAccountRow>();

  if (!account) {
    throw new Error('Cloudflare account not found');
  }
  if (account.status !== 'connected') {
    throw new Error(`Cloudflare account "${account.account_name}" is ${account.status}. Reconnect it first.`);
  }
  const token = await resolveAccountToken(env, account);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });
  return { account, token, cf };
}

function isReadOnlySql(rawSql: string): boolean {
  // Strip SQL comments and string literals safely to prevent stacked-statement / CTE write bypasses
  let cleaned = '';
  let i = 0;
  const len = rawSql.length;
  while (i < len) {
    const ch = rawSql[i];
    const next = rawSql[i + 1];
    if (ch === '-' && next === '-') {
      while (i < len && rawSql[i] !== '\n') i++;
      cleaned += ' ';
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < len - 1 && !(rawSql[i] === '*' && rawSql[i + 1] === '/')) i++;
      i += 2;
      cleaned += ' ';
      continue;
    }
    if (ch === "'" || ch === '"') {
      const quote = ch;
      i++;
      while (i < len) {
        if (rawSql[i] === quote) {
          if (rawSql[i + 1] === quote) {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      cleaned += ' __STR__ ';
      continue;
    }
    cleaned += ch;
    i++;
  }

  const trimmed = cleaned.trim().replace(/;+\s*$/, '').trim();
  if (!trimmed || trimmed.includes(';')) return false;

  const upper = trimmed.toUpperCase();
  const startsReadOnly =
    upper.startsWith('SELECT ') ||
    upper.startsWith('SELECT\t') ||
    upper.startsWith('SELECT\n') ||
    upper.startsWith('EXPLAIN ') ||
    upper.startsWith('WITH ') ||
    upper.startsWith('PRAGMA ');

  if (!startsReadOnly) return false;
  if (upper.startsWith('PRAGMA ') && upper.includes('=')) return false;

  const writeKeywords =
    /\b(INSERT|UPDATE|DELETE|REPLACE|DROP|ALTER|CREATE|ATTACH|DETACH|VACUUM|REINDEX|ANALYZE|SAVEPOINT|BEGIN|COMMIT|ROLLBACK)\b/;
  return !writeKeywords.test(upper);
}

resourceRoutes.get('/api/resources', authMiddleware(), requirePermission('resources.read'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  let accountId = (c.req.query('accountId') || '').trim();

  if (!accountId) {
    const first = await c.env.DB.prepare(
      `SELECT id FROM cloudflare_accounts WHERE organization_id = ? AND status = 'connected' ORDER BY account_name ASC LIMIT 1`
    )
      .bind(auth.organizationId)
      .first<{ id: string }>();
    if (!first) {
      return c.json({
        account: null,
        d1: [],
        r2: [],
        kv: [],
        queues: [],
        durableObjects: [],
        customDomains: [],
        zones: [],
        errors: {},
      });
    }
    accountId = first.id;
  }

  try {
    const { account, token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const errors: Record<string, string> = {};

    const [d1, r2, kv, queues, durableObjects, customDomains, zones] = await Promise.all([
      cf.listD1Databases(token, account.cf_account_id).catch((err) => {
        errors.d1 = redactSecrets(err instanceof Error ? err.message : 'Unable to list D1 databases');
        return [];
      }),
      cf.listR2Buckets(token, account.cf_account_id).catch((err) => {
        errors.r2 = redactSecrets(err instanceof Error ? err.message : 'Unable to list R2 buckets');
        return [];
      }),
      cf.listKvNamespaces(token, account.cf_account_id).catch((err) => {
        errors.kv = redactSecrets(err instanceof Error ? err.message : 'Unable to list KV namespaces');
        return [];
      }),
      cf.listQueues(token, account.cf_account_id).catch((err) => {
        errors.queues = redactSecrets(err instanceof Error ? err.message : 'Unable to list Queues');
        return [];
      }),
      cf.listDurableObjectNamespaces(token, account.cf_account_id).catch(() => []),
      cf.listCustomDomains(token, account.cf_account_id).catch(() => []),
      cf.listZones(token, account.cf_account_id).catch(() => []),
    ]);

    return c.json({
      account: {
        id: account.id,
        accountName: account.account_name,
        cfAccountId: account.cf_account_id,
      },
      d1,
      r2,
      kv,
      queues,
      durableObjects,
      customDomains,
      zones: zones.map((zItem) => ({ id: zItem.id, name: zItem.name, status: zItem.status })),
      errors,
    });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to load account resources') }, 400);
  }
});

resourceRoutes.post('/api/resources/:accountId/d1', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.write'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId') || '';
  const body = await c.req.json().catch(() => null);
  const parsed = createD1Schema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid D1 database name', issues: parsed.error.flatten() }, 400);
  }

  try {
    const { account, token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const created = await cf.createD1Database(token, account.cf_account_id, parsed.data.name, parsed.data.primaryLocationHint);

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'resource.d1.created',
      resourceType: 'd1_database',
      resourceId: created.uuid,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId, name: created.name },
    });

    return c.json({ database: created }, 201);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to create D1 database') }, 400);
  }
});

resourceRoutes.delete('/api/resources/:accountId/d1/:databaseId', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.destructive'), async (c) => {
  const auth = c.get('auth');
  const { accountId, databaseId } = c.req.param();
  try {
    const { account, token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    await cf.deleteD1Database(token, account.cf_account_id, databaseId);
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'resource.d1.deleted',
      resourceType: 'd1_database',
      resourceId: databaseId,
      status: 'success',
      ipAddress: getClientIp(c),
    });
    return c.json({ success: true });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to delete D1 database') }, 400);
  }
});

resourceRoutes.post('/api/resources/:accountId/r2', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.write'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId') || '';
  const body = await c.req.json().catch(() => null);
  const parsed = createR2Schema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid R2 bucket name (lowercase letters, digits, hyphens)', issues: parsed.error.flatten() }, 400);
  }

  try {
    const { account, token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const created = await cf.createR2Bucket(token, account.cf_account_id, parsed.data.name, parsed.data.locationHint);
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'resource.r2.created',
      resourceType: 'r2_bucket',
      resourceId: created.name,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId, name: created.name },
    });
    return c.json({ bucket: created }, 201);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to create R2 bucket') }, 400);
  }
});

resourceRoutes.delete('/api/resources/:accountId/r2/:bucketName', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.destructive'), async (c) => {
  const auth = c.get('auth');
  const { accountId, bucketName } = c.req.param();
  try {
    const cleanBucket = validateR2BucketName(bucketName);
    const { account, token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    await cf.deleteR2Bucket(token, account.cf_account_id, cleanBucket);
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'resource.r2.deleted',
      resourceType: 'r2_bucket',
      resourceId: bucketName,
      status: 'success',
      ipAddress: getClientIp(c),
    });
    return c.json({ success: true });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to delete R2 bucket') }, 400);
  }
});

resourceRoutes.post('/api/resources/:accountId/kv', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.write'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId') || '';
  const body = await c.req.json().catch(() => null);
  const parsed = createKvSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid KV namespace title', issues: parsed.error.flatten() }, 400);
  }

  try {
    const { account, token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const created = await cf.createKvNamespace(token, account.cf_account_id, parsed.data.title);
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'resource.kv.created',
      resourceType: 'kv_namespace',
      resourceId: created.id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId, title: created.title },
    });
    return c.json({ namespace: created }, 201);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to create KV namespace') }, 400);
  }
});

resourceRoutes.delete('/api/resources/:accountId/kv/:namespaceId', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.destructive'), async (c) => {
  const auth = c.get('auth');
  const { accountId, namespaceId } = c.req.param();
  try {
    const { account, token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    await cf.deleteKvNamespace(token, account.cf_account_id, namespaceId);
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'resource.kv.deleted',
      resourceType: 'kv_namespace',
      resourceId: namespaceId,
      status: 'success',
      ipAddress: getClientIp(c),
    });
    return c.json({ success: true });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to delete KV namespace') }, 400);
  }
});

resourceRoutes.post('/api/resources/:accountId/queues', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.write'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId') || '';
  const body = await c.req.json().catch(() => null);
  const parsed = createQueueSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid queue name', issues: parsed.error.flatten() }, 400);
  }

  try {
    const { account, token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const created = await cf.createQueue(token, account.cf_account_id, parsed.data.queueName);
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'resource.queue.created',
      resourceType: 'queue',
      resourceId: created.queue_id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId, queueName: created.queue_name },
    });
    return c.json({ queue: created }, 201);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to create queue') }, 400);
  }
});

resourceRoutes.delete('/api/resources/:accountId/queues/:queueId', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.destructive'), async (c) => {
  const auth = c.get('auth');
  const { accountId, queueId } = c.req.param();
  try {
    const { account, token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    await cf.deleteQueue(token, account.cf_account_id, queueId);
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'resource.queue.deleted',
      resourceType: 'queue',
      resourceId: queueId,
      status: 'success',
      ipAddress: getClientIp(c),
    });
    return c.json({ success: true });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to delete queue') }, 400);
  }
});

resourceRoutes.post('/api/resources/:accountId/bind', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.write'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId');
  const body = await c.req.json().catch(() => null);
  const parsed = bindResourceSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid binding payload', issues: parsed.error.flatten() }, 400);
  }

  const project = await c.env.DB.prepare(
    `SELECT id, name FROM worker_projects WHERE id = ? AND organization_id = ?`
  )
    .bind(parsed.data.projectId, auth.organizationId)
    .first<{ id: string; name: string }>();

  if (!project) {
    return c.json({ error: 'Worker project not found' }, 404);
  }

  const account = await c.env.DB.prepare(
    `SELECT id, account_name FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(accountId, auth.organizationId)
    .first<{ id: string; account_name: string }>();

  if (!account) {
    return c.json({ error: 'Cloudflare account not found' }, 404);
  }

  const saved = await saveProjectBinding(c.env, {
    organizationId: auth.organizationId,
    projectId: parsed.data.projectId,
    environmentName: parsed.data.environmentName,
    cloudflareAccountId: accountId,
    bindingType: parsed.data.bindingType,
    bindingName: parsed.data.bindingName,
    resourceId: parsed.data.resourceId,
    value: parsed.data.resourceName || parsed.data.resourceId,
    metadata: {
      resourceName: parsed.data.resourceName || parsed.data.resourceId,
      boundFromExplorer: true,
    },
    approved: true,
  });

  await recordAuditLog(c.env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'resource.bound_to_project',
    resourceType: 'worker_binding',
    resourceId: saved.id,
    status: 'success',
    ipAddress: getClientIp(c),
    details: {
      projectId: project.id,
      bindingType: parsed.data.bindingType,
      bindingName: parsed.data.bindingName,
      resourceId: parsed.data.resourceId,
    },
  });

  return c.json({ id: saved.id, projectName: project.name, accountName: account.account_name }, 201);
});

// --- D1 SQL Console & Schema Explorer ---

resourceRoutes.get('/api/resources/:accountId/d1/:databaseId/tables', authMiddleware(), requirePermission('resources.read'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, databaseId } = c.req.param();
  try {
    const { account, token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const res = await cf.queryD1Database(
      token,
      account.cf_account_id,
      databaseId,
      `SELECT name, type, sql FROM sqlite_master WHERE type IN ('table', 'view', 'index') AND name NOT LIKE 'sqlite_%' ORDER BY type ASC, name ASC`
    );
    return c.json({ tables: res[0]?.results || [] });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to inspect D1 schema') }, 400);
  }
});

resourceRoutes.post('/api/resources/:accountId/d1/:databaseId/query', authMiddleware(), requirePermission('resources.read'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, databaseId } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      sql: z.string().min(1).max(32000),
      params: z.array(z.unknown()).max(100).optional(),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'SQL query is required', issues: parsed.error.flatten() }, 400);
  }

  const isReadOnly = isReadOnlySql(parsed.data.sql);

  if (!isReadOnly) {
    const verificationDecision = evaluateEmailVerificationPolicy(c.env, auth, 'sensitive');
    if (!verificationDecision.allowed) {
      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'authorization.email_verification_denied',
        resourceType: 'route',
        resourceId: c.req.path,
        status: 'denied',
        ipAddress: getClientIp(c),
        details: {
          mode: 'sensitive',
          code: verificationDecision.code,
          emailVerified: Boolean(auth.emailVerified),
          emailDeliveryConfigured: verificationDecision.emailDeliveryConfigured,
        },
      });
      return c.json(
        {
          error: verificationDecision.error || 'Email verification is required.',
          code: verificationDecision.code || 'EMAIL_VERIFICATION_REQUIRED',
          emailVerificationRequired: true,
          emailDeliveryConfigured: verificationDecision.emailDeliveryConfigured,
        },
        verificationDecision.status || 403
      );
    }
    if (!hasPermission(auth, 'resources.write')) {
      return c.json({ error: 'Write or multi-statement SQL requires resources.write permission' }, 403);
    }
  }

  try {
    const { account, token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const results = await cf.queryD1Database(
      token,
      account.cf_account_id,
      databaseId,
      parsed.data.sql,
      parsed.data.params || []
    );

    if (!isReadOnly) {
      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'resource.d1.query_write',
        resourceType: 'd1_database',
        resourceId: databaseId,
        status: 'success',
        ipAddress: getClientIp(c),
        details: { sqlPreview: parsed.data.sql.slice(0, 120) },
      });
    }

    return c.json({ results });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'D1 query execution failed') }, 400);
  }
});

// --- KV Key-Value Explorer ---

resourceRoutes.get('/api/resources/:accountId/kv/:namespaceId/keys', authMiddleware(), requirePermission('resources.read'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, namespaceId } = c.req.param();
  const prefix = (c.req.query('prefix') || '').trim() || undefined;
  const cursor = (c.req.query('cursor') || '').trim() || undefined;
  try {
    const { account, token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const data = await cf.listKvKeys(token, account.cf_account_id, namespaceId, { prefix, cursor, limit: 100 });
    return c.json(data);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to list KV keys') }, 400);
  }
});

resourceRoutes.get('/api/resources/:accountId/kv/:namespaceId/value', authMiddleware(), requirePermission('resources.read'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, namespaceId } = c.req.param();
  const key = c.req.query('key');
  if (!key) {
    return c.json({ error: 'Query parameter "key" is required' }, 400);
  }
  try {
    const { account, token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const data = await cf.getKvValue(token, account.cf_account_id, namespaceId, key);
    return c.json({ key, ...data });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to read KV value') }, 400);
  }
});

resourceRoutes.put('/api/resources/:accountId/kv/:namespaceId/value', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.write'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, namespaceId } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      key: z.string().min(1).max(512),
      value: z.string().max(1024 * 1024),
      expirationTtl: z.number().int().min(60).optional(),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid KV entry payload', issues: parsed.error.flatten() }, 400);
  }

  try {
    const { account, token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    await cf.putKvValue(
      token,
      account.cf_account_id,
      namespaceId,
      parsed.data.key,
      parsed.data.value,
      parsed.data.expirationTtl
    );
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'resource.kv.put',
      resourceType: 'kv_namespace',
      resourceId: namespaceId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { key: parsed.data.key },
    });
    return c.json({ success: true });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to write KV key') }, 400);
  }
});

resourceRoutes.delete('/api/resources/:accountId/kv/:namespaceId/value', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.write'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, namespaceId } = c.req.param();
  const key = c.req.query('key');
  if (!key) {
    return c.json({ error: 'Query parameter "key" is required' }, 400);
  }
  try {
    const { account, token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    await cf.deleteKvValue(token, account.cf_account_id, namespaceId, key);
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'resource.kv.delete_key',
      resourceType: 'kv_namespace',
      resourceId: namespaceId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { key },
    });
    return c.json({ success: true });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to delete KV key') }, 400);
  }
});

// --- R2 Object Browser, Upload, Download & Delete ---

resourceRoutes.get('/api/resources/:accountId/r2/:bucketName/objects', authMiddleware(), requirePermission('resources.read'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, bucketName } = c.req.param();
  const prefix = (c.req.query('prefix') || '').trim() || undefined;
  const cursor = (c.req.query('cursor') || '').trim() || undefined;
  try {
    const cleanBucket = validateR2BucketName(bucketName);
    const { account, token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const data = await cf.listR2Objects(token, account.cf_account_id, cleanBucket, { prefix, cursor, limit: 100 });
    return c.json(data);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to list R2 objects') }, 400);
  }
});

resourceRoutes.get('/api/resources/:accountId/r2/:bucketName/object', authMiddleware(), requirePermission('resources.read'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, bucketName } = c.req.param();
  const rawKey = c.req.query('key');
  if (!rawKey) {
    return c.json({ error: 'Query parameter "key" is required' }, 400);
  }
  let cleanBucket: string;
  let key: string;
  try {
    cleanBucket = validateR2BucketName(bucketName);
    key = validateR2ObjectKey(rawKey);
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : 'Invalid R2 key or bucket' }, 400);
  }
  try {
    const { account, token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const obj = await cf.getR2Object(token, account.cf_account_id, cleanBucket, key);
    const filename = (key.split('/').pop() || 'download').replace(/[\r\n\0"\\;/]/g, '_');
    return new Response(obj.bytes, {
      status: 200,
      headers: {
        'Content-Type': obj.contentType || 'application/octet-stream',
        'Content-Disposition': `attachment; filename="${filename}"`,
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': 'sandbox',
        'Cache-Control': 'no-store',
      },
    });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to download R2 object') }, 400);
  }
});

resourceRoutes.put('/api/resources/:accountId/r2/:bucketName/object', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.write'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, bucketName } = c.req.param();
  const contentTypeHeader = c.req.header('Content-Type') || '';
  try {
    const cleanBucket = validateR2BucketName(bucketName);
    const { account, token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);

    if (contentTypeHeader.includes('multipart/form-data')) {
      const formData = await c.req.formData().catch(() => null);
      const file = formData?.get('file');
      const customKey = formData?.get('key');
      if (!(file instanceof File)) {
        return c.json({ error: 'Expected "file" field in multipart upload' }, 400);
      }
      if (file.size > MAX_UPLOAD_BYTES) {
        return c.json({ error: `R2 object exceeds max upload limit (${MAX_UPLOAD_BYTES} bytes)` }, 413);
      }
      const key = validateR2ObjectKey(typeof customKey === 'string' && customKey.trim() ? customKey : file.name);
      const buf = await file.arrayBuffer();
      if (buf.byteLength > MAX_UPLOAD_BYTES) {
        return c.json({ error: `R2 object exceeds max upload limit (${MAX_UPLOAD_BYTES} bytes)` }, 413);
      }
      const safeUploadMime = file.type ? validateMimeContentType(file.type) : 'application/octet-stream';
      validateUploadedContentMatch(key, safeUploadMime, buf);
      await cf.putR2Object(token, account.cf_account_id, cleanBucket, key, buf, safeUploadMime);
      return c.json({ success: true, key, sizeBytes: buf.byteLength });
    }

    const body = await c.req.json().catch(() => null);
    const parsed = z
      .object({
        key: z.string().min(1).max(1024),
        contentText: z.string().max(5 * 1024 * 1024),
        contentType: z.string().max(120).optional().default('text/plain; charset=utf-8'),
      })
      .safeParse(body);

    if (!parsed.success) {
      return c.json({ error: 'Invalid R2 object payload', issues: parsed.error.flatten() }, 400);
    }

    if (parsed.data.contentText.includes('\0')) {
      return c.json({ error: 'Text upload must not contain null bytes' }, 400);
    }
    const cleanKey = validateR2ObjectKey(parsed.data.key);
    const safeMime = validateMimeContentType(parsed.data.contentType);
    validateUploadedContentMatch(cleanKey, safeMime, parsed.data.contentText);
    await cf.putR2Object(token, account.cf_account_id, cleanBucket, cleanKey, parsed.data.contentText, safeMime);
    return c.json({ success: true, key: cleanKey });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to upload R2 object') }, 400);
  }
});

resourceRoutes.delete('/api/resources/:accountId/r2/:bucketName/object', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.write'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, bucketName } = c.req.param();
  const rawKey = c.req.query('key');
  if (!rawKey) {
    return c.json({ error: 'Query parameter "key" is required' }, 400);
  }
  let cleanBucket: string;
  let key: string;
  try {
    cleanBucket = validateR2BucketName(bucketName);
    key = validateR2ObjectKey(rawKey);
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : 'Invalid R2 key or bucket' }, 400);
  }
  try {
    const { account, token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    await cf.deleteR2Object(token, account.cf_account_id, cleanBucket, key);
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'resource.r2.delete_object',
      resourceType: 'r2_bucket',
      resourceId: cleanBucket,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { key },
    });
    return c.json({ success: true });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to delete R2 object') }, 400);
  }
});

// --- Zone Worker Routes Inspection ---

resourceRoutes.get('/api/resources/:accountId/zones/:zoneId/routes', authMiddleware(), requirePermission('resources.read'), requireDelegatedAccessLevel(['domains', 'infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, zoneId } = c.req.param();
  try {
    const { token, cf } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const routes = await cf.listWorkerRoutes(token, zoneId);
    return c.json({ routes });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to list zone routes') }, 400);
  }
});

// --- Extended D1, KV, R2, Queues & Durable Objects Operations ---

resourceRoutes.get('/api/resources/:accountId/d1/:databaseId/export', authMiddleware(), requirePermission('resources.read'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, databaseId } = c.req.param();
  try {
    const { account, token } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const exported = await exportD1SchemaAndData(c.env, token, account.cf_account_id, databaseId, 'sql');
    return c.json(exported);
  } catch (err) {
    const status = err instanceof CloudflareApiException && err.status >= 400 && err.status < 500 ? err.status : 400;
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to export D1 database') }, status as 400);
  }
});

resourceRoutes.get('/api/resources/:accountId/kv/:namespaceId/stats', authMiddleware(), requirePermission('resources.read'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, namespaceId } = c.req.param();
  try {
    const { account, token } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const stats = await getKvNamespaceStats(c.env, token, account.cf_account_id, namespaceId);
    return c.json({ stats });
  } catch (err) {
    const status = err instanceof CloudflareApiException && err.status >= 400 && err.status < 500 ? err.status : 400;
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to get KV namespace stats') }, status as 400);
  }
});

resourceRoutes.put('/api/resources/:accountId/kv/:namespaceId/bulk', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.write'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, namespaceId } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      entries: z
        .array(
          z.object({
            key: z.string().min(1).max(512),
            value: z.string().max(1024 * 1024),
            expiration_ttl: z.number().int().min(60).optional(),
            metadata: z.record(z.string(), z.unknown()).optional(),
          })
        )
        .min(1)
        .max(1000),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid bulk KV payload', issues: parsed.error.flatten() }, 400);
  }

  try {
    const { account, token } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const res = await bulkPutKvPairs(c.env, token, account.cf_account_id, namespaceId, parsed.data.entries);
    return c.json(res);
  } catch (err) {
    const status = err instanceof CloudflareApiException && err.status >= 400 && err.status < 500 ? err.status : 400;
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed bulk KV write') }, status as 400);
  }
});

resourceRoutes.post('/api/resources/:accountId/kv/:namespaceId/bulk-delete', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.write'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, namespaceId } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      confirm: z.literal(true),
      keys: z.array(z.string().min(1).max(512)).min(1).max(1000),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Confirmation { confirm: true } and keys are required for bulk KV deletion', issues: parsed.error.flatten() }, 400);
  }

  try {
    const { account, token } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const res = await bulkDeleteKvKeys(c.env, token, account.cf_account_id, namespaceId, parsed.data.keys);
    return c.json(res);
  } catch (err) {
    const status = err instanceof CloudflareApiException && err.status >= 400 && err.status < 500 ? err.status : 400;
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed bulk KV delete') }, status as 400);
  }
});

resourceRoutes.get('/api/resources/:accountId/r2/:bucketName/metrics', authMiddleware(), requirePermission('resources.read'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, bucketName } = c.req.param();
  try {
    const cleanBucket = validateR2BucketName(bucketName);
    const { account, token } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const metrics = await getR2BucketMetrics(c.env, token, account.cf_account_id, cleanBucket);
    return c.json({ metrics });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to fetch R2 metrics') }, 400);
  }
});

resourceRoutes.get('/api/resources/:accountId/r2/:bucketName/cors', authMiddleware(), requirePermission('resources.read'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, bucketName } = c.req.param();
  try {
    const cleanBucket = validateR2BucketName(bucketName);
    const { account, token } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const cors = await getR2BucketCors(c.env, token, account.cf_account_id, cleanBucket);
    return c.json({ cors });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to fetch R2 CORS policy') }, 400);
  }
});

resourceRoutes.put('/api/resources/:accountId/r2/:bucketName/cors', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.write'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, bucketName } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      rules: z.array(
        z.object({
          id: z.string().optional(),
          allowed: z.object({
            methods: z.array(z.enum(['GET', 'PUT', 'POST', 'DELETE', 'HEAD'])).min(1),
            origins: z.array(z.string().min(1)).min(1),
            headers: z.array(z.string()).optional(),
          }),
          exposeHeaders: z.array(z.string()).optional(),
          maxAgeSeconds: z.number().int().min(0).optional(),
        })
      ),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid R2 CORS rules payload', issues: parsed.error.flatten() }, 400);
  }

  try {
    const cleanBucket = validateR2BucketName(bucketName);
    const { account, token } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const cors = await updateR2BucketCors(c.env, token, account.cf_account_id, cleanBucket, parsed.data.rules);
    return c.json({ cors });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to update R2 CORS policy') }, 400);
  }
});

resourceRoutes.get('/api/resources/:accountId/r2/:bucketName/lifecycle', authMiddleware(), requirePermission('resources.read'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, bucketName } = c.req.param();
  try {
    const cleanBucket = validateR2BucketName(bucketName);
    const { account, token } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const lifecycle = await getR2BucketLifecycle(c.env, token, account.cf_account_id, cleanBucket);
    return c.json({ lifecycle });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to fetch R2 lifecycle policy') }, 400);
  }
});

resourceRoutes.put('/api/resources/:accountId/r2/:bucketName/lifecycle', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('resources.write'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, bucketName } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = z.object({ rules: z.array(z.unknown()) }).safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid R2 lifecycle payload', issues: parsed.error.flatten() }, 400);
  }
  try {
    const cleanBucket = validateR2BucketName(bucketName);
    const { account, token } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const lifecycle = await updateR2BucketLifecycle(c.env, token, account.cf_account_id, cleanBucket, parsed.data.rules);
    return c.json({ lifecycle });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to update R2 lifecycle policy') }, 400);
  }
});

resourceRoutes.get('/api/resources/:accountId/queues/:queueId', authMiddleware(), requirePermission('resources.read'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const { accountId, queueId } = c.req.param();
  try {
    const { account, token } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const details = await getQueueDetails(c.env, token, account.cf_account_id, queueId);
    return c.json(details);
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to fetch Queue details') }, 400);
  }
});

resourceRoutes.get('/api/resources/:accountId/durable-objects', authMiddleware(), requirePermission('resources.read'), requireDelegatedAccessLevel(['infrastructure', 'admin']), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId') || '';
  try {
    const { account, token } = await loadAccountAndClient(c.env, auth.organizationId, accountId);
    const namespaces = await listDurableObjectNamespaces(c.env, token, account.cf_account_id);
    return c.json({ namespaces });
  } catch (err) {
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to list Durable Object namespaces') }, 400);
  }
});

export { resourceRoutes };
