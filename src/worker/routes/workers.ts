import { Hono } from 'hono';
import { z } from 'zod';
import {
  CloudflareApiException,
  createZoneWorkerRoute,
  deleteWorkerScript,
  getWorkerDetails,
  listWorkerCustomDomains,
  rollbackWorkerToVersion,
  updateWorkerSettings,
} from '../../integrations/cloudflare';
import { redactSecrets } from '../crypto';
import { authMiddleware, getClientIp, recordAuditLog, requirePermission, requireVerifiedEmail } from '../security';
import { resolveAccountToken, type CloudflareAccountRow } from '../services/credentials';
import { syncAccountInventory, syncAllConnectedAccounts } from '../services/inventory';
import type { AppVariables, WorkerEnv } from '../types';

const workerRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

async function loadWorkerAccountAndToken(env: WorkerEnv, organizationId: string, accountId: string) {
  const account = await env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(accountId, organizationId)
    .first<CloudflareAccountRow>();

  if (!account) {
    return null;
  }
  const token = await resolveAccountToken(env, account);
  return { account, token };
}

async function assertScriptNotActivePreview(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  scriptName: string
): Promise<string | null> {
  const cleanName = scriptName.trim();
  const [previewEnv, previewRes] = await Promise.all([
    env.DB.prepare(
      `SELECT slug FROM preview_environments
       WHERE organization_id = ? AND cloudflare_account_id = ? AND LOWER(target_script_name) = LOWER(?)
         AND deleted_at IS NULL AND status != 'deleted'
       LIMIT 1`
    )
      .bind(organizationId, accountId, cleanName)
      .first<{ slug: string }>(),
    env.DB.prepare(
      `SELECT pe.slug
       FROM preview_environment_resources per
       JOIN preview_environments pe ON pe.id = per.preview_environment_id
       WHERE per.organization_id = ? AND per.cloudflare_account_id = ?
         AND per.binding_type = 'worker_script' AND per.cleanup_status = 'active'
         AND LOWER(COALESCE(per.resource_name, per.resource_id)) = LOWER(?)
         AND pe.deleted_at IS NULL AND pe.status != 'deleted'
       LIMIT 1`
    )
      .bind(organizationId, accountId, cleanName)
      .first<{ slug: string }>(),
  ]);
  const ownerSlug = previewEnv?.slug || previewRes?.slug;
  if (ownerSlug) {
    return `Worker script "${cleanName}" is isolated and owned by active preview environment "${ownerSlug}". Manage it through /api/previews.`;
  }
  return null;
}

async function assertRoutePatternNotActivePreview(
  env: WorkerEnv,
  organizationId: string,
  zoneId: string,
  pattern: string
): Promise<string | null> {
  const cleanPattern = pattern.trim().toLowerCase();
  const rows = await env.DB.prepare(
    `SELECT slug, cf_zone_id, preview_route_pattern, preview_hostname
     FROM preview_environments
     WHERE organization_id = ? AND deleted_at IS NULL AND status != 'deleted'`
  )
    .bind(organizationId)
    .all<{
      slug: string;
      cf_zone_id: string | null;
      preview_route_pattern: string | null;
      preview_hostname: string | null;
    }>();

  for (const row of rows.results) {
    if (row.cf_zone_id && row.cf_zone_id !== zoneId) continue;
    const previewRoute = (row.preview_route_pattern || '').trim().toLowerCase();
    const previewHostWildcard = row.preview_hostname ? `${row.preview_hostname.trim().toLowerCase()}/*` : '';
    const previewHost = (row.preview_hostname || '').trim().toLowerCase();
    if (
      (previewRoute && cleanPattern === previewRoute) ||
      (previewHostWildcard && (cleanPattern === previewHostWildcard || cleanPattern.startsWith(`${previewHost}/`)))
    ) {
      return `Route pattern "${pattern.trim()}" conflicts with active preview environment "${row.slug}".`;
    }
  }
  return null;
}

workerRoutes.get('/api/workers', authMiddleware(), requirePermission('workers.read'), async (c) => {
  const auth = c.get('auth');
  const search = (c.req.query('search') || '').trim();
  const accountId = (c.req.query('accountId') || '').trim();
  const includeDeleted = c.req.query('includeDeleted') === 'true';
  const page = Math.max(1, Number(c.req.query('page') || 1));
  const pageSize = Math.min(100, Math.max(1, Number(c.req.query('pageSize') || 50)));
  const offset = (page - 1) * pageSize;

  const where = ['i.organization_id = ?'];
  const params: unknown[] = [auth.organizationId];

  if (!includeDeleted) {
    where.push('i.is_deleted_remote = 0');
  }
  if (accountId) {
    where.push('i.cloudflare_account_id = ?');
    params.push(accountId);
  }
  if (search) {
    where.push('(i.script_name LIKE ? OR a.account_name LIKE ?)');
    params.push(`%${search}%`, `%${search}%`);
  }

  const whereSql = where.join(' AND ');

  const totalRow = await c.env.DB.prepare(
    `SELECT COUNT(*) AS total
     FROM account_worker_inventory i
     JOIN cloudflare_accounts a ON a.id = i.cloudflare_account_id
     WHERE ${whereSql}`
  )
    .bind(...params)
    .first<{ total: number }>();

  const rows = await c.env.DB.prepare(
    `SELECT
      i.*,
      a.account_name,
      a.cf_account_id,
      a.status AS account_status,
      p.name AS managed_project_name
     FROM account_worker_inventory i
     JOIN cloudflare_accounts a ON a.id = i.cloudflare_account_id
     LEFT JOIN worker_projects p ON p.id = i.managed_project_id
     WHERE ${whereSql}
     ORDER BY i.last_synced_at DESC, i.script_name ASC
     LIMIT ? OFFSET ?`
  )
    .bind(...params, pageSize, offset)
    .all<Record<string, unknown>>();

  return c.json({
    workers: rows.results.map((r) => ({
      ...r,
      compatibility_flags: JSON.parse(String(r.compatibility_flags_json || '[]')),
      bindings_summary: JSON.parse(String(r.bindings_summary_json || '[]')),
      handlers: JSON.parse(String(r.handlers_json || '[]')),
    })),
    pagination: {
      page,
      pageSize,
      total: totalRow?.total ?? 0,
      totalPages: Math.max(1, Math.ceil((totalRow?.total ?? 0) / pageSize)),
    },
  });
});

workerRoutes.get('/api/workers/:accountId/domains', authMiddleware(), requirePermission('workers.read'), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId') || '';
  try {
    const loaded = await loadWorkerAccountAndToken(c.env, auth.organizationId, accountId);
    if (!loaded) {
      return c.json({ error: 'Cloudflare account not found' }, 404);
    }
    const domains = await listWorkerCustomDomains(c.env, loaded.token, loaded.account.cf_account_id);
    return c.json({ domains });
  } catch (err) {
    const status = err instanceof CloudflareApiException && err.status >= 400 && err.status < 500 ? err.status : 400;
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to list Worker custom domains') }, status as 400);
  }
});

workerRoutes.get('/api/workers/:accountId/:scriptName/details', authMiddleware(), requirePermission('workers.read'), async (c) => {
  const auth = c.get('auth');
  const { accountId, scriptName } = c.req.param();
  try {
    const loaded = await loadWorkerAccountAndToken(c.env, auth.organizationId, accountId);
    if (!loaded) {
      return c.json({ error: 'Cloudflare account not found' }, 404);
    }
    const details = await getWorkerDetails(c.env, loaded.token, loaded.account.cf_account_id, scriptName);
    return c.json({ details });
  } catch (err) {
    const status = err instanceof CloudflareApiException && err.status >= 400 && err.status < 500 ? err.status : 400;
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to fetch Worker details') }, status as 400);
  }
});

workerRoutes.patch('/api/workers/:accountId/:scriptName/settings', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('workers.write'), async (c) => {
  const auth = c.get('auth');
  const { accountId, scriptName } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      compatibilityDate: z.string().min(4).max(32).optional(),
      compatibilityFlags: z.array(z.string().min(1).max(64)).optional(),
      logpush: z.boolean().optional(),
      placementMode: z.enum(['smart', 'off']).optional(),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid Worker settings payload', issues: parsed.error.flatten() }, 400);
  }

  try {
    const loaded = await loadWorkerAccountAndToken(c.env, auth.organizationId, accountId);
    if (!loaded) {
      return c.json({ error: 'Cloudflare account not found' }, 404);
    }

    const previewConflict = await assertScriptNotActivePreview(c.env, auth.organizationId, accountId, scriptName);
    if (previewConflict) {
      return c.json({ error: previewConflict }, 409);
    }

    const payload: Record<string, unknown> = {};
    if (parsed.data.compatibilityDate !== undefined) payload.compatibility_date = parsed.data.compatibilityDate;
    if (parsed.data.compatibilityFlags !== undefined) payload.compatibility_flags = parsed.data.compatibilityFlags;
    if (parsed.data.logpush !== undefined) payload.logpush = parsed.data.logpush;
    if (parsed.data.placementMode !== undefined) {
      payload.placement = parsed.data.placementMode === 'smart' ? { mode: 'smart' } : {};
    }

    const settings = await updateWorkerSettings(c.env, loaded.token, loaded.account.cf_account_id, scriptName, payload);
    return c.json({ settings });
  } catch (err) {
    const status = err instanceof CloudflareApiException && err.status >= 400 && err.status < 500 ? err.status : 400;
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to update Worker settings') }, status as 400);
  }
});

workerRoutes.post('/api/workers/:accountId/:scriptName/rollback', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('workers.deploy'), async (c) => {
  const auth = c.get('auth');
  const { accountId, scriptName } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      versionId: z.string().min(1).max(200),
      message: z.string().max(240).optional(),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Valid versionId is required for Worker rollback', issues: parsed.error.flatten() }, 400);
  }

  try {
    const loaded = await loadWorkerAccountAndToken(c.env, auth.organizationId, accountId);
    if (!loaded) {
      return c.json({ error: 'Cloudflare account not found' }, 404);
    }
    const previewConflict = await assertScriptNotActivePreview(c.env, auth.organizationId, accountId, scriptName);
    if (previewConflict) {
      return c.json({ error: previewConflict }, 409);
    }
    const deployment = await rollbackWorkerToVersion(
      c.env,
      loaded.token,
      loaded.account.cf_account_id,
      scriptName,
      parsed.data.versionId,
      parsed.data.message
    );
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'workers.rollback',
      resourceType: 'worker_script',
      resourceId: scriptName,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId, versionId: parsed.data.versionId },
    });
    return c.json({ deployment });
  } catch (err) {
    const status = err instanceof CloudflareApiException && err.status >= 400 && err.status < 500 ? err.status : 400;
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to rollback Worker') }, status as 400);
  }
});

workerRoutes.post('/api/workers/:accountId/zones/:zoneId/routes', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('workers.write'), async (c) => {
  const auth = c.get('auth');
  const { accountId, zoneId } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      pattern: z.string().min(3).max(255),
      scriptName: z.string().min(1).max(63),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid route payload', issues: parsed.error.flatten() }, 400);
  }

  try {
    const loaded = await loadWorkerAccountAndToken(c.env, auth.organizationId, accountId);
    if (!loaded) {
      return c.json({ error: 'Cloudflare account not found' }, 404);
    }
    const scriptConflict = await assertScriptNotActivePreview(c.env, auth.organizationId, accountId, parsed.data.scriptName);
    if (scriptConflict) {
      return c.json({ error: scriptConflict }, 409);
    }
    const routeConflict = await assertRoutePatternNotActivePreview(c.env, auth.organizationId, zoneId, parsed.data.pattern);
    if (routeConflict) {
      return c.json({ error: routeConflict }, 409);
    }
    const route = await createZoneWorkerRoute(
      c.env,
      loaded.token,
      zoneId,
      parsed.data.pattern,
      parsed.data.scriptName
    );
    return c.json({ route }, 201);
  } catch (err) {
    const status = err instanceof CloudflareApiException && err.status >= 400 && err.status < 500 ? err.status : 400;
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to create Worker route') }, status as 400);
  }
});

workerRoutes.delete('/api/workers/:accountId/:scriptName', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('workers.delete'), async (c) => {
  const auth = c.get('auth');
  const { accountId, scriptName } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = z.object({ confirm: z.literal(true) }).safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Confirmation { confirm: true } is required to delete a Worker script' }, 400);
  }

  try {
    const loaded = await loadWorkerAccountAndToken(c.env, auth.organizationId, accountId);
    if (!loaded) {
      return c.json({ error: 'Cloudflare account not found' }, 404);
    }
    const previewConflict = await assertScriptNotActivePreview(c.env, auth.organizationId, accountId, scriptName);
    if (previewConflict) {
      return c.json({ error: previewConflict }, 409);
    }
    const result = await deleteWorkerScript(c.env, loaded.token, loaded.account.cf_account_id, scriptName);
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'workers.deleted',
      resourceType: 'worker_script',
      resourceId: scriptName,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId },
    });
    return c.json({ success: true, result });
  } catch (err) {
    const status = err instanceof CloudflareApiException && err.status >= 400 && err.status < 500 ? err.status : 400;
    return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Failed to delete Worker script') }, status as 400);
  }
});

workerRoutes.get('/api/workers/:id', authMiddleware(), requirePermission('workers.read'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id');

  const row = await c.env.DB.prepare(
    `SELECT
      i.*,
      a.account_name,
      a.cf_account_id,
      p.name AS managed_project_name
     FROM account_worker_inventory i
     JOIN cloudflare_accounts a ON a.id = i.cloudflare_account_id
     LEFT JOIN worker_projects p ON p.id = i.managed_project_id
     WHERE i.id = ? AND i.organization_id = ?`
  )
    .bind(id, auth.organizationId)
    .first<Record<string, unknown>>();

  if (!row) {
    return c.json({ error: 'Worker inventory record not found' }, 404);
  }

  return c.json({
    worker: {
      ...row,
      compatibility_flags: JSON.parse(String(row.compatibility_flags_json || '[]')),
      bindings_summary: JSON.parse(String(row.bindings_summary_json || '[]')),
      handlers: JSON.parse(String(row.handlers_json || '[]')),
    },
  });
});

workerRoutes.post('/api/workers/sync', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('workers.write'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => ({}));
  const parsed = z.object({ accountIds: z.array(z.string()).optional() }).safeParse(body);

  let results;
  if (parsed.success && parsed.data.accountIds && parsed.data.accountIds.length > 0) {
    results = [];
    for (const acctId of parsed.data.accountIds) {
      const acct = await c.env.DB.prepare(
        `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
      )
        .bind(acctId, auth.organizationId)
        .first<CloudflareAccountRow>();
      if (acct) {
        results.push(await syncAccountInventory(c.env, acct));
      }
    }
  } else {
    results = await syncAllConnectedAccounts(c.env, auth.organizationId);
  }

  await recordAuditLog(c.env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'workers.sync_bulk',
    resourceType: 'worker_inventory',
    status: results.every((r) => r.success) ? 'success' : 'failure',
    ipAddress: getClientIp(c),
    details: { totalAccounts: results.length, failed: results.filter((r) => !r.success).length },
  });

  return c.json({ results });
});

export { workerRoutes };
