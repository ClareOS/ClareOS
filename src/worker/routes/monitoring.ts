import { Hono } from 'hono';
import { z } from 'zod';
import { redactSecrets } from '../crypto';
import { authMiddleware, checkRateLimit, getClientIp, requirePermission, requireVerifiedEmail } from '../security';
import {
  addIncidentNote,
  diagnoseIncident,
  explainIncidentWithAi,
  getIncidentDetails,
  listApplicationMonitoringConfigs,
  listIncidents,
  queryUnifiedMonitoringLogs,
  runScheduledApplicationHealthChecks,
  transitionIncidentStatus,
  upsertApplicationMonitoringConfig,
} from '../services/monitoring-incidents-service';
import { hasPermission, type AppVariables, type WorkerEnv } from '../types';

const monitoringRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

const monitorConfigSchema = z.object({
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

const patchIncidentSchema = z.object({
  status: z.enum(['open', 'acknowledged', 'investigating', 'resolved']),
  note: z.string().max(1000).nullable().optional(),
});

const incidentNoteSchema = z.object({
  note: z.string().min(1).max(2000),
});

monitoringRoutes.get('/api/monitoring/overview', authMiddleware(), requirePermission('monitoring.read'), async (c) => {
  const auth = c.get('auth');
  const orgId = auth.organizationId;

  const accountStats = await c.env.DB.prepare(
    `SELECT
      COUNT(*) AS total_accounts,
      SUM(CASE WHEN status = 'connected' THEN 1 ELSE 0 END) AS connected_accounts,
      SUM(CASE WHEN status != 'connected' THEN 1 ELSE 0 END) AS disconnected_accounts,
      SUM(CASE WHEN sync_status = 'error' THEN 1 ELSE 0 END) AS sync_error_accounts
     FROM cloudflare_accounts
     WHERE organization_id = ?`
  )
    .bind(orgId)
    .first<Record<string, number>>();

  const workerStats = await c.env.DB.prepare(
    `SELECT COUNT(*) AS total_workers
     FROM account_worker_inventory
     WHERE organization_id = ? AND is_deleted_remote = 0`
  )
    .bind(orgId)
    .first<{ total_workers: number }>();

  const deployStats = await c.env.DB.prepare(
    `SELECT
      COUNT(*) AS total_deployments,
      SUM(CASE WHEN status = 'Success' THEN 1 ELSE 0 END) AS successful_deployments,
      SUM(CASE WHEN status = 'Failed' THEN 1 ELSE 0 END) AS failed_deployments,
      SUM(CASE WHEN status IN ('Queued', 'Validating', 'Running', 'Retrying') THEN 1 ELSE 0 END) AS running_deployments,
      AVG(CASE WHEN duration_ms IS NOT NULL THEN duration_ms ELSE NULL END) AS avg_duration_ms
     FROM deployments
     WHERE organization_id = ?`
  )
    .bind(orgId)
    .first<Record<string, number>>();

  const attemptStats = await c.env.DB.prepare(
    `SELECT
      COUNT(*) AS total_attempts,
      SUM(CASE WHEN status = 'Retrying' THEN 1 ELSE 0 END) AS retry_attempts,
      SUM(CASE WHEN status = 'Failed' THEN 1 ELSE 0 END) AS failed_attempts
     FROM deployment_attempts
     WHERE organization_id = ?`
  )
    .bind(orgId)
    .first<Record<string, number>>();

  const projectCount = await c.env.DB.prepare(
    `SELECT COUNT(*) AS total_projects FROM worker_projects WHERE organization_id = ?`
  )
    .bind(orgId)
    .first<{ total_projects: number }>();

  return c.json({
    metrics: {
      totalAccounts: accountStats?.total_accounts ?? 0,
      connectedAccounts: accountStats?.connected_accounts ?? 0,
      disconnectedAccounts: accountStats?.disconnected_accounts ?? 0,
      syncErrorAccounts: accountStats?.sync_error_accounts ?? 0,
      totalWorkers: workerStats?.total_workers ?? 0,
      totalProjects: projectCount?.total_projects ?? 0,
      totalDeployments: deployStats?.total_deployments ?? 0,
      successfulDeployments: deployStats?.successful_deployments ?? 0,
      failedDeployments: deployStats?.failed_deployments ?? 0,
      runningDeployments: deployStats?.running_deployments ?? 0,
      avgDurationMs: Math.round(deployStats?.avg_duration_ms ?? 0),
      retryAttempts: attemptStats?.retry_attempts ?? 0,
      failedAttempts: attemptStats?.failed_attempts ?? 0,
    },
  });
});

monitoringRoutes.get('/api/monitoring/activity', authMiddleware(), requirePermission('monitoring.read'), async (c) => {
  const auth = c.get('auth');
  const orgId = auth.organizationId;

  const canReadAudit = hasPermission(auth, 'audit.read');
  const auditLogs = canReadAudit
    ? await c.env.DB.prepare(
        `SELECT l.*, u.email AS actor_email, u.full_name AS actor_name
         FROM audit_logs l
         LEFT JOIN users u ON u.id = l.actor_user_id
         WHERE l.organization_id = ?
         ORDER BY l.created_at DESC
         LIMIT 50`
      )
        .bind(orgId)
        .all<Record<string, unknown>>()
    : { results: [] as Record<string, unknown>[] };

  const deploymentErrors = await c.env.DB.prepare(
    `SELECT d.id, d.target_script_name, d.status, d.error_code, d.error_message,
            d.attempt_count, d.updated_at, a.account_name, a.cf_account_id
     FROM deployments d
     JOIN cloudflare_accounts a ON a.id = d.cloudflare_account_id
     WHERE d.organization_id = ? AND (d.status = 'Failed' OR d.status = 'Retrying')
     ORDER BY d.updated_at DESC
     LIMIT 30`
  )
    .bind(orgId)
    .all<Record<string, unknown>>();

  const syncErrors = await c.env.DB.prepare(
    `SELECT id, account_name, cf_account_id, status, sync_status, sync_error, status_message, updated_at
     FROM cloudflare_accounts
     WHERE organization_id = ? AND (sync_status = 'error' OR status IN ('error', 'expired'))
     ORDER BY updated_at DESC`
  )
    .bind(orgId)
    .all<Record<string, unknown>>();

  const recentAttempts = await c.env.DB.prepare(
    `SELECT da.*, d.target_script_name, a.account_name
     FROM deployment_attempts da
     JOIN deployments d ON d.id = da.deployment_id
     JOIN cloudflare_accounts a ON a.id = d.cloudflare_account_id
     WHERE da.organization_id = ?
     ORDER BY da.started_at DESC
     LIMIT 40`
  )
    .bind(orgId)
    .all<Record<string, unknown>>();

  return c.json({
    auditLogs: auditLogs.results.map((l) => ({
      ...l,
      details: JSON.parse(String(l.details_json || '{}')),
    })),
    deploymentErrors: deploymentErrors.results,
    syncErrors: syncErrors.results,
    recentAttempts: recentAttempts.results,
  });
});

monitoringRoutes.get('/api/monitoring/notifications', authMiddleware(), requirePermission('monitoring.read'), async (c) => {
  const auth = c.get('auth');
  const orgId = auth.organizationId;

  const [failedDeploys, unhealthyAccounts, unhealthyProxies, canaryAlerts, failedAlerts, activeIncidents] = await Promise.all([
    c.env.DB.prepare(
      `SELECT d.id, d.target_script_name, d.status, d.error_message, d.updated_at, a.account_name
       FROM deployments d
       JOIN cloudflare_accounts a ON a.id = d.cloudflare_account_id
       WHERE d.organization_id = ? AND d.status IN ('Failed', 'Retrying')
       ORDER BY d.updated_at DESC
       LIMIT 15`
    )
      .bind(orgId)
      .all<{
        id: string;
        target_script_name: string;
        status: string;
        error_message: string | null;
        updated_at: string;
        account_name: string;
      }>(),
    c.env.DB.prepare(
      `SELECT id, account_name, status, sync_status, sync_error, status_message, token_expires_at, updated_at
       FROM cloudflare_accounts
       WHERE organization_id = ?
         AND (sync_status = 'error' OR status IN ('error', 'expired') OR token_expires_at IS NOT NULL)
       ORDER BY updated_at DESC
       LIMIT 20`
    )
      .bind(orgId)
      .all<{
        id: string;
        account_name: string;
        status: string;
        sync_status: string | null;
        sync_error: string | null;
        status_message: string | null;
        token_expires_at: string | null;
        updated_at: string;
      }>(),
    c.env.DB.prepare(
      `SELECT id, public_hostname, secondary_worker_script_name, status, health_status, last_health_error, updated_at
       FROM worker_proxy_mappings
       WHERE organization_id = ? AND (health_status = 'unhealthy' OR status = 'error')
       ORDER BY updated_at DESC
       LIMIT 10`
    )
      .bind(orgId)
      .all<{
        id: string;
        public_hostname: string;
        secondary_worker_script_name: string;
        status: string;
        health_status: string;
        last_health_error: string | null;
        updated_at: string;
      }>(),
    c.env.DB.prepare(
      `SELECT id, script_name, status, rollback_reason, updated_at
       FROM worker_canary_rollouts
       WHERE organization_id = ? AND status IN ('rolled_back', 'failed')
       ORDER BY updated_at DESC
       LIMIT 10`
    )
      .bind(orgId)
      .all<{
        id: string;
        script_name: string;
        status: string;
        rollback_reason: string | null;
        updated_at: string;
      }>(),
    c.env.DB.prepare(
      `SELECT d.id, d.title, d.event_type, d.status, d.error_message, d.created_at, w.name AS webhook_name
       FROM alert_deliveries d
       JOIN alert_webhooks w ON w.id = d.webhook_id
       WHERE d.organization_id = ? AND d.status = 'failed'
       ORDER BY d.created_at DESC
       LIMIT 10`
    )
      .bind(orgId)
      .all<{
        id: string;
        title: string;
        event_type: string;
        status: string;
        error_message: string | null;
        created_at: string;
        webhook_name: string;
      }>(),
    c.env.DB.prepare(
      `SELECT id, title, summary, severity, status, last_seen_at
       FROM monitoring_incidents
       WHERE organization_id = ? AND status != 'resolved'
       ORDER BY last_seen_at DESC
       LIMIT 15`
    )
      .bind(orgId)
      .all<{
        id: string;
        title: string;
        summary: string;
        severity: string;
        status: string;
        last_seen_at: string;
      }>()
      .catch(() => ({ results: [] as Array<{ id: string; title: string; summary: string; severity: string; status: string; last_seen_at: string }> })),
  ]);

  const notifications: Array<{
    id: string;
    severity: 'error' | 'warning' | 'info';
    category: 'deployment' | 'account' | 'proxy' | 'canary' | 'alert' | 'incident';
    title: string;
    message: string;
    targetTab: string;
    timestamp: string;
  }> = [];

  for (const inc of activeIncidents.results) {
    notifications.push({
      id: `inc:${inc.id}:${inc.status}`,
      severity: inc.severity === 'critical' ? 'error' : inc.severity === 'warning' ? 'warning' : 'info',
      category: 'incident',
      title: `Incident (${inc.status}): ${inc.title}`,
      message: inc.summary,
      targetTab: 'monitoring',
      timestamp: inc.last_seen_at,
    });
  }

  for (const dep of failedDeploys.results) {
    notifications.push({
      id: `dep:${dep.id}:${dep.status}`,
      severity: dep.status === 'Failed' ? 'error' : 'warning',
      category: 'deployment',
      title: `Deployment ${dep.status}: ${dep.target_script_name}`,
      message: `${dep.account_name} · ${dep.error_message || 'Check deployment job logs for details.'}`,
      targetTab: 'deployments',
      timestamp: dep.updated_at,
    });
  }

  const nowMs = Date.now();
  const soonThresholdMs = nowMs + 24 * 60 * 60 * 1000;
  for (const acct of unhealthyAccounts.results) {
    const expMs = acct.token_expires_at ? Date.parse(acct.token_expires_at) : NaN;
    if (acct.status === 'expired' || (!Number.isNaN(expMs) && expMs <= nowMs)) {
      notifications.push({
        id: `acct-exp:${acct.id}`,
        severity: 'error',
        category: 'account',
        title: `Token Expired: ${acct.account_name}`,
        message: acct.status_message || 'Reconnect API token or OAuth session to restore deployments.',
        targetTab: 'accounts',
        timestamp: acct.updated_at,
      });
    } else if (!Number.isNaN(expMs) && expMs <= soonThresholdMs) {
      notifications.push({
        id: `acct-soon:${acct.id}`,
        severity: 'warning',
        category: 'account',
        title: `Token Expiring Soon: ${acct.account_name}`,
        message: `Credential expires at ${acct.token_expires_at}.`,
        targetTab: 'accounts',
        timestamp: acct.updated_at,
      });
    } else if (acct.sync_status === 'error' || acct.status === 'error') {
      notifications.push({
        id: `acct-err:${acct.id}:${acct.updated_at}`,
        severity: 'error',
        category: 'account',
        title: `Account Sync Issue: ${acct.account_name}`,
        message: acct.sync_error || acct.status_message || 'Failed to sync Cloudflare account inventory.',
        targetTab: 'accounts',
        timestamp: acct.updated_at,
      });
    }
  }

  for (const px of unhealthyProxies.results) {
    notifications.push({
      id: `proxy:${px.id}:${px.updated_at}`,
      severity: 'error',
      category: 'proxy',
      title: `Proxy Unhealthy: ${px.public_hostname}`,
      message: `Upstream ${px.secondary_worker_script_name} · ${px.last_health_error || 'Health probe failing.'}`,
      targetTab: 'proxy',
      timestamp: px.updated_at,
    });
  }

  for (const can of canaryAlerts.results) {
    notifications.push({
      id: `canary:${can.id}:${can.status}`,
      severity: can.status === 'failed' ? 'error' : 'warning',
      category: 'canary',
      title: `Canary ${can.status === 'rolled_back' ? 'Rolled Back' : 'Failed'}: ${can.script_name}`,
      message: can.rollback_reason || 'Traffic returned to stable Worker version.',
      targetTab: 'deployments',
      timestamp: can.updated_at,
    });
  }

  for (const alt of failedAlerts.results) {
    notifications.push({
      id: `alert:${alt.id}`,
      severity: 'warning',
      category: 'alert',
      title: `Webhook Delivery Failed: ${alt.webhook_name}`,
      message: `${alt.title} (${alt.error_message || alt.event_type})`,
      targetTab: 'monitoring',
      timestamp: alt.created_at,
    });
  }

  notifications.sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));

  return c.json({ notifications: notifications.slice(0, 30) });
});

// --- Phase 2F: Scheduled Website Health Monitors ---

monitoringRoutes.get('/api/monitoring/monitors', authMiddleware(), requirePermission('monitoring.read'), async (c) => {
  const auth = c.get('auth');
  const monitors = await listApplicationMonitoringConfigs(c.env, auth.organizationId);
  return c.json({ monitors });
});

monitoringRoutes.put('/api/monitoring/monitors/:projectId', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('monitoring.write'), async (c) => {
  const auth = c.get('auth');
  const projectId = c.req.param('projectId') || '';
  const body = await c.req.json().catch(() => null);
  const parsed = monitorConfigSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid monitoring configuration payload', issues: parsed.error.flatten() }, 400);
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
    const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to update monitoring configuration');
    return c.json({ error: msg }, /not found/i.test(msg) ? 404 : 400);
  }
});

monitoringRoutes.post('/api/monitoring/monitors/run-scheduled', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('monitoring.write'), async (c) => {
  const auth = c.get('auth');
  const rl = await checkRateLimit(c.env, `monitor-sweep:${auth.organizationId}`, 12, 60);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Scheduled monitor sweep rate limit exceeded. Wait before running another sweep.' }, 429);
  }

  const body = await c.req.json().catch(() => ({}));
  const forceDue = Boolean(body?.forceDue);
  const summary = await runScheduledApplicationHealthChecks(c.env, {
    organizationId: auth.organizationId,
    forceDue,
  });
  return c.json({ summary });
});

// --- Phase 2F: Incident Lifecycle & Timeline ---

monitoringRoutes.get('/api/monitoring/incidents', authMiddleware(), requirePermission('monitoring.read'), async (c) => {
  const auth = c.get('auth');
  const status = (c.req.query('status') || 'all') as 'all' | 'active' | 'open' | 'acknowledged' | 'investigating' | 'resolved';
  const severity = (c.req.query('severity') || 'all') as 'all' | 'critical' | 'warning' | 'info';
  const projectId = (c.req.query('projectId') || '').trim() || undefined;
  const limit = Number(c.req.query('limit') || 60);
  const data = await listIncidents(c.env, auth.organizationId, {
    status,
    severity,
    projectId,
    limit: Number.isFinite(limit) ? limit : 60,
  });
  return c.json(data);
});

monitoringRoutes.get('/api/monitoring/incidents/:id', authMiddleware(), requirePermission('monitoring.read'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';
  try {
    const details = await getIncidentDetails(c.env, auth.organizationId, id);
    return c.json(details);
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : 'Incident not found');
    return c.json({ error: msg }, /not found/i.test(msg) ? 404 : 400);
  }
});

monitoringRoutes.patch('/api/monitoring/incidents/:id', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('monitoring.write'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';
  const body = await c.req.json().catch(() => null);
  const parsed = patchIncidentSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid incident status update', issues: parsed.error.flatten() }, 400);
  }

  try {
    const incident = await transitionIncidentStatus(c.env, {
      organizationId: auth.organizationId,
      incidentId: id,
      actorUserId: auth.userId,
      status: parsed.data.status,
      note: parsed.data.note ?? null,
      ipAddress: getClientIp(c),
    });
    return c.json({ incident });
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to update incident');
    return c.json({ error: msg }, /not found/i.test(msg) ? 404 : 400);
  }
});

monitoringRoutes.post('/api/monitoring/incidents/:id/notes', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('monitoring.write'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';
  const body = await c.req.json().catch(() => null);
  const parsed = incidentNoteSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid incident note payload', issues: parsed.error.flatten() }, 400);
  }

  try {
    const event = await addIncidentNote(c.env, {
      organizationId: auth.organizationId,
      incidentId: id,
      actorUserId: auth.userId,
      note: parsed.data.note,
      ipAddress: getClientIp(c),
    });
    return c.json({ event }, 201);
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to add incident note');
    return c.json({ error: msg }, /not found/i.test(msg) ? 404 : 400);
  }
});

// --- Phase 2F: Error Doctor Diagnostics & Advisory AI ---

monitoringRoutes.get('/api/monitoring/incidents/:id/diagnose', authMiddleware(), requirePermission('monitoring.read'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';
  try {
    const diagnosis = await diagnoseIncident(c.env, auth, id);
    return c.json({ diagnosis });
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to diagnose incident');
    return c.json({ error: msg }, /not found/i.test(msg) ? 404 : 400);
  }
});

monitoringRoutes.post('/api/monitoring/incidents/:id/ai-explain', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('ai.use'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id') || '';
  const rl = await checkRateLimit(c.env, `ai:${auth.organizationId}:${auth.userId}`, 30, 60);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable.' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'AI rate limit exceeded. Please wait a minute and retry.' }, 429);
  }

  try {
    const result = await explainIncidentWithAi(c.env, auth, id);
    return c.json(result);
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : 'Failed to generate advisory explanation');
    return c.json({ error: msg }, /not found/i.test(msg) ? 404 : 400);
  }
});

// --- Phase 2F: Unified Historical Logs ---

monitoringRoutes.get('/api/monitoring/logs', authMiddleware(), requirePermission('monitoring.read'), async (c) => {
  const auth = c.get('auth');
  const source = (c.req.query('source') || 'all') as 'all' | 'deployment' | 'build' | 'proxy' | 'health_check' | 'incident' | 'audit';
  const severity = (c.req.query('severity') || 'all') as 'all' | 'error' | 'warning' | 'info' | 'success';
  const projectId = (c.req.query('projectId') || '').trim() || undefined;
  const search = (c.req.query('search') || '').trim() || undefined;
  const hours = Number(c.req.query('hours') || 168);
  const limit = Number(c.req.query('limit') || 100);

  const data = await queryUnifiedMonitoringLogs(c.env, auth, {
    source,
    severity,
    projectId,
    search,
    hours: Number.isFinite(hours) ? hours : 168,
    limit: Number.isFinite(limit) ? limit : 100,
  });
  return c.json(data);
});

export { monitoringRoutes };
