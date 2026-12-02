import { Hono } from 'hono';
import { z } from 'zod';
import {
  auditCloudflareAction,
  CloudflareApiException,
  createAccessApplication,
  createAccessPolicy,
  createTurnstileWidget,
  createZoneFirewallAccessRule,
  deleteAccessApplication,
  deleteAccessPolicy,
  deleteTurnstileWidget,
  deleteZoneFirewallAccessRule,
  listAccessApplications,
  listAccessIdentityProviders,
  listAccessPolicies,
  listTurnstileWidgets,
  listZoneFirewallAccessRules,
  listZones,
  normalizeAccessTeamDomain,
  normalizeCloudflareError,
  queryZoneSecurityEventsDetailed,
  redactSecrets,
  resolveOrgCloudflareAccount,
  updateAccessApplication,
  updateAccessPolicy,
  updateTurnstileWidget,
  updateZoneFirewallAccessRule,
  updateZoneWafCustomRuleset,
  validateAccessPolicyInput,
  validateFirewallAccessRuleInput,
  validateWafExpression,
} from '../../integrations/cloudflare';
import { generateUuid } from '../crypto';
import { authMiddleware, getClientIp, requirePermission, requireVerifiedEmail } from '../security';
import { verifyAccountZoneOwnership } from '../services/domains-service';
import {
  addOrUpdateSingleWafCustomRule,
  buildSecurityPostureReport,
  deleteSingleWafCustomRule,
  getOrgTurnstileConfigPublic,
  inspectAccountAndZoneWaf,
  saveOrgTurnstileConfig,
  testAndVerifyOrgTurnstileToken,
  verifyAccessApplicationProtection,
} from '../services/security-center-service';
import type { AppVariables, WorkerEnv } from '../types';

const securityCenterRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

function handleSecError(c: { json: (body: unknown, status?: number) => Response }, err: unknown, fallback: string) {
  if (err instanceof CloudflareApiException) {
    const status = err.status >= 400 && err.status < 600 ? err.status : 400;
    return c.json({ error: redactSecrets(err.message), rayId: err.rayId, cfCode: err.cfCode }, status);
  }
  return c.json({ error: redactSecrets(err instanceof Error ? err.message : fallback) }, 400);
}

// --- Security Posture Overview ---

securityCenterRoutes.get('/api/security/:accountId/posture', authMiddleware(), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId') || '';
  const zoneId = (c.req.query('zoneId') || '').trim() || undefined;
  try {
    const posture = await buildSecurityPostureReport(c.env, auth.organizationId, accountId, zoneId);
    return c.json({ posture });
  } catch (err) {
    return handleSecError(c, err, 'Failed to build Security Center posture report');
  }
});

// --- WAF Custom & Managed Rulesets ---

securityCenterRoutes.get('/api/security/:accountId/waf/rulesets', authMiddleware(), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId') || '';
  const zoneId = (c.req.query('zoneId') || '').trim() || undefined;
  try {
    const result = await inspectAccountAndZoneWaf(c.env, auth.organizationId, accountId, zoneId);
    return c.json(result);
  } catch (err) {
    return handleSecError(c, err, 'Failed to load WAF rulesets');
  }
});

securityCenterRoutes.post('/api/security/:accountId/waf/validate-expression', authMiddleware(), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId') || '';
  const body = await c.req.json().catch(() => null);
  const expression = typeof body?.expression === 'string' ? body.expression : '';
  try {
    await resolveOrgCloudflareAccount(c.env, auth.organizationId, accountId);
    const validation = validateWafExpression(expression);
    return c.json({ validation });
  } catch (err) {
    return handleSecError(c, err, 'Failed to validate WAF expression');
  }
});

const wafRuleSchema = z.object({
  id: z.string().min(1).max(120).optional(),
  expression: z.string().min(3).max(4000),
  action: z.enum(['block', 'managed_challenge', 'js_challenge', 'challenge', 'log', 'skip']),
  description: z.string().max(240).optional(),
  enabled: z.boolean().optional(),
});

securityCenterRoutes.put('/api/security/:accountId/waf/zones/:zoneId/custom-rules', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const { accountId, zoneId } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      confirm: z.literal(true),
      rules: z.array(wafRuleSchema).max(100),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'WAF policy updates require confirm: true and valid rule definitions', issues: parsed.error.flatten() }, 400);
  }

  for (let i = 0; i < parsed.data.rules.length; i++) {
    const check = validateWafExpression(parsed.data.rules[i].expression);
    if (!check.valid) {
      return c.json({ error: `Rule #${i + 1} expression is invalid: ${check.errors[0]}`, errors: check.errors }, 400);
    }
  }

  try {
    const { account } = await verifyAccountZoneOwnership(c.env, auth.organizationId, accountId, zoneId);
    const ruleset = await updateZoneWafCustomRuleset(c.env, account.token, zoneId, parsed.data.rules);
    await auditCloudflareAction(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'security.waf.custom_ruleset_updated',
      resourceType: 'waf_ruleset',
      resourceId: zoneId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId, ruleCount: parsed.data.rules.length },
    });
    return c.json({ ruleset });
  } catch (err) {
    return handleSecError(c, err, 'Failed to update WAF custom ruleset');
  }
});

securityCenterRoutes.post('/api/security/:accountId/waf/zones/:zoneId/custom-rules/rules', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const { accountId, zoneId } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = wafRuleSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid WAF rule payload', issues: parsed.error.flatten() }, 400);
  }

  const exprCheck = validateWafExpression(parsed.data.expression);
  if (!exprCheck.valid) {
    return c.json({ error: exprCheck.errors[0] || 'Invalid WAF expression', errors: exprCheck.errors }, 400);
  }

  try {
    const ruleset = await addOrUpdateSingleWafCustomRule(c.env, auth.organizationId, accountId, zoneId, {
      rule: parsed.data,
    });
    await auditCloudflareAction(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'security.waf.custom_rule_added',
      resourceType: 'waf_rule',
      resourceId: zoneId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId, action: parsed.data.action, description: parsed.data.description || null },
    });
    return c.json({ ruleset }, 201);
  } catch (err) {
    return handleSecError(c, err, 'Failed to add WAF custom rule');
  }
});

securityCenterRoutes.patch('/api/security/:accountId/waf/zones/:zoneId/custom-rules/rules/:ruleId', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const { accountId, zoneId, ruleId } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = wafRuleSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid WAF rule update payload', issues: parsed.error.flatten() }, 400);
  }

  const exprCheck = validateWafExpression(parsed.data.expression);
  if (!exprCheck.valid) {
    return c.json({ error: exprCheck.errors[0] || 'Invalid WAF expression', errors: exprCheck.errors }, 400);
  }

  try {
    const ruleset = await addOrUpdateSingleWafCustomRule(c.env, auth.organizationId, accountId, zoneId, {
      ruleId,
      rule: parsed.data,
    });
    await auditCloudflareAction(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'security.waf.custom_rule_updated',
      resourceType: 'waf_rule',
      resourceId: ruleId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId, zoneId, action: parsed.data.action, enabled: parsed.data.enabled ?? true },
    });
    return c.json({ ruleset });
  } catch (err) {
    return handleSecError(c, err, 'Failed to update WAF custom rule');
  }
});

securityCenterRoutes.delete('/api/security/:accountId/waf/zones/:zoneId/custom-rules/rules/:ruleId', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const { accountId, zoneId, ruleId } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const confirmed = body?.confirm === true || c.req.query('confirm') === 'true';
  if (!confirmed) {
    return c.json({ error: 'Deleting a custom WAF rule requires explicit confirmation (confirm: true).' }, 400);
  }

  try {
    const ruleset = await deleteSingleWafCustomRule(c.env, auth.organizationId, accountId, zoneId, ruleId);
    await auditCloudflareAction(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'security.waf.custom_rule_deleted',
      resourceType: 'waf_rule',
      resourceId: ruleId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId, zoneId },
    });
    return c.json({ success: true, ruleset });
  } catch (err) {
    return handleSecError(c, err, 'Failed to delete WAF custom rule');
  }
});

// --- Zone IP & Country Firewall Access Rules ---

securityCenterRoutes.get('/api/security/:accountId/firewall/zones/:zoneId/rules', authMiddleware(), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const { accountId, zoneId } = c.req.param();
  try {
    const { account } = await verifyAccountZoneOwnership(c.env, auth.organizationId, accountId, zoneId);
    try {
      const rules = await listZoneFirewallAccessRules(c.env, account.token, zoneId);
      return c.json({ rules, available: true, availabilityStatus: 'available', unavailableReason: null });
    } catch (err) {
      const norm = normalizeCloudflareError(err, 'Failed to list firewall access rules');
      if (norm.status === 401 || norm.status === 403) {
        return c.json({
          rules: [],
          available: false,
          availabilityStatus: 'unavailable',
          unavailableReason: redactSecrets(norm.message),
        });
      }
      throw norm;
    }
  } catch (err) {
    return handleSecError(c, err, 'Failed to list firewall access rules');
  }
});

securityCenterRoutes.post('/api/security/:accountId/firewall/zones/:zoneId/rules', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const { accountId, zoneId } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      mode: z.enum(['block', 'challenge', 'whitelist', 'js_challenge', 'managed_challenge']),
      target: z.enum(['ip', 'ip_range', 'country', 'asn']),
      value: z.string().min(2).max(120),
      notes: z.string().max(240).optional(),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid firewall access rule payload', issues: parsed.error.flatten() }, 400);
  }

  const validation = validateFirewallAccessRuleInput(parsed.data);
  if (!validation.valid) {
    return c.json({ error: validation.error || 'Invalid firewall target format' }, 400);
  }

  try {
    const { account } = await verifyAccountZoneOwnership(c.env, auth.organizationId, accountId, zoneId);
    const existing = await listZoneFirewallAccessRules(c.env, account.token, zoneId).catch(() => []);
    const duplicate = existing.some((r) => {
      const cfg = (r as { configuration?: { target?: string; value?: string } }).configuration;
      return (
        cfg?.target === parsed.data.target &&
        String(cfg?.value || '').toLowerCase() === validation.normalizedValue.toLowerCase()
      );
    });
    if (duplicate) {
      return c.json(
        {
          error: `A firewall rule for ${parsed.data.target} "${validation.normalizedValue}" already exists on this zone. Edit the existing rule instead.`,
        },
        409
      );
    }

    const rule = await createZoneFirewallAccessRule(c.env, account.token, zoneId, {
      ...parsed.data,
      value: validation.normalizedValue,
    });
    await auditCloudflareAction(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'security.firewall.rule_created',
      resourceType: 'firewall_rule',
      resourceId: String((rule as { id?: unknown }).id || validation.normalizedValue),
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId, zoneId, mode: parsed.data.mode, target: parsed.data.target, value: validation.normalizedValue },
    });
    return c.json({ rule }, 201);
  } catch (err) {
    return handleSecError(c, err, 'Failed to create firewall access rule');
  }
});

securityCenterRoutes.patch('/api/security/:accountId/firewall/zones/:zoneId/rules/:ruleId', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const { accountId, zoneId, ruleId } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      mode: z.enum(['block', 'challenge', 'whitelist', 'js_challenge', 'managed_challenge']).optional(),
      notes: z.string().max(240).optional(),
    })
    .refine((d) => d.mode !== undefined || d.notes !== undefined, {
      message: 'Provide at least mode or notes to update.',
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid firewall rule update payload', issues: parsed.error.flatten() }, 400);
  }

  try {
    const { account } = await verifyAccountZoneOwnership(c.env, auth.organizationId, accountId, zoneId);
    const rule = await updateZoneFirewallAccessRule(c.env, account.token, zoneId, ruleId, parsed.data);
    await auditCloudflareAction(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'security.firewall.rule_updated',
      resourceType: 'firewall_rule',
      resourceId: ruleId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId, zoneId, mode: parsed.data.mode },
    });
    return c.json({ rule });
  } catch (err) {
    return handleSecError(c, err, 'Failed to update firewall access rule');
  }
});

securityCenterRoutes.delete('/api/security/:accountId/firewall/zones/:zoneId/rules/:ruleId', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const { accountId, zoneId, ruleId } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const confirmed = body?.confirm === true || c.req.query('confirm') === 'true';
  if (!confirmed) {
    return c.json({ error: 'Deleting a firewall rule requires explicit confirmation (confirm: true).' }, 400);
  }

  try {
    const { account } = await verifyAccountZoneOwnership(c.env, auth.organizationId, accountId, zoneId);
    const result = await deleteZoneFirewallAccessRule(c.env, account.token, zoneId, ruleId);
    await auditCloudflareAction(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'security.firewall.rule_deleted',
      resourceType: 'firewall_rule',
      resourceId: ruleId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId, zoneId },
    });
    return c.json({ success: true, result });
  } catch (err) {
    return handleSecError(c, err, 'Failed to delete firewall access rule');
  }
});

// --- Zone & Multi-Zone Security Events (GraphQL) ---

securityCenterRoutes.get('/api/security/:accountId/events', authMiddleware(), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId') || '';
  const zoneId = (c.req.query('zoneId') || '').trim() || undefined;
  const actionFilter = (c.req.query('action') || '').trim() || undefined;
  const categoryFilter = (c.req.query('category') || '').trim() || undefined;
  const search = (c.req.query('search') || '').trim().toLowerCase();
  const limit = Math.min(100, Math.max(1, Number(c.req.query('limit') || 50)));
  const hours = Math.min(168, Math.max(1, Number(c.req.query('hours') || 24)));
  const untilIso = new Date().toISOString();
  const sinceIso = new Date(Date.now() - hours * 60 * 60 * 1000).toISOString();

  try {
    if (zoneId) {
      const { account, zone } = await verifyAccountZoneOwnership(c.env, auth.organizationId, accountId, zoneId);
      const res = await queryZoneSecurityEventsDetailed(c.env, account.token, zoneId, {
        sinceIso,
        untilIso,
        limit,
        zoneName: zone.name || zoneId,
        actionFilter,
        categoryFilter,
      });
      const events = search
        ? res.events.filter(
            (ev) =>
              ev.clientIP.toLowerCase().includes(search) ||
              ev.clientRequestPath.toLowerCase().includes(search) ||
              ev.ruleId.toLowerCase().includes(search) ||
              ev.rayName.toLowerCase().includes(search) ||
              ev.category.toLowerCase().includes(search)
          )
        : res.events;
      return c.json({
        available: res.available,
        availabilityStatus: res.availabilityStatus,
        unavailableReason: res.unavailableReason ? redactSecrets(res.unavailableReason) : null,
        events,
        sinceIso,
        untilIso,
      });
    }

    const ctx = await resolveOrgCloudflareAccount(c.env, auth.organizationId, accountId);
    const zones = (await listZones(c.env, ctx.token).catch(() => [])).filter(
      (z) => !z.account?.id || z.account.id === ctx.cfAccountId
    );
    if (zones.length === 0) {
      return c.json({
        available: false,
        availabilityStatus: 'unavailable',
        unavailableReason: 'No Cloudflare zones found on this account.',
        events: [],
        sinceIso,
        untilIso,
      });
    }

    const targetZones = zones.slice(0, 5);
    const results = await Promise.all(
      targetZones.map((z) =>
        queryZoneSecurityEventsDetailed(c.env, ctx.token, z.id, {
          sinceIso,
          untilIso,
          limit: Math.max(10, Math.floor(limit / targetZones.length)),
          zoneName: z.name,
          actionFilter,
          categoryFilter,
        })
      )
    );

    const anyAvailable = results.some((r) => r.available);
    const firstError = results.find((r) => !r.available && r.unavailableReason)?.unavailableReason ?? null;
    let combined = results
      .flatMap((r) => r.events)
      .sort((a, b) => Date.parse(b.datetime || '') - Date.parse(a.datetime || ''))
      .slice(0, limit);

    if (search) {
      combined = combined.filter(
        (ev) =>
          ev.clientIP.toLowerCase().includes(search) ||
          ev.clientRequestPath.toLowerCase().includes(search) ||
          ev.ruleId.toLowerCase().includes(search) ||
          ev.rayName.toLowerCase().includes(search) ||
          ev.category.toLowerCase().includes(search) ||
          (ev.zoneName || '').toLowerCase().includes(search)
      );
    }

    return c.json({
      available: anyAvailable,
      availabilityStatus: anyAvailable ? 'available' : 'unavailable',
      unavailableReason: anyAvailable ? null : (firstError ? redactSecrets(firstError) : 'Security events unavailable'),
      events: combined,
      sinceIso,
      untilIso,
    });
  } catch (err) {
    return handleSecError(c, err, 'Failed to query security events');
  }
});

securityCenterRoutes.get('/api/security/:accountId/events/zones/:zoneId', authMiddleware(), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const { accountId, zoneId } = c.req.param();
  const limit = Math.min(100, Math.max(1, Number(c.req.query('limit') || 50)));
  const hours = Math.min(168, Math.max(1, Number(c.req.query('hours') || 24)));
  const actionFilter = (c.req.query('action') || '').trim() || undefined;
  const categoryFilter = (c.req.query('category') || '').trim() || undefined;
  const search = (c.req.query('search') || '').trim().toLowerCase();
  const untilIso = new Date().toISOString();
  const sinceIso = new Date(Date.now() - hours * 60 * 60 * 1000).toISOString();

  try {
    const { account, zone } = await verifyAccountZoneOwnership(c.env, auth.organizationId, accountId, zoneId);
    const res = await queryZoneSecurityEventsDetailed(c.env, account.token, zoneId, {
      sinceIso,
      untilIso,
      limit,
      zoneName: zone.name || zoneId,
      actionFilter,
      categoryFilter,
    });
    const events = search
      ? res.events.filter(
          (ev) =>
            ev.clientIP.toLowerCase().includes(search) ||
            ev.clientRequestPath.toLowerCase().includes(search) ||
            ev.ruleId.toLowerCase().includes(search) ||
            ev.rayName.toLowerCase().includes(search) ||
            ev.category.toLowerCase().includes(search)
        )
      : res.events;

    return c.json({
      available: res.available,
      availabilityStatus: res.availabilityStatus,
      unavailableReason: res.unavailableReason ? redactSecrets(res.unavailableReason) : null,
      events,
      sinceIso,
      untilIso,
    });
  } catch (err) {
    return handleSecError(c, err, 'Failed to query security events');
  }
});

// --- Organization Cloudflare Access (Zero Trust) Policy Config ---

securityCenterRoutes.get('/api/security/access-config', authMiddleware(), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const row = await c.env.DB.prepare(
    `SELECT team_domain, audience_tag, enabled, enforce_admin_routes, auto_provision_users, updated_at
     FROM cloudflare_access_configs WHERE organization_id = ?`
  )
    .bind(auth.organizationId)
    .first<{
      team_domain: string;
      audience_tag: string;
      enabled: number;
      enforce_admin_routes: number;
      auto_provision_users: number;
      updated_at: string;
    }>();

  return c.json({
    config: row
      ? {
          teamDomain: row.team_domain,
          audienceTag: row.audience_tag,
          enabled: row.enabled === 1,
          enforceAdminRoutes: row.enforce_admin_routes === 1,
          autoProvisionUsers: row.auto_provision_users === 1,
          updatedAt: row.updated_at,
        }
      : {
          teamDomain: '',
          audienceTag: '',
          enabled: false,
          enforceAdminRoutes: false,
          autoProvisionUsers: false,
          updatedAt: null,
        },
  });
});

securityCenterRoutes.put('/api/security/access-config', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      teamDomain: z.string().min(3).max(200),
      audienceTag: z.string().min(8).max(200),
      enabled: z.boolean().default(true),
      enforceAdminRoutes: z.boolean().default(false),
      autoProvisionUsers: z.boolean().default(false),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid Cloudflare Access configuration payload', issues: parsed.error.flatten() }, 400);
  }

  try {
    const normalizedDomain = normalizeAccessTeamDomain(parsed.data.teamDomain);
    const nowIso = new Date().toISOString();

    await c.env.DB.prepare(
      `INSERT INTO cloudflare_access_configs (
        id, organization_id, team_domain, audience_tag, enabled, enforce_admin_routes,
        auto_provision_users, created_by, updated_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(organization_id) DO UPDATE SET
        team_domain = excluded.team_domain,
        audience_tag = excluded.audience_tag,
        enabled = excluded.enabled,
        enforce_admin_routes = excluded.enforce_admin_routes,
        auto_provision_users = excluded.auto_provision_users,
        updated_by = excluded.updated_by,
        updated_at = excluded.updated_at`
    )
      .bind(
        generateUuid(),
        auth.organizationId,
        normalizedDomain,
        parsed.data.audienceTag.trim(),
        parsed.data.enabled ? 1 : 0,
        parsed.data.enforceAdminRoutes ? 1 : 0,
        parsed.data.autoProvisionUsers ? 1 : 0,
        auth.userId,
        auth.userId,
        nowIso,
        nowIso
      )
      .run();

    await auditCloudflareAction(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'security.access_config.updated',
      resourceType: 'cloudflare_access_config',
      resourceId: auth.organizationId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { teamDomain: normalizedDomain, enabled: parsed.data.enabled },
    });

    return c.json({
      config: {
        teamDomain: normalizedDomain,
        audienceTag: parsed.data.audienceTag.trim(),
        enabled: parsed.data.enabled,
        enforceAdminRoutes: parsed.data.enforceAdminRoutes,
        autoProvisionUsers: parsed.data.autoProvisionUsers,
        updatedAt: nowIso,
      },
    });
  } catch (err) {
    return handleSecError(c, err, 'Failed to save Cloudflare Access configuration');
  }
});

// --- Zero Trust Access Applications, Policies, Verification & Identity Providers ---

securityCenterRoutes.get('/api/security/:accountId/access/apps', authMiddleware(), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId') || '';
  try {
    const ctx = await resolveOrgCloudflareAccount(c.env, auth.organizationId, accountId);
    const [appsOutcome, idpsOutcome, stateRows] = await Promise.all([
      listAccessApplications(c.env, ctx.token, ctx.cfAccountId)
        .then((items) => ({ available: true, items, reason: null as string | null }))
        .catch((err) => {
          const norm = normalizeCloudflareError(err, 'Unable to list Cloudflare Access applications');
          return { available: false, items: [] as unknown[], reason: redactSecrets(norm.message) };
        }),
      listAccessIdentityProviders(c.env, ctx.token, ctx.cfAccountId)
        .then((items) => ({ available: true, items, reason: null as string | null }))
        .catch((err) => {
          const norm = normalizeCloudflareError(err, 'Unable to list Zero Trust identity providers');
          return { available: false, items: [], reason: redactSecrets(norm.message) };
        }),
      c.env.DB.prepare(
        `SELECT cf_app_id, verification_status, policy_count, issues_json, last_verified_at
         FROM cloudflare_access_app_states
         WHERE organization_id = ? AND cloudflare_account_id = ?`
      )
        .bind(auth.organizationId, accountId)
        .all<{
          cf_app_id: string;
          verification_status: string;
          policy_count: number;
          issues_json: string;
          last_verified_at: string | null;
        }>()
        .then((r) => r.results)
        .catch(() => []),
    ]);

    const stateMap = new Map(stateRows.map((s) => [s.cf_app_id, s]));
    const applications = appsOutcome.items.map((raw) => {
      const obj = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
      const id = String(obj.id || '');
      const state = stateMap.get(id);
      let issues: string[] = [];
      if (state?.issues_json) {
        try {
          issues = JSON.parse(state.issues_json) as string[];
        } catch {
          issues = [];
        }
      }
      return {
        ...obj,
        verificationStatus: state?.verification_status || 'not_configured',
        verifiedPolicyCount: state?.policy_count ?? null,
        verificationIssues: issues,
        lastVerifiedAt: state?.last_verified_at ?? null,
      };
    });

    return c.json({
      applications,
      identityProviders: idpsOutcome.items,
      appsAvailability: { available: appsOutcome.available, reason: appsOutcome.reason },
      idpsAvailability: { available: idpsOutcome.available, reason: idpsOutcome.reason },
    });
  } catch (err) {
    return handleSecError(c, err, 'Failed to list Cloudflare Access applications');
  }
});

const accessAppSchema = z.object({
  name: z.string().min(2).max(120),
  domain: z.string().min(3).max(255),
  type: z.enum(['self_hosted', 'saas', 'ssh', 'vnc', 'app_launcher', 'warp', 'biso', 'bookmark', 'dash_sso']).optional(),
  sessionDuration: z.string().max(32).optional(),
  allowedIdps: z.array(z.string()).max(20).optional(),
});

securityCenterRoutes.post('/api/security/:accountId/access/apps', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId') || '';
  const body = await c.req.json().catch(() => null);
  const parsed = accessAppSchema.safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid Access application payload', issues: parsed.error.flatten() }, 400);
  }

  try {
    const ctx = await resolveOrgCloudflareAccount(c.env, auth.organizationId, accountId);
    const application = await createAccessApplication(c.env, ctx.token, ctx.cfAccountId, parsed.data);
    await auditCloudflareAction(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'security.access_app.created',
      resourceType: 'access_application',
      resourceId: String((application as { id?: unknown }).id || parsed.data.domain),
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId, name: parsed.data.name, domain: parsed.data.domain },
    });
    return c.json({ application }, 201);
  } catch (err) {
    return handleSecError(c, err, 'Failed to create Access application');
  }
});

securityCenterRoutes.put('/api/security/:accountId/access/apps/:appId', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const { accountId, appId } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = accessAppSchema.safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid Access application update payload', issues: parsed.error.flatten() }, 400);
  }

  try {
    const ctx = await resolveOrgCloudflareAccount(c.env, auth.organizationId, accountId);
    const application = await updateAccessApplication(c.env, ctx.token, ctx.cfAccountId, appId, parsed.data);
    await auditCloudflareAction(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'security.access_app.updated',
      resourceType: 'access_application',
      resourceId: appId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId, name: parsed.data.name, domain: parsed.data.domain },
    });
    return c.json({ application });
  } catch (err) {
    return handleSecError(c, err, 'Failed to update Access application');
  }
});

securityCenterRoutes.post('/api/security/:accountId/access/apps/:appId/verify', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const { accountId, appId } = c.req.param();
  try {
    const verification = await verifyAccessApplicationProtection(
      c.env,
      auth.organizationId,
      accountId,
      appId,
      auth.userId,
      getClientIp(c)
    );
    return c.json({ verification });
  } catch (err) {
    return handleSecError(c, err, 'Failed to verify Access application protection');
  }
});

securityCenterRoutes.delete('/api/security/:accountId/access/apps/:appId', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const { accountId, appId } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const confirmed = body?.confirm === true || c.req.query('confirm') === 'true';
  if (!confirmed) {
    return c.json({ error: 'Deleting an Access application requires explicit confirmation (confirm: true).' }, 400);
  }

  try {
    const ctx = await resolveOrgCloudflareAccount(c.env, auth.organizationId, accountId);
    await deleteAccessApplication(c.env, ctx.token, ctx.cfAccountId, appId);
    await c.env.DB.prepare(
      `DELETE FROM cloudflare_access_app_states
       WHERE organization_id = ? AND cloudflare_account_id = ? AND cf_app_id = ?`
    )
      .bind(auth.organizationId, accountId, appId)
      .run()
      .catch(() => undefined);

    await auditCloudflareAction(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'security.access_app.deleted',
      resourceType: 'access_application',
      resourceId: appId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId },
    });
    return c.json({ success: true });
  } catch (err) {
    return handleSecError(c, err, 'Failed to delete Access application');
  }
});

const accessPolicySchema = z.object({
  name: z.string().min(2).max(120),
  decision: z.enum(['allow', 'deny', 'non_identity', 'bypass']),
  include: z.array(z.record(z.string(), z.unknown())).min(1),
  exclude: z.array(z.record(z.string(), z.unknown())).optional(),
  require: z.array(z.record(z.string(), z.unknown())).optional(),
  precedence: z.number().int().min(1).max(1000).optional(),
});

securityCenterRoutes.get('/api/security/:accountId/access/apps/:appId/policies', authMiddleware(), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const { accountId, appId } = c.req.param();
  try {
    const ctx = await resolveOrgCloudflareAccount(c.env, auth.organizationId, accountId);
    const policies = await listAccessPolicies(c.env, ctx.token, ctx.cfAccountId, appId);
    return c.json({ policies });
  } catch (err) {
    return handleSecError(c, err, 'Failed to list Access policies');
  }
});

securityCenterRoutes.post('/api/security/:accountId/access/apps/:appId/policies', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const { accountId, appId } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = accessPolicySchema.safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid Access policy payload', issues: parsed.error.flatten() }, 400);
  }

  const check = validateAccessPolicyInput(parsed.data);
  if (!check.valid) {
    return c.json({ error: check.errors[0] || 'Invalid Access policy rules', errors: check.errors }, 400);
  }

  try {
    const ctx = await resolveOrgCloudflareAccount(c.env, auth.organizationId, accountId);
    const policy = await createAccessPolicy(c.env, ctx.token, ctx.cfAccountId, appId, parsed.data);
    await auditCloudflareAction(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'security.access_policy.created',
      resourceType: 'access_policy',
      resourceId: String((policy as { id?: unknown }).id || appId),
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId, appId, decision: parsed.data.decision },
    });
    return c.json({ policy }, 201);
  } catch (err) {
    return handleSecError(c, err, 'Failed to create Access policy');
  }
});

securityCenterRoutes.put('/api/security/:accountId/access/apps/:appId/policies/:policyId', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const { accountId, appId, policyId } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = accessPolicySchema.safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid Access policy update payload', issues: parsed.error.flatten() }, 400);
  }

  const check = validateAccessPolicyInput(parsed.data);
  if (!check.valid) {
    return c.json({ error: check.errors[0] || 'Invalid Access policy rules', errors: check.errors }, 400);
  }

  try {
    const ctx = await resolveOrgCloudflareAccount(c.env, auth.organizationId, accountId);
    const policy = await updateAccessPolicy(c.env, ctx.token, ctx.cfAccountId, appId, policyId, parsed.data);
    await auditCloudflareAction(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'security.access_policy.updated',
      resourceType: 'access_policy',
      resourceId: policyId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId, appId, decision: parsed.data.decision },
    });
    return c.json({ policy });
  } catch (err) {
    return handleSecError(c, err, 'Failed to update Access policy');
  }
});

securityCenterRoutes.delete('/api/security/:accountId/access/apps/:appId/policies/:policyId', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const { accountId, appId, policyId } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const confirmed = body?.confirm === true || c.req.query('confirm') === 'true';
  if (!confirmed) {
    return c.json({ error: 'Deleting an Access policy requires explicit confirmation (confirm: true).' }, 400);
  }

  try {
    const ctx = await resolveOrgCloudflareAccount(c.env, auth.organizationId, accountId);
    await deleteAccessPolicy(c.env, ctx.token, ctx.cfAccountId, appId, policyId);
    await auditCloudflareAction(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'security.access_policy.deleted',
      resourceType: 'access_policy',
      resourceId: policyId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId, appId },
    });
    return c.json({ success: true });
  } catch (err) {
    return handleSecError(c, err, 'Failed to delete Access policy');
  }
});

// --- Organization Turnstile Config & Token Verification ---

securityCenterRoutes.get('/api/security/turnstile-config', authMiddleware(), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  try {
    const config = await getOrgTurnstileConfigPublic(c.env, auth.organizationId);
    return c.json({ config });
  } catch (err) {
    return handleSecError(c, err, 'Failed to load Turnstile configuration');
  }
});

securityCenterRoutes.put('/api/security/turnstile-config', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      siteKey: z.string().min(4).max(200),
      secretKey: z.string().min(8).max(400).optional(),
      enabled: z.boolean().default(false),
      allowedHostnames: z.array(z.string().min(1).max(255)).max(30).optional(),
      enforceOnLogin: z.boolean().optional(),
      enforceOnRegister: z.boolean().optional(),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid Turnstile configuration payload', issues: parsed.error.flatten() }, 400);
  }

  try {
    const config = await saveOrgTurnstileConfig(
      c.env,
      auth.organizationId,
      auth.userId,
      getClientIp(c),
      parsed.data
    );
    return c.json({ config });
  } catch (err) {
    return handleSecError(c, err, 'Failed to save Turnstile configuration');
  }
});

securityCenterRoutes.post('/api/security/turnstile/verify', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = z
    .object({
      token: z.string().min(1).max(4096),
      expectedAction: z.string().max(120).optional(),
      expectedHostname: z.string().max(255).optional(),
    })
    .safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Turnstile challenge token is required', issues: parsed.error.flatten() }, 400);
  }

  try {
    const result = await testAndVerifyOrgTurnstileToken(
      c.env,
      auth.organizationId,
      auth.userId,
      getClientIp(c),
      parsed.data
    );
    return c.json({ result }, result.verified ? 200 : 400);
  } catch (err) {
    return handleSecError(c, err, 'Failed to verify Turnstile token');
  }
});

// --- Turnstile Widget Management ---

securityCenterRoutes.get('/api/security/:accountId/turnstile/widgets', authMiddleware(), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId') || '';
  try {
    const ctx = await resolveOrgCloudflareAccount(c.env, auth.organizationId, accountId);
    try {
      const widgets = await listTurnstileWidgets(c.env, ctx.token, ctx.cfAccountId);
      return c.json({ widgets, available: true, unavailableReason: null });
    } catch (err) {
      const norm = normalizeCloudflareError(err, 'Failed to list Turnstile widgets');
      if (norm.status === 401 || norm.status === 403) {
        return c.json({ widgets: [], available: false, unavailableReason: redactSecrets(norm.message) });
      }
      throw norm;
    }
  } catch (err) {
    return handleSecError(c, err, 'Failed to list Turnstile widgets');
  }
});

const turnstileWidgetSchema = z.object({
  name: z.string().min(2).max(120),
  domains: z.array(z.string().min(3).max(255)).min(1).max(20),
  mode: z.enum(['non-interactive', 'invisible', 'managed']).default('managed'),
  botFightMode: z.boolean().optional(),
});

securityCenterRoutes.post('/api/security/:accountId/turnstile/widgets', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const accountId = c.req.param('accountId') || '';
  const body = await c.req.json().catch(() => null);
  const parsed = turnstileWidgetSchema.safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid Turnstile widget payload', issues: parsed.error.flatten() }, 400);
  }

  try {
    const ctx = await resolveOrgCloudflareAccount(c.env, auth.organizationId, accountId);
    const widget = await createTurnstileWidget(c.env, ctx.token, ctx.cfAccountId, parsed.data);
    await auditCloudflareAction(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'security.turnstile_widget.created',
      resourceType: 'turnstile_widget',
      resourceId: String(widget.sitekey || parsed.data.name),
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId, name: parsed.data.name, mode: parsed.data.mode },
    });
    return c.json({ widget }, 201);
  } catch (err) {
    return handleSecError(c, err, 'Failed to create Turnstile widget');
  }
});

securityCenterRoutes.put('/api/security/:accountId/turnstile/widgets/:sitekey', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const { accountId, sitekey } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const parsed = turnstileWidgetSchema.safeParse(body);

  if (!parsed.success) {
    return c.json({ error: 'Invalid Turnstile widget update payload', issues: parsed.error.flatten() }, 400);
  }

  try {
    const ctx = await resolveOrgCloudflareAccount(c.env, auth.organizationId, accountId);
    const widget = await updateTurnstileWidget(c.env, ctx.token, ctx.cfAccountId, sitekey, parsed.data);
    await auditCloudflareAction(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'security.turnstile_widget.updated',
      resourceType: 'turnstile_widget',
      resourceId: sitekey,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId, name: parsed.data.name, mode: parsed.data.mode },
    });
    return c.json({ widget });
  } catch (err) {
    return handleSecError(c, err, 'Failed to update Turnstile widget');
  }
});

securityCenterRoutes.delete('/api/security/:accountId/turnstile/widgets/:sitekey', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('security.manage'), async (c) => {
  const auth = c.get('auth');
  const { accountId, sitekey } = c.req.param();
  const body = await c.req.json().catch(() => null);
  const confirmed = body?.confirm === true || c.req.query('confirm') === 'true';
  if (!confirmed) {
    return c.json({ error: 'Deleting a Turnstile widget requires explicit confirmation (confirm: true).' }, 400);
  }

  try {
    const ctx = await resolveOrgCloudflareAccount(c.env, auth.organizationId, accountId);
    await deleteTurnstileWidget(c.env, ctx.token, ctx.cfAccountId, sitekey);
    await auditCloudflareAction(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'security.turnstile_widget.deleted',
      resourceType: 'turnstile_widget',
      resourceId: sitekey,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { accountId },
    });
    return c.json({ success: true });
  } catch (err) {
    return handleSecError(c, err, 'Failed to delete Turnstile widget');
  }
});

export { securityCenterRoutes };
