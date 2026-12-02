import {
  auditCloudflareAction,
  CloudflareApiException,
  evaluateAccessAppVerification,
  getAccessApplication,
  getZoneWafCustomRuleset,
  getZoneWafManagedRuleset,
  isTurnstileConfigured,
  listAccessApplications,
  listAccessIdentityProviders,
  listAccessPolicies,
  listAccountRulesets,
  listTurnstileWidgets,
  listZoneFirewallAccessRules,
  listZoneRulesets,
  listZones,
  normalizeCloudflareError,
  queryZoneSecurityEventsDetailed,
  redactSecrets,
  resolveOrgCloudflareAccount,
  resolveOrgTurnstileSecret,
  updateZoneWafCustomRuleset,
  validateWafExpression,
  verifyTurnstileWithSecret,
  type WafCustomRuleInput,
} from '../../integrations/cloudflare';
import { encryptSecret, generateUuid } from '../crypto';
import { getEncryptionKey } from '../security';
import type { WorkerEnv } from '../types';
import { verifyAccountZoneOwnership } from './domains-service';

export type SecurityPostureStatus =
  | 'protected'
  | 'partially_configured'
  | 'not_configured'
  | 'unavailable'
  | 'configuration_error';

export interface SecurityPillarPosture {
  key: 'waf' | 'ip_country' | 'events' | 'access' | 'turnstile';
  title: string;
  status: SecurityPostureStatus;
  summary: string;
  detail: string;
  targetSection: 'firewall' | 'ip_country' | 'events' | 'access' | 'turnstile' | 'configuration';
  nextActionLabel?: string;
  metrics?: Record<string, string | number | boolean | null>;
}

export interface SecurityPostureReport {
  account: {
    id: string;
    accountName: string;
    cfAccountId: string;
  };
  zone: {
    id: string;
    name: string;
    status: string;
  } | null;
  checkedAt: string;
  overallStatus: SecurityPostureStatus;
  pillars: SecurityPillarPosture[];
  capabilities: {
    wafAvailable: boolean;
    firewallRulesAvailable: boolean;
    securityEventsAvailable: boolean;
    accessAvailable: boolean;
    turnstileAvailable: boolean;
  };
  nextSteps: Array<{
    section: 'firewall' | 'ip_country' | 'events' | 'access' | 'turnstile' | 'configuration';
    title: string;
    reason: string;
  }>;
}

export interface TurnstileConfigPublicView {
  enabled: boolean;
  siteKey: string;
  secretConfigured: boolean;
  allowedHostnames: string[];
  enforceOnLogin: boolean;
  enforceOnRegister: boolean;
  lastVerifiedAt: string | null;
  lastVerifyStatus: string | null;
  lastVerifyMessage: string | null;
  updatedAt: string | null;
  envConfigured: boolean;
  envSiteKey: string | null;
}

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export async function inspectAccountAndZoneWaf(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  zoneId?: string
) {
  const ctx = zoneId
    ? (await verifyAccountZoneOwnership(env, organizationId, accountId, zoneId)).account
    : await resolveOrgCloudflareAccount(env, organizationId, accountId);

  const [acctResult, zoneResult, customResult, managedResult] = await Promise.all([
    listAccountRulesets(env, ctx.token, ctx.cfAccountId)
      .then((items) => ({ available: true, items, reason: null as string | null, status: 'ready' as const }))
      .catch((err) => {
        const norm = normalizeCloudflareError(err, 'Account rulesets unavailable');
        return {
          available: false,
          items: [] as unknown[],
          reason: redactSecrets(norm.message),
          status: norm.status === 401 || norm.status === 403 ? ('unavailable' as const) : ('configuration_error' as const),
        };
      }),
    zoneId
      ? listZoneRulesets(env, ctx.token, zoneId)
          .then((items) => ({ available: true, items, reason: null as string | null, status: 'ready' as const }))
          .catch((err) => {
            const norm = normalizeCloudflareError(err, 'Zone rulesets unavailable');
            return {
              available: false,
              items: [] as unknown[],
              reason: redactSecrets(norm.message),
              status: norm.status === 401 || norm.status === 403 ? ('unavailable' as const) : ('configuration_error' as const),
            };
          })
      : Promise.resolve({ available: false, items: [] as unknown[], reason: 'Select a zone to inspect zone rulesets.', status: 'unavailable' as const }),
    zoneId
      ? getZoneWafCustomRuleset(env, ctx.token, zoneId)
          .then((ruleset) => ({ available: true, ruleset, reason: null as string | null, status: 'ready' as const }))
          .catch((err) => {
            const norm = normalizeCloudflareError(err, 'Custom WAF ruleset unavailable');
            return {
              available: false,
              ruleset: null,
              reason: redactSecrets(norm.message),
              status: norm.status === 401 || norm.status === 403 ? ('unavailable' as const) : ('configuration_error' as const),
            };
          })
      : Promise.resolve({ available: false, ruleset: null, reason: 'Select a zone to inspect custom WAF rules.', status: 'unavailable' as const }),
    zoneId
      ? getZoneWafManagedRuleset(env, ctx.token, zoneId)
      : Promise.resolve({
          available: false,
          unavailableReason: 'Select a zone to inspect managed WAF rulesets.',
          ruleset: null,
        }),
  ]);

  const managedZoneRulesets = (zoneResult.items || []).filter((r) => {
    const obj = r as { phase?: string; kind?: string };
    return obj.phase === 'http_request_firewall_managed' || obj.kind === 'managed';
  });

  return {
    accountRulesets: acctResult.items,
    zoneRulesets: zoneResult.items,
    managedRulesets: {
      entrypoint: managedResult.ruleset,
      zoneRulesets: managedZoneRulesets,
      available: managedResult.available,
      unavailableReason: managedResult.unavailableReason,
    },
    customRuleset: customResult.ruleset,
    availability: {
      accountRulesetsAvailable: acctResult.available,
      accountRulesetsReason: acctResult.reason,
      zoneRulesetsAvailable: zoneResult.available,
      zoneRulesetsReason: zoneResult.reason,
      customRulesetAvailable: customResult.available,
      customRulesetReason: customResult.reason,
      managedRulesetsAvailable: managedResult.available,
      managedRulesetsReason: managedResult.unavailableReason,
    },
  };
}

export async function addOrUpdateSingleWafCustomRule(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  zoneId: string,
  options: {
    ruleId?: string;
    rule: WafCustomRuleInput;
  }
) {
  const validation = validateWafExpression(options.rule.expression);
  if (!validation.valid) {
    throw new CloudflareApiException(validation.errors[0] || 'Invalid WAF expression', 400);
  }

  const { account } = await verifyAccountZoneOwnership(env, organizationId, accountId, zoneId);
  const existing = await getZoneWafCustomRuleset(env, account.token, zoneId);
  const existingRules = Array.isArray((existing as { rules?: unknown[] })?.rules)
    ? ((existing as { rules: Array<Record<string, unknown>> }).rules)
    : [];

  const normalizedRules: WafCustomRuleInput[] = existingRules.map((r) => ({
    ...(typeof r.id === 'string' && r.id ? { id: r.id } : {}),
    expression: String(r.expression || ''),
    action: (String(r.action || 'block') as WafCustomRuleInput['action']),
    description: typeof r.description === 'string' ? r.description : undefined,
    enabled: typeof r.enabled === 'boolean' ? r.enabled : true,
  }));

  if (options.ruleId) {
    const idx = normalizedRules.findIndex((r) => r.id === options.ruleId);
    if (idx === -1) {
      throw new CloudflareApiException('Target WAF custom rule was not found in this zone.', 404);
    }
    normalizedRules[idx] = {
      id: options.ruleId,
      expression: options.rule.expression.trim(),
      action: options.rule.action,
      description: options.rule.description?.trim() || undefined,
      enabled: options.rule.enabled ?? normalizedRules[idx].enabled ?? true,
    };
  } else {
    normalizedRules.push({
      expression: options.rule.expression.trim(),
      action: options.rule.action,
      description: options.rule.description?.trim() || undefined,
      enabled: options.rule.enabled ?? true,
    });
  }

  return updateZoneWafCustomRuleset(env, account.token, zoneId, normalizedRules);
}

export async function deleteSingleWafCustomRule(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  zoneId: string,
  ruleId: string
) {
  const { account } = await verifyAccountZoneOwnership(env, organizationId, accountId, zoneId);
  const existing = await getZoneWafCustomRuleset(env, account.token, zoneId);
  const existingRules = Array.isArray((existing as { rules?: unknown[] })?.rules)
    ? ((existing as { rules: Array<Record<string, unknown>> }).rules)
    : [];

  const targetExists = existingRules.some((r) => String(r.id || '') === ruleId);
  if (!targetExists) {
    throw new CloudflareApiException('Target WAF custom rule was not found in this zone.', 404);
  }

  const remaining: WafCustomRuleInput[] = existingRules
    .filter((r) => String(r.id || '') !== ruleId)
    .map((r) => ({
      ...(typeof r.id === 'string' && r.id ? { id: r.id } : {}),
      expression: String(r.expression || ''),
      action: (String(r.action || 'block') as WafCustomRuleInput['action']),
      description: typeof r.description === 'string' ? r.description : undefined,
      enabled: typeof r.enabled === 'boolean' ? r.enabled : true,
    }));

  return updateZoneWafCustomRuleset(env, account.token, zoneId, remaining);
}

export async function verifyAccessApplicationProtection(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  appId: string,
  actorUserId: string,
  ipAddress: string | null
) {
  const ctx = await resolveOrgCloudflareAccount(env, organizationId, accountId);
  const [app, policies] = await Promise.all([
    getAccessApplication(env, ctx.token, ctx.cfAccountId, appId),
    listAccessPolicies(env, ctx.token, ctx.cfAccountId, appId),
  ]);

  const evalResult = evaluateAccessAppVerification(
    app as Record<string, unknown> | null,
    policies as Array<Record<string, unknown>>
  );
  const nowIso = new Date().toISOString();
  const appName = String((app as { name?: unknown })?.name || '');
  const appDomain = String((app as { domain?: unknown })?.domain || '');

  await env.DB.prepare(
    `INSERT INTO cloudflare_access_app_states (
      id, organization_id, cloudflare_account_id, cf_app_id, app_name, app_domain,
      verification_status, policy_count, issues_json, last_verified_at, verified_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(organization_id, cloudflare_account_id, cf_app_id) DO UPDATE SET
      app_name = excluded.app_name,
      app_domain = excluded.app_domain,
      verification_status = excluded.verification_status,
      policy_count = excluded.policy_count,
      issues_json = excluded.issues_json,
      last_verified_at = excluded.last_verified_at,
      verified_by = excluded.verified_by,
      updated_at = excluded.updated_at`
  )
    .bind(
      generateUuid(),
      organizationId,
      accountId,
      appId,
      appName,
      appDomain,
      evalResult.status,
      evalResult.policyCount,
      JSON.stringify([...evalResult.issues, ...evalResult.warnings]),
      nowIso,
      actorUserId,
      nowIso,
      nowIso
    )
    .run();

  await auditCloudflareAction(env, {
    organizationId,
    actorUserId,
    action: 'security.access_app.verified',
    resourceType: 'access_application',
    resourceId: appId,
    status: 'success',
    ipAddress,
    details: {
      accountId,
      status: evalResult.status,
      policyCount: evalResult.policyCount,
    },
  });

  return {
    appId,
    appName,
    appDomain,
    status: evalResult.status,
    policyCount: evalResult.policyCount,
    issues: evalResult.issues,
    warnings: evalResult.warnings,
    lastVerifiedAt: nowIso,
  };
}

export async function getOrgTurnstileConfigPublic(
  env: WorkerEnv,
  organizationId: string
): Promise<TurnstileConfigPublicView> {
  const row = await env.DB.prepare(
    `SELECT enabled, site_key, encrypted_secret_key, allowed_hostnames_json,
            enforce_on_login, enforce_on_register, last_verified_at,
            last_verify_status, last_verify_message, updated_at
     FROM cloudflare_turnstile_configs WHERE organization_id = ?`
  )
    .bind(organizationId)
    .first<{
      enabled: number;
      site_key: string;
      encrypted_secret_key: string | null;
      allowed_hostnames_json: string;
      enforce_on_login: number;
      enforce_on_register: number;
      last_verified_at: string | null;
      last_verify_status: string | null;
      last_verify_message: string | null;
      updated_at: string;
    }>()
    .catch(() => null);

  const envCfg = isTurnstileConfigured(env);

  if (!row) {
    return {
      enabled: false,
      siteKey: '',
      secretConfigured: false,
      allowedHostnames: [],
      enforceOnLogin: false,
      enforceOnRegister: false,
      lastVerifiedAt: null,
      lastVerifyStatus: null,
      lastVerifyMessage: null,
      updatedAt: null,
      envConfigured: envCfg.enabled,
      envSiteKey: envCfg.siteKey,
    };
  }

  return {
    enabled: row.enabled === 1,
    siteKey: row.site_key || '',
    secretConfigured: Boolean(row.encrypted_secret_key),
    allowedHostnames: safeJsonParse<string[]>(row.allowed_hostnames_json, []),
    enforceOnLogin: row.enforce_on_login === 1,
    enforceOnRegister: row.enforce_on_register === 1,
    lastVerifiedAt: row.last_verified_at,
    lastVerifyStatus: row.last_verify_status,
    lastVerifyMessage: row.last_verify_message,
    updatedAt: row.updated_at,
    envConfigured: envCfg.enabled,
    envSiteKey: envCfg.siteKey,
  };
}

export async function saveOrgTurnstileConfig(
  env: WorkerEnv,
  organizationId: string,
  actorUserId: string,
  ipAddress: string | null,
  input: {
    siteKey: string;
    secretKey?: string;
    enabled: boolean;
    allowedHostnames?: string[];
    enforceOnLogin?: boolean;
    enforceOnRegister?: boolean;
  }
): Promise<TurnstileConfigPublicView> {
  const existing = await env.DB.prepare(
    `SELECT encrypted_secret_key, secret_key_iv, key_version
     FROM cloudflare_turnstile_configs WHERE organization_id = ?`
  )
    .bind(organizationId)
    .first<{
      encrypted_secret_key: string | null;
      secret_key_iv: string | null;
      key_version: string;
    }>();

  let encryptedSecret = existing?.encrypted_secret_key ?? null;
  let secretIv = existing?.secret_key_iv ?? null;
  let keyVersion = existing?.key_version ?? (env.ENCRYPTION_KEY_VERSION || 'v1');

  if (input.secretKey && input.secretKey.trim().length > 0) {
    const encKey = getEncryptionKey(env);
    keyVersion = env.ENCRYPTION_KEY_VERSION || 'v1';
    const sealed = await encryptSecret(input.secretKey.trim(), encKey, keyVersion);
    encryptedSecret = sealed.ciphertext;
    secretIv = sealed.iv;
  }

  if (input.enabled && (!input.siteKey.trim() || !encryptedSecret)) {
    throw new CloudflareApiException(
      'Turnstile cannot be enabled without both a sitekey and an encrypted secret key.',
      400
    );
  }

  const nowIso = new Date().toISOString();
  const normalizedHosts = Array.from(
    new Set((input.allowedHostnames || []).map((h) => h.trim().toLowerCase()).filter(Boolean))
  );

  await env.DB.prepare(
    `INSERT INTO cloudflare_turnstile_configs (
      organization_id, enabled, site_key, encrypted_secret_key, secret_key_iv, key_version,
      allowed_hostnames_json, enforce_on_login, enforce_on_register,
      updated_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(organization_id) DO UPDATE SET
      enabled = excluded.enabled,
      site_key = excluded.site_key,
      encrypted_secret_key = excluded.encrypted_secret_key,
      secret_key_iv = excluded.secret_key_iv,
      key_version = excluded.key_version,
      allowed_hostnames_json = excluded.allowed_hostnames_json,
      enforce_on_login = excluded.enforce_on_login,
      enforce_on_register = excluded.enforce_on_register,
      updated_by = excluded.updated_by,
      updated_at = excluded.updated_at`
  )
    .bind(
      organizationId,
      input.enabled ? 1 : 0,
      input.siteKey.trim(),
      encryptedSecret,
      secretIv,
      keyVersion,
      JSON.stringify(normalizedHosts),
      input.enforceOnLogin ? 1 : 0,
      input.enforceOnRegister ? 1 : 0,
      actorUserId,
      nowIso,
      nowIso
    )
    .run();

  await auditCloudflareAction(env, {
    organizationId,
    actorUserId,
    action: 'security.turnstile_config.updated',
    resourceType: 'cloudflare_turnstile_config',
    resourceId: organizationId,
    status: 'success',
    ipAddress,
    details: {
      siteKey: input.siteKey.trim(),
      enabled: input.enabled,
      secretRotated: Boolean(input.secretKey && input.secretKey.trim()),
      hostnamesCount: normalizedHosts.length,
    },
  });

  return getOrgTurnstileConfigPublic(env, organizationId);
}

export async function testAndVerifyOrgTurnstileToken(
  env: WorkerEnv,
  organizationId: string,
  actorUserId: string,
  ipAddress: string | null,
  params: {
    token: string;
    expectedAction?: string;
    expectedHostname?: string;
  }
) {
  const orgCfg = await resolveOrgTurnstileSecret(env, organizationId);
  const envCfg = isTurnstileConfigured(env);

  const secretToUse = orgCfg.secretKey || env.CLOUDFLARE_TURNSTILE_SECRET_KEY?.trim() || null;
  if (!secretToUse) {
    return {
      verified: false,
      bypassed: false,
      reason: 'No Turnstile secret key is configured for this organization or platform environment.',
    };
  }

  const result = await verifyTurnstileWithSecret(
    env,
    {
      token: params.token,
      expectedAction: params.expectedAction,
      expectedHostname: params.expectedHostname,
      remoteIp: ipAddress || undefined,
    },
    {
      secretKey: secretToUse,
      enabled: true,
      extraAllowedHostnames: orgCfg.allowedHostnames,
    }
  );

  const nowIso = new Date().toISOString();
  await env.DB.prepare(
    `UPDATE cloudflare_turnstile_configs
     SET last_verified_at = ?, last_verify_status = ?, last_verify_message = ?, updated_at = ?
     WHERE organization_id = ?`
  )
    .bind(
      nowIso,
      result.verified ? 'verified' : 'failed',
      result.verified ? 'Server-side Turnstile challenge check passed.' : (result.reason || 'Verification failed'),
      nowIso,
      organizationId
    )
    .run()
    .catch(() => undefined);

  await auditCloudflareAction(env, {
    organizationId,
    actorUserId,
    action: 'security.turnstile_token.verified',
    resourceType: 'cloudflare_turnstile_config',
    resourceId: organizationId,
    status: result.verified ? 'success' : 'failure',
    ipAddress,
    details: {
      verified: result.verified,
      hostname: result.hostname ?? null,
      reason: result.reason ?? null,
      source: orgCfg.secretKey ? 'org_config' : (envCfg.hasSecret ? 'platform_env' : 'unknown'),
    },
  });

  return result;
}

export async function buildSecurityPostureReport(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  requestedZoneId?: string
): Promise<SecurityPostureReport> {
  const ctx = await resolveOrgCloudflareAccount(env, organizationId, accountId);

  let selectedZone: { id: string; name: string; status: string } | null = null;
  if (requestedZoneId) {
    const owned = await verifyAccountZoneOwnership(env, organizationId, accountId, requestedZoneId);
    selectedZone = {
      id: owned.zone.id,
      name: owned.zone.name || requestedZoneId,
      status: owned.zone.status || 'active',
    };
  } else {
    const zones = await listZones(env, ctx.token).catch(() => []);
    const first = zones.find((z) => z.account?.id === ctx.cfAccountId || !z.account?.id) || zones[0];
    if (first) {
      selectedZone = { id: first.id, name: first.name, status: first.status || 'active' };
    }
  }

  const [
    wafInspect,
    firewallRulesResult,
    eventsResult,
    accessConfigRow,
    accessAppsResult,
    accessStatesRows,
    turnstileConfig,
    turnstileWidgetsResult,
  ] = await Promise.all([
    selectedZone
      ? inspectAccountAndZoneWaf(env, organizationId, accountId, selectedZone.id)
      : Promise.resolve(null),
    selectedZone
      ? listZoneFirewallAccessRules(env, ctx.token, selectedZone.id)
          .then((rules) => ({ available: true, rules, reason: null as string | null, status: 200 }))
          .catch((err) => {
            const norm = normalizeCloudflareError(err, 'Unable to read IP/Country firewall rules');
            return { available: false, rules: [] as unknown[], reason: redactSecrets(norm.message), status: norm.status };
          })
      : Promise.resolve({ available: false, rules: [] as unknown[], reason: 'No Cloudflare zone selected.', status: 404 }),
    selectedZone
      ? queryZoneSecurityEventsDetailed(env, ctx.token, selectedZone.id, { limit: 10 })
      : Promise.resolve({
          available: false,
          availabilityStatus: 'unavailable' as const,
          unavailableReason: 'Select a Cloudflare zone to inspect security events.',
          events: [],
        }),
    env.DB.prepare(
      `SELECT enabled, team_domain, audience_tag FROM cloudflare_access_configs WHERE organization_id = ?`
    )
      .bind(organizationId)
      .first<{ enabled: number; team_domain: string | null; audience_tag: string | null }>()
      .catch(() => null),
    listAccessApplications(env, ctx.token, ctx.cfAccountId)
      .then((apps) => ({ available: true, apps, reason: null as string | null }))
      .catch((err) => {
        const norm = normalizeCloudflareError(err, 'Unable to read Cloudflare Access applications');
        return { available: false, apps: [] as unknown[], reason: redactSecrets(norm.message) };
      }),
    env.DB.prepare(
      `SELECT cf_app_id, verification_status, policy_count FROM cloudflare_access_app_states
       WHERE organization_id = ? AND cloudflare_account_id = ?`
    )
      .bind(organizationId, accountId)
      .all<{ cf_app_id: string; verification_status: string; policy_count: number }>()
      .then((r) => r.results)
      .catch(() => []),
    getOrgTurnstileConfigPublic(env, organizationId),
    listTurnstileWidgets(env, ctx.token, ctx.cfAccountId)
      .then((widgets) => ({ available: true, widgets, reason: null as string | null }))
      .catch((err) => {
        const norm = normalizeCloudflareError(err, 'Unable to list Turnstile widgets');
        return { available: false, widgets: [] as unknown[], reason: redactSecrets(norm.message) };
      }),
  ]);

  const pillars: SecurityPillarPosture[] = [];
  const nextSteps: SecurityPostureReport['nextSteps'] = [];

  // 1. WAF Pillar
  let wafStatus: SecurityPostureStatus = 'not_configured';
  if (!selectedZone) {
    wafStatus = 'unavailable';
    pillars.push({
      key: 'waf',
      title: 'Web Application Firewall (WAF)',
      status: 'unavailable',
      summary: 'No active Cloudflare zone found on this account.',
      detail: 'Add or activate a domain zone first before configuring zone WAF rules.',
      targetSection: 'firewall',
      nextActionLabel: 'Open Firewall Rules',
    });
  } else if (wafInspect && !wafInspect.availability.customRulesetAvailable && !wafInspect.availability.managedRulesetsAvailable) {
    wafStatus = 'unavailable';
    pillars.push({
      key: 'waf',
      title: 'Web Application Firewall (WAF)',
      status: 'unavailable',
      summary: 'WAF rulesets unavailable with current credential permissions.',
      detail: wafInspect.availability.customRulesetReason || 'Grant Zone WAF Read/Write permissions to inspect rulesets.',
      targetSection: 'firewall',
      nextActionLabel: 'Check Token Permissions',
    });
  } else {
    const customRules = Array.isArray((wafInspect?.customRuleset as { rules?: unknown[] } | null)?.rules)
      ? ((wafInspect?.customRuleset as { rules: Array<{ enabled?: boolean }> }).rules)
      : [];
    const activeCustomCount = customRules.filter((r) => r.enabled !== false).length;
    const managedCount =
      (Array.isArray((wafInspect?.managedRulesets.entrypoint as { rules?: unknown[] } | null)?.rules)
        ? ((wafInspect?.managedRulesets.entrypoint as { rules: unknown[] }).rules.length)
        : 0) + (wafInspect?.managedRulesets.zoneRulesets.length || 0);

    if (activeCustomCount > 0 || managedCount > 0) {
      wafStatus = activeCustomCount > 0 && managedCount > 0 ? 'protected' : 'partially_configured';
      pillars.push({
        key: 'waf',
        title: 'Web Application Firewall (WAF)',
        status: wafStatus,
        summary: `${activeCustomCount} active custom rule(s) · ${managedCount} managed ruleset reference(s)`,
        detail:
          wafStatus === 'protected'
            ? `Zone ${selectedZone.name} has active custom WAF rules and managed WAF rulesets enabled.`
            : `Zone ${selectedZone.name} has partial WAF coverage. Review custom rules and managed rulesets together.`,
        targetSection: 'firewall',
        nextActionLabel: 'Manage WAF Rules',
        metrics: { activeCustomRules: activeCustomCount, totalCustomRules: customRules.length, managedCount },
      });
    } else {
      wafStatus = 'not_configured';
      pillars.push({
        key: 'waf',
        title: 'Web Application Firewall (WAF)',
        status: 'not_configured',
        summary: `No custom or managed WAF rules active on ${selectedZone.name}.`,
        detail: 'Add custom traffic rules (for example blocking abusive paths or challenging suspicious bots).',
        targetSection: 'firewall',
        nextActionLabel: 'Create WAF Rule',
        metrics: { activeCustomRules: 0, totalCustomRules: 0, managedCount: 0 },
      });
      nextSteps.push({
        section: 'firewall',
        title: `Configure WAF protection for ${selectedZone.name}`,
        reason: 'No active custom WAF rules were found on the selected zone.',
      });
    }
  }

  // 2. IP & Country Firewall Access Rules Pillar
  let fwStatus: SecurityPostureStatus = 'not_configured';
  if (!selectedZone) {
    fwStatus = 'unavailable';
    pillars.push({
      key: 'ip_country',
      title: 'IP & Country Access Controls',
      status: 'unavailable',
      summary: 'Select a zone to inspect IP, CIDR, Country, and ASN rules.',
      detail: 'Zone firewall access rules require at least one Cloudflare zone.',
      targetSection: 'ip_country',
    });
  } else if (!firewallRulesResult.available) {
    fwStatus = firewallRulesResult.status === 401 || firewallRulesResult.status === 403 ? 'unavailable' : 'configuration_error';
    pillars.push({
      key: 'ip_country',
      title: 'IP & Country Access Controls',
      status: fwStatus,
      summary: 'IP & country firewall rules could not be retrieved.',
      detail: firewallRulesResult.reason || 'Verify Firewall Read permissions on this Cloudflare credential.',
      targetSection: 'ip_country',
      nextActionLabel: 'Inspect Access Rules',
    });
  } else if (firewallRulesResult.rules.length > 0) {
    fwStatus = 'protected';
    pillars.push({
      key: 'ip_country',
      title: 'IP & Country Access Controls',
      status: 'protected',
      summary: `${firewallRulesResult.rules.length} active IP, CIDR, Country, or ASN rule(s).`,
      detail: `Zone ${selectedZone.name} enforces explicit IP/country allow and block controls.`,
      targetSection: 'ip_country',
      nextActionLabel: 'Review IP Rules',
      metrics: { ruleCount: firewallRulesResult.rules.length },
    });
  } else {
    fwStatus = 'not_configured';
    pillars.push({
      key: 'ip_country',
      title: 'IP & Country Access Controls',
      status: 'not_configured',
      summary: `No IP, CIDR, Country, or ASN rules configured on ${selectedZone.name}.`,
      detail: 'Optional: add IP allowlists for trusted offices or block/challenge rules for specific countries or ASNs.',
      targetSection: 'ip_country',
      nextActionLabel: 'Add IP/Country Rule',
      metrics: { ruleCount: 0 },
    });
  }

  // 3. Security Events Telemetry Pillar
  let eventsStatus: SecurityPostureStatus = 'unavailable';
  if (!eventsResult.available) {
    eventsStatus = eventsResult.availabilityStatus === 'configuration_error' ? 'configuration_error' : 'unavailable';
    pillars.push({
      key: 'events',
      title: 'Security Events Telemetry',
      status: eventsStatus,
      summary: 'Security event feed unavailable.',
      detail: eventsResult.unavailableReason || 'Grant Analytics read permissions or verify zone plan eligibility.',
      targetSection: 'events',
      nextActionLabel: 'View Events Status',
    });
  } else {
    eventsStatus = 'protected';
    pillars.push({
      key: 'events',
      title: 'Security Events Telemetry',
      status: 'protected',
      summary:
        eventsResult.events.length === 0
          ? 'Telemetry connected — 0 firewall events in the last 24h.'
          : `${eventsResult.events.length}+ recent security event(s) reported in the last 24h.`,
      detail: 'Cloudflare GraphQL firewall telemetry is live and accessible.',
      targetSection: 'events',
      nextActionLabel: 'Inspect Events',
      metrics: { recentEvents: eventsResult.events.length },
    });
  }

  // 4. Zero Trust Access Pillar
  let accessStatus: SecurityPostureStatus = 'not_configured';
  const orgAccessConfigured = Boolean(
    accessConfigRow?.enabled === 1 && accessConfigRow.team_domain && accessConfigRow.audience_tag
  );
  const verifiedAppIds = new Set(
    accessStatesRows.filter((s) => s.verification_status === 'protected').map((s) => s.cf_app_id)
  );
  const appsCount = accessAppsResult.apps.length;
  const verifiedCount = accessAppsResult.apps.filter((a) =>
    verifiedAppIds.has(String((a as { id?: unknown }).id || ''))
  ).length;

  if (!accessAppsResult.available && !orgAccessConfigured) {
    accessStatus = 'unavailable';
    pillars.push({
      key: 'access',
      title: 'Zero Trust Access',
      status: 'unavailable',
      summary: 'Cloudflare Access API unavailable.',
      detail: accessAppsResult.reason || 'Grant Zero Trust / Access read-write permissions to manage Access apps.',
      targetSection: 'access',
      nextActionLabel: 'Configure Access',
    });
  } else if (verifiedCount > 0 && orgAccessConfigured) {
    accessStatus = 'protected';
    pillars.push({
      key: 'access',
      title: 'Zero Trust Access',
      status: 'protected',
      summary: `${verifiedCount}/${appsCount} Access app(s) verified · Organization SSO enabled`,
      detail: 'Protected applications have verified Access policies attached and organization JWT enforcement active.',
      targetSection: 'access',
      nextActionLabel: 'Manage Access Apps',
      metrics: { appsCount, verifiedCount, orgAccessConfigured },
    });
  } else if (appsCount > 0 || orgAccessConfigured) {
    accessStatus = 'partially_configured';
    pillars.push({
      key: 'access',
      title: 'Zero Trust Access',
      status: 'partially_configured',
      summary: `${appsCount} Access app(s) (${verifiedCount} verified) · Org SSO ${orgAccessConfigured ? 'enabled' : 'disabled'}`,
      detail:
        verifiedCount === 0 && appsCount > 0
          ? 'Applications exist, but policies have not been verified yet. Run Verify Protection on each app.'
          : 'Complete organization SSO settings and attach verified Access policies.',
      targetSection: 'access',
      nextActionLabel: 'Verify Access Apps',
      metrics: { appsCount, verifiedCount, orgAccessConfigured },
    });
    nextSteps.push({
      section: 'access',
      title: 'Verify Zero Trust Access protection',
      reason:
        appsCount > 0 && verifiedCount === 0
          ? 'Access applications exist without verified active policies.'
          : 'Enable organization Zero Trust Access JWT settings in Security Configuration.',
    });
  } else {
    accessStatus = 'not_configured';
    pillars.push({
      key: 'access',
      title: 'Zero Trust Access',
      status: 'not_configured',
      summary: 'No Zero Trust Access applications or organization SSO rules configured.',
      detail: 'Create an Access application and attach identity policies to gate internal tools and admin routes.',
      targetSection: 'access',
      nextActionLabel: 'Set Up Zero Trust',
      metrics: { appsCount: 0, verifiedCount: 0, orgAccessConfigured: false },
    });
    nextSteps.push({
      section: 'access',
      title: 'Protect admin endpoints with Zero Trust Access',
      reason: 'No Access applications or organization JWT settings are configured yet.',
    });
  }

  // 5. Turnstile Protection Pillar
  let turnstileStatus: SecurityPostureStatus = 'not_configured';
  const hasOrgTurnstile = Boolean(turnstileConfig.enabled && turnstileConfig.siteKey && turnstileConfig.secretConfigured);
  const hasEnvTurnstile = Boolean(turnstileConfig.envConfigured && turnstileConfig.envSiteKey);
  const widgetCount = turnstileWidgetsResult.widgets.length;

  if (hasOrgTurnstile || (hasEnvTurnstile && widgetCount > 0)) {
    turnstileStatus = 'protected';
    pillars.push({
      key: 'turnstile',
      title: 'Turnstile Bot Protection',
      status: 'protected',
      summary: `${widgetCount} widget(s) · Server verification active (${hasOrgTurnstile ? 'Organization encrypted key' : 'Platform env'})`,
      detail: 'Turnstile challenge keys are encrypted at rest and server-side replay verification is ready.',
      targetSection: 'turnstile',
      nextActionLabel: 'Manage Turnstile',
      metrics: { widgetCount, orgConfigured: hasOrgTurnstile, envConfigured: hasEnvTurnstile },
    });
  } else if (widgetCount > 0 || turnstileConfig.siteKey || hasEnvTurnstile) {
    turnstileStatus = 'partially_configured';
    pillars.push({
      key: 'turnstile',
      title: 'Turnstile Bot Protection',
      status: 'partially_configured',
      summary: `${widgetCount} widget(s) · Org verification key ${turnstileConfig.secretConfigured ? 'saved' : 'not yet saved'}`,
      detail: 'Save your encrypted Turnstile sitekey & secret in Security Configuration and verify a test token.',
      targetSection: 'configuration',
      nextActionLabel: 'Finish Turnstile Setup',
      metrics: { widgetCount, orgConfigured: hasOrgTurnstile, envConfigured: hasEnvTurnstile },
    });
    nextSteps.push({
      section: 'configuration',
      title: 'Complete Turnstile secret key configuration',
      reason: 'Widgets or sitekeys exist, but organization Turnstile enforcement is not yet fully enabled.',
    });
  } else if (!turnstileWidgetsResult.available) {
    turnstileStatus = 'unavailable';
    pillars.push({
      key: 'turnstile',
      title: 'Turnstile Bot Protection',
      status: 'unavailable',
      summary: 'Turnstile widgets unavailable on current credential.',
      detail: turnstileWidgetsResult.reason || 'Grant Turnstile Read/Write permissions to manage sitekeys.',
      targetSection: 'turnstile',
      nextActionLabel: 'Check Turnstile Config',
    });
  } else {
    turnstileStatus = 'not_configured';
    pillars.push({
      key: 'turnstile',
      title: 'Turnstile Bot Protection',
      status: 'not_configured',
      summary: 'No Turnstile widgets or verification keys configured.',
      detail: 'Create a Turnstile widget to add privacy-preserving bot defense to login and registration forms.',
      targetSection: 'turnstile',
      nextActionLabel: 'Create Turnstile Widget',
      metrics: { widgetCount: 0, orgConfigured: false, envConfigured: false },
    });
    nextSteps.push({
      section: 'turnstile',
      title: 'Create a Turnstile protection widget',
      reason: 'No bot challenge widgets exist on this Cloudflare account yet.',
    });
  }

  const statuses = [wafStatus, fwStatus, eventsStatus, accessStatus, turnstileStatus];
  let overallStatus: SecurityPostureStatus = 'not_configured';
  if (statuses.some((s) => s === 'configuration_error')) {
    overallStatus = 'configuration_error';
  } else if (statuses.every((s) => s === 'unavailable')) {
    overallStatus = 'unavailable';
  } else if (wafStatus === 'protected' && accessStatus === 'protected' && turnstileStatus === 'protected') {
    overallStatus = 'protected';
  } else if (statuses.some((s) => s === 'protected' || s === 'partially_configured')) {
    overallStatus = 'partially_configured';
  }

  return {
    account: {
      id: accountId,
      accountName: ctx.accountName,
      cfAccountId: ctx.cfAccountId,
    },
    zone: selectedZone,
    checkedAt: new Date().toISOString(),
    overallStatus,
    pillars,
    capabilities: {
      wafAvailable: Boolean(wafInspect && (wafInspect.availability.customRulesetAvailable || wafInspect.availability.managedRulesetsAvailable)),
      firewallRulesAvailable: firewallRulesResult.available,
      securityEventsAvailable: eventsResult.available,
      accessAvailable: accessAppsResult.available || orgAccessConfigured,
      turnstileAvailable: turnstileWidgetsResult.available || hasOrgTurnstile || hasEnvTurnstile,
    },
    nextSteps,
  };
}
