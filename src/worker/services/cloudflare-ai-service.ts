import {
  AI_PROVIDER_IDS,
  aggregateAiGatewayMetrics,
  auditCloudflareAction,
  checkWorkersAiAvailability,
  CloudflareApiException,
  createAiGateway,
  deleteAiGateway,
  getAiGateway,
  listAiGatewayLogs,
  listAiGateways,
  normalizeCloudflareError,
  redactSecrets,
  resolveOrgCloudflareAccount,
  runAiGatewayPlaygroundInference,
  SUPPORTED_AI_GATEWAY_PROVIDERS,
  updateAiGateway,
  type AiGatewayAnalyticsSummary,
  type AiGatewayNormalized,
  type AiGatewayProviderMeta,
} from '../../integrations/cloudflare';
import { isDisallowedIpAddress, isPrivateOrLoopbackHost } from '../../proxy-worker/proxy-config';
import { encryptSecret, generateUuid } from '../crypto';
import { decryptSecretWithEnv, getEncryptionKey } from '../security';
import type { WorkerEnv } from '../types';

export interface AiGatewayProfileDesiredConfig {
  collectLogs: boolean;
  cacheInvalidateOnUpdate: boolean;
  cacheTtl: number | null;
  rateLimitingInterval: number | null;
  rateLimitingLimit: number | null;
  rateLimitingTechnique: 'fixed' | 'sliding';
  authentication?: boolean;
  retryPolicy?: {
    maxRetries: number;
    backoffMs: number;
  };
  routingNotes?: string;
}

export interface ManagedAiGatewayItem {
  id: string;
  source: 'cloudflare' | 'clareos_and_cloudflare' | 'clareos_only';
  syncStatus: 'saved_only' | 'applied' | 'drift' | 'error' | 'cloudflare_only';
  cloudflare: AiGatewayNormalized | null;
  savedConfig: AiGatewayProfileDesiredConfig | null;
  appliedConfig: AiGatewayProfileDesiredConfig | null;
  lastAppliedAt: string | null;
  lastVerifiedAt: string | null;
  lastError: string | null;
}

export interface AiProviderCredentialPublicView {
  id: string;
  provider: AiGatewayProviderMeta['id'];
  providerDisplayName: string;
  label: string;
  gatewayId: string | null;
  authMethod: 'api_key' | 'cf_account_token' | 'header_token';
  baseUrl: string | null;
  configured: boolean;
  lastVerifiedAt: string | null;
  lastVerifyStatus: 'verified' | 'failed' | 'unverified' | 'unsupported';
  lastVerifyMessage: string | null;
  supportsDirectVerification: boolean;
  createdAt: string;
  updatedAt: string;
}

interface ProviderCredentialRow {
  id: string;
  organization_id: string;
  cloudflare_account_id: string;
  gateway_id: string | null;
  provider: string;
  label: string;
  auth_method: string;
  base_url: string | null;
  encrypted_secret: string;
  secret_iv: string;
  key_version: string;
  last_verified_at: string | null;
  last_verify_status: 'verified' | 'failed' | 'unverified' | 'unsupported';
  last_verify_message: string | null;
  created_at: string;
  updated_at: string;
}

interface GatewayProfileRow {
  id: string;
  organization_id: string;
  cloudflare_account_id: string;
  gateway_id: string;
  desired_config_json: string;
  applied_config_json: string | null;
  sync_status: 'saved_only' | 'applied' | 'drift' | 'error';
  last_applied_at: string | null;
  last_verified_at: string | null;
  last_error: string | null;
  created_at: string;
  updated_at: string;
}

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function validateProviderBaseUrl(rawUrl: string | null | undefined): string | null {
  if (!rawUrl || !rawUrl.trim()) return null;
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new CloudflareApiException('Provider base URL must be a valid HTTPS URL.', 400);
  }
  if (parsed.protocol !== 'https:') {
    throw new CloudflareApiException('Provider base URL must use HTTPS.', 400);
  }
  if (parsed.username || parsed.password) {
    throw new CloudflareApiException('Provider base URL must not embed credentials.', 400);
  }
  const host = parsed.hostname.toLowerCase();
  if (
    isPrivateOrLoopbackHost(host) ||
    isDisallowedIpAddress(host) ||
    host === 'metadata.google.internal' ||
    host === '169.254.169.254'
  ) {
    throw new CloudflareApiException(
      'Provider base URL targets a restricted internal, loopback, or metadata address.',
      400
    );
  }
  return parsed.toString().replace(/\/+$/, '');
}

function gatewayToDesiredConfig(gw: AiGatewayNormalized): AiGatewayProfileDesiredConfig {
  return {
    collectLogs: gw.collect_logs,
    cacheInvalidateOnUpdate: gw.cache_invalidate_on_update,
    cacheTtl: gw.cache_ttl,
    rateLimitingInterval: gw.rate_limiting_interval,
    rateLimitingLimit: gw.rate_limiting_limit,
    rateLimitingTechnique: gw.rate_limiting_technique,
    ...(gw.authentication !== undefined ? { authentication: gw.authentication } : {}),
  };
}

function hasGatewayDrift(desired: AiGatewayProfileDesiredConfig, live: AiGatewayNormalized): boolean {
  return (
    desired.collectLogs !== live.collect_logs ||
    desired.cacheInvalidateOnUpdate !== live.cache_invalidate_on_update ||
    (desired.cacheTtl ?? 0) !== (live.cache_ttl ?? 0) ||
    (desired.rateLimitingInterval ?? 0) !== (live.rate_limiting_interval ?? 0) ||
    (desired.rateLimitingLimit ?? 0) !== (live.rate_limiting_limit ?? 0) ||
    desired.rateLimitingTechnique !== live.rate_limiting_technique ||
    (desired.authentication !== undefined &&
      live.authentication !== undefined &&
      desired.authentication !== live.authentication)
  );
}

export async function getCloudflareAiOverview(
  env: WorkerEnv,
  organizationId: string,
  accountId: string
) {
  const ctx = await resolveOrgCloudflareAccount(env, organizationId, accountId);

  const [workersAiCheck, gatewaysResult, orgRow, quotaRow, credsCountRow, profilesCountRow] = await Promise.all([
    checkWorkersAiAvailability(env, ctx.token, ctx.cfAccountId),
    listAiGateways(env, ctx.token, ctx.cfAccountId)
      .then((items) => ({
        available: true,
        items,
        reason: null as string | null,
      }))
      .catch((err) => {
        const norm = normalizeCloudflareError(err, 'AI Gateway discovery unavailable');
        return {
          available: false,
          items: [] as AiGatewayNormalized[],
          reason: redactSecrets(norm.message),
        };
      }),
    env.DB.prepare(`SELECT ai_enabled FROM organizations WHERE id = ?`)
      .bind(organizationId)
      .first<{ ai_enabled?: number }>(),
    env.DB.prepare(
      `SELECT request_count, char_count FROM ai_usage_daily WHERE organization_id = ? AND day_utc = ?`
    )
      .bind(organizationId, new Date().toISOString().slice(0, 10))
      .first<{ request_count: number; char_count: number }>(),
    env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM ai_provider_credentials WHERE organization_id = ? AND cloudflare_account_id = ?`
    )
      .bind(organizationId, ctx.id)
      .first<{ cnt: number }>(),
    env.DB.prepare(
      `SELECT sync_status, COUNT(*) AS cnt FROM ai_gateway_profiles WHERE organization_id = ? AND cloudflare_account_id = ? GROUP BY sync_status`
    )
      .bind(organizationId, ctx.id)
      .all<{ sync_status: string; cnt: number }>(),
  ]);

  const geminiKey =
    env.GEMINI_API_KEY || (typeof process !== 'undefined' ? process.env?.GEMINI_API_KEY : undefined);

  const reqLimit = Math.max(1, Number(env.AI_DAILY_ORG_REQUEST_LIMIT || 200));
  const charLimit = Math.max(100, Number(env.AI_DAILY_ORG_CHAR_LIMIT || 500_000));

  return {
    account: {
      id: ctx.id,
      accountName: ctx.accountName,
      cfAccountId: ctx.cfAccountId,
    },
    workersAi: workersAiCheck,
    aiGateway: {
      available: gatewaysResult.available,
      reason: gatewaysResult.reason,
      gatewayCount: gatewaysResult.items.length,
    },
    platformAssistant: {
      geminiConfigured: Boolean(geminiKey && geminiKey.trim()),
      orgAiEnabled: Number(orgRow?.ai_enabled ?? 1) === 1,
      dailyUsage: {
        requests: quotaRow?.request_count ?? 0,
        requestLimit: reqLimit,
        inputChars: quotaRow?.char_count ?? 0,
        charLimit,
      },
    },
    providers: {
      configuredCount: Number(credsCountRow?.cnt ?? 0),
      supportedCount: SUPPORTED_AI_GATEWAY_PROVIDERS.length,
    },
    gatewayProfilesSummary: Object.fromEntries(
      (profilesCountRow.results || []).map((r) => [r.sync_status, Number(r.cnt)])
    ),
  };
}

export async function listManagedAiGateways(
  env: WorkerEnv,
  organizationId: string,
  accountId: string
): Promise<{
  gateways: ManagedAiGatewayItem[];
  cloudflareAvailable: boolean;
  cloudflareError: string | null;
}> {
  const ctx = await resolveOrgCloudflareAccount(env, organizationId, accountId);

  const [cfResult, profileRows] = await Promise.all([
    listAiGateways(env, ctx.token, ctx.cfAccountId)
      .then((items) => ({ available: true, items, error: null as string | null }))
      .catch((err) => {
        const norm = normalizeCloudflareError(err, 'Failed to list AI Gateways from Cloudflare');
        return { available: false, items: [] as AiGatewayNormalized[], error: redactSecrets(norm.message) };
      }),
    env.DB.prepare(
      `SELECT * FROM ai_gateway_profiles WHERE organization_id = ? AND cloudflare_account_id = ? ORDER BY updated_at DESC`
    )
      .bind(organizationId, ctx.id)
      .all<GatewayProfileRow>(),
  ]);

  const profileMap = new Map<string, GatewayProfileRow>();
  for (const row of profileRows.results || []) {
    profileMap.set(row.gateway_id, row);
  }

  const seenIds = new Set<string>();
  const items: ManagedAiGatewayItem[] = [];

  for (const cfGw of cfResult.items) {
    seenIds.add(cfGw.id);
    const prof = profileMap.get(cfGw.id);
    if (!prof) {
      items.push({
        id: cfGw.id,
        source: 'cloudflare',
        syncStatus: 'cloudflare_only',
        cloudflare: cfGw,
        savedConfig: null,
        appliedConfig: gatewayToDesiredConfig(cfGw),
        lastAppliedAt: cfGw.modified_at || cfGw.created_at || null,
        lastVerifiedAt: new Date().toISOString(),
        lastError: null,
      });
    } else {
      const savedConfig = safeJsonParse<AiGatewayProfileDesiredConfig | null>(prof.desired_config_json, null);
      const appliedConfig = safeJsonParse<AiGatewayProfileDesiredConfig | null>(prof.applied_config_json, null);
      const drift = savedConfig ? hasGatewayDrift(savedConfig, cfGw) : false;
      const syncStatus = prof.sync_status === 'error' ? 'error' : drift ? 'drift' : prof.sync_status;
      items.push({
        id: cfGw.id,
        source: 'clareos_and_cloudflare',
        syncStatus,
        cloudflare: cfGw,
        savedConfig,
        appliedConfig: appliedConfig || gatewayToDesiredConfig(cfGw),
        lastAppliedAt: prof.last_applied_at,
        lastVerifiedAt: prof.last_verified_at,
        lastError: prof.last_error,
      });
    }
  }

  for (const prof of profileRows.results || []) {
    if (seenIds.has(prof.gateway_id)) continue;
    items.push({
      id: prof.gateway_id,
      source: 'clareos_only',
      syncStatus: prof.sync_status === 'error' ? 'error' : 'saved_only',
      cloudflare: null,
      savedConfig: safeJsonParse<AiGatewayProfileDesiredConfig | null>(prof.desired_config_json, null),
      appliedConfig: safeJsonParse<AiGatewayProfileDesiredConfig | null>(prof.applied_config_json, null),
      lastAppliedAt: prof.last_applied_at,
      lastVerifiedAt: prof.last_verified_at,
      lastError: prof.last_error,
    });
  }

  return {
    gateways: items,
    cloudflareAvailable: cfResult.available,
    cloudflareError: cfResult.error,
  };
}

export async function getManagedAiGatewayDetail(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  gatewayId: string
): Promise<ManagedAiGatewayItem> {
  const ctx = await resolveOrgCloudflareAccount(env, organizationId, accountId);
  const cleanId = gatewayId.trim().toLowerCase();

  const [cfResult, prof] = await Promise.all([
    getAiGateway(env, ctx.token, ctx.cfAccountId, cleanId)
      .then((gw) => ({ ok: true as const, gw }))
      .catch((err) => ({ ok: false as const, error: normalizeCloudflareError(err, 'Gateway not found on Cloudflare') })),
    env.DB.prepare(
      `SELECT * FROM ai_gateway_profiles WHERE organization_id = ? AND cloudflare_account_id = ? AND gateway_id = ?`
    )
      .bind(organizationId, ctx.id, cleanId)
      .first<GatewayProfileRow>(),
  ]);

  if (!cfResult.ok && !prof) {
    throw cfResult.error;
  }

  const savedConfig = prof
    ? safeJsonParse<AiGatewayProfileDesiredConfig | null>(prof.desired_config_json, null)
    : null;
  const appliedConfig = prof
    ? safeJsonParse<AiGatewayProfileDesiredConfig | null>(prof.applied_config_json, null)
    : null;

  if (cfResult.ok && !prof) {
    return {
      id: cleanId,
      source: 'cloudflare',
      syncStatus: 'cloudflare_only',
      cloudflare: cfResult.gw,
      savedConfig: null,
      appliedConfig: gatewayToDesiredConfig(cfResult.gw),
      lastAppliedAt: cfResult.gw.modified_at || cfResult.gw.created_at || null,
      lastVerifiedAt: new Date().toISOString(),
      lastError: null,
    };
  }

  if (cfResult.ok && prof) {
    const drift = savedConfig ? hasGatewayDrift(savedConfig, cfResult.gw) : false;
    return {
      id: cleanId,
      source: 'clareos_and_cloudflare',
      syncStatus: prof.sync_status === 'error' ? 'error' : drift ? 'drift' : prof.sync_status,
      cloudflare: cfResult.gw,
      savedConfig,
      appliedConfig: appliedConfig || gatewayToDesiredConfig(cfResult.gw),
      lastAppliedAt: prof.last_applied_at,
      lastVerifiedAt: prof.last_verified_at,
      lastError: prof.last_error,
    };
  }

  return {
    id: cleanId,
    source: 'clareos_only',
    syncStatus: prof?.sync_status === 'error' ? 'error' : 'saved_only',
    cloudflare: null,
    savedConfig,
    appliedConfig,
    lastAppliedAt: prof?.last_applied_at || null,
    lastVerifiedAt: prof?.last_verified_at || null,
    lastError: !cfResult.ok ? redactSecrets(cfResult.error.message) : prof?.last_error || null,
  };
}

export async function createOrSaveAiGateway(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  actorUserId: string,
  input: {
    id: string;
    collectLogs?: boolean;
    cacheInvalidateOnUpdate?: boolean;
    cacheTtl?: number | null;
    rateLimitingInterval?: number | null;
    rateLimitingLimit?: number | null;
    rateLimitingTechnique?: 'fixed' | 'sliding';
    authentication?: boolean;
    retryPolicy?: { maxRetries: number; backoffMs: number };
    routingNotes?: string;
    applyToCloudflare?: boolean;
  },
  ipAddress?: string | null
): Promise<ManagedAiGatewayItem> {
  const ctx = await resolveOrgCloudflareAccount(env, organizationId, accountId);
  const gatewayId = input.id.trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9-]{1,62}$/.test(gatewayId)) {
    throw new CloudflareApiException('AI Gateway ID must contain lowercase letters, numbers, and hyphens only.', 400);
  }

  const desiredConfig: AiGatewayProfileDesiredConfig = {
    collectLogs: input.collectLogs ?? true,
    cacheInvalidateOnUpdate: input.cacheInvalidateOnUpdate ?? true,
    cacheTtl: input.cacheTtl ?? 0,
    rateLimitingInterval: input.rateLimitingInterval ?? 0,
    rateLimitingLimit: input.rateLimitingLimit ?? 0,
    rateLimitingTechnique: input.rateLimitingTechnique ?? 'fixed',
    ...(input.authentication !== undefined ? { authentication: input.authentication } : {}),
    ...(input.retryPolicy ? { retryPolicy: input.retryPolicy } : {}),
    ...(input.routingNotes ? { routingNotes: input.routingNotes.trim().slice(0, 500) } : {}),
  };

  const nowIso = new Date().toISOString();
  await env.DB.prepare(
    `INSERT INTO ai_gateway_profiles (
      id, organization_id, cloudflare_account_id, gateway_id, desired_config_json,
      sync_status, updated_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, 'saved_only', ?, ?, ?)
    ON CONFLICT(organization_id, cloudflare_account_id, gateway_id) DO UPDATE SET
      desired_config_json = excluded.desired_config_json,
      sync_status = 'saved_only',
      last_error = NULL,
      updated_by = excluded.updated_by,
      updated_at = excluded.updated_at`
  )
    .bind(
      generateUuid(),
      organizationId,
      ctx.id,
      gatewayId,
      JSON.stringify(desiredConfig),
      actorUserId,
      nowIso,
      nowIso
    )
    .run();

  if (input.applyToCloudflare === false) {
    await auditCloudflareAction(env, {
      organizationId,
      actorUserId,
      action: 'ai.gateway.saved_locally',
      resourceType: 'ai_gateway',
      resourceId: gatewayId,
      status: 'success',
      ipAddress: ipAddress ?? null,
      details: { accountId, appliedToCloudflare: false },
    });
    return getManagedAiGatewayDetail(env, organizationId, accountId, gatewayId);
  }

  try {
    const created = await createAiGateway(env, ctx.token, ctx.cfAccountId, {
      id: gatewayId,
      collectLogs: desiredConfig.collectLogs,
      cacheInvalidateOnUpdate: desiredConfig.cacheInvalidateOnUpdate,
      cacheTtl: desiredConfig.cacheTtl,
      rateLimitingInterval: desiredConfig.rateLimitingInterval,
      rateLimitingLimit: desiredConfig.rateLimitingLimit,
      rateLimitingTechnique: desiredConfig.rateLimitingTechnique,
      authentication: desiredConfig.authentication,
    });

    const verifiedIso = new Date().toISOString();
    await env.DB.prepare(
      `UPDATE ai_gateway_profiles
       SET applied_config_json = ?, sync_status = 'applied', last_applied_at = ?, last_verified_at = ?, last_error = NULL, updated_at = ?
       WHERE organization_id = ? AND cloudflare_account_id = ? AND gateway_id = ?`
    )
      .bind(
        JSON.stringify(gatewayToDesiredConfig(created)),
        verifiedIso,
        verifiedIso,
        verifiedIso,
        organizationId,
        ctx.id,
        gatewayId
      )
      .run();

    await auditCloudflareAction(env, {
      organizationId,
      actorUserId,
      action: 'ai.gateway.created',
      resourceType: 'ai_gateway',
      resourceId: gatewayId,
      status: 'success',
      ipAddress: ipAddress ?? null,
      details: { accountId, appliedToCloudflare: true },
    });

    return getManagedAiGatewayDetail(env, organizationId, accountId, gatewayId);
  } catch (err) {
    const safeErr = redactSecrets(err instanceof Error ? err.message : 'Failed to apply AI Gateway to Cloudflare');
    await env.DB.prepare(
      `UPDATE ai_gateway_profiles
       SET sync_status = 'error', last_error = ?, updated_at = ?
       WHERE organization_id = ? AND cloudflare_account_id = ? AND gateway_id = ?`
    )
      .bind(safeErr, new Date().toISOString(), organizationId, ctx.id, gatewayId)
      .run();
    throw err;
  }
}

export async function updateManagedAiGateway(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  gatewayId: string,
  actorUserId: string,
  patch: {
    collectLogs?: boolean;
    cacheInvalidateOnUpdate?: boolean;
    cacheTtl?: number | null;
    rateLimitingInterval?: number | null;
    rateLimitingLimit?: number | null;
    rateLimitingTechnique?: 'fixed' | 'sliding';
    authentication?: boolean;
    retryPolicy?: { maxRetries: number; backoffMs: number };
    routingNotes?: string;
    applyToCloudflare?: boolean;
  },
  ipAddress?: string | null
): Promise<ManagedAiGatewayItem> {
  const ctx = await resolveOrgCloudflareAccount(env, organizationId, accountId);
  const cleanId = gatewayId.trim().toLowerCase();

  const existingProfile = await env.DB.prepare(
    `SELECT * FROM ai_gateway_profiles WHERE organization_id = ? AND cloudflare_account_id = ? AND gateway_id = ?`
  )
    .bind(organizationId, ctx.id, cleanId)
    .first<GatewayProfileRow>();

  let baseConfig: AiGatewayProfileDesiredConfig = existingProfile
    ? safeJsonParse<AiGatewayProfileDesiredConfig>(existingProfile.desired_config_json, {
        collectLogs: true,
        cacheInvalidateOnUpdate: true,
        cacheTtl: 0,
        rateLimitingInterval: 0,
        rateLimitingLimit: 0,
        rateLimitingTechnique: 'fixed',
      })
    : await getAiGateway(env, ctx.token, ctx.cfAccountId, cleanId)
        .then(gatewayToDesiredConfig)
        .catch(() => ({
          collectLogs: true,
          cacheInvalidateOnUpdate: true,
          cacheTtl: 0,
          rateLimitingInterval: 0,
          rateLimitingLimit: 0,
          rateLimitingTechnique: 'fixed' as const,
        }));

  const mergedDesired: AiGatewayProfileDesiredConfig = {
    collectLogs: patch.collectLogs ?? baseConfig.collectLogs,
    cacheInvalidateOnUpdate: patch.cacheInvalidateOnUpdate ?? baseConfig.cacheInvalidateOnUpdate,
    cacheTtl: patch.cacheTtl !== undefined ? patch.cacheTtl : baseConfig.cacheTtl,
    rateLimitingInterval:
      patch.rateLimitingInterval !== undefined ? patch.rateLimitingInterval : baseConfig.rateLimitingInterval,
    rateLimitingLimit:
      patch.rateLimitingLimit !== undefined ? patch.rateLimitingLimit : baseConfig.rateLimitingLimit,
    rateLimitingTechnique: patch.rateLimitingTechnique ?? baseConfig.rateLimitingTechnique ?? 'fixed',
    ...(patch.authentication !== undefined
      ? { authentication: patch.authentication }
      : baseConfig.authentication !== undefined
        ? { authentication: baseConfig.authentication }
        : {}),
    ...(patch.retryPolicy !== undefined
      ? { retryPolicy: patch.retryPolicy }
      : baseConfig.retryPolicy
        ? { retryPolicy: baseConfig.retryPolicy }
        : {}),
    ...(patch.routingNotes !== undefined
      ? { routingNotes: patch.routingNotes.trim().slice(0, 500) }
      : baseConfig.routingNotes
        ? { routingNotes: baseConfig.routingNotes }
        : {}),
  };

  const nowIso = new Date().toISOString();
  await env.DB.prepare(
    `INSERT INTO ai_gateway_profiles (
      id, organization_id, cloudflare_account_id, gateway_id, desired_config_json,
      sync_status, updated_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, 'saved_only', ?, ?, ?)
    ON CONFLICT(organization_id, cloudflare_account_id, gateway_id) DO UPDATE SET
      desired_config_json = excluded.desired_config_json,
      sync_status = 'saved_only',
      last_error = NULL,
      updated_by = excluded.updated_by,
      updated_at = excluded.updated_at`
  )
    .bind(
      generateUuid(),
      organizationId,
      ctx.id,
      cleanId,
      JSON.stringify(mergedDesired),
      actorUserId,
      nowIso,
      nowIso
    )
    .run();

  if (patch.applyToCloudflare === false) {
    await auditCloudflareAction(env, {
      organizationId,
      actorUserId,
      action: 'ai.gateway.saved_locally',
      resourceType: 'ai_gateway',
      resourceId: cleanId,
      status: 'success',
      ipAddress: ipAddress ?? null,
      details: { accountId, appliedToCloudflare: false },
    });
    return getManagedAiGatewayDetail(env, organizationId, accountId, cleanId);
  }

  try {
    const updated = await updateAiGateway(env, ctx.token, ctx.cfAccountId, cleanId, {
      collectLogs: mergedDesired.collectLogs,
      cacheInvalidateOnUpdate: mergedDesired.cacheInvalidateOnUpdate,
      cacheTtl: mergedDesired.cacheTtl,
      rateLimitingInterval: mergedDesired.rateLimitingInterval,
      rateLimitingLimit: mergedDesired.rateLimitingLimit,
      rateLimitingTechnique: mergedDesired.rateLimitingTechnique,
      authentication: mergedDesired.authentication,
    });

    const verifiedIso = new Date().toISOString();
    await env.DB.prepare(
      `UPDATE ai_gateway_profiles
       SET applied_config_json = ?, sync_status = 'applied', last_applied_at = ?, last_verified_at = ?, last_error = NULL, updated_at = ?
       WHERE organization_id = ? AND cloudflare_account_id = ? AND gateway_id = ?`
    )
      .bind(
        JSON.stringify(gatewayToDesiredConfig(updated)),
        verifiedIso,
        verifiedIso,
        verifiedIso,
        organizationId,
        ctx.id,
        cleanId
      )
      .run();

    await auditCloudflareAction(env, {
      organizationId,
      actorUserId,
      action: 'ai.gateway.updated',
      resourceType: 'ai_gateway',
      resourceId: cleanId,
      status: 'success',
      ipAddress: ipAddress ?? null,
      details: { accountId, appliedToCloudflare: true },
    });

    return getManagedAiGatewayDetail(env, organizationId, accountId, cleanId);
  } catch (err) {
    const safeErr = redactSecrets(err instanceof Error ? err.message : 'Failed to apply AI Gateway settings');
    await env.DB.prepare(
      `UPDATE ai_gateway_profiles
       SET sync_status = 'error', last_error = ?, updated_at = ?
       WHERE organization_id = ? AND cloudflare_account_id = ? AND gateway_id = ?`
    )
      .bind(safeErr, new Date().toISOString(), organizationId, ctx.id, cleanId)
      .run();
    throw err;
  }
}

export async function syncSavedAiGatewayToCloudflare(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  gatewayId: string,
  actorUserId: string,
  ipAddress?: string | null
): Promise<ManagedAiGatewayItem> {
  const ctx = await resolveOrgCloudflareAccount(env, organizationId, accountId);
  const cleanId = gatewayId.trim().toLowerCase();
  const profile = await env.DB.prepare(
    `SELECT * FROM ai_gateway_profiles WHERE organization_id = ? AND cloudflare_account_id = ? AND gateway_id = ?`
  )
    .bind(organizationId, ctx.id, cleanId)
    .first<GatewayProfileRow>();

  if (!profile) {
    throw new CloudflareApiException('No saved ClareOS configuration exists for this AI Gateway.', 404);
  }

  const desired = safeJsonParse<AiGatewayProfileDesiredConfig>(profile.desired_config_json, {
    collectLogs: true,
    cacheInvalidateOnUpdate: true,
    cacheTtl: 0,
    rateLimitingInterval: 0,
    rateLimitingLimit: 0,
    rateLimitingTechnique: 'fixed',
  });

  // Create on Cloudflare if missing, otherwise update preserving any extra Cloudflare fields.
  let synced: AiGatewayNormalized;
  try {
    await getAiGateway(env, ctx.token, ctx.cfAccountId, cleanId);
    synced = await updateAiGateway(env, ctx.token, ctx.cfAccountId, cleanId, {
      collectLogs: desired.collectLogs,
      cacheInvalidateOnUpdate: desired.cacheInvalidateOnUpdate,
      cacheTtl: desired.cacheTtl,
      rateLimitingInterval: desired.rateLimitingInterval,
      rateLimitingLimit: desired.rateLimitingLimit,
      rateLimitingTechnique: desired.rateLimitingTechnique,
      authentication: desired.authentication,
    });
  } catch (err) {
    const norm = normalizeCloudflareError(err, 'Gateway sync lookup failed');
    if (norm.status === 404) {
      synced = await createAiGateway(env, ctx.token, ctx.cfAccountId, {
        id: cleanId,
        collectLogs: desired.collectLogs,
        cacheInvalidateOnUpdate: desired.cacheInvalidateOnUpdate,
        cacheTtl: desired.cacheTtl,
        rateLimitingInterval: desired.rateLimitingInterval,
        rateLimitingLimit: desired.rateLimitingLimit,
        rateLimitingTechnique: desired.rateLimitingTechnique,
        authentication: desired.authentication,
      });
    } else {
      const safeErr = redactSecrets(norm.message);
      await env.DB.prepare(
        `UPDATE ai_gateway_profiles
         SET sync_status = 'error', last_error = ?, updated_at = ?
         WHERE organization_id = ? AND cloudflare_account_id = ? AND gateway_id = ?`
      )
        .bind(safeErr, new Date().toISOString(), organizationId, ctx.id, cleanId)
        .run();
      throw err;
    }
  }

  const verifiedIso = new Date().toISOString();
  await env.DB.prepare(
    `UPDATE ai_gateway_profiles
     SET applied_config_json = ?, sync_status = 'applied', last_applied_at = ?, last_verified_at = ?, last_error = NULL, updated_at = ?
     WHERE organization_id = ? AND cloudflare_account_id = ? AND gateway_id = ?`
  )
    .bind(
      JSON.stringify(gatewayToDesiredConfig(synced)),
      verifiedIso,
      verifiedIso,
      verifiedIso,
      organizationId,
      ctx.id,
      cleanId
    )
    .run();

  await auditCloudflareAction(env, {
    organizationId,
    actorUserId,
    action: 'ai.gateway.synced',
    resourceType: 'ai_gateway',
    resourceId: cleanId,
    status: 'success',
    ipAddress: ipAddress ?? null,
    details: { accountId },
  });

  return getManagedAiGatewayDetail(env, organizationId, accountId, cleanId);
}

export async function removeManagedAiGateway(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  gatewayId: string,
  actorUserId: string,
  ipAddress?: string | null
) {
  const ctx = await resolveOrgCloudflareAccount(env, organizationId, accountId);
  const cleanId = gatewayId.trim().toLowerCase();

  const prof = await env.DB.prepare(
    `SELECT * FROM ai_gateway_profiles WHERE organization_id = ? AND cloudflare_account_id = ? AND gateway_id = ?`
  )
    .bind(organizationId, ctx.id, cleanId)
    .first<GatewayProfileRow>();

  try {
    await deleteAiGateway(env, ctx.token, ctx.cfAccountId, cleanId);
  } catch (err) {
    const norm = normalizeCloudflareError(err, 'Failed to delete AI Gateway');
    // If only a local profile existed and remote is 404, clean up local profile cleanly
    if (!(prof && norm.status === 404)) {
      throw err;
    }
  }

  await env.DB.prepare(
    `DELETE FROM ai_gateway_profiles WHERE organization_id = ? AND cloudflare_account_id = ? AND gateway_id = ?`
  )
    .bind(organizationId, ctx.id, cleanId)
    .run();

  await auditCloudflareAction(env, {
    organizationId,
    actorUserId,
    action: 'ai.gateway.deleted',
    resourceType: 'ai_gateway',
    resourceId: cleanId,
    status: 'success',
    ipAddress: ipAddress ?? null,
    details: { accountId },
  });
}

export async function getAiGatewayAnalytics(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  gatewayId: string,
  options?: { hours?: number; provider?: string; model?: string }
): Promise<AiGatewayAnalyticsSummary> {
  const ctx = await resolveOrgCloudflareAccount(env, organizationId, accountId);
  const cleanId = gatewayId.trim().toLowerCase();
  const hours = Math.max(1, Math.min(720, options?.hours ?? 24));
  const untilDate = new Date();
  const sinceDate = new Date(untilDate.getTime() - hours * 3_600_000);
  const sinceIso = sinceDate.toISOString();
  const untilIso = untilDate.toISOString();

  try {
    const logs = await listAiGatewayLogs(env, ctx.token, ctx.cfAccountId, cleanId, {
      perPage: 100,
      startDate: sinceIso,
      endDate: untilIso,
      provider: options?.provider,
      model: options?.model,
    });
    return aggregateAiGatewayMetrics(cleanId, logs, {
      hours,
      sinceIso,
      untilIso,
      logsAvailable: true,
      unavailableReason: null,
      providerFilter: options?.provider,
      modelFilter: options?.model,
    });
  } catch (err) {
    const norm = normalizeCloudflareError(err, 'AI Gateway logs & analytics unavailable');
    return aggregateAiGatewayMetrics(cleanId, [], {
      hours,
      sinceIso,
      untilIso,
      logsAvailable: false,
      unavailableReason: redactSecrets(norm.message),
      providerFilter: options?.provider,
      modelFilter: options?.model,
    });
  }
}

function toProviderCredentialPublicView(row: ProviderCredentialRow): AiProviderCredentialPublicView {
  const meta = SUPPORTED_AI_GATEWAY_PROVIDERS.find((p) => p.id === row.provider);
  return {
    id: row.id,
    provider: (AI_PROVIDER_IDS.includes(row.provider as AiGatewayProviderMeta['id'])
      ? row.provider
      : 'custom') as AiGatewayProviderMeta['id'],
    providerDisplayName: meta?.displayName || row.provider,
    label: row.label,
    gatewayId: row.gateway_id,
    authMethod:
      row.auth_method === 'cf_account_token' || row.auth_method === 'header_token'
        ? row.auth_method
        : 'api_key',
    baseUrl: row.base_url,
    configured: true,
    lastVerifiedAt: row.last_verified_at,
    lastVerifyStatus: row.last_verify_status,
    lastVerifyMessage: row.last_verify_message,
    supportsDirectVerification: Boolean(meta?.supportsDirectVerification),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export async function listAiProviderCredentials(
  env: WorkerEnv,
  organizationId: string,
  accountId: string
): Promise<AiProviderCredentialPublicView[]> {
  const ctx = await resolveOrgCloudflareAccount(env, organizationId, accountId);
  const rows = await env.DB.prepare(
    `SELECT * FROM ai_provider_credentials WHERE organization_id = ? AND cloudflare_account_id = ? ORDER BY provider ASC, label ASC`
  )
    .bind(organizationId, ctx.id)
    .all<ProviderCredentialRow>();
  return (rows.results || []).map(toProviderCredentialPublicView);
}

export async function upsertAiProviderCredential(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  actorUserId: string,
  input: {
    credentialId?: string;
    provider: AiGatewayProviderMeta['id'];
    label: string;
    secret: string;
    gatewayId?: string | null;
    authMethod?: 'api_key' | 'cf_account_token' | 'header_token';
    baseUrl?: string | null;
  },
  ipAddress?: string | null
): Promise<AiProviderCredentialPublicView> {
  const ctx = await resolveOrgCloudflareAccount(env, organizationId, accountId);
  const meta = SUPPORTED_AI_GATEWAY_PROVIDERS.find((p) => p.id === input.provider);
  if (!meta) {
    throw new CloudflareApiException(`Unsupported AI Gateway provider: ${input.provider}`, 400);
  }
  const cleanLabel = input.label.trim();
  if (cleanLabel.length < 2 || cleanLabel.length > 80) {
    throw new CloudflareApiException('Credential label must be between 2 and 80 characters.', 400);
  }
  const authMethod = input.authMethod ?? meta.authMethods[0];
  if (!meta.authMethods.includes(authMethod)) {
    throw new CloudflareApiException(
      `Provider ${meta.displayName} does not support authentication method "${authMethod}".`,
      400
    );
  }
  const normalizedBaseUrl = validateProviderBaseUrl(input.baseUrl);
  if (meta.requiresBaseUrl && !normalizedBaseUrl) {
    throw new CloudflareApiException(`${meta.displayName} requires a valid HTTPS endpoint base URL.`, 400);
  }
  const trimmedSecret = input.secret.trim();
  if (trimmedSecret.length < 8) {
    throw new CloudflareApiException('Provider credential secret is too short.', 400);
  }

  const encKey = getEncryptionKey(env);
  const encrypted = await encryptSecret(trimmedSecret, encKey, env.ENCRYPTION_KEY_VERSION || 'v1');
  const nowIso = new Date().toISOString();
  const id = input.credentialId?.trim() || generateUuid();

  if (input.credentialId) {
    const existing = await env.DB.prepare(
      `SELECT id FROM ai_provider_credentials WHERE id = ? AND organization_id = ? AND cloudflare_account_id = ?`
    )
      .bind(id, organizationId, ctx.id)
      .first<{ id: string }>();
    if (!existing) {
      throw new CloudflareApiException('Provider credential not found.', 404);
    }
    await env.DB.prepare(
      `UPDATE ai_provider_credentials
       SET provider = ?, label = ?, gateway_id = ?, auth_method = ?, base_url = ?,
           encrypted_secret = ?, secret_iv = ?, key_version = ?,
           last_verify_status = 'unverified', last_verify_message = NULL,
           updated_by = ?, updated_at = ?
       WHERE id = ? AND organization_id = ? AND cloudflare_account_id = ?`
    )
      .bind(
        input.provider,
        cleanLabel,
        input.gatewayId?.trim() || null,
        authMethod,
        normalizedBaseUrl,
        encrypted.ciphertext,
        encrypted.iv,
        encrypted.keyVersion,
        actorUserId,
        nowIso,
        id,
        organizationId,
        ctx.id
      )
      .run();
  } else {
    await env.DB.prepare(
      `INSERT INTO ai_provider_credentials (
        id, organization_id, cloudflare_account_id, gateway_id, provider, label, auth_method, base_url,
        encrypted_secret, secret_iv, key_version, last_verify_status, created_by, updated_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unverified', ?, ?, ?, ?)
      ON CONFLICT(organization_id, cloudflare_account_id, provider, label) DO UPDATE SET
        gateway_id = excluded.gateway_id,
        auth_method = excluded.auth_method,
        base_url = excluded.base_url,
        encrypted_secret = excluded.encrypted_secret,
        secret_iv = excluded.secret_iv,
        key_version = excluded.key_version,
        last_verify_status = 'unverified',
        last_verify_message = NULL,
        updated_by = excluded.updated_by,
        updated_at = excluded.updated_at`
    )
      .bind(
        id,
        organizationId,
        ctx.id,
        input.gatewayId?.trim() || null,
        input.provider,
        cleanLabel,
        authMethod,
        normalizedBaseUrl,
        encrypted.ciphertext,
        encrypted.iv,
        encrypted.keyVersion,
        actorUserId,
        actorUserId,
        nowIso,
        nowIso
      )
      .run();
  }

  const saved = await env.DB.prepare(
    `SELECT * FROM ai_provider_credentials WHERE organization_id = ? AND cloudflare_account_id = ? AND provider = ? AND label = ?`
  )
    .bind(organizationId, ctx.id, input.provider, cleanLabel)
    .first<ProviderCredentialRow>();

  await auditCloudflareAction(env, {
    organizationId,
    actorUserId,
    action: input.credentialId ? 'ai.provider_credential.rotated' : 'ai.provider_credential.saved',
    resourceType: 'ai_provider_credential',
    resourceId: saved?.id || id,
    status: 'success',
    ipAddress: ipAddress ?? null,
    details: { accountId, provider: input.provider, label: cleanLabel },
  });

  if (!saved) {
    throw new CloudflareApiException('Failed to read saved provider credential.', 500);
  }
  return toProviderCredentialPublicView(saved);
}

export async function removeAiProviderCredential(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  credentialId: string,
  actorUserId: string,
  ipAddress?: string | null
) {
  const ctx = await resolveOrgCloudflareAccount(env, organizationId, accountId);
  const row = await env.DB.prepare(
    `SELECT id, provider, label FROM ai_provider_credentials WHERE id = ? AND organization_id = ? AND cloudflare_account_id = ?`
  )
    .bind(credentialId, organizationId, ctx.id)
    .first<{ id: string; provider: string; label: string }>();
  if (!row) {
    throw new CloudflareApiException('Provider credential not found.', 404);
  }

  await env.DB.prepare(
    `DELETE FROM ai_provider_credentials WHERE id = ? AND organization_id = ? AND cloudflare_account_id = ?`
  )
    .bind(credentialId, organizationId, ctx.id)
    .run();

  await auditCloudflareAction(env, {
    organizationId,
    actorUserId,
    action: 'ai.provider_credential.deleted',
    resourceType: 'ai_provider_credential',
    resourceId: credentialId,
    status: 'success',
    ipAddress: ipAddress ?? null,
    details: { accountId, provider: row.provider, label: row.label },
  });
}

export async function verifyAiProviderCredential(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  credentialId: string,
  actorUserId: string,
  ipAddress?: string | null
): Promise<AiProviderCredentialPublicView> {
  const ctx = await resolveOrgCloudflareAccount(env, organizationId, accountId);
  const row = await env.DB.prepare(
    `SELECT * FROM ai_provider_credentials WHERE id = ? AND organization_id = ? AND cloudflare_account_id = ?`
  )
    .bind(credentialId, organizationId, ctx.id)
    .first<ProviderCredentialRow>();
  if (!row) {
    throw new CloudflareApiException('Provider credential not found.', 404);
  }

  const secretPlaintext = await decryptSecretWithEnv(row.encrypted_secret, row.secret_iv, env);
  const nowIso = new Date().toISOString();
  let status: 'verified' | 'failed' | 'unsupported' = 'unsupported';
  let message = 'Live non-billable verification is not supported for this provider in ClareOS; credential remains encrypted at rest.';

  if (row.provider === 'workers-ai') {
    const check = await checkWorkersAiAvailability(env, secretPlaintext, ctx.cfAccountId);
    status = check.available ? 'verified' : 'failed';
    message = check.available
      ? 'Cloudflare Workers AI model discovery verified with stored token.'
      : check.reason || 'Workers AI credential check failed.';
  } else if (row.provider === 'openai') {
    const fetchFn = env.fetchImpl ?? globalThis.fetch.bind(globalThis);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    try {
      const res = await fetchFn('https://api.openai.com/v1/models?limit=1', {
        method: 'GET',
        headers: { Authorization: `Bearer ${secretPlaintext}` },
        signal: controller.signal,
      });
      if (res.ok) {
        status = 'verified';
        message = 'OpenAI API key verified via non-billable models endpoint.';
      } else {
        status = 'failed';
        message = `OpenAI rejected credential verification (HTTP ${res.status}).`;
      }
    } catch (err) {
      status = 'failed';
      message = redactSecrets(err instanceof Error ? err.message : 'Verification request failed');
    } finally {
      clearTimeout(timer);
    }
  } else if (row.provider === 'google-ai-studio') {
    const fetchFn = env.fetchImpl ?? globalThis.fetch.bind(globalThis);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    try {
      const res = await fetchFn('https://generativelanguage.googleapis.com/v1beta/models?pageSize=1', {
        method: 'GET',
        headers: { 'x-goog-api-key': secretPlaintext },
        signal: controller.signal,
      });
      if (res.ok) {
        status = 'verified';
        message = 'Google AI Studio API key verified via non-billable models endpoint.';
      } else {
        status = 'failed';
        message = `Google AI Studio rejected credential verification (HTTP ${res.status}).`;
      }
    } catch (err) {
      status = 'failed';
      message = redactSecrets(err instanceof Error ? err.message : 'Verification request failed');
    } finally {
      clearTimeout(timer);
    }
  }

  await env.DB.prepare(
    `UPDATE ai_provider_credentials
     SET last_verified_at = ?, last_verify_status = ?, last_verify_message = ?, updated_at = ?
     WHERE id = ? AND organization_id = ?`
  )
    .bind(nowIso, status, message, nowIso, row.id, organizationId)
    .run();

  await auditCloudflareAction(env, {
    organizationId,
    actorUserId,
    action: 'ai.provider_credential.verified',
    resourceType: 'ai_provider_credential',
    resourceId: row.id,
    status: status === 'failed' ? 'failure' : 'success',
    ipAddress: ipAddress ?? null,
    details: { accountId, provider: row.provider, verifyStatus: status },
  });

  const updated = await env.DB.prepare(
    `SELECT * FROM ai_provider_credentials WHERE id = ? AND organization_id = ?`
  )
    .bind(row.id, organizationId)
    .first<ProviderCredentialRow>();
  return toProviderCredentialPublicView(updated || row);
}

export async function runControlledPlayground(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  actorUserId: string,
  input: {
    gatewayId?: string;
    provider?: AiGatewayProviderMeta['id'];
    credentialId?: string;
    model: string;
    payload: Record<string, unknown>;
    timeoutMs?: number;
  },
  ipAddress?: string | null
) {
  const ctx = await resolveOrgCloudflareAccount(env, organizationId, accountId);
  const provider = input.provider ?? 'workers-ai';
  let providerApiKey: string | undefined;
  let customBaseUrl: string | undefined;

  if (input.credentialId) {
    const cred = await env.DB.prepare(
      `SELECT * FROM ai_provider_credentials WHERE id = ? AND organization_id = ? AND cloudflare_account_id = ?`
    )
      .bind(input.credentialId, organizationId, ctx.id)
      .first<ProviderCredentialRow>();
    if (!cred) {
      throw new CloudflareApiException('Selected provider credential was not found.', 404);
    }
    if (cred.provider !== provider) {
      throw new CloudflareApiException('Selected credential does not match the selected provider.', 400);
    }
    providerApiKey = await decryptSecretWithEnv(cred.encrypted_secret, cred.secret_iv, env);
    customBaseUrl = cred.base_url || undefined;
  } else if (provider !== 'workers-ai') {
    const cred = await env.DB.prepare(
      `SELECT * FROM ai_provider_credentials
       WHERE organization_id = ? AND cloudflare_account_id = ? AND provider = ?
       ORDER BY CASE WHEN gateway_id = ? THEN 0 ELSE 1 END, updated_at DESC
       LIMIT 1`
    )
      .bind(organizationId, ctx.id, provider, input.gatewayId || '')
      .first<ProviderCredentialRow>();
    if (cred) {
      providerApiKey = await decryptSecretWithEnv(cred.encrypted_secret, cred.secret_iv, env);
      customBaseUrl = cred.base_url || undefined;
    }
  }

  const runResult = await runAiGatewayPlaygroundInference(env, ctx.token, ctx.cfAccountId, {
    gatewayId: input.gatewayId?.trim() || undefined,
    provider,
    model: input.model,
    input: input.payload,
    providerApiKey,
    customBaseUrl,
    timeoutMs: input.timeoutMs,
  });

  await auditCloudflareAction(env, {
    organizationId,
    actorUserId,
    action: 'ai.playground.executed',
    resourceType: input.gatewayId ? 'ai_gateway' : 'workers_ai_model',
    resourceId: input.gatewayId ? `${input.gatewayId}:${input.model}` : input.model,
    status: 'success',
    ipAddress: ipAddress ?? null,
    details: {
      accountId,
      provider,
      routeMode: runResult.routeMode,
      latencyMs: runResult.latencyMs,
      cacheStatus: runResult.cacheStatus,
    },
  });

  return runResult;
}
