import {
  buildPrimaryProxyWorkerModules,
  type ProxyMappingBindingEntry,
} from '../../proxy-worker/bundle-builder';
import {
  getProxyKvKey,
  parseGatewayPolicy,
  PROXY_TOMBSTONE_TTL_SECONDS,
  putKvWithValidatedTtl,
  resolveProxyCacheTimings,
  validateKvExpirationTtl,
} from '../../proxy-worker/hostname-resolver';
import {
  DEFAULT_GATEWAY_POLICY,
  DEFAULT_HEADER_POLICY,
  isPrivateOrLoopbackHost,
  isValidPublicHostname,
  normalizeHostname,
  validateUpstreamUrl,
  type HeaderForwardPolicy,
  type ProxyGatewayPolicy,
} from '../../proxy-worker/proxy-config';
import { handleProxyRequest } from '../../proxy-worker/proxy-router';
import { resolveAndValidateUpstreamDns, safeOutboundFetch } from '../../proxy-worker/upstream-fetch';
import { CloudflareApiClient, CloudflareApiException } from '../cloudflare-api';
import { encryptSecret, generateUuid, redactSecrets, sha256Hex } from '../crypto';
import { decryptSecretWithEnv, getEncryptionKey } from '../security';
import type { KVNamespaceLike, WorkerEnv } from '../types';
import { dispatchAlertEvent } from './alerts';
import { resolveAccountToken, type CloudflareAccountRow } from './credentials';

function getProxyKvNamespaces(env: WorkerEnv): KVNamespaceLike[] {
  const seen = new Set<KVNamespaceLike>();
  if (env.APP_KV) seen.add(env.APP_KV);
  if (env.PROXY_KV) seen.add(env.PROXY_KV);
  return Array.from(seen);
}

async function writeProxyInvalidationTombstone(
  kv: KVNamespaceLike,
  hostname: string,
  meta?: { mappingId?: string; organizationId?: string; deleted?: boolean; status?: string },
  tombstoneTtlSeconds = PROXY_TOMBSTONE_TTL_SECONDS
): Promise<void> {
  const validatedTtl = validateKvExpirationTtl(
    tombstoneTtlSeconds,
    `proxy invalidation tombstone for "${normalizeHostname(hostname)}"`
  );
  const now = new Date();
  const expiresAt = new Date(now.getTime() + validatedTtl * 1000).toISOString();
  await putKvWithValidatedTtl(
    kv,
    getProxyKvKey(hostname),
    JSON.stringify({
      mappingId: meta?.mappingId || 'invalidated',
      organizationId: meta?.organizationId || 'unknown',
      publicHostname: normalizeHostname(hostname),
      upstreamUrl: '',
      status: meta?.status || 'disabled',
      deleted: Boolean(meta?.deleted),
      source: 'd1',
      updatedAt: now.toISOString(),
      cachedAt: now.toISOString(),
      cacheExpiresAt: expiresAt,
    }),
    validatedTtl,
    `proxy invalidation tombstone for "${normalizeHostname(hostname)}"`
  );
}

export async function invalidateProxyHostnameCache(
  env: WorkerEnv,
  hostnames: string[],
  meta?: { mappingId?: string; organizationId?: string; deleted?: boolean; status?: string }
): Promise<void> {
  const namespaces = getProxyKvNamespaces(env);
  const uniqueHosts = Array.from(
    new Set(hostnames.map((h) => normalizeHostname(h)).filter(Boolean))
  );
  if (namespaces.length === 0 || uniqueHosts.length === 0) return;

  const timings = resolveProxyCacheTimings(env);
  const preferTombstone = Boolean(meta?.deleted) || (Boolean(meta?.status) && meta?.status !== 'active');
  const failures: string[] = [];

  for (const host of uniqueHosts) {
    const key = getProxyKvKey(host);
    for (const kv of namespaces) {
      let settled = false;
      let lastErr: unknown;
      if (preferTombstone) {
        try {
          await writeProxyInvalidationTombstone(kv, host, meta, timings.tombstoneTtlSeconds);
          settled = true;
        } catch (tombErr) {
          lastErr = tombErr;
        }
        if (!settled) {
          for (let attempt = 0; attempt < 2; attempt++) {
            try {
              await kv.delete(key);
              settled = true;
              break;
            } catch (delErr) {
              lastErr = delErr;
            }
          }
        }
      } else {
        for (let attempt = 0; attempt < 2; attempt++) {
          try {
            await kv.delete(key);
            settled = true;
            break;
          } catch (err) {
            lastErr = err;
          }
        }
        if (!settled) {
          try {
            await writeProxyInvalidationTombstone(kv, host, meta, timings.tombstoneTtlSeconds);
            settled = true;
          } catch (tombErr) {
            lastErr = tombErr;
          }
        }
      }
      if (!settled) {
        failures.push(`${host}: ${lastErr instanceof Error ? lastErr.message : 'KV invalidation error'}`);
      }
    }
  }

  if (failures.length > 0) {
    const redactedFailures = redactSecrets(failures.join('; '));
    console.error('[Proxy Cache Invalidation Error]', {
      hostnames: uniqueHosts,
      mappingId: meta?.mappingId,
      organizationId: meta?.organizationId,
      errors: redactedFailures,
    });
    throw new Error(`Proxy cache invalidation failed: ${redactedFailures}`);
  }
}

export type ProxyOperationStatus =
  | 'Draft'
  | 'Validating'
  | 'Deploying Proxy'
  | 'Configuring Route'
  | 'Configuring DNS'
  | 'Verifying'
  | 'Active'
  | 'Failed'
  | 'Disabled';

export interface ProxyOperationStep {
  step: ProxyOperationStatus;
  status: 'completed' | 'failed' | 'skipped' | 'running';
  message: string;
  timestamp: string;
}

export type ProxyFailureCategory =
  | 'origin_timeout'
  | 'origin_unavailable'
  | 'origin_http_5xx'
  | 'proxy_routing_failure'
  | 'public_dns_failure'
  | 'cloudflare_route_missing'
  | 'tls_failure'
  | 'public_http_failure';

export interface ProxyLayerDiagnostic {
  status: 'passed' | 'failed' | 'skipped';
  checkedAt: string;
  latencyMs: number;
  httpStatus: number | null;
  detail: string | null;
  failureCategory?: ProxyFailureCategory | null;
  metadata?: Record<string, unknown>;
}

export interface ProxyDiagnosticsReport {
  mode: 'origin_only' | 'internal_router' | 'full_3_layer';
  overallHealthy: boolean;
  failureCategory: ProxyFailureCategory | null;
  layers: {
    originProbe: ProxyLayerDiagnostic;
    internalRouterTest: ProxyLayerDiagnostic;
    publicEdgeProbe: ProxyLayerDiagnostic;
  };
}

export interface ProxyMappingRow {
  id: string;
  organization_id: string;
  primary_cloudflare_account_id: string;
  primary_zone_id: string;
  primary_zone_name: string;
  proxy_worker_script_name: string;
  public_hostname: string;
  route_pattern: string;
  route_id: string | null;
  route_status: 'active' | 'pending' | 'error' | 'removed';
  secondary_cloudflare_account_id: string;
  worker_project_id: string | null;
  secondary_worker_script_name: string;
  upstream_worker_url: string;
  status: 'active' | 'disabled' | 'pending' | 'error';
  operation_status?: ProxyOperationStatus;
  health_status: 'healthy' | 'unhealthy' | 'unknown';
  health_check_path: string;
  last_health_check_at: string | null;
  last_health_latency_ms: number | null;
  last_health_error: string | null;
  last_health_failure_category?: ProxyFailureCategory | null;
  last_health_diagnostics_json?: string | null;
  health_check_lock_id?: string | null;
  health_check_lock_until?: string | null;
  unhealthy_alert_sent_at?: string | null;
  last_health_transition_at?: string | null;
  header_policy_json: string;
  gateway_policy_json?: string;
  jwt_secret_encrypted?: string | null;
  jwt_secret_iv?: string | null;
  jwt_prev_secret_encrypted?: string | null;
  jwt_prev_secret_iv?: string | null;
  deployment_step_error: string | null;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface GatewayPolicyInput {
  rateLimitPerMinute?: number | null;
  strictRateLimit?: boolean;
  requireApiKey?: boolean;
  apiKey?: string | null;
  requireJwt?: boolean;
  jwtSecret?: string | null;
  rotateJwtSecret?: boolean;
  clearPreviousJwtSecret?: boolean;
  jwtIssuer?: string | null;
  jwtAudience?: string | null;
  corsEnabled?: boolean;
  corsAllowOrigin?: string | null;
  ipAllowlist?: string[];
}

export function sanitizeGatewayPolicyForApi(
  rawJson?: string | null,
  hasJwtEncrypted?: boolean,
  hasJwtPrevEncrypted?: boolean
): {
  rateLimitPerMinute: number | null;
  strictRateLimit: boolean;
  requireApiKey: boolean;
  apiKeyConfigured: boolean;
  apiKeyHint: string | null;
  requireJwt: boolean;
  jwtConfigured: boolean;
  jwtPreviousConfigured: boolean;
  jwtClaimsScoped: boolean;
  jwtIssuer: string | null;
  jwtAudience: string | null;
  corsEnabled: boolean;
  corsAllowOrigin: string;
  ipAllowlist: string[];
} {
  const p = parseGatewayPolicy(rawJson);
  return {
    rateLimitPerMinute: p.rateLimitPerMinute ?? null,
    strictRateLimit: Boolean(p.strictRateLimit),
    requireApiKey: Boolean(p.requireApiKey),
    apiKeyConfigured: Boolean(p.apiKeyHashSha256),
    apiKeyHint: p.apiKeyHint ?? null,
    requireJwt: Boolean(p.requireJwt),
    jwtConfigured: Boolean(hasJwtEncrypted || p.jwtSecret),
    jwtPreviousConfigured: Boolean(hasJwtPrevEncrypted || p.jwtPreviousSecret),
    jwtClaimsScoped: Boolean(p.jwtIssuer && p.jwtAudience),
    jwtIssuer: p.jwtIssuer ?? null,
    jwtAudience: p.jwtAudience ?? null,
    corsEnabled: Boolean(p.corsEnabled),
    corsAllowOrigin: p.corsAllowOrigin || '*',
    ipAllowlist: p.ipAllowlist || [],
  };
}

async function prepareGatewayPolicyPersistence(
  env: WorkerEnv,
  input: GatewayPolicyInput | undefined,
  existingJson?: string | null,
  existingJwtEnc?: string | null,
  existingJwtIv?: string | null,
  existingPrevJwtEnc?: string | null,
  existingPrevJwtIv?: string | null
): Promise<{
  gatewayPolicyJson: string;
  jwtSecretEncrypted: string | null;
  jwtSecretIv: string | null;
  jwtPrevSecretEncrypted: string | null;
  jwtPrevSecretIv: string | null;
}> {
  const prev = parseGatewayPolicy(existingJson);
  const nextRequireJwt =
    input?.jwtSecret && input.jwtSecret.trim().length > 0
      ? true
      : input?.requireJwt ?? prev.requireJwt ?? false;

  // Prevent silent security weakening on active JWT policies by clearing existing iss/aud claims
  if (prev.requireJwt && nextRequireJwt) {
    if (prev.jwtIssuer && input?.jwtIssuer !== undefined && !(input.jwtIssuer?.trim())) {
      throw new Error('Cannot remove jwtIssuer on an active JWT-protected gateway without disabling requireJwt first.');
    }
    if (prev.jwtAudience && input?.jwtAudience !== undefined && !(input.jwtAudience?.trim())) {
      throw new Error('Cannot remove jwtAudience on an active JWT-protected gateway without disabling requireJwt first.');
    }
  }

  const next: ProxyGatewayPolicy = {
    rateLimitPerMinute:
      input?.rateLimitPerMinute !== undefined
        ? input.rateLimitPerMinute && input.rateLimitPerMinute > 0
          ? Math.min(10_000, Math.floor(input.rateLimitPerMinute))
          : null
        : prev.rateLimitPerMinute ?? null,
    strictRateLimit:
      input?.strictRateLimit !== undefined
        ? Boolean(input.strictRateLimit)
        : Boolean(prev.strictRateLimit),
    requireApiKey: input?.requireApiKey ?? prev.requireApiKey ?? false,
    apiKeyHashSha256: prev.apiKeyHashSha256 ?? null,
    apiKeyHint: prev.apiKeyHint ?? null,
    requireJwt: nextRequireJwt,
    jwtIssuer:
      input?.jwtIssuer !== undefined
        ? input.jwtIssuer?.trim() || null
        : prev.jwtIssuer ?? null,
    jwtAudience:
      input?.jwtAudience !== undefined
        ? input.jwtAudience?.trim() || null
        : prev.jwtAudience ?? null,
    corsEnabled: input?.corsEnabled ?? prev.corsEnabled ?? false,
    corsAllowOrigin:
      input?.corsAllowOrigin !== undefined
        ? input.corsAllowOrigin?.trim() || '*'
        : prev.corsAllowOrigin || '*',
    ipAllowlist:
      input?.ipAllowlist !== undefined
        ? input.ipAllowlist.map((s) => s.trim()).filter(Boolean)
        : prev.ipAllowlist || [],
  };

  if (input?.apiKey && input.apiKey.trim().length > 0) {
    const cleanKey = input.apiKey.trim();
    next.apiKeyHashSha256 = sha256Hex(cleanKey);
    next.apiKeyHint = cleanKey.length >= 4 ? `••••${cleanKey.slice(-4)}` : '••••';
    next.requireApiKey = true;
  } else if (input?.requireApiKey === false) {
    next.requireApiKey = false;
  }

  let jwtSecretEncrypted = existingJwtEnc ?? null;
  let jwtSecretIv = existingJwtIv ?? null;
  let jwtPrevSecretEncrypted = existingPrevJwtEnc ?? null;
  let jwtPrevSecretIv = existingPrevJwtIv ?? null;

  if (input?.jwtSecret && input.jwtSecret.trim().length > 0) {
    if (input.rotateJwtSecret && existingJwtEnc && existingJwtIv) {
      jwtPrevSecretEncrypted = existingJwtEnc;
      jwtPrevSecretIv = existingJwtIv;
    }
    const enc = await encryptSecret(input.jwtSecret.trim(), getEncryptionKey(env), env.ENCRYPTION_KEY_VERSION || 'v1');
    jwtSecretEncrypted = enc.ciphertext;
    jwtSecretIv = enc.iv;
    next.requireJwt = true;
  } else if (input?.requireJwt === false) {
    next.requireJwt = false;
    jwtPrevSecretEncrypted = null;
    jwtPrevSecretIv = null;
  }

  if (input?.clearPreviousJwtSecret) {
    jwtPrevSecretEncrypted = null;
    jwtPrevSecretIv = null;
  }

  return {
    gatewayPolicyJson: JSON.stringify(next),
    jwtSecretEncrypted,
    jwtSecretIv,
    jwtPrevSecretEncrypted,
    jwtPrevSecretIv,
  };
}

export function deriveDefaultWildcardPattern(publicHostname: string, zoneName: string): string {
  const host = normalizeHostname(publicHostname);
  const zone = normalizeHostname(zoneName);
  if (host === zone) {
    return `${zone}/*`;
  }
  const suffix = `.${zone}`;
  if (!host.endsWith(suffix)) {
    return `${host}/*`;
  }
  const subPart = host.slice(0, -suffix.length);
  const labels = subPart.split('.');
  if (labels.length >= 2) {
    return `*.${labels.slice(1).join('.')}.${zone}/*`;
  }
  return `*.${zone}/*`;
}

export function hostnameMatchesRoutePattern(publicHostname: string, routePattern: string): boolean {
  const host = normalizeHostname(publicHostname);
  const cleanPattern = routePattern.trim().toLowerCase().replace(/\/\*$/, '').replace(/\/.*$/, '');
  if (cleanPattern.startsWith('*.')) {
    const base = cleanPattern.slice(2);
    return host.endsWith(`.${base}`) && host.length > base.length + 1;
  }
  return host === cleanPattern;
}

export function validateHostnameBelongsToZone(publicHostname: string, zoneName: string): boolean {
  const host = normalizeHostname(publicHostname);
  const zone = normalizeHostname(zoneName);
  if (!isValidPublicHostname(host)) return false;
  return host === zone || host.endsWith(`.${zone}`);
}

async function getConnectedOrgAccount(
  env: WorkerEnv,
  organizationId: string,
  accountId: string,
  label: string
): Promise<CloudflareAccountRow> {
  const account = await env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(accountId, organizationId)
    .first<CloudflareAccountRow>();

  if (!account) {
    throw new Error(`${label} Cloudflare account was not found in your organization.`);
  }
  if (account.status !== 'connected') {
    throw new Error(`${label} Cloudflare account "${account.account_name}" is currently "${account.status}".`);
  }
  return account;
}

async function createProxyOperation(
  env: WorkerEnv,
  params: {
    organizationId: string;
    mappingId: string;
    action: 'create' | 'update' | 'retry' | 'enable' | 'disable' | 'cleanup';
    userId: string | null;
  }
): Promise<string> {
  const opId = generateUuid();
  const now = new Date().toISOString();
  await env.DB.prepare(
    `INSERT INTO worker_proxy_operations (
      id, organization_id, mapping_id, action, operation_status,
      steps_json, created_resources_json, initiated_by, started_at, created_at
    ) VALUES (?, ?, ?, ?, 'Validating', '[]', '{}', ?, ?, ?)`
  )
    .bind(opId, params.organizationId, params.mappingId, params.action, params.userId, now, now)
    .run();
  return opId;
}

async function updateProxyOperation(
  env: WorkerEnv,
  params: {
    opId: string;
    mappingId: string;
    operationStatus: ProxyOperationStatus;
    steps: ProxyOperationStep[];
    createdResources?: Record<string, unknown>;
    errorMessage?: string | null;
    completed?: boolean;
  }
) {
  const now = new Date().toISOString();
  await env.DB.prepare(
    `UPDATE worker_proxy_operations SET
      operation_status = ?,
      steps_json = ?,
      created_resources_json = COALESCE(?, created_resources_json),
      error_message = ?,
      completed_at = CASE WHEN ? = 1 THEN ? ELSE completed_at END
     WHERE id = ?`
  )
    .bind(
      params.operationStatus,
      JSON.stringify(params.steps),
      params.createdResources ? JSON.stringify(params.createdResources) : null,
      params.errorMessage ?? null,
      params.completed ? 1 : 0,
      now,
      params.opId
    )
    .run();

  await env.DB.prepare(
    `UPDATE worker_proxy_mappings SET operation_status = ?, updated_at = ? WHERE id = ?`
  )
    .bind(params.operationStatus, now, params.mappingId)
    .run();
}

async function recordHealthCheckHistory(
  env: WorkerEnv,
  params: {
    organizationId: string;
    mappingId: string;
    healthStatus: 'healthy' | 'unhealthy' | 'unknown' | 'disabled';
    httpStatus: number | null;
    latencyMs: number;
    errorMessage: string | null;
    failureCategory?: ProxyFailureCategory | null;
    diagnostics?: ProxyDiagnosticsReport | null;
  }
) {
  const now = new Date().toISOString();
  await env.DB.prepare(
    `INSERT INTO worker_proxy_health_checks (
      id, organization_id, mapping_id, health_status, http_status, latency_ms, error_message,
      failure_category, diagnostics_json, checked_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      generateUuid(),
      params.organizationId,
      params.mappingId,
      params.healthStatus,
      params.httpStatus,
      Math.max(0, Math.round(params.latencyMs)),
      params.errorMessage ? redactSecrets(params.errorMessage).slice(0, 300) : null,
      params.failureCategory ?? null,
      params.diagnostics ? redactSecrets(JSON.stringify(params.diagnostics)).slice(0, 4000) : null,
      now
    )
    .run();
}

export async function listPrimaryAccountZones(
  env: WorkerEnv,
  organizationId: string,
  primaryAccountId: string
) {
  const account = await getConnectedOrgAccount(env, organizationId, primaryAccountId, 'Primary');
  const token = await resolveAccountToken(env, account);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });
  const zones = await cf.listZones(token, account.cf_account_id);
  return {
    account: {
      id: account.id,
      accountName: account.account_name,
      cfAccountId: account.cf_account_id,
    },
    zones: zones.map((z) => ({
      id: z.id,
      name: z.name,
      status: z.status,
    })),
  };
}

export async function listPrimaryZoneRoutes(
  env: WorkerEnv,
  organizationId: string,
  primaryAccountId: string,
  zoneId: string
) {
  const account = await getConnectedOrgAccount(env, organizationId, primaryAccountId, 'Primary');
  const token = await resolveAccountToken(env, account);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

  const [zone, routes, customDomains] = await Promise.all([
    cf.getZone(token, zoneId),
    cf.listWorkerRoutes(token, zoneId),
    cf.listCustomDomains(token, account.cf_account_id).catch(() => []),
  ]);

  const localMappings = await env.DB.prepare(
    `SELECT id, public_hostname, route_pattern, route_id, status
     FROM worker_proxy_mappings
     WHERE organization_id = ? AND primary_zone_id = ?`
  )
    .bind(organizationId, zoneId)
    .all<{
      id: string;
      public_hostname: string;
      route_pattern: string;
      route_id: string | null;
      status: string;
    }>();

  return {
    zone: { id: zone.id, name: zone.name, status: zone.status },
    workerRoutes: routes.map((r) => ({
      id: r.id,
      pattern: r.pattern,
      script: r.script || null,
      dependentMappingsCount: localMappings.results.filter(
        (m) => m.route_id === r.id || m.route_pattern === r.pattern
      ).length,
    })),
    customDomains: customDomains.filter((d) => d.zone_id === zoneId),
  };
}

export async function inspectZoneDnsForHostname(
  env: WorkerEnv,
  organizationId: string,
  primaryAccountId: string,
  zoneId: string,
  rawHostname: string
) {
  const hostname = normalizeHostname(rawHostname);
  if (!isValidPublicHostname(hostname)) {
    throw new Error('Invalid hostname for DNS inspection.');
  }

  const account = await getConnectedOrgAccount(env, organizationId, primaryAccountId, 'Primary');
  const token = await resolveAccountToken(env, account);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

  const zone = await cf.getZone(token, zoneId);
  if (!validateHostnameBelongsToZone(hostname, zone.name)) {
    throw new Error(`Hostname "${hostname}" does not belong to zone "${zone.name}".`);
  }

  try {
    const exactRecords = await cf.listDnsRecords(token, zoneId, hostname);
    const wildcardHost = hostname.includes('.') ? `*.${hostname.split('.').slice(1).join('.')}` : '';
    const wildcardRecords = wildcardHost ? await cf.listDnsRecords(token, zoneId, wildcardHost).catch(() => []) : [];
    const matched = [...exactRecords, ...wildcardRecords];
    const hasProxiedRecord = matched.some((r) => r.proxied === true);

    return {
      inspected: true,
      permissionGranted: true,
      hostname,
      zoneName: zone.name,
      hasProxiedRecord,
      records: matched,
      guidance: hasProxiedRecord
        ? `Proxied Cloudflare DNS record detected for ${hostname}.`
        : `No proxied DNS record found for ${hostname}. Create a proxied (orange-cloud) A, AAAA, or CNAME record in Cloudflare DNS for "${zone.name}".`,
    };
  } catch (err) {
    if (err instanceof CloudflareApiException && (err.status === 401 || err.status === 403)) {
      return {
        inspected: false,
        permissionGranted: false,
        hostname,
        zoneName: zone.name,
        hasProxiedRecord: false,
        records: [],
        guidance:
          'API token lacks Zone:DNS:Read permission. Manually ensure a proxied (orange-cloud) A, AAAA, or CNAME DNS record exists in Cloudflare DNS for this hostname.',
      };
    }
    throw err;
  }
}

export async function createProxiedDnsRecord(
  env: WorkerEnv,
  organizationId: string,
  primaryAccountId: string,
  zoneId: string,
  input: {
    hostname: string;
    type?: 'A' | 'AAAA' | 'CNAME';
    content?: string;
  }
) {
  const hostname = normalizeHostname(input.hostname);
  if (!isValidPublicHostname(hostname)) {
    throw new Error('Invalid hostname for DNS record creation.');
  }

  const account = await getConnectedOrgAccount(env, organizationId, primaryAccountId, 'Primary');
  const token = await resolveAccountToken(env, account);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

  const zone = await cf.getZone(token, zoneId);
  if (!validateHostnameBelongsToZone(hostname, zone.name)) {
    throw new Error(`Hostname "${hostname}" does not belong to zone "${zone.name}".`);
  }

  const type = input.type || 'A';
  const rawContent = input.content?.trim();
  let content: string;
  if (!rawContent) {
    content = type === 'A' ? '192.0.2.1' : type === 'AAAA' ? '100::' : zone.name;
  } else if (type === 'A') {
    const m = rawContent.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!m || m.slice(1).some((p) => (p.length > 1 && p.startsWith('0')) || Number(p) > 255)) {
      throw new Error('Invalid IPv4 address for proxied A DNS record.');
    }
    const [a, b] = [Number(m[1]), Number(m[2])];
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      a >= 224
    ) {
      throw new Error('Disallowed private, loopback, or reserved IPv4 address for A DNS record.');
    }
    content = rawContent;
  } else if (type === 'AAAA') {
    const lower = rawContent.toLowerCase();
    if (
      !/^[0-9a-f:]+$/i.test(lower) ||
      !lower.includes(':') ||
      lower.includes(':::') ||
      lower === '::' ||
      lower === '::1' ||
      lower.startsWith('fe80:') ||
      lower.startsWith('fc') ||
      lower.startsWith('fd') ||
      lower.startsWith('ff')
    ) {
      throw new Error('Invalid or disallowed IPv6 address for AAAA DNS record.');
    }
    content = lower;
  } else {
    const cleanTarget = normalizeHostname(rawContent);
    if (!isValidPublicHostname(cleanTarget) || isPrivateOrLoopbackHost(cleanTarget)) {
      throw new Error('Invalid or disallowed public hostname target for CNAME DNS record.');
    }
    content = cleanTarget;
  }

  try {
    const created = await cf.createDnsRecord(token, zoneId, {
      type,
      name: hostname,
      content,
      proxied: true,
      ttl: 1,
    });
    return { created: true, record: created };
  } catch (err) {
    if (err instanceof CloudflareApiException && (err.status === 401 || err.status === 403)) {
      throw new Error(
        'API token lacks Zone:DNS:Edit permission. Add a proxied DNS record manually in the Cloudflare Dashboard or update your token permissions.'
      );
    }
    throw err;
  }
}

export async function inspectSecondaryWorkerUrl(
  env: WorkerEnv,
  organizationId: string,
  secondaryAccountId: string,
  scriptName: string
) {
  const account = await getConnectedOrgAccount(env, organizationId, secondaryAccountId, 'Secondary');
  const token = await resolveAccountToken(env, account);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

  const [accountSubdomain, scriptSubdomain] = await Promise.all([
    cf.getAccountWorkersSubdomain(token, account.cf_account_id),
    cf.getScriptSubdomain(token, account.cf_account_id, scriptName),
  ]);

  if (accountSubdomain) {
    await env.DB.prepare(
      `UPDATE cloudflare_accounts SET workers_dev_subdomain = ?, updated_at = ? WHERE id = ?`
    )
      .bind(accountSubdomain, new Date().toISOString(), account.id)
      .run();
  }

  const verifiedUrl =
    accountSubdomain && scriptSubdomain.enabled
      ? `https://${scriptName}.${accountSubdomain}.workers.dev`
      : null;

  await env.DB.prepare(
    `UPDATE account_worker_inventory SET
      workers_dev_url = ?,
      workers_dev_enabled = ?,
      updated_at = ?
     WHERE organization_id = ? AND cloudflare_account_id = ? AND script_name = ?`
  )
    .bind(
      verifiedUrl,
      verifiedUrl ? 1 : 0,
      new Date().toISOString(),
      organizationId,
      account.id,
      scriptName
    )
    .run();

  return {
    accountId: account.id,
    accountName: account.account_name,
    scriptName,
    accountSubdomain,
    scriptSubdomainEnabled: scriptSubdomain.enabled,
    workersDevUrl: verifiedUrl,
    setupRequired: !verifiedUrl
      ? !accountSubdomain
        ? 'This Cloudflare account does not have a workers.dev subdomain configured yet.'
        : `The "${scriptName}" Worker does not have its workers.dev route enabled yet.`
      : null,
  };
}

export async function enableSecondaryScriptSubdomain(
  env: WorkerEnv,
  organizationId: string,
  secondaryAccountId: string,
  scriptName: string
) {
  const account = await getConnectedOrgAccount(env, organizationId, secondaryAccountId, 'Secondary');
  const token = await resolveAccountToken(env, account);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

  const accountSubdomain = await cf.getAccountWorkersSubdomain(token, account.cf_account_id);
  if (!accountSubdomain) {
    throw new Error(
      `Account "${account.account_name}" has no workers.dev subdomain registered in Cloudflare. Register a workers.dev subdomain in Cloudflare Workers & Pages first, or enter a custom HTTPS origin.`
    );
  }

  await cf.setScriptSubdomain(token, account.cf_account_id, scriptName, true);
  const verifiedUrl = `https://${scriptName}.${accountSubdomain}.workers.dev`;

  await env.DB.prepare(
    `UPDATE account_worker_inventory SET
      workers_dev_url = ?,
      workers_dev_enabled = 1,
      updated_at = ?
     WHERE organization_id = ? AND cloudflare_account_id = ? AND script_name = ?`
  )
    .bind(verifiedUrl, new Date().toISOString(), organizationId, account.id, scriptName)
    .run();

  return { workersDevUrl: verifiedUrl, accountSubdomain, enabled: true };
}

/**
 * Lists Workers in a secondary account directly from Cloudflare + local inventory with verified workers.dev URLs.
 */
export async function listSecondaryAccountWorkers(
  env: WorkerEnv,
  organizationId: string,
  secondaryAccountId: string
) {
  const account = await getConnectedOrgAccount(env, organizationId, secondaryAccountId, 'Secondary');
  const token = await resolveAccountToken(env, account);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

  const [scripts, accountSubdomain] = await Promise.all([
    cf.listWorkerScripts(token, account.cf_account_id),
    cf.getAccountWorkersSubdomain(token, account.cf_account_id).catch(() => null),
  ]);

  if (accountSubdomain) {
    await env.DB.prepare(
      `UPDATE cloudflare_accounts SET workers_dev_subdomain = ?, updated_at = ? WHERE id = ?`
    )
      .bind(accountSubdomain, new Date().toISOString(), account.id)
      .run();
  }

  const workers = await Promise.all(
    scripts.map(async (s) => {
      const sub = await cf
        .getScriptSubdomain(token, account.cf_account_id, s.id)
        .catch(() => ({ enabled: false }));
      const workersDevEnabled = Boolean(accountSubdomain && sub.enabled);
      const workersDevUrl = workersDevEnabled ? `https://${s.id}.${accountSubdomain}.workers.dev` : null;
      return {
        scriptName: s.id,
        etag: s.etag || null,
        modifiedOn: s.modified_on || null,
        workersDevEnabled,
        workersDevUrl,
        accountSubdomain,
      };
    })
  );

  return {
    account: {
      id: account.id,
      accountName: account.account_name,
      cfAccountId: account.cf_account_id,
      workersDevSubdomain: accountSubdomain,
    },
    workers,
  };
}

export async function syncPrimaryProxyWorkerDeployment(
  env: WorkerEnv,
  organizationId: string,
  primaryAccount: CloudflareAccountRow,
  proxyWorkerScriptName: string,
  options?: { excludeMappingIds?: string[] }
): Promise<{ deployed: boolean; etag?: string; rateLimitMode: 'durable-object-atomic' }> {
  const token = await resolveAccountToken(env, primaryAccount);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

  const mappings = await env.DB.prepare(
    `SELECT id, public_hostname, upstream_worker_url, status, header_policy_json,
            gateway_policy_json, jwt_secret_encrypted, jwt_secret_iv,
            jwt_prev_secret_encrypted, jwt_prev_secret_iv, updated_at
     FROM worker_proxy_mappings
     WHERE organization_id = ? AND primary_cloudflare_account_id = ? AND proxy_worker_script_name = ?`
  )
    .bind(organizationId, primaryAccount.id, proxyWorkerScriptName)
    .all<{
      id: string;
      public_hostname: string;
      upstream_worker_url: string;
      status: 'active' | 'disabled' | 'pending' | 'error';
      header_policy_json: string;
      gateway_policy_json?: string;
      jwt_secret_encrypted?: string | null;
      jwt_secret_iv?: string | null;
      jwt_prev_secret_encrypted?: string | null;
      jwt_prev_secret_iv?: string | null;
      updated_at?: string;
    }>();

  const excludedIds = new Set(options?.excludeMappingIds || []);
  const bindingMap: Record<string, ProxyMappingBindingEntry> = {};
  const secretBindings: Array<{ type: 'secret_text'; name: string; text: string }> = [];
  for (const m of mappings.results) {
    if (excludedIds.has(m.id)) {
      continue;
    }
    let policy: HeaderForwardPolicy = { ...DEFAULT_HEADER_POLICY };
    try {
      const p = JSON.parse(m.header_policy_json || '{}');
      policy = {
        forwardAuthorization: Boolean(p.forwardAuthorization),
        forwardCookies: Boolean(p.forwardCookies),
        addForwardedHost: p.addForwardedHost !== false,
      };
    } catch {
      policy = { ...DEFAULT_HEADER_POLICY };
    }

    const gatewayPolicy = parseGatewayPolicy(m.gateway_policy_json);
    gatewayPolicy.jwtSecret = null;
    gatewayPolicy.jwtPreviousSecret = null;
    gatewayPolicy.jwtSecretBinding = null;
    gatewayPolicy.jwtPreviousSecretBinding = null;
    if (gatewayPolicy.requireJwt && m.jwt_secret_encrypted && m.jwt_secret_iv) {
      try {
        const decryptedJwt = await decryptSecretWithEnv(m.jwt_secret_encrypted, m.jwt_secret_iv, env);
        const secretBindingName = `PROXY_JWT_SECRET_${m.id.replace(/[^a-zA-Z0-9]/g, '_').toUpperCase()}`;
        gatewayPolicy.jwtSecretBinding = secretBindingName;
        secretBindings.push({
          type: 'secret_text',
          name: secretBindingName,
          text: decryptedJwt,
        });
      } catch (err) {
        const reason = redactSecrets(err instanceof Error ? err.message : 'Decryption failed');
        throw new Error(
          `Failed to decrypt primary JWT secret for proxy mapping "${m.public_hostname}" (${m.id}): ${reason}`
        );
      }
    }
    if (gatewayPolicy.requireJwt && m.jwt_prev_secret_encrypted && m.jwt_prev_secret_iv) {
      try {
        const decryptedPrevJwt = await decryptSecretWithEnv(m.jwt_prev_secret_encrypted, m.jwt_prev_secret_iv, env);
        const prevBindingName = `PROXY_JWT_PREV_SECRET_${m.id.replace(/[^a-zA-Z0-9]/g, '_').toUpperCase()}`;
        gatewayPolicy.jwtPreviousSecretBinding = prevBindingName;
        secretBindings.push({
          type: 'secret_text',
          name: prevBindingName,
          text: decryptedPrevJwt,
        });
      } catch (err) {
        const reason = redactSecrets(err instanceof Error ? err.message : 'Decryption failed');
        throw new Error(
          `Failed to decrypt previous JWT secret for proxy mapping "${m.public_hostname}" (${m.id}): ${reason}`
        );
      }
    }

    const mappingUpdatedAt = m.updated_at || new Date().toISOString();
    bindingMap[m.public_hostname] = {
      mappingId: m.id,
      organizationId,
      upstreamUrl: m.upstream_worker_url,
      status: m.status,
      updatedAt: mappingUpdatedAt,
      headerPolicy: policy,
      gatewayPolicy,
    };

    if (m.status === 'active') {
      const kvNamespaces = getProxyKvNamespaces(env);
      let attemptedTtl: number | undefined;
      try {
        const timings = resolveProxyCacheTimings(env);
        attemptedTtl = timings.kvExpirationTtlSeconds;
        const cacheNow = new Date();
        const cacheExpiresAt = new Date(
          cacheNow.getTime() + timings.refreshIntervalSeconds * 1000
        ).toISOString();
        const kvPayload = JSON.stringify({
          mappingId: m.id,
          organizationId,
          publicHostname: m.public_hostname,
          upstreamUrl: m.upstream_worker_url,
          upstreamHostname: new URL(m.upstream_worker_url).hostname,
          status: m.status,
          headerPolicy: policy,
          gatewayPolicy,
          source: 'd1',
          updatedAt: mappingUpdatedAt,
          cachedAt: cacheNow.toISOString(),
          cacheExpiresAt,
        });
        await Promise.all(
          kvNamespaces.map((kv) =>
            putKvWithValidatedTtl(
              kv,
              getProxyKvKey(m.public_hostname),
              kvPayload,
              timings.kvExpirationTtlSeconds,
              `proxy cache sync for "${m.public_hostname}"`
            )
          )
        );
      } catch (kvErr) {
        const safeErr = redactSecrets(kvErr instanceof Error ? kvErr.message : 'KV write error');
        let invErrorMsg = '';
        try {
          await invalidateProxyHostnameCache(env, [m.public_hostname], {
            mappingId: m.id,
            organizationId,
            status: 'disabled',
          });
        } catch (invErr) {
          invErrorMsg = `; fallback invalidation also failed: ${redactSecrets(invErr instanceof Error ? invErr.message : 'unknown')}`;
        }
        console.error('[Proxy Cache Sync Error]', {
          hostname: m.public_hostname,
          mappingId: m.id,
          organizationId,
          expirationTtl: attemptedTtl,
          error: safeErr,
          fallbackInvalidationError: invErrorMsg || undefined,
        });
        throw new Error(
          `Failed to synchronize proxy cache for "${m.public_hostname}": ${safeErr}${invErrorMsg}`
        );
      }
    } else {
      await invalidateProxyHostnameCache(env, [m.public_hostname], {
        mappingId: m.id,
        organizationId,
        status: m.status,
      });
    }
  }

  const bundle = buildPrimaryProxyWorkerModules();
  const baseBindings: Array<Record<string, unknown>> = [
    {
      type: 'plain_text',
      name: 'PROXY_MAPPINGS_JSON',
      text: JSON.stringify(bindingMap),
    },
    {
      type: 'plain_text',
      name: 'ENVIRONMENT',
      text: env.ENVIRONMENT || 'production',
    },
    {
      type: 'plain_text',
      name: 'RATE_LIMIT_STRICT',
      text: env.RATE_LIMIT_STRICT === 'false' ? 'false' : 'true',
    },
    {
      type: 'durable_object_namespace',
      name: 'RATE_LIMITER_DO',
      class_name: 'RateLimiterDurableObject',
    },
    ...secretBindings,
  ];

  let uploadRes: { id: string; etag?: string; rayId?: string; status: number };
  try {
    uploadRes = await cf.uploadWorkerModule(
      token,
      primaryAccount.cf_account_id,
      proxyWorkerScriptName,
      {
        main_module: bundle.mainModule,
        compatibility_date: '2025-02-01',
        compatibility_flags: ['nodejs_compat'],
        observability: { enabled: true },
        bindings: baseBindings,
        migrations: {
          new_tag: 'v1',
          new_sqlite_classes: ['RateLimiterDurableObject'],
        },
      },
      bundle.files
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message.toLowerCase() : '';
    const isAlreadyMigratedError =
      err instanceof CloudflareApiException &&
      (err.status === 400 || err.status === 409 || err.status === 412) &&
      (msg.includes('migration') ||
        msg.includes('precondition') ||
        msg.includes('already') ||
        msg.includes('new_tag') ||
        msg.includes('tag') ||
        msg.includes('actor'));
    if (!isAlreadyMigratedError) {
      throw err;
    }
    // Retry upload with RATE_LIMITER_DO binding preserved once migration tag v1 already exists
    uploadRes = await cf.uploadWorkerModule(
      token,
      primaryAccount.cf_account_id,
      proxyWorkerScriptName,
      {
        main_module: bundle.mainModule,
        compatibility_date: '2025-02-01',
        compatibility_flags: ['nodejs_compat'],
        observability: { enabled: true },
        bindings: baseBindings,
      },
      bundle.files
    );
  }

  return { deployed: true, etag: uploadRes.etag, rateLimitMode: 'durable-object-atomic' };
}

function classifyOriginProbeFailure(
  status: number | null,
  errorMessage: string | null
): ProxyFailureCategory | null {
  if (status !== null && status >= 200 && status < 500) {
    return null;
  }
  const msg = (errorMessage || '').toLowerCase();
  if (msg.includes('timeout') || msg.includes('timed out') || msg.includes('abort')) {
    return 'origin_timeout';
  }
  if (status !== null && status >= 500) {
    return 'origin_http_5xx';
  }
  return 'origin_unavailable';
}

export async function probeUpstreamHealth(
  env: WorkerEnv,
  upstreamWorkerUrl: string,
  healthCheckPath = '/'
): Promise<{
  healthy: boolean;
  status: number | null;
  latencyMs: number;
  error: string | null;
  failureCategory: ProxyFailureCategory | null;
}> {
  const valid = validateUpstreamUrl(upstreamWorkerUrl, { allowCustomHttpsOrigin: true });
  if (!valid.valid || !valid.normalizedUrl || !valid.hostname) {
    return {
      healthy: false,
      status: null,
      latencyMs: 0,
      error: valid.error || 'Invalid upstream Worker URL',
      failureCategory: 'origin_unavailable',
    };
  }

  const safePath = healthCheckPath.startsWith('/') ? healthCheckPath : `/${healthCheckPath}`;
  const targetUrl = `${valid.normalizedUrl}${safePath}`;
  const targetCheck = validateUpstreamUrl(targetUrl, { allowCustomHttpsOrigin: true });
  if (!targetCheck.valid || !targetCheck.hostname) {
    return {
      healthy: false,
      status: null,
      latencyMs: 0,
      error: targetCheck.error || 'Invalid upstream health probe destination',
      failureCategory: 'origin_unavailable',
    };
  }

  const startedAt = Date.now();
  try {
    const { response: res } = await safeOutboundFetch(targetUrl, {
      method: 'GET',
      timeoutMs: 8000,
      allowRedirects: false,
      fetchImpl: env.fetchImpl,
      dnsLookup: env.dnsLookup,
      validateUrl: (u) => validateUpstreamUrl(u, { allowCustomHttpsOrigin: true }),
    });
    const latencyMs = Date.now() - startedAt;
    const healthy = res.status >= 200 && res.status < 500;
    const error = healthy ? null : `Upstream returned HTTP ${res.status}`;
    return {
      healthy,
      status: res.status,
      latencyMs,
      error,
      failureCategory: classifyOriginProbeFailure(res.status, error),
    };
  } catch (err) {
    const latencyMs = Date.now() - startedAt;
    const safeError = redactSecrets(err instanceof Error ? err.message : 'Upstream health check failed');
    return {
      healthy: false,
      status: null,
      latencyMs,
      error: safeError,
      failureCategory: classifyOriginProbeFailure(null, safeError),
    };
  }
}

export async function createProxyMapping(
  env: WorkerEnv,
  input: {
    organizationId: string;
    userId: string;
    primaryCloudflareAccountId: string;
    primaryZoneId: string;
    proxyWorkerScriptName: string;
    publicHostname: string;
    routePattern?: string;
    secondaryCloudflareAccountId: string;
    secondaryWorkerScriptName: string;
    workerProjectId?: string | null;
    upstreamWorkerUrl?: string;
    allowCustomHttpsOrigin?: boolean;
    healthCheckPath?: string;
    headerPolicy?: Partial<HeaderForwardPolicy>;
    gatewayPolicy?: GatewayPolicyInput;
    allowTakeoverExistingRoute?: boolean;
    autoCreateDnsRecord?: boolean;
  }
) {
  const publicHostname = normalizeHostname(input.publicHostname);
  if (!isValidPublicHostname(publicHostname)) {
    throw new Error('Public hostname must be a valid DNS hostname (no wildcards, protocols, or paths).');
  }

  const [primaryAccount, secondaryAccount] = await Promise.all([
    getConnectedOrgAccount(env, input.organizationId, input.primaryCloudflareAccountId, 'Primary'),
    getConnectedOrgAccount(env, input.organizationId, input.secondaryCloudflareAccountId, 'Secondary'),
  ]);

  const primaryToken = await resolveAccountToken(env, primaryAccount);
  const secondaryToken = await resolveAccountToken(env, secondaryAccount);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

  const zone = await cf.getZone(primaryToken, input.primaryZoneId);
  if (!zone || !zone.name) {
    throw new Error('Selected Primary Zone was not found in the Primary Cloudflare account.');
  }
  if (!validateHostnameBelongsToZone(publicHostname, zone.name)) {
    throw new Error(`Public hostname "${publicHostname}" does not belong to zone "${zone.name}".`);
  }

  const existingHostname = await env.DB.prepare(
    `SELECT id FROM worker_proxy_mappings WHERE organization_id = ? AND public_hostname = ?`
  )
    .bind(input.organizationId, publicHostname)
    .first<{ id: string }>();

  if (existingHostname) {
    throw new Error(`A Worker Proxy mapping already exists for hostname "${publicHostname}".`);
  }

  let resolvedUpstreamUrl = input.upstreamWorkerUrl?.trim() || '';
  if (!resolvedUpstreamUrl) {
    const [sub, scriptSub] = await Promise.all([
      cf.getAccountWorkersSubdomain(secondaryToken, secondaryAccount.cf_account_id),
      cf.getScriptSubdomain(secondaryToken, secondaryAccount.cf_account_id, input.secondaryWorkerScriptName),
    ]);
    if (!sub) {
      throw new Error(
        `Secondary account "${secondaryAccount.account_name}" does not have a workers.dev subdomain configured.`
      );
    }
    if (!scriptSub.enabled) {
      throw new Error(
        `Worker "${input.secondaryWorkerScriptName}" does not have workers.dev enabled. Enable its workers.dev route first or provide a custom HTTPS origin.`
      );
    }
    resolvedUpstreamUrl = `https://${input.secondaryWorkerScriptName}.${sub}.workers.dev`;
  }

  const upstreamCheck = validateUpstreamUrl(resolvedUpstreamUrl, {
    allowCustomHttpsOrigin: Boolean(input.allowCustomHttpsOrigin),
  });
  if (!upstreamCheck.valid || !upstreamCheck.normalizedUrl || !upstreamCheck.hostname) {
    throw new Error(upstreamCheck.error || 'Invalid upstream Worker URL');
  }
  if (!env.fetchImpl && !upstreamCheck.hostname.endsWith('.workers.dev')) {
    await resolveAndValidateUpstreamDns(upstreamCheck.hostname, { enforceDnsResolution: true });
  }

  const routePattern = (input.routePattern?.trim() || deriveDefaultWildcardPattern(publicHostname, zone.name)).toLowerCase();
  if (!hostnameMatchesRoutePattern(publicHostname, routePattern)) {
    throw new Error(
      `Public hostname "${publicHostname}" does not match Worker Route pattern "${routePattern}".`
    );
  }

  const existingZoneRoutes = await cf.listWorkerRoutes(primaryToken, zone.id);
  const matchingRoute = existingZoneRoutes.find((r) => r.pattern.toLowerCase() === routePattern);
  if (
    matchingRoute &&
    matchingRoute.script &&
    matchingRoute.script !== input.proxyWorkerScriptName &&
    !input.allowTakeoverExistingRoute
  ) {
    throw new Error(
      `Wildcard route "${routePattern}" already exists in zone "${zone.name}" pointing to Worker "${matchingRoute.script}". Enable route takeover or use that script name.`
    );
  }

  const headerPolicy: HeaderForwardPolicy = {
    forwardAuthorization: Boolean(input.headerPolicy?.forwardAuthorization),
    forwardCookies: Boolean(input.headerPolicy?.forwardCookies),
    addForwardedHost: input.headerPolicy?.addForwardedHost !== false,
  };
  const persistedGateway = await prepareGatewayPolicyPersistence(env, input.gatewayPolicy);
  const healthCheckPath = (input.healthCheckPath || '/').trim() || '/';
  const now = new Date().toISOString();
  const mappingId = generateUuid();

  await env.DB.prepare(
    `INSERT INTO worker_proxy_mappings (
      id, organization_id, primary_cloudflare_account_id, primary_zone_id, primary_zone_name,
      proxy_worker_script_name, public_hostname, route_pattern, route_id, route_status,
      secondary_cloudflare_account_id, worker_project_id, secondary_worker_script_name,
      upstream_worker_url, status, operation_status, health_status, health_check_path,
      header_policy_json, gateway_policy_json, jwt_secret_encrypted, jwt_secret_iv,
      created_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, 'pending', 'Validating', 'unknown', ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      mappingId,
      input.organizationId,
      primaryAccount.id,
      zone.id,
      zone.name,
      input.proxyWorkerScriptName,
      publicHostname,
      routePattern,
      matchingRoute?.id ?? null,
      secondaryAccount.id,
      input.workerProjectId ?? null,
      input.secondaryWorkerScriptName,
      upstreamCheck.normalizedUrl,
      healthCheckPath,
      JSON.stringify(headerPolicy),
      persistedGateway.gatewayPolicyJson,
      persistedGateway.jwtSecretEncrypted,
      persistedGateway.jwtSecretIv,
      input.userId,
      now,
      now
    )
    .run();

  const opId = await createProxyOperation(env, {
    organizationId: input.organizationId,
    mappingId,
    action: 'create',
    userId: input.userId,
  });

  const steps: ProxyOperationStep[] = [
    {
      step: 'Validating',
      status: 'completed',
      message: `Validated Primary zone "${zone.name}", Secondary Worker "${input.secondaryWorkerScriptName}", and HTTPS upstream.`,
      timestamp: now,
    },
  ];
  const createdResources: { routeCreatedId?: string; dnsRecordCreatedId?: string } = {};

  try {
    // Step: Deploying Proxy Worker
    await updateProxyOperation(env, {
      opId,
      mappingId,
      operationStatus: 'Deploying Proxy',
      steps,
    });

    await env.DB.prepare(`UPDATE worker_proxy_mappings SET status = 'active' WHERE id = ?`)
      .bind(mappingId)
      .run();

    await syncPrimaryProxyWorkerDeployment(
      env,
      input.organizationId,
      primaryAccount,
      input.proxyWorkerScriptName
    );
    steps.push({
      step: 'Deploying Proxy',
      status: 'completed',
      message: `Deployed/updated Proxy Worker "${input.proxyWorkerScriptName}" in Primary Account "${primaryAccount.account_name}".`,
      timestamp: new Date().toISOString(),
    });

    // Step: Configuring Route
    await updateProxyOperation(env, {
      opId,
      mappingId,
      operationStatus: 'Configuring Route',
      steps,
    });

    let finalRouteId = matchingRoute?.id ?? null;
    if (!matchingRoute) {
      const createdRoute = await cf.createWorkerRoute(
        primaryToken,
        zone.id,
        routePattern,
        input.proxyWorkerScriptName
      );
      finalRouteId = createdRoute.id;
      createdResources.routeCreatedId = createdRoute.id;
    } else if (matchingRoute.script !== input.proxyWorkerScriptName) {
      const updatedRoute = await cf.updateWorkerRoute(
        primaryToken,
        zone.id,
        matchingRoute.id,
        routePattern,
        input.proxyWorkerScriptName
      );
      finalRouteId = updatedRoute.id;
    }

    if (finalRouteId) {
      await env.DB.prepare(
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
          generateUuid(),
          input.organizationId,
          primaryAccount.id,
          zone.id,
          zone.name,
          finalRouteId,
          routePattern,
          input.proxyWorkerScriptName,
          now,
          now
        )
        .run();
    }

    steps.push({
      step: 'Configuring Route',
      status: 'completed',
      message: matchingRoute
        ? `Bound to wildcard Worker Route "${routePattern}" (${finalRouteId}).`
        : `Created wildcard Worker Route "${routePattern}" (${finalRouteId}).`,
      timestamp: new Date().toISOString(),
    });

    // Step: Configuring DNS (inspect or optionally create proxied record)
    await updateProxyOperation(env, {
      opId,
      mappingId,
      operationStatus: 'Configuring DNS',
      steps,
      createdResources,
    });

    const dnsCheck = await inspectZoneDnsForHostname(
      env,
      input.organizationId,
      primaryAccount.id,
      zone.id,
      publicHostname
    ).catch(() => ({
      inspected: false,
      permissionGranted: false,
      hasProxiedRecord: false,
      guidance: 'DNS check skipped due to token permissions.',
    }));

    if (input.autoCreateDnsRecord && dnsCheck.permissionGranted && !dnsCheck.hasProxiedRecord) {
      const dnsRes = await createProxiedDnsRecord(env, input.organizationId, primaryAccount.id, zone.id, {
        hostname: publicHostname,
        type: 'A',
        content: '192.0.2.1',
      });
      createdResources.dnsRecordCreatedId = dnsRes.record.id;
      steps.push({
        step: 'Configuring DNS',
        status: 'completed',
        message: `Created proxied A record for ${publicHostname}.`,
        timestamp: new Date().toISOString(),
      });
    } else {
      steps.push({
        step: 'Configuring DNS',
        status: dnsCheck.hasProxiedRecord ? 'completed' : 'skipped',
        message: dnsCheck.guidance,
        timestamp: new Date().toISOString(),
      });
    }

    // Step: Verifying upstream & mapping resolution
    await updateProxyOperation(env, {
      opId,
      mappingId,
      operationStatus: 'Verifying',
      steps,
      createdResources,
    });

    const health = await probeUpstreamHealth(env, upstreamCheck.normalizedUrl, healthCheckPath);
    const completedAt = new Date().toISOString();

    await recordHealthCheckHistory(env, {
      organizationId: input.organizationId,
      mappingId,
      healthStatus: health.healthy ? 'healthy' : 'unhealthy',
      httpStatus: health.status,
      latencyMs: health.latencyMs,
      errorMessage: health.error,
    });

    steps.push({
      step: 'Verifying',
      status: 'completed',
      message: health.healthy
        ? `Upstream health check passed (HTTP ${health.status}, ${health.latencyMs}ms).`
        : `Mapping deployed; initial upstream health check reported unhealthy (${health.error || `HTTP ${health.status}`}).`,
      timestamp: completedAt,
    });

    await env.DB.prepare(
      `UPDATE worker_proxy_mappings SET
        route_id = ?,
        route_status = 'active',
        status = 'active',
        operation_status = 'Active',
        health_status = ?,
        last_health_check_at = ?,
        last_health_latency_ms = ?,
        last_health_error = ?,
        deployment_step_error = NULL,
        updated_at = ?
      WHERE id = ?`
    )
      .bind(
        finalRouteId,
        health.healthy ? 'healthy' : 'unhealthy',
        completedAt,
        health.latencyMs,
        health.error,
        completedAt,
        mappingId
      )
      .run();

    await updateProxyOperation(env, {
      opId,
      mappingId,
      operationStatus: 'Active',
      steps,
      createdResources,
      completed: true,
    });

    await env.DB.prepare(
      `UPDATE account_worker_inventory SET proxy_status = 'proxied', updated_at = ?
       WHERE organization_id = ? AND cloudflare_account_id = ? AND script_name = ?`
    )
      .bind(completedAt, input.organizationId, secondaryAccount.id, input.secondaryWorkerScriptName)
      .run();

    return {
      mappingId,
      operationId: opId,
      publicHostname,
      routePattern,
      routeId: finalRouteId,
      upstreamWorkerUrl: upstreamCheck.normalizedUrl,
      status: 'active',
      operationStatus: 'Active' as ProxyOperationStatus,
      routeStatus: 'active',
      health,
      steps,
      dnsGuidance: dnsCheck.guidance,
    };
  } catch (err) {
    const safeError = redactSecrets(
      err instanceof CloudflareApiException
        ? `${err.message} (Cloudflare HTTP ${err.status})`
        : err instanceof Error
          ? err.message
          : 'Failed to configure Worker Proxy'
    );

    steps.push({
      step: 'Failed',
      status: 'failed',
      message: safeError,
      timestamp: new Date().toISOString(),
    });

    await env.DB.prepare(
      `UPDATE worker_proxy_mappings SET
        status = 'error',
        operation_status = 'Failed',
        route_status = 'error',
        deployment_step_error = ?,
        updated_at = ?
      WHERE id = ?`
    )
      .bind(safeError, new Date().toISOString(), mappingId)
      .run();

    await updateProxyOperation(env, {
      opId,
      mappingId,
      operationStatus: 'Failed',
      steps,
      createdResources,
      errorMessage: safeError,
      completed: true,
    });

    let finalError = safeError;
    try {
      await invalidateProxyHostnameCache(env, [publicHostname], {
        mappingId,
        organizationId: input.organizationId,
        status: 'error',
      });
    } catch (invErr) {
      finalError = `${safeError} (Cache invalidation warning: ${redactSecrets(invErr instanceof Error ? invErr.message : 'failed')})`;
    }

    throw new Error(finalError);
  }
}

export async function getProxyMappingDetails(
  env: WorkerEnv,
  organizationId: string,
  mappingId: string
) {
  const row = await env.DB.prepare(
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
     WHERE m.id = ? AND m.organization_id = ?`
  )
    .bind(mappingId, organizationId)
    .first<Record<string, unknown>>();

  if (!row) {
    throw new Error('Proxy mapping not found.');
  }

  const [operations, healthChecks, metricsRow] = await Promise.all([
    env.DB.prepare(
      `SELECT id, action, operation_status, steps_json, created_resources_json, error_message, started_at, completed_at, created_at
       FROM worker_proxy_operations
       WHERE mapping_id = ? AND organization_id = ?
       ORDER BY created_at DESC
       LIMIT 20`
    )
      .bind(mappingId, organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT id, health_status, http_status, latency_ms, error_message, failure_category, diagnostics_json, checked_at
       FROM worker_proxy_health_checks
       WHERE mapping_id = ? AND organization_id = ?
       ORDER BY checked_at DESC
       LIMIT 25`
    )
      .bind(mappingId, organizationId)
      .all<Record<string, unknown>>(),
    env.DB.prepare(
      `SELECT
        COUNT(*) AS totalRequests,
        SUM(CASE WHEN response_status < 400 AND error_category IS NULL THEN 1 ELSE 0 END) AS successfulRequests,
        SUM(CASE WHEN response_status >= 400 OR error_category IS NOT NULL THEN 1 ELSE 0 END) AS failedRequests,
        AVG(latency_ms) AS avgLatencyMs
       FROM worker_proxy_logs
       WHERE mapping_id = ? AND organization_id = ?`
    )
      .bind(mappingId, organizationId)
      .first<Record<string, number | null>>(),
  ]);

  const sanitizedGatewayPolicy = sanitizeGatewayPolicyForApi(
    typeof row.gateway_policy_json === 'string' ? row.gateway_policy_json : null,
    Boolean(row.jwt_secret_encrypted),
    Boolean(row.jwt_prev_secret_encrypted)
  );
  const {
    jwt_secret_encrypted: _enc,
    jwt_secret_iv: _iv,
    jwt_prev_secret_encrypted: _prevEnc,
    jwt_prev_secret_iv: _prevIv,
    ...safeRow
  } = row;

  let parsedLastDiagnostics: ProxyDiagnosticsReport | null = null;
  if (typeof row.last_health_diagnostics_json === 'string' && row.last_health_diagnostics_json) {
    try {
      parsedLastDiagnostics = JSON.parse(row.last_health_diagnostics_json) as ProxyDiagnosticsReport;
    } catch {
      parsedLastDiagnostics = null;
    }
  }

  return {
    mapping: {
      ...safeRow,
      headerPolicy: JSON.parse(String(row.header_policy_json || '{}')),
      gatewayPolicy: sanitizedGatewayPolicy,
      lastHealthDiagnostics: parsedLastDiagnostics,
    },
    operations: operations.results.map((o) => ({
      ...o,
      steps: JSON.parse(String(o.steps_json || '[]')),
      createdResources: JSON.parse(String(o.created_resources_json || '{}')),
    })),
    healthChecks: healthChecks.results.map((hc) => {
      let parsedDiagnostics: ProxyDiagnosticsReport | null = null;
      if (typeof hc.diagnostics_json === 'string' && hc.diagnostics_json) {
        try {
          parsedDiagnostics = JSON.parse(hc.diagnostics_json) as ProxyDiagnosticsReport;
        } catch {
          parsedDiagnostics = null;
        }
      }
      return {
        ...hc,
        diagnostics: parsedDiagnostics,
      };
    }),
    metrics: {
      totalRequests: metricsRow?.totalRequests ?? 0,
      successfulRequests: metricsRow?.successfulRequests ?? 0,
      failedRequests: metricsRow?.failedRequests ?? 0,
      avgLatencyMs: metricsRow?.avgLatencyMs ? Math.round(metricsRow.avgLatencyMs) : 0,
    },
  };
}

export async function updateProxyMapping(
  env: WorkerEnv,
  organizationId: string,
  mappingId: string,
  patch: {
    status?: 'active' | 'disabled';
    publicHostname?: string;
    secondaryCloudflareAccountId?: string;
    secondaryWorkerScriptName?: string;
    upstreamWorkerUrl?: string;
    allowCustomHttpsOrigin?: boolean;
    healthCheckPath?: string;
    headerPolicy?: Partial<HeaderForwardPolicy>;
    gatewayPolicy?: GatewayPolicyInput;
    userId?: string | null;
  }
) {
  const existing = await env.DB.prepare(
    `SELECT * FROM worker_proxy_mappings WHERE id = ? AND organization_id = ?`
  )
    .bind(mappingId, organizationId)
    .first<ProxyMappingRow>();

  if (!existing) {
    throw new Error('Proxy mapping not found.');
  }

  let nextHostname = existing.public_hostname;
  if (patch.publicHostname && normalizeHostname(patch.publicHostname) !== existing.public_hostname) {
    const clean = normalizeHostname(patch.publicHostname);
    if (!validateHostnameBelongsToZone(clean, existing.primary_zone_name)) {
      throw new Error(`Hostname "${clean}" does not belong to zone "${existing.primary_zone_name}".`);
    }
    if (!hostnameMatchesRoutePattern(clean, existing.route_pattern)) {
      throw new Error(`Hostname "${clean}" does not match existing route pattern "${existing.route_pattern}".`);
    }
    const duplicate = await env.DB.prepare(
      `SELECT id FROM worker_proxy_mappings WHERE organization_id = ? AND public_hostname = ? AND id != ?`
    )
      .bind(organizationId, clean, mappingId)
      .first<{ id: string }>();
    if (duplicate) {
      throw new Error(`Another mapping already uses hostname "${clean}".`);
    }
    nextHostname = clean;
  }

  let nextSecondaryAccountId = existing.secondary_cloudflare_account_id;
  let nextSecondaryScript = existing.secondary_worker_script_name;
  let nextUpstream = existing.upstream_worker_url;

  const secondaryChanged =
    (patch.secondaryCloudflareAccountId &&
      patch.secondaryCloudflareAccountId !== existing.secondary_cloudflare_account_id) ||
    (patch.secondaryWorkerScriptName &&
      patch.secondaryWorkerScriptName !== existing.secondary_worker_script_name);

  if (secondaryChanged) {
    nextSecondaryAccountId = patch.secondaryCloudflareAccountId || existing.secondary_cloudflare_account_id;
    nextSecondaryScript = patch.secondaryWorkerScriptName || existing.secondary_worker_script_name;
    const secAcct = await getConnectedOrgAccount(env, organizationId, nextSecondaryAccountId, 'Secondary');

    if (!patch.upstreamWorkerUrl) {
      const secToken = await resolveAccountToken(env, secAcct);
      const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });
      const [sub, scriptSub] = await Promise.all([
        cf.getAccountWorkersSubdomain(secToken, secAcct.cf_account_id),
        cf.getScriptSubdomain(secToken, secAcct.cf_account_id, nextSecondaryScript),
      ]);
      if (!sub || !scriptSub.enabled) {
        throw new Error(
          `Worker "${nextSecondaryScript}" in "${secAcct.account_name}" does not have workers.dev enabled. Enable workers.dev or specify an explicit HTTPS upstream URL.`
        );
      }
      nextUpstream = `https://${nextSecondaryScript}.${sub}.workers.dev`;
    }
  }

  if (patch.upstreamWorkerUrl) {
    const check = validateUpstreamUrl(patch.upstreamWorkerUrl, {
      allowCustomHttpsOrigin: Boolean(patch.allowCustomHttpsOrigin),
    });
    if (!check.valid || !check.normalizedUrl || !check.hostname) {
      throw new Error(check.error || 'Invalid upstream URL');
    }
    if (!env.fetchImpl && !check.hostname.endsWith('.workers.dev')) {
      await resolveAndValidateUpstreamDns(check.hostname, { enforceDnsResolution: true });
    }
    nextUpstream = check.normalizedUrl;
  }

  // Validate new target upstream before activating if upstream changed and status will be active
  const nextStatus = patch.status ?? existing.status;
  if ((patch.upstreamWorkerUrl || secondaryChanged) && nextStatus === 'active') {
    const allowCustomOnActivate = patch.upstreamWorkerUrl
      ? Boolean(patch.allowCustomHttpsOrigin)
      : !nextUpstream.toLowerCase().includes('.workers.dev') && Boolean(patch.allowCustomHttpsOrigin);
    const check = validateUpstreamUrl(nextUpstream, { allowCustomHttpsOrigin: allowCustomOnActivate });
    if (!check.valid) {
      throw new Error(check.error || 'Upstream URL failed validation');
    }
  }

  const currentPolicy = JSON.parse(existing.header_policy_json || '{}') as Partial<HeaderForwardPolicy>;
  const nextPolicy: HeaderForwardPolicy = {
    forwardAuthorization:
      patch.headerPolicy?.forwardAuthorization ?? Boolean(currentPolicy.forwardAuthorization),
    forwardCookies: patch.headerPolicy?.forwardCookies ?? Boolean(currentPolicy.forwardCookies),
    addForwardedHost:
      patch.headerPolicy?.addForwardedHost ?? currentPolicy.addForwardedHost !== false,
  };

  const persistedGateway = await prepareGatewayPolicyPersistence(
    env,
    patch.gatewayPolicy,
    existing.gateway_policy_json,
    existing.jwt_secret_encrypted,
    existing.jwt_secret_iv,
    existing.jwt_prev_secret_encrypted,
    existing.jwt_prev_secret_iv
  );

  const nextHealthPath = patch.healthCheckPath?.trim() || existing.health_check_path;
  const nextOpStatus: ProxyOperationStatus =
    nextStatus === 'active' ? 'Active' : nextStatus === 'disabled' ? 'Disabled' : 'Failed';
  const now = new Date().toISOString();

  await env.DB.prepare(
    `UPDATE worker_proxy_mappings SET
      public_hostname = ?,
      secondary_cloudflare_account_id = ?,
      secondary_worker_script_name = ?,
      status = ?,
      operation_status = ?,
      upstream_worker_url = ?,
      health_check_path = ?,
      header_policy_json = ?,
      gateway_policy_json = ?,
      jwt_secret_encrypted = ?,
      jwt_secret_iv = ?,
      jwt_prev_secret_encrypted = ?,
      jwt_prev_secret_iv = ?,
      updated_at = ?
     WHERE id = ? AND organization_id = ?`
  )
    .bind(
      nextHostname,
      nextSecondaryAccountId,
      nextSecondaryScript,
      nextStatus,
      nextOpStatus,
      nextUpstream,
      nextHealthPath,
      JSON.stringify(nextPolicy),
      persistedGateway.gatewayPolicyJson,
      persistedGateway.jwtSecretEncrypted,
      persistedGateway.jwtSecretIv,
      persistedGateway.jwtPrevSecretEncrypted,
      persistedGateway.jwtPrevSecretIv,
      now,
      mappingId,
      organizationId
    )
    .run();

  if (nextHostname !== existing.public_hostname) {
    await invalidateProxyHostnameCache(env, [existing.public_hostname], {
      mappingId,
      organizationId,
      deleted: true,
    });
    await invalidateProxyHostnameCache(env, [nextHostname], {
      mappingId,
      organizationId,
      status: nextStatus,
    });
  } else {
    await invalidateProxyHostnameCache(env, [existing.public_hostname], {
      mappingId,
      organizationId,
      status: nextStatus,
    });
  }

  const primaryAccount = await getConnectedOrgAccount(
    env,
    organizationId,
    existing.primary_cloudflare_account_id,
    'Primary'
  );

  try {
    await syncPrimaryProxyWorkerDeployment(
      env,
      organizationId,
      primaryAccount,
      existing.proxy_worker_script_name
    );
  } catch (syncErr) {
    let cleanupWarning = '';
    try {
      await env.DB.prepare(
        `UPDATE worker_proxy_mappings SET
          public_hostname = ?,
          secondary_cloudflare_account_id = ?,
          secondary_worker_script_name = ?,
          status = ?,
          operation_status = ?,
          upstream_worker_url = ?,
          health_check_path = ?,
          header_policy_json = ?,
          gateway_policy_json = ?,
          jwt_secret_encrypted = ?,
          jwt_secret_iv = ?,
          jwt_prev_secret_encrypted = ?,
          jwt_prev_secret_iv = ?,
          updated_at = ?
         WHERE id = ? AND organization_id = ?`
      )
        .bind(
          existing.public_hostname,
          existing.secondary_cloudflare_account_id,
          existing.secondary_worker_script_name,
          existing.status,
          existing.operation_status || (existing.status === 'active' ? 'Active' : 'Disabled'),
          existing.upstream_worker_url,
          existing.health_check_path,
          existing.header_policy_json,
          existing.gateway_policy_json ?? null,
          existing.jwt_secret_encrypted ?? null,
          existing.jwt_secret_iv ?? null,
          existing.jwt_prev_secret_encrypted ?? null,
          existing.jwt_prev_secret_iv ?? null,
          existing.updated_at,
          mappingId,
          organizationId
        )
        .run();

      if (nextHostname !== existing.public_hostname) {
        await invalidateProxyHostnameCache(env, [nextHostname], {
          mappingId,
          organizationId,
          deleted: true,
        });
      }
      await invalidateProxyHostnameCache(env, [existing.public_hostname], {
        mappingId,
        organizationId,
        status: existing.status,
      });
    } catch (invErr) {
      cleanupWarning = ` (Rollback warning: ${redactSecrets(invErr instanceof Error ? invErr.message : 'failed')})`;
    }
    const baseMsg = redactSecrets(syncErr instanceof Error ? syncErr.message : 'Failed to sync proxy deployment');
    throw new Error(`${baseMsg}${cleanupWarning}`);
  }

  const opId = await createProxyOperation(env, {
    organizationId,
    mappingId,
    action: patch.status === 'active' ? 'enable' : patch.status === 'disabled' ? 'disable' : 'update',
    userId: patch.userId ?? null,
  });
  await updateProxyOperation(env, {
    opId,
    mappingId,
    operationStatus: nextOpStatus,
    steps: [
      {
        step: nextOpStatus,
        status: 'completed',
        message: `Updated mapping "${nextHostname}" -> "${nextUpstream}" (${nextStatus}).`,
        timestamp: now,
      },
    ],
    completed: true,
  });

  return {
    mappingId,
    publicHostname: nextHostname,
    status: nextStatus,
    operationStatus: nextOpStatus,
    upstreamWorkerUrl: nextUpstream,
    headerPolicy: nextPolicy,
    gatewayPolicy: sanitizeGatewayPolicyForApi(
      persistedGateway.gatewayPolicyJson,
      Boolean(persistedGateway.jwtSecretEncrypted),
      Boolean(persistedGateway.jwtPrevSecretEncrypted)
    ),
  };
}

export async function retryFailedProxyMapping(
  env: WorkerEnv,
  organizationId: string,
  mappingId: string,
  userId: string
) {
  const existing = await env.DB.prepare(
    `SELECT * FROM worker_proxy_mappings WHERE id = ? AND organization_id = ?`
  )
    .bind(mappingId, organizationId)
    .first<ProxyMappingRow>();

  if (!existing) throw new Error('Proxy mapping not found.');
  if (existing.status !== 'error' && existing.operation_status !== 'Failed') {
    throw new Error('Only failed proxy mappings can be retried.');
  }

  const primaryAccount = await getConnectedOrgAccount(
    env,
    organizationId,
    existing.primary_cloudflare_account_id,
    'Primary'
  );
  const primaryToken = await resolveAccountToken(env, primaryAccount);
  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });

  const opId = await createProxyOperation(env, {
    organizationId,
    mappingId,
    action: 'retry',
    userId,
  });

  const steps: ProxyOperationStep[] = [];
  try {
    await env.DB.prepare(`UPDATE worker_proxy_mappings SET status = 'active' WHERE id = ?`)
      .bind(mappingId)
      .run();

    await syncPrimaryProxyWorkerDeployment(
      env,
      organizationId,
      primaryAccount,
      existing.proxy_worker_script_name
    );
    steps.push({
      step: 'Deploying Proxy',
      status: 'completed',
      message: `Synced Primary Proxy Worker "${existing.proxy_worker_script_name}".`,
      timestamp: new Date().toISOString(),
    });

    const zoneRoutes = await cf.listWorkerRoutes(primaryToken, existing.primary_zone_id);
    let route = zoneRoutes.find((r) => r.pattern.toLowerCase() === existing.route_pattern.toLowerCase());
    if (!route) {
      route = await cf.createWorkerRoute(
        primaryToken,
        existing.primary_zone_id,
        existing.route_pattern,
        existing.proxy_worker_script_name
      );
    }

    const health = await probeUpstreamHealth(env, existing.upstream_worker_url, existing.health_check_path);
    const now = new Date().toISOString();
    await recordHealthCheckHistory(env, {
      organizationId,
      mappingId,
      healthStatus: health.healthy ? 'healthy' : 'unhealthy',
      httpStatus: health.status,
      latencyMs: health.latencyMs,
      errorMessage: health.error,
    });

    await env.DB.prepare(
      `UPDATE worker_proxy_mappings SET
        route_id = ?,
        route_status = 'active',
        status = 'active',
        operation_status = 'Active',
        health_status = ?,
        last_health_check_at = ?,
        last_health_latency_ms = ?,
        last_health_error = ?,
        deployment_step_error = NULL,
        updated_at = ?
       WHERE id = ?`
    )
      .bind(
        route.id,
        health.healthy ? 'healthy' : 'unhealthy',
        now,
        health.latencyMs,
        health.error,
        now,
        mappingId
      )
      .run();

    steps.push({
      step: 'Active',
      status: 'completed',
      message: `Retry succeeded for "${existing.public_hostname}".`,
      timestamp: now,
    });
    await updateProxyOperation(env, {
      opId,
      mappingId,
      operationStatus: 'Active',
      steps,
      completed: true,
    });

    return { retried: true, status: 'active', operationStatus: 'Active', health };
  } catch (err) {
    const safeError = redactSecrets(err instanceof Error ? err.message : 'Retry failed');
    await env.DB.prepare(
      `UPDATE worker_proxy_mappings SET status = 'error', operation_status = 'Failed', deployment_step_error = ?, updated_at = ? WHERE id = ?`
    )
      .bind(safeError, new Date().toISOString(), mappingId)
      .run();
    let finalError = safeError;
    try {
      await invalidateProxyHostnameCache(env, [existing.public_hostname], {
        mappingId,
        organizationId,
        status: 'error',
      });
    } catch (invErr) {
      finalError = `${safeError} (Cache invalidation warning: ${redactSecrets(invErr instanceof Error ? invErr.message : 'failed')})`;
    }
    steps.push({ step: 'Failed', status: 'failed', message: finalError, timestamp: new Date().toISOString() });
    await updateProxyOperation(env, {
      opId,
      mappingId,
      operationStatus: 'Failed',
      steps,
      errorMessage: finalError,
      completed: true,
    });
    throw new Error(finalError);
  }
}

async function runPublicEdgeProbe(
  env: WorkerEnv,
  organizationId: string,
  mapping: ProxyMappingRow,
  normalizedPath: string,
  method: string
): Promise<ProxyLayerDiagnostic> {
  const checkedAt = new Date().toISOString();
  const startedAt = Date.now();
  const publicHost = normalizeHostname(mapping.public_hostname);

  // Step 1: Verify public DNS resolution for public_hostname
  let resolvedIps: string[] = [];
  if (env.dnsLookup) {
    try {
      const dns = await resolveAndValidateUpstreamDns(publicHost, {
        dnsLookup: env.dnsLookup,
        enforceDnsResolution: true,
      });
      resolvedIps = (dns?.records || []).map((r) => r.address);
    } catch (dnsErr) {
      return {
        status: 'failed',
        checkedAt,
        latencyMs: Date.now() - startedAt,
        httpStatus: null,
        failureCategory: 'public_dns_failure',
        detail: redactSecrets(
          dnsErr instanceof Error ? dnsErr.message : `Public DNS resolution failed for "${publicHost}".`
        ),
        metadata: { publicHostname: publicHost },
      };
    }
  } else if (env.fetchImpl) {
    try {
      const dohUrl = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(publicHost)}&type=A`;
      const dohRes = await env.fetchImpl(dohUrl, {
        headers: { Accept: 'application/dns-json' },
        redirect: 'manual',
      });
      if (!dohRes.ok) {
        return {
          status: 'failed',
          checkedAt,
          latencyMs: Date.now() - startedAt,
          httpStatus: null,
          failureCategory: 'public_dns_failure',
          detail: `Public DNS lookup for "${publicHost}" returned HTTP ${dohRes.status}.`,
          metadata: { publicHostname: publicHost },
        };
      }
      const dohJson = (await dohRes.json()) as {
        Status?: number;
        Answer?: Array<{ type?: number; data?: string }>;
      };
      const answers = (dohJson.Answer || [])
        .map((a) => (typeof a.data === 'string' ? a.data.trim() : ''))
        .filter(Boolean);
      if ((dohJson.Status !== undefined && dohJson.Status !== 0) || answers.length === 0) {
        return {
          status: 'failed',
          checkedAt,
          latencyMs: Date.now() - startedAt,
          httpStatus: null,
          failureCategory: 'public_dns_failure',
          detail: `No public DNS records found for "${publicHost}" (DoH status ${dohJson.Status ?? 'empty'}).`,
          metadata: { publicHostname: publicHost, dohStatus: dohJson.Status ?? null },
        };
      }
      resolvedIps = answers;
    } catch (dohErr) {
      return {
        status: 'failed',
        checkedAt,
        latencyMs: Date.now() - startedAt,
        httpStatus: null,
        failureCategory: 'public_dns_failure',
        detail: redactSecrets(
          dohErr instanceof Error ? dohErr.message : `Public DNS lookup failed for "${publicHost}".`
        ),
        metadata: { publicHostname: publicHost },
      };
    }
  } else {
    try {
      const dns = await resolveAndValidateUpstreamDns(publicHost, { enforceDnsResolution: true });
      resolvedIps = (dns?.records || []).map((r) => r.address);
    } catch (dnsErr) {
      return {
        status: 'failed',
        checkedAt,
        latencyMs: Date.now() - startedAt,
        httpStatus: null,
        failureCategory: 'public_dns_failure',
        detail: redactSecrets(
          dnsErr instanceof Error ? dnsErr.message : `Public DNS resolution failed for "${publicHost}".`
        ),
        metadata: { publicHostname: publicHost },
      };
    }
  }

  // Step 2: Verify Cloudflare Worker route exists on the primary zone
  let routeVerified = false;
  let routeDetail = 'Primary Cloudflare account checked';
  try {
    const primaryAccount = await env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
    )
      .bind(mapping.primary_cloudflare_account_id, organizationId)
      .first<CloudflareAccountRow>();

    if (!primaryAccount || primaryAccount.status !== 'connected') {
      return {
        status: 'failed',
        checkedAt,
        latencyMs: Date.now() - startedAt,
        httpStatus: null,
        failureCategory: 'cloudflare_route_missing',
        detail: 'Primary Cloudflare account is disconnected or missing; cannot verify edge Worker route.',
        metadata: { publicHostname: publicHost, resolvedIps },
      };
    }

    const token = await resolveAccountToken(env, primaryAccount);
    const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });
    const routes = await cf.listWorkerRoutes(token, mapping.primary_zone_id);
    const matchingRoute = routes.find(
      (r) =>
        (mapping.route_id && r.id === mapping.route_id) ||
        (r.pattern.toLowerCase() === mapping.route_pattern.toLowerCase() &&
          (!r.script || r.script === mapping.proxy_worker_script_name))
    );
    if (!matchingRoute) {
      return {
        status: 'failed',
        checkedAt,
        latencyMs: Date.now() - startedAt,
        httpStatus: null,
        failureCategory: 'cloudflare_route_missing',
        detail: `Cloudflare Worker route "${mapping.route_pattern}" for "${mapping.proxy_worker_script_name}" was not found in zone "${mapping.primary_zone_name}".`,
        metadata: {
          publicHostname: publicHost,
          resolvedIps,
          expectedPattern: mapping.route_pattern,
          expectedScript: mapping.proxy_worker_script_name,
        },
      };
    }
    routeVerified = true;
    routeDetail = `Route ${matchingRoute.pattern} -> ${matchingRoute.script || mapping.proxy_worker_script_name}`;
  } catch (routeErr) {
    return {
      status: 'failed',
      checkedAt,
      latencyMs: Date.now() - startedAt,
      httpStatus: null,
      failureCategory: 'cloudflare_route_missing',
      detail: redactSecrets(
        routeErr instanceof Error
          ? `Cloudflare route verification failed: ${routeErr.message}`
          : 'Cloudflare route verification failed.'
      ),
      metadata: { publicHostname: publicHost, resolvedIps },
    };
  }

  // Step 3: Live HTTPS probe against the public edge URL
  const publicUrl = `https://${publicHost}${normalizedPath}`;
  try {
    const { response: edgeRes } = await safeOutboundFetch(publicUrl, {
      method,
      timeoutMs: 8000,
      allowRedirects: false,
      fetchImpl: env.fetchImpl,
      dnsLookup: env.dnsLookup,
      validateUrl: (u) => validateUpstreamUrl(u, { allowCustomHttpsOrigin: true }),
    });
    const latencyMs = Date.now() - startedAt;
    const edgeOk = edgeRes.status >= 200 && edgeRes.status < 500;
    if (!edgeOk) {
      return {
        status: 'failed',
        checkedAt,
        latencyMs,
        httpStatus: edgeRes.status,
        failureCategory: 'public_http_failure',
        detail: `Public HTTPS probe to "${publicUrl}" returned HTTP ${edgeRes.status}.`,
        metadata: { publicHostname: publicHost, resolvedIps, routeVerified, routeDetail },
      };
    }
    return {
      status: 'passed',
      checkedAt,
      latencyMs,
      httpStatus: edgeRes.status,
      failureCategory: null,
      detail: `Public edge healthy (HTTP ${edgeRes.status}, ${routeDetail}).`,
      metadata: { publicHostname: publicHost, resolvedIps, routeVerified, routeDetail },
    };
  } catch (err) {
    const latencyMs = Date.now() - startedAt;
    const msg = redactSecrets(err instanceof Error ? err.message : 'Public HTTPS probe failed');
    const lower = msg.toLowerCase();
    let failureCategory: ProxyFailureCategory = 'public_http_failure';
    if (
      lower.includes('tls') ||
      lower.includes('ssl') ||
      lower.includes('cert') ||
      lower.includes('handshake') ||
      lower.includes('alpn') ||
      lower.includes('x509') ||
      lower.includes('self-signed') ||
      lower.includes('self signed') ||
      lower.includes('hostname mismatch')
    ) {
      failureCategory = 'tls_failure';
    } else if (
      lower.includes('dns') ||
      lower.includes('resolve') ||
      lower.includes('enotfound') ||
      lower.includes('nxdomain') ||
      lower.includes('eai_again')
    ) {
      failureCategory = 'public_dns_failure';
    }
    return {
      status: 'failed',
      checkedAt,
      latencyMs,
      httpStatus: null,
      failureCategory,
      detail: msg,
      metadata: { publicHostname: publicHost, resolvedIps, routeVerified, routeDetail },
    };
  }
}

export async function testProxyMapping(
  env: WorkerEnv,
  organizationId: string,
  mappingId: string,
  options?: {
    path?: string;
    method?: string;
    testE2EForward?: boolean;
    testPublicEdge?: boolean;
    skipUnhealthyAlert?: boolean;
  }
) {
  const existing = await env.DB.prepare(
    `SELECT * FROM worker_proxy_mappings WHERE id = ? AND organization_id = ?`
  )
    .bind(mappingId, organizationId)
    .first<ProxyMappingRow>();

  if (!existing) {
    throw new Error('Proxy mapping not found.');
  }

  const testPath = options?.path || existing.health_check_path || '/';
  const normalizedPath = testPath.startsWith('/') ? testPath : `/${testPath}`;
  const method = options?.method || 'GET';
  const runInternalRouter = Boolean(options?.testE2EForward || options?.testPublicEdge);
  const runPublicEdge = Boolean(options?.testPublicEdge);
  const now = new Date().toISOString();

  // Layer A: Direct Origin Probe
  const originHealth = await probeUpstreamHealth(env, existing.upstream_worker_url, normalizedPath);
  const originProbe: ProxyLayerDiagnostic = {
    status: originHealth.healthy ? 'passed' : 'failed',
    checkedAt: now,
    latencyMs: originHealth.latencyMs,
    httpStatus: originHealth.status,
    failureCategory: originHealth.failureCategory,
    detail: originHealth.healthy
      ? `Origin responded with HTTP ${originHealth.status}`
      : originHealth.error || 'Origin health probe failed',
  };

  // Layer B: Internal Proxy Router Test
  let internalRouterTest: ProxyLayerDiagnostic = {
    status: 'skipped',
    checkedAt: now,
    latencyMs: 0,
    httpStatus: null,
    failureCategory: null,
    detail: 'Skipped; enable testE2EForward or testPublicEdge to verify internal proxy routing.',
  };
  let internalResStatus: number | null = null;
  let internalCorrelationId: string | null = null;
  let internalBodyPreview = '';

  if (runInternalRouter) {
    const req = new Request(`https://${existing.public_hostname}${normalizedPath}`, {
      method,
      headers: { Host: existing.public_hostname },
    });
    let resolvedEncKey = env.ENCRYPTION_KEY;
    if (!resolvedEncKey) {
      try {
        resolvedEncKey = getEncryptionKey(env);
      } catch {
        resolvedEncKey = undefined;
      }
    }
    const startedAt = Date.now();
    try {
      const res = await handleProxyRequest(req, {
        DB: env.DB,
        APP_KV: env.APP_KV,
        PROXY_KV: env.PROXY_KV,
        RATE_LIMITER_DO: env.RATE_LIMITER_DO,
        RATE_LIMIT_STRICT: env.RATE_LIMIT_STRICT,
        PROXY_STRICT_RATE_LIMIT: env.PROXY_STRICT_RATE_LIMIT,
        ENVIRONMENT: env.ENVIRONMENT,
        ENCRYPTION_KEY: resolvedEncKey,
        ENCRYPTION_KEY_PREVIOUS: env.ENCRYPTION_KEY_PREVIOUS,
        fetchImpl: env.fetchImpl,
        dnsLookup: env.dnsLookup,
      });
      const latencyMs = Date.now() - startedAt;
      internalResStatus = res.status;
      internalCorrelationId = res.headers.get('X-Correlation-ID');
      internalBodyPreview = await res.clone().text().catch(() => '');
      const routerHealthy = res.status >= 200 && res.status < 500 && existing.status === 'active';

      let parsedErrorDetail = '';
      if (!routerHealthy && internalBodyPreview) {
        try {
          const parsed = JSON.parse(internalBodyPreview) as { message?: string; error?: string };
          parsedErrorDetail = parsed.message || parsed.error || '';
        } catch {
          // Non-JSON upstream error body
        }
      }
      const routerError = routerHealthy
        ? null
        : redactSecrets(
            parsedErrorDetail
              ? `Proxy test returned HTTP ${res.status}: ${parsedErrorDetail}`
              : `Proxy test returned HTTP ${res.status}`
          );

      internalRouterTest = {
        status: routerHealthy ? 'passed' : 'failed',
        checkedAt: now,
        latencyMs,
        httpStatus: res.status,
        failureCategory: routerHealthy
          ? null
          : originProbe.failureCategory ?? 'proxy_routing_failure',
        detail: routerHealthy
          ? `Internal router forwarded request (HTTP ${res.status})`
          : routerError || `Internal router returned HTTP ${res.status}`,
      };
    } catch (err) {
      internalRouterTest = {
        status: 'failed',
        checkedAt: now,
        latencyMs: Date.now() - startedAt,
        httpStatus: null,
        failureCategory: 'proxy_routing_failure',
        detail: redactSecrets(err instanceof Error ? err.message : 'Internal router test failed'),
      };
    }
  }

  // Layer C: Public Edge Probe (DNS + Cloudflare Worker Route + Live HTTPS)
  const publicEdgeProbe: ProxyLayerDiagnostic = runPublicEdge
    ? await runPublicEdgeProbe(env, organizationId, existing, normalizedPath, method)
    : {
        status: 'skipped',
        checkedAt: now,
        latencyMs: 0,
        httpStatus: null,
        failureCategory: null,
        detail: 'Skipped; enable testPublicEdge to verify public DNS, Cloudflare route, and TLS.',
      };

  // Aggregate root cause without conflating Layer A/B success with Layer C public reachability
  let overallHealthy = originProbe.status === 'passed';
  let failureCategory: ProxyFailureCategory | null = originProbe.failureCategory ?? null;
  let primaryError: string | null = originProbe.status === 'failed' ? originProbe.detail : null;
  let reportedStatus: number | null = originHealth.status;
  let reportedLatency = originProbe.latencyMs;

  if (runInternalRouter) {
    reportedStatus = internalResStatus ?? originHealth.status;
    reportedLatency = internalRouterTest.latencyMs || originProbe.latencyMs;
    if (internalRouterTest.status === 'failed') {
      overallHealthy = false;
      if (!failureCategory) {
        failureCategory = internalRouterTest.failureCategory ?? 'proxy_routing_failure';
      }
      primaryError = internalRouterTest.detail;
    }
  }

  if (runPublicEdge) {
    if (publicEdgeProbe.httpStatus !== null) {
      reportedStatus = publicEdgeProbe.httpStatus;
    }
    if (publicEdgeProbe.status === 'failed') {
      overallHealthy = false;
      if (!failureCategory) {
        failureCategory = publicEdgeProbe.failureCategory ?? 'public_http_failure';
        primaryError = publicEdgeProbe.detail;
      }
    }
  }

  const diagnostics: ProxyDiagnosticsReport = {
    mode: runPublicEdge ? 'full_3_layer' : runInternalRouter ? 'internal_router' : 'origin_only',
    overallHealthy,
    failureCategory,
    layers: {
      originProbe,
      internalRouterTest,
      publicEdgeProbe,
    },
  };

  const healthStatus =
    existing.status === 'disabled' ? 'disabled' : overallHealthy ? 'healthy' : 'unhealthy';
  const safeError = overallHealthy ? null : redactSecrets(primaryError || 'Proxy health check failed');

  await recordHealthCheckHistory(env, {
    organizationId,
    mappingId,
    healthStatus,
    httpStatus: reportedStatus,
    latencyMs: reportedLatency,
    errorMessage: safeError,
    failureCategory,
    diagnostics,
  });

  await env.DB.prepare(
    `UPDATE worker_proxy_mappings SET
      health_status = ?,
      last_health_check_at = ?,
      last_health_latency_ms = ?,
      last_health_error = ?,
      last_health_failure_category = ?,
      last_health_diagnostics_json = ?,
      updated_at = ?
     WHERE id = ?`
  )
    .bind(
      overallHealthy ? 'healthy' : 'unhealthy',
      now,
      reportedLatency,
      safeError,
      failureCategory,
      redactSecrets(JSON.stringify(diagnostics)).slice(0, 4000),
      now,
      mappingId
    )
    .run();

  if (!options?.skipUnhealthyAlert && !overallHealthy && !options?.testE2EForward) {
    await dispatchAlertEvent(env, {
      organizationId,
      eventType: 'proxy.unhealthy',
      severity: 'warning',
      title: `Proxy upstream unhealthy: ${existing.public_hostname}`,
      summary: safeError || `Health probe failed (${failureCategory || 'unknown'})`,
      details: {
        publicHostname: existing.public_hostname,
        upstreamUrl: redactSecrets(existing.upstream_worker_url),
        httpStatus: reportedStatus,
        latencyMs: reportedLatency,
        failureCategory,
      },
    });
  }

  return {
    healthy: overallHealthy,
    status: reportedStatus,
    latencyMs: reportedLatency,
    error: safeError,
    failureCategory,
    diagnostics,
    ...(runInternalRouter
      ? {
          correlationId: internalCorrelationId,
          bodyPreview: redactSecrets(internalBodyPreview.slice(0, 500)),
        }
      : {}),
  };
}

export async function runScheduledProxyHealthChecks(
  env: WorkerEnv,
  options?: { limit?: number; cooldownSeconds?: number; testPublicEdge?: boolean }
): Promise<{
  checked: number;
  evaluated: number;
  healthy: number;
  unhealthy: number;
  recovered: number;
  alertsSent: number;
  skippedLocked: number;
  failed: number;
}> {
  const limit = Math.max(1, Math.min(20, options?.limit ?? 20));
  const cooldownSeconds = Math.max(0, options?.cooldownSeconds ?? 180);
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const cutoffIso = new Date(nowMs - cooldownSeconds * 1000).toISOString();

  const candidates = await env.DB.prepare(
    `SELECT id, organization_id, public_hostname, upstream_worker_url, health_status, unhealthy_alert_sent_at
     FROM worker_proxy_mappings
     WHERE status = 'active'
       AND (last_health_check_at IS NULL OR last_health_check_at <= ?)
       AND (health_check_lock_until IS NULL OR health_check_lock_until <= ?)
     ORDER BY COALESCE(last_health_check_at, '') ASC, created_at ASC
     LIMIT ?`
  )
    .bind(cutoffIso, nowIso, limit)
    .all<{
      id: string;
      organization_id: string;
      public_hostname: string;
      upstream_worker_url: string;
      health_status: 'healthy' | 'unhealthy' | 'unknown';
      unhealthy_alert_sent_at: string | null;
    }>();

  const summary = {
    checked: candidates.results.length,
    evaluated: 0,
    healthy: 0,
    unhealthy: 0,
    recovered: 0,
    alertsSent: 0,
    skippedLocked: 0,
    failed: 0,
  };

  for (const mapping of candidates.results) {
    const lockId = generateUuid();
    const lockNowIso = new Date().toISOString();
    const lockUntilIso = new Date(Date.now() + 90_000).toISOString();

    const lockRes = await env.DB.prepare(
      `UPDATE worker_proxy_mappings
       SET health_check_lock_id = ?, health_check_lock_until = ?, updated_at = ?
       WHERE id = ? AND status = 'active'
         AND (health_check_lock_until IS NULL OR health_check_lock_until <= ?)`
    )
      .bind(lockId, lockUntilIso, lockNowIso, mapping.id, lockNowIso)
      .run();

    if (Number(lockRes.meta?.changes ?? 0) === 0) {
      summary.skippedLocked++;
      continue;
    }

    try {
      const result = await testProxyMapping(env, mapping.organization_id, mapping.id, {
        testE2EForward: true,
        testPublicEdge: options?.testPublicEdge ?? true,
        skipUnhealthyAlert: true,
      });
      summary.evaluated++;
      const transitionNow = new Date().toISOString();

      if (!result.healthy) {
        summary.unhealthy++;
        if (!mapping.unhealthy_alert_sent_at) {
          await env.DB.prepare(
            `UPDATE worker_proxy_mappings
             SET unhealthy_alert_sent_at = ?, last_health_transition_at = ?, updated_at = ?
             WHERE id = ?`
          )
            .bind(transitionNow, transitionNow, transitionNow, mapping.id)
            .run();

          await dispatchAlertEvent(env, {
            organizationId: mapping.organization_id,
            eventType: 'proxy.unhealthy',
            severity: 'critical',
            title: `Proxy Unhealthy: ${mapping.public_hostname}`,
            summary:
              result.error ||
              `3-layer proxy check failed (${result.failureCategory || 'unknown'}) for ${mapping.public_hostname}.`,
            details: {
              publicHostname: mapping.public_hostname,
              upstreamUrl: redactSecrets(mapping.upstream_worker_url),
              failureCategory: result.failureCategory,
              httpStatus: result.status,
              latencyMs: result.latencyMs,
              originLayer: result.diagnostics.layers.originProbe.status,
              routerLayer: result.diagnostics.layers.internalRouterTest.status,
              publicEdgeLayer: result.diagnostics.layers.publicEdgeProbe.status,
            },
          });
          summary.alertsSent++;
        }
      } else {
        summary.healthy++;
        if (mapping.unhealthy_alert_sent_at || mapping.health_status === 'unhealthy') {
          await env.DB.prepare(
            `UPDATE worker_proxy_mappings
             SET unhealthy_alert_sent_at = NULL, last_health_transition_at = ?, updated_at = ?
             WHERE id = ?`
          )
            .bind(transitionNow, transitionNow, mapping.id)
            .run();

          await dispatchAlertEvent(env, {
            organizationId: mapping.organization_id,
            eventType: 'proxy.recovered',
            severity: 'info',
            title: `Proxy Recovered: ${mapping.public_hostname}`,
            summary: `All proxy diagnostic layers are healthy again for ${mapping.public_hostname}.`,
            details: {
              publicHostname: mapping.public_hostname,
              upstreamUrl: redactSecrets(mapping.upstream_worker_url),
              httpStatus: result.status,
              latencyMs: result.latencyMs,
            },
          });
          summary.recovered++;
          summary.alertsSent++;
        }
      }
    } catch (err) {
      summary.failed++;
      console.error(
        '[Scheduled Proxy Health Check Error]',
        mapping.id,
        redactSecrets(err instanceof Error ? err.message : String(err))
      );
    } finally {
      await env.DB.prepare(
        `UPDATE worker_proxy_mappings
         SET health_check_lock_id = NULL, health_check_lock_until = NULL
         WHERE id = ? AND health_check_lock_id = ?`
      )
        .bind(mapping.id, lockId)
        .run()
        .catch(() => undefined);
    }
  }

  return summary;
}

export async function deleteProxyMapping(
  env: WorkerEnv,
  organizationId: string,
  mappingId: string,
  options?: { deleteCloudflareRouteIfUnused?: boolean }
) {
  const existing = await env.DB.prepare(
    `SELECT * FROM worker_proxy_mappings WHERE id = ? AND organization_id = ?`
  )
    .bind(mappingId, organizationId)
    .first<ProxyMappingRow>();

  if (!existing) {
    throw new Error('Proxy mapping not found.');
  }

  const otherDependents = await env.DB.prepare(
    `SELECT COUNT(*) AS cnt FROM worker_proxy_mappings
     WHERE organization_id = ? AND id != ? AND primary_zone_id = ?
       AND (route_pattern = ? OR (? IS NOT NULL AND route_id = ?))`
  )
    .bind(
      organizationId,
      mappingId,
      existing.primary_zone_id,
      existing.route_pattern,
      existing.route_id,
      existing.route_id
    )
    .first<{ cnt: number }>();

  const remainingOnRoute = otherDependents?.cnt ?? 0;
  let routeDeleted = false;

  await invalidateProxyHostnameCache(env, [existing.public_hostname], {
    mappingId,
    organizationId,
    deleted: true,
  });

  const primaryAccount = await env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(existing.primary_cloudflare_account_id, organizationId)
    .first<CloudflareAccountRow>();

  if (primaryAccount && primaryAccount.status === 'connected') {
    try {
      await syncPrimaryProxyWorkerDeployment(
        env,
        organizationId,
        primaryAccount,
        existing.proxy_worker_script_name,
        { excludeMappingIds: [mappingId] }
      );
    } catch (syncErr) {
      await invalidateProxyHostnameCache(env, [existing.public_hostname], {
        mappingId,
        organizationId,
        status: existing.status,
      }).catch(() => undefined);
      throw syncErr;
    }

    if (options?.deleteCloudflareRouteIfUnused && remainingOnRoute === 0 && existing.route_id) {
      const token = await resolveAccountToken(env, primaryAccount);
      const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });
      try {
        await cf.deleteWorkerRoute(token, existing.primary_zone_id, existing.route_id);
      } catch (routeErr) {
        if (!(routeErr instanceof CloudflareApiException && routeErr.status === 404)) {
          throw routeErr;
        }
      }
      await env.DB.prepare(
        `DELETE FROM worker_proxy_routes WHERE organization_id = ? AND zone_id = ? AND cf_route_id = ?`
      )
        .bind(organizationId, existing.primary_zone_id, existing.route_id)
        .run();
      routeDeleted = true;
    }
  }

  await env.DB.prepare(`DELETE FROM worker_proxy_mappings WHERE id = ? AND organization_id = ?`)
    .bind(mappingId, organizationId)
    .run();

  const otherSecondaryUses = await env.DB.prepare(
    `SELECT COUNT(*) AS cnt FROM worker_proxy_mappings
     WHERE organization_id = ? AND secondary_cloudflare_account_id = ? AND secondary_worker_script_name = ?`
  )
    .bind(organizationId, existing.secondary_cloudflare_account_id, existing.secondary_worker_script_name)
    .first<{ cnt: number }>();

  if ((otherSecondaryUses?.cnt ?? 0) === 0) {
    await env.DB.prepare(
      `UPDATE account_worker_inventory SET proxy_status = 'unconfigured', updated_at = ?
       WHERE organization_id = ? AND cloudflare_account_id = ? AND script_name = ?`
    )
      .bind(
        new Date().toISOString(),
        organizationId,
        existing.secondary_cloudflare_account_id,
        existing.secondary_worker_script_name
      )
      .run();
  }

  return {
    deleted: true,
    routeDeleted,
    sharedRoutePreserved: remainingOnRoute > 0,
    remainingMappingsOnRoute: remainingOnRoute,
  };
}
