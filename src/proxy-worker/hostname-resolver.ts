import { decryptSecretWithEnv } from '../worker/security';
import type { D1DatabaseLike, DurableObjectNamespaceLike, KVNamespaceLike, WorkerEnv } from '../worker/types';
import {
  MIN_KV_EXPIRATION_TTL_SECONDS,
  parseConfiguredKvExpirationTtl,
  parsePositiveSeconds,
  putKvWithValidatedTtl,
  validateKvExpirationTtl,
} from './kv-ttl';
import {
  DEFAULT_GATEWAY_POLICY,
  DEFAULT_HEADER_POLICY,
  isValidPublicHostname,
  normalizeHostname,
  validateUpstreamUrl,
  type HeaderForwardPolicy,
  type ProxyGatewayPolicy,
} from './proxy-config';
import { ProxyError } from './proxy-errors';

export { MIN_KV_EXPIRATION_TTL_SECONDS, putKvWithValidatedTtl, validateKvExpirationTtl };

// Logical cache refresh interval (independent of Cloudflare KV's 60s minimum expirationTtl)
export const PROXY_CACHE_REFRESH_SECONDS = 30;
// Cloudflare KV requires expirationTtl >= 60 seconds
export const PROXY_CACHE_TTL_SECONDS = 60;
export const PROXY_TOMBSTONE_TTL_SECONDS = 120;

export interface ProxyCacheTimings {
  refreshIntervalSeconds: number;
  kvExpirationTtlSeconds: number;
  tombstoneTtlSeconds: number;
}

export function resolveProxyCacheTimings(env?: Partial<ProxyEnvBindings>): ProxyCacheTimings {
  const refreshIntervalSeconds = parsePositiveSeconds(
    env?.PROXY_CACHE_REFRESH_SECONDS,
    PROXY_CACHE_REFRESH_SECONDS,
    'PROXY_CACHE_REFRESH_SECONDS'
  );
  const kvExpirationTtlSeconds = parseConfiguredKvExpirationTtl(
    env?.PROXY_CACHE_TTL_SECONDS,
    PROXY_CACHE_TTL_SECONDS,
    'PROXY_CACHE_TTL_SECONDS'
  );
  const tombstoneTtlSeconds = parseConfiguredKvExpirationTtl(
    env?.PROXY_TOMBSTONE_TTL_SECONDS,
    PROXY_TOMBSTONE_TTL_SECONDS,
    'PROXY_TOMBSTONE_TTL_SECONDS'
  );
  return {
    refreshIntervalSeconds,
    kvExpirationTtlSeconds,
    tombstoneTtlSeconds,
  };
}

export interface ProxyRouteTarget {
  mappingId: string;
  organizationId: string;
  publicHostname: string;
  upstreamUrl: string;
  upstreamHostname: string;
  status: 'active' | 'disabled' | 'pending' | 'error';
  headerPolicy: HeaderForwardPolicy;
  gatewayPolicy: ProxyGatewayPolicy;
}

interface ProxyKvCacheEntry extends Partial<ProxyRouteTarget> {
  deleted?: boolean;
  source?: 'd1' | 'static' | 'manual';
  updatedAt?: string;
  cachedAt?: string;
  cacheExpiresAt?: string;
}

function getProxyKvNamespaces(env: ProxyEnvBindings): KVNamespaceLike[] {
  const seen = new Set<KVNamespaceLike>();
  if (env.PROXY_KV) seen.add(env.PROXY_KV);
  if (env.APP_KV) seen.add(env.APP_KV);
  return Array.from(seen);
}

async function writeTombstoneToKv(
  kv: KVNamespaceLike,
  hostname: string,
  meta?: { mappingId?: string; organizationId?: string; deleted?: boolean; status?: string },
  tombstoneTtlSeconds = PROXY_TOMBSTONE_TTL_SECONDS
): Promise<void> {
  const validatedTtl = validateKvExpirationTtl(
    tombstoneTtlSeconds,
    `proxy tombstone for "${normalizeHostname(hostname)}"`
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
    `proxy tombstone for "${normalizeHostname(hostname)}"`
  );
}

async function deleteKeyFromAllKv(
  namespaces: KVNamespaceLike[],
  hostname: string,
  options?: {
    tombstoneOnFailure?: boolean;
    strict?: boolean;
    tombstoneTtlSeconds?: number;
    meta?: { mappingId?: string; organizationId?: string; deleted?: boolean; status?: string };
  }
): Promise<void> {
  const key = getProxyKvKey(hostname);
  const failures: string[] = [];
  for (const kv of namespaces) {
    let cleared = false;
    let lastErr: unknown;
    try {
      await kv.delete(key);
      cleared = true;
    } catch (err) {
      lastErr = err;
      if (options?.tombstoneOnFailure !== false) {
        try {
          await writeTombstoneToKv(kv, hostname, options?.meta, options?.tombstoneTtlSeconds);
          cleared = true;
        } catch (tombErr) {
          lastErr = tombErr;
        }
      }
    }
    if (!cleared) {
      failures.push(lastErr instanceof Error ? lastErr.message : 'KV delete failed');
    }
  }
  if (failures.length > 0 && options?.strict !== false) {
    console.error('[Proxy Cache Invalidation Error]', {
      hostname: normalizeHostname(hostname),
      errors: failures,
    });
    throw new ProxyError(
      'PROXY_CACHE_UNAVAILABLE',
      'Unable to safely invalidate proxy routing cache.',
      503
    );
  }
}

async function tombstoneOrDeleteAllKv(
  namespaces: KVNamespaceLike[],
  hostname: string,
  meta?: { mappingId?: string; organizationId?: string; deleted?: boolean; status?: string },
  tombstoneTtlSeconds = PROXY_TOMBSTONE_TTL_SECONDS
): Promise<void> {
  const key = getProxyKvKey(hostname);
  const failures: string[] = [];
  for (const kv of namespaces) {
    let settled = false;
    let lastErr: unknown;
    try {
      await writeTombstoneToKv(kv, hostname, meta, tombstoneTtlSeconds);
      settled = true;
    } catch (err) {
      lastErr = err;
      try {
        await kv.delete(key);
        settled = true;
      } catch (delErr) {
        lastErr = delErr;
      }
    }
    if (!settled) {
      failures.push(lastErr instanceof Error ? lastErr.message : 'KV cache sync failed');
    }
  }
  if (failures.length > 0) {
    console.error('[Proxy Cache Sync Error]', {
      hostname: normalizeHostname(hostname),
      status: meta?.status,
      deleted: Boolean(meta?.deleted),
      errors: failures,
    });
    throw new ProxyError(
      'PROXY_CACHE_UNAVAILABLE',
      'Unable to synchronize non-active proxy mapping state in cache.',
      503
    );
  }
}

export type DnsLookupFn = (hostname: string) => Promise<Array<{ address: string; family?: number }>>;

export interface ProxyEnvBindings {
  DB?: D1DatabaseLike;
  APP_KV?: KVNamespaceLike;
  PROXY_KV?: KVNamespaceLike;
  RATE_LIMITER_DO?: DurableObjectNamespaceLike;
  PROXY_MAPPINGS_JSON?: string;
  ENCRYPTION_KEY?: string;
  ENCRYPTION_KEY_PREVIOUS?: string;
  ENVIRONMENT?: string;
  RATE_LIMIT_STRICT?: string;
  PROXY_STRICT_RATE_LIMIT?: string;
  PROXY_CACHE_REFRESH_SECONDS?: string | number;
  PROXY_CACHE_TTL_SECONDS?: string | number;
  PROXY_TOMBSTONE_TTL_SECONDS?: string | number;
  dnsLookup?: DnsLookupFn;
}

export function getProxyKvKey(hostname: string): string {
  return `proxy:host:${normalizeHostname(hostname)}`;
}

function parseHeaderPolicy(raw?: string | HeaderForwardPolicy | null): HeaderForwardPolicy {
  if (!raw) return { ...DEFAULT_HEADER_POLICY };
  try {
    const parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
    return {
      forwardAuthorization: Boolean(parsed.forwardAuthorization),
      forwardCookies: Boolean(parsed.forwardCookies),
      addForwardedHost: parsed.addForwardedHost !== false,
    };
  } catch {
    return { ...DEFAULT_HEADER_POLICY };
  }
}

export function parseGatewayPolicy(raw?: string | ProxyGatewayPolicy | null): ProxyGatewayPolicy {
  if (!raw) return { ...DEFAULT_GATEWAY_POLICY };
  try {
    const parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
    return {
      rateLimitPerMinute:
        typeof parsed.rateLimitPerMinute === 'number' && parsed.rateLimitPerMinute > 0
          ? Math.min(10_000, Math.floor(parsed.rateLimitPerMinute))
          : null,
      strictRateLimit: Boolean(parsed.strictRateLimit),
      requireApiKey: Boolean(parsed.requireApiKey),
      apiKeyHashSha256: parsed.apiKeyHashSha256 || null,
      apiKeyHint: parsed.apiKeyHint || null,
      requireJwt: Boolean(parsed.requireJwt),
      jwtSecret: parsed.jwtSecret || null,
      jwtPreviousSecret: parsed.jwtPreviousSecret || null,
      jwtSecretBinding:
        typeof parsed.jwtSecretBinding === 'string' && /^[A-Z0-9_]+$/.test(parsed.jwtSecretBinding)
          ? parsed.jwtSecretBinding
          : null,
      jwtPreviousSecretBinding:
        typeof parsed.jwtPreviousSecretBinding === 'string' && /^[A-Z0-9_]+$/.test(parsed.jwtPreviousSecretBinding)
          ? parsed.jwtPreviousSecretBinding
          : null,
      jwtIssuer:
        typeof parsed.jwtIssuer === 'string' && parsed.jwtIssuer.trim().length > 0
          ? parsed.jwtIssuer.trim()
          : null,
      jwtAudience:
        typeof parsed.jwtAudience === 'string' && parsed.jwtAudience.trim().length > 0
          ? parsed.jwtAudience.trim()
          : null,
      corsEnabled: Boolean(parsed.corsEnabled),
      corsAllowOrigin: parsed.corsAllowOrigin || '*',
      ipAllowlist: Array.isArray(parsed.ipAllowlist)
        ? parsed.ipAllowlist.map((ip: unknown) => String(ip).trim()).filter(Boolean)
        : [],
    };
  } catch {
    return { ...DEFAULT_GATEWAY_POLICY };
  }
}

async function resolveJwtSecretIfNeeded(
  candidate: ProxyRouteTarget,
  env: ProxyEnvBindings
): Promise<void> {
  if (!candidate.gatewayPolicy.requireJwt) {
    return;
  }
  const prevBindingName = candidate.gatewayPolicy.jwtPreviousSecretBinding;
  if (!candidate.gatewayPolicy.jwtPreviousSecret && prevBindingName) {
    const prevBoundVal = (env as Record<string, unknown>)[prevBindingName];
    if (typeof prevBoundVal === 'string' && prevBoundVal.length > 0) {
      candidate.gatewayPolicy.jwtPreviousSecret = prevBoundVal;
    }
  }
  if (candidate.gatewayPolicy.jwtSecret) {
    return;
  }
  const bindingName = candidate.gatewayPolicy.jwtSecretBinding;
  if (bindingName) {
    const boundVal = (env as Record<string, unknown>)[bindingName];
    if (typeof boundVal === 'string' && boundVal.length > 0) {
      candidate.gatewayPolicy.jwtSecret = boundVal;
      return;
    }
  }
  if (env.DB) {
    const row = await env.DB.prepare(
      `SELECT jwt_secret_encrypted, jwt_secret_iv, jwt_prev_secret_encrypted, jwt_prev_secret_iv
       FROM worker_proxy_mappings
       WHERE public_hostname = ? AND status = 'active'
       LIMIT 1`
    )
      .bind(candidate.publicHostname)
      .first<{
        jwt_secret_encrypted?: string | null;
        jwt_secret_iv?: string | null;
        jwt_prev_secret_encrypted?: string | null;
        jwt_prev_secret_iv?: string | null;
      }>()
      .catch(() => null);
    if (row?.jwt_secret_encrypted && row?.jwt_secret_iv) {
      try {
        candidate.gatewayPolicy.jwtSecret = await decryptSecretWithEnv(
          row.jwt_secret_encrypted,
          row.jwt_secret_iv,
          env as unknown as WorkerEnv
        );
      } catch {
        // Leave unset if encryption key unavailable
      }
    }
    if (!candidate.gatewayPolicy.jwtPreviousSecret && row?.jwt_prev_secret_encrypted && row?.jwt_prev_secret_iv) {
      try {
        candidate.gatewayPolicy.jwtPreviousSecret = await decryptSecretWithEnv(
          row.jwt_prev_secret_encrypted,
          row.jwt_prev_secret_iv,
          env as unknown as WorkerEnv
        );
      } catch {
        // Leave unset if encryption key unavailable
      }
    }
  }
}

function parseTimestampMs(iso?: string): number {
  if (!iso || typeof iso !== 'string') return NaN;
  return Date.parse(iso);
}

function isKvEntryExpired(
  parsed: ProxyKvCacheEntry,
  nowMs: number,
  refreshIntervalSeconds = PROXY_CACHE_REFRESH_SECONDS,
  tombstoneTtlSeconds = PROXY_TOMBSTONE_TTL_SECONDS
): boolean {
  if (parsed.cacheExpiresAt !== undefined) {
    const expMs = parseTimestampMs(parsed.cacheExpiresAt);
    return Number.isNaN(expMs) || expMs <= nowMs;
  }
  if (parsed.cachedAt !== undefined) {
    const cachedMs = parseTimestampMs(parsed.cachedAt);
    const maxAgeMs =
      parsed.deleted || (parsed.status && parsed.status !== 'active')
        ? tombstoneTtlSeconds * 1000
        : refreshIntervalSeconds * 1000;
    return Number.isNaN(cachedMs) || cachedMs + maxAgeMs <= nowMs;
  }
  return false;
}

/**
 * Resolves a public hostname into a validated active upstream target.
 * Order of lookup:
 *   1. Authoritative D1 `worker_proxy_mappings` when `env.DB` is bound (syncs/evicts KV fail-closed)
 *   2. KV cache (`PROXY_KV` and `APP_KV`) — rejects malformed/expired records and disabled/deleted tombstones fail-closed
 *   3. `PROXY_MAPPINGS_JSON` binding (for standalone deployed Account A Proxy Worker, guarded by KV tombstones & timestamps)
 */
export async function resolveProxyTarget(
  rawHostname: string,
  env: ProxyEnvBindings
): Promise<ProxyRouteTarget> {
  const hostname = normalizeHostname(rawHostname);
  if (!isValidPublicHostname(hostname)) {
    throw new ProxyError('INVALID_HOSTNAME', 'The requested hostname is malformed or invalid.', 400);
  }

  let candidate: ProxyRouteTarget | null = null;
  let candidateUpdatedAtMs = NaN;
  const kvKey = getProxyKvKey(hostname);
  const kvNamespaces = getProxyKvNamespaces(env);
  let sawD1Miss = false;
  const nowMs = Date.now();
  const timings = resolveProxyCacheTimings(env);

  // 1. D1 is authoritative whenever bound so disabled/deleted/modified mappings cannot use stale KV
  if (env.DB) {
    let row: {
      id: string;
      organization_id: string;
      public_hostname: string;
      upstream_worker_url: string;
      status: 'active' | 'disabled' | 'pending' | 'error';
      header_policy_json: string;
      gateway_policy_json?: string;
      jwt_secret_encrypted?: string | null;
      jwt_secret_iv?: string | null;
      jwt_prev_secret_encrypted?: string | null;
      jwt_prev_secret_iv?: string | null;
      updated_at?: string | null;
    } | null;

    try {
      row = await env.DB.prepare(
        `SELECT id, organization_id, public_hostname, upstream_worker_url, status,
                header_policy_json, gateway_policy_json, jwt_secret_encrypted, jwt_secret_iv,
                jwt_prev_secret_encrypted, jwt_prev_secret_iv, updated_at
         FROM worker_proxy_mappings
         WHERE public_hostname = ?
         LIMIT 1`
      )
        .bind(hostname)
        .first();
    } catch {
      throw new ProxyError(
        'PROXY_REGISTRY_UNAVAILABLE',
        'Proxy mapping registry is temporarily unavailable.',
        503
      );
    }

    if (row) {
      const validation = validateUpstreamUrl(row.upstream_worker_url, { allowCustomHttpsOrigin: true });
      const gatewayPolicy = parseGatewayPolicy(row.gateway_policy_json);
      if (gatewayPolicy.requireJwt && row.jwt_secret_encrypted && row.jwt_secret_iv) {
        try {
          gatewayPolicy.jwtSecret = await decryptSecretWithEnv(
            row.jwt_secret_encrypted,
            row.jwt_secret_iv,
            env as unknown as WorkerEnv
          );
        } catch {
          // Leave unset if key unavailable
        }
      }
      if (gatewayPolicy.requireJwt && row.jwt_prev_secret_encrypted && row.jwt_prev_secret_iv) {
        try {
          gatewayPolicy.jwtPreviousSecret = await decryptSecretWithEnv(
            row.jwt_prev_secret_encrypted,
            row.jwt_prev_secret_iv,
            env as unknown as WorkerEnv
          );
        } catch {
          // Leave unset if key unavailable
        }
      }
      candidate = {
        mappingId: row.id,
        organizationId: row.organization_id,
        publicHostname: hostname,
        upstreamUrl: row.upstream_worker_url,
        upstreamHostname: validation.hostname || '',
        status: row.status,
        headerPolicy: parseHeaderPolicy(row.header_policy_json),
        gatewayPolicy,
      };
      candidateUpdatedAtMs = parseTimestampMs(row.updated_at || undefined);

      if (kvNamespaces.length > 0) {
        if (candidate.status === 'active') {
          const cachedAt = new Date(nowMs).toISOString();
          const cacheExpiresAt = new Date(nowMs + timings.refreshIntervalSeconds * 1000).toISOString();
          const kvSafeEntry: ProxyKvCacheEntry = {
            ...candidate,
            source: 'd1',
            updatedAt: row.updated_at || cachedAt,
            cachedAt,
            cacheExpiresAt,
            gatewayPolicy: {
              ...candidate.gatewayPolicy,
              jwtSecret: null,
              jwtPreviousSecret: null,
            },
          };
          const serialized = JSON.stringify(kvSafeEntry);
          for (const kv of kvNamespaces) {
            try {
              await putKvWithValidatedTtl(
                kv,
                kvKey,
                serialized,
                timings.kvExpirationTtlSeconds,
                `proxy cache sync for "${hostname}"`
              );
            } catch (kvErr) {
              console.error('[Proxy Cache Sync Error]', {
                hostname,
                mappingId: row.id,
                organizationId: row.organization_id,
                expirationTtl: timings.kvExpirationTtlSeconds,
                error: kvErr instanceof Error ? kvErr.message : String(kvErr),
              });
              // If refreshing KV fails, remove stale cache entry or fail closed if deletion also fails
              await deleteKeyFromAllKv([kv], hostname, {
                tombstoneOnFailure: true,
                strict: true,
                tombstoneTtlSeconds: timings.tombstoneTtlSeconds,
                meta: { mappingId: row.id, organizationId: row.organization_id, status: 'disabled' },
              });
            }
          }
        } else {
          await tombstoneOrDeleteAllKv(
            kvNamespaces,
            hostname,
            {
              mappingId: row.id,
              organizationId: row.organization_id,
              status: candidate.status,
            },
            timings.tombstoneTtlSeconds
          );
        }
      }
    } else {
      sawD1Miss = true;
    }
  }

  // 2. Check all KV caches when D1 is unbound, or validate/evict KV-only entries when D1 had no row
  let kvRejectedNonActive: 'deleted' | 'disabled' | null = null;
  if (!candidate && kvNamespaces.length > 0) {
    let newestActiveEntry: ProxyKvCacheEntry | null = null;
    let newestActiveUpdatedAtMs = -Infinity;
    let newestTombstoneType: 'deleted' | 'disabled' | null = null;
    let newestTombstoneUpdatedAtMs = -Infinity;

    for (const kv of kvNamespaces) {
      let cached: string | null = null;
      try {
        cached = await kv.get(kvKey);
      } catch {
        if (!env.DB) {
          throw new ProxyError(
            'PROXY_CACHE_UNAVAILABLE',
            'Proxy routing cache is temporarily unavailable.',
            503
          );
        }
        continue;
      }

      if (!cached) continue;

      let parsed: ProxyKvCacheEntry | null = null;
      try {
        const raw = JSON.parse(cached) as unknown;
        if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
          parsed = raw as ProxyKvCacheEntry;
        }
      } catch {
        parsed = null;
      }

      if (!parsed || parsed.publicHostname !== hostname) {
        await deleteKeyFromAllKv([kv], hostname, {
          tombstoneOnFailure: true,
          strict: !env.DB,
          tombstoneTtlSeconds: timings.tombstoneTtlSeconds,
          meta: { deleted: true },
        });
        if (!env.DB) {
          throw new ProxyError(
            'PROXY_CACHE_INVALID',
            'Proxy routing cache entry is malformed.',
            503
          );
        }
        continue;
      }

      if (isKvEntryExpired(parsed, nowMs, timings.refreshIntervalSeconds, timings.tombstoneTtlSeconds)) {
        await deleteKeyFromAllKv([kv], hostname, {
          tombstoneOnFailure: false,
          strict: false,
          tombstoneTtlSeconds: timings.tombstoneTtlSeconds,
        });
        continue;
      }

      const entryUpdatedMs = parseTimestampMs(parsed.updatedAt);
      const effectiveUpdatedMs = Number.isNaN(entryUpdatedMs) ? 0 : entryUpdatedMs;

      if (parsed.deleted === true) {
        if (effectiveUpdatedMs >= newestTombstoneUpdatedAtMs) {
          newestTombstoneUpdatedAtMs = effectiveUpdatedMs;
          newestTombstoneType = 'deleted';
        }
        continue;
      }

      if (sawD1Miss && env.DB) {
        // When D1 returned no row, evict any KV entry originating from a deleted or renamed D1 mapping/org
        let staleD1Entry =
          parsed.source === 'd1' || Boolean(parsed.updatedAt) || Boolean(parsed.cacheExpiresAt);
        if (!staleD1Entry && parsed.mappingId) {
          const renamedRow = await env.DB.prepare(
            `SELECT id FROM worker_proxy_mappings WHERE id = ? LIMIT 1`
          )
            .bind(parsed.mappingId)
            .first<{ id: string }>()
            .catch(() => null);
          if (renamedRow) staleD1Entry = true;
        }
        if (!staleD1Entry && parsed.organizationId && parsed.organizationId !== 'unknown') {
          const orgRow = await env.DB.prepare(
            `SELECT id FROM organizations WHERE id = ? LIMIT 1`
          )
            .bind(parsed.organizationId)
            .first<{ id: string }>()
            .catch(() => null);
          if (orgRow) staleD1Entry = true;
        }
        if (staleD1Entry) {
          await tombstoneOrDeleteAllKv(
            kvNamespaces,
            hostname,
            {
              mappingId: parsed.mappingId,
              organizationId: parsed.organizationId,
              deleted: true,
            },
            timings.tombstoneTtlSeconds
          );
          kvRejectedNonActive = 'deleted';
          break;
        }
      }

      if (parsed.status && parsed.status !== 'active') {
        if (effectiveUpdatedMs >= newestTombstoneUpdatedAtMs) {
          newestTombstoneUpdatedAtMs = effectiveUpdatedMs;
          newestTombstoneType = 'disabled';
        }
        continue;
      }

      if (parsed.upstreamUrl) {
        if (!newestActiveEntry || effectiveUpdatedMs >= newestActiveUpdatedAtMs) {
          newestActiveUpdatedAtMs = effectiveUpdatedMs;
          newestActiveEntry = parsed;
        }
      } else {
        await deleteKeyFromAllKv([kv], hostname, {
          tombstoneOnFailure: true,
          strict: !env.DB,
          tombstoneTtlSeconds: timings.tombstoneTtlSeconds,
          meta: { deleted: true },
        });
        if (!env.DB) {
          throw new ProxyError(
            'PROXY_CACHE_INVALID',
            'Proxy routing cache entry is missing an upstream destination.',
            503
          );
        }
      }
    }

    if (newestTombstoneType && newestTombstoneUpdatedAtMs >= newestActiveUpdatedAtMs) {
      kvRejectedNonActive = newestTombstoneType;
    } else if (!kvRejectedNonActive && newestActiveEntry?.upstreamUrl) {
      let parsedUpstreamHost = newestActiveEntry.upstreamHostname || '';
      if (!parsedUpstreamHost) {
        try {
          parsedUpstreamHost = new URL(newestActiveEntry.upstreamUrl).hostname;
        } catch {
          throw new ProxyError(
            'INVALID_UPSTREAM_URL',
            'Configured upstream Worker URL in cache is malformed.',
            502
          );
        }
      }
      candidate = {
        mappingId: newestActiveEntry.mappingId || 'kv-cached',
        organizationId: newestActiveEntry.organizationId || 'unknown',
        publicHostname: hostname,
        upstreamUrl: newestActiveEntry.upstreamUrl,
        upstreamHostname: parsedUpstreamHost,
        status: newestActiveEntry.status || 'active',
        headerPolicy: parseHeaderPolicy(newestActiveEntry.headerPolicy),
        gatewayPolicy: parseGatewayPolicy(newestActiveEntry.gatewayPolicy),
      };
      candidateUpdatedAtMs = parseTimestampMs(newestActiveEntry.updatedAt);
    }
  }

  if (!candidate && kvRejectedNonActive === 'disabled') {
    throw new ProxyError(
      'MAPPING_DISABLED',
      `The Worker Proxy mapping for "${hostname}" is currently disabled.`,
      503
    );
  }

  // 3. Fallback to static PROXY_MAPPINGS_JSON binding on standalone deployed Primary Proxy Worker
  // Never bypass an active KV tombstone unless static binding carries a strictly newer active updatedAt.
  if (env.PROXY_MAPPINGS_JSON && !env.DB) {
    try {
      const map = JSON.parse(env.PROXY_MAPPINGS_JSON) as Record<
        string,
        {
          mappingId?: string;
          organizationId?: string;
          upstreamUrl: string;
          status?: 'active' | 'disabled' | 'pending' | 'error';
          updatedAt?: string;
          headerPolicy?: HeaderForwardPolicy;
          gatewayPolicy?: ProxyGatewayPolicy;
        }
      >;
      const entry = map[hostname];
      if (entry) {
        const staticUpdatedMs = parseTimestampMs(entry.updatedAt);
        const canUseStatic =
          !kvRejectedNonActive &&
          (!candidate ||
            (!Number.isNaN(staticUpdatedMs) &&
              (Number.isNaN(candidateUpdatedAtMs) || staticUpdatedMs > candidateUpdatedAtMs)));
        if (canUseStatic) {
          const validation = validateUpstreamUrl(entry.upstreamUrl, { allowCustomHttpsOrigin: true });
          candidate = {
            mappingId: entry.mappingId || 'static-binding',
            organizationId: entry.organizationId || 'standalone',
            publicHostname: hostname,
            upstreamUrl: entry.upstreamUrl,
            upstreamHostname: validation.hostname || '',
            status: entry.status || 'active',
            headerPolicy: parseHeaderPolicy(entry.headerPolicy),
            gatewayPolicy: parseGatewayPolicy(entry.gatewayPolicy),
          };
        }
      }
    } catch {
      // Ignore parse failure on optional static binding
    }
  } else if (!candidate && !kvRejectedNonActive && env.PROXY_MAPPINGS_JSON) {
    // Legacy compatibility when env.DB has no row and KV had no entry
    try {
      const map = JSON.parse(env.PROXY_MAPPINGS_JSON) as Record<
        string,
        {
          mappingId?: string;
          organizationId?: string;
          upstreamUrl: string;
          status?: 'active' | 'disabled' | 'pending' | 'error';
          headerPolicy?: HeaderForwardPolicy;
          gatewayPolicy?: ProxyGatewayPolicy;
        }
      >;
      const entry = map[hostname];
      if (entry) {
        const validation = validateUpstreamUrl(entry.upstreamUrl, { allowCustomHttpsOrigin: true });
        candidate = {
          mappingId: entry.mappingId || 'static-binding',
          organizationId: entry.organizationId || 'standalone',
          publicHostname: hostname,
          upstreamUrl: entry.upstreamUrl,
          upstreamHostname: validation.hostname || '',
          status: entry.status || 'active',
          headerPolicy: parseHeaderPolicy(entry.headerPolicy),
          gatewayPolicy: parseGatewayPolicy(entry.gatewayPolicy),
        };
      }
    } catch {
      // Ignore parse failure
    }
  }

  if (!candidate) {
    throw new ProxyError(
      'UNKNOWN_HOSTNAME',
      `No Worker Proxy mapping is configured for hostname "${hostname}".`,
      404
    );
  }

  await resolveJwtSecretIfNeeded(candidate, env);

  if (candidate.status === 'disabled') {
    throw new ProxyError(
      'MAPPING_DISABLED',
      `The Worker Proxy mapping for "${hostname}" is currently disabled.`,
      503
    );
  }

  if (candidate.status !== 'active') {
    throw new ProxyError(
      'MAPPING_DISABLED',
      `The Worker Proxy mapping for "${hostname}" is not active (status: ${candidate.status}).`,
      503
    );
  }

  const upstreamCheck = validateUpstreamUrl(candidate.upstreamUrl, { allowCustomHttpsOrigin: true });
  if (!upstreamCheck.valid || !upstreamCheck.normalizedUrl || !upstreamCheck.hostname) {
    throw new ProxyError(
      'INVALID_UPSTREAM_URL',
      upstreamCheck.error || 'Configured upstream Worker URL failed security validation.',
      502
    );
  }

  return {
    ...candidate,
    upstreamUrl: upstreamCheck.normalizedUrl,
    upstreamHostname: upstreamCheck.hostname,
  };
}
