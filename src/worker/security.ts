import type { Context, Next } from 'hono';
import { getCookie, setCookie, deleteCookie } from 'hono/cookie';
import JSZip from 'jszip';
import { ensureMinimumKvExpirationTtl, putKvWithValidatedTtl } from '../proxy-worker/kv-ttl';
import {
  decryptSecret,
  generateUuid,
  normalizeKeyVersion,
  parseCiphertextEnvelope,
  redactKnownSecrets,
  redactSecrets,
  sha256Hex,
  validateEncryptionKeyMaterial,
} from './crypto';
import type {
  AgencyContextMetadata,
  AppVariables,
  AuthContext,
  D1DatabaseLike,
  DelegatedAccessLevel,
  KVNamespaceLike,
  PermissionKey,
  Role,
  WorkerEnv,
} from './types';
import { computeEffectivePermissions, hasDelegatedAccessLevel, hasMinRole, hasPermission } from './types';
import { isEmailDeliveryConfigured } from './services/email';
import { resolveDelegatedClientContext } from './services/agency-service';
import { resolveRequestTransport } from './trusted-proxy';

export const SESSION_COOKIE_NAME = 'wm_session';
export const MAX_UPLOAD_BYTES = 10 * 1024 * 1024; // 10 MB limit for Worker ZIP / source uploads
export const MAX_ZIP_ENTRIES = 300;
export const SESSION_ABSOLUTE_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
export const SESSION_IDLE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours sliding idle timeout
const lastAppD1PrunedBucket = new WeakMap<object, number>();
const inFlightAutoKeyBootstrap = new WeakMap<object, Promise<void>>();

const ALLOWED_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.mts',
  '.jsx',
  '.tsx',
  '.json',
  '.txt',
  '.html',
  '.css',
  '.sql',
  '.wasm',
  '.toml',
  '.jsonc',
  '.yaml',
  '.yml',
  '.lock',
]);

function readConfiguredEncryptionKey(env: Partial<WorkerEnv> | undefined): string | undefined {
  const procKey = typeof process !== 'undefined' ? process.env?.ENCRYPTION_KEY : undefined;
  const raw = env?.ENCRYPTION_KEY ?? procKey;
  if (typeof raw === 'string' && raw.length > 0) {
    return raw;
  }
  return undefined;
}

export function isProductionRuntime(env: Partial<WorkerEnv> | undefined): boolean {
  const envName = env?.ENVIRONMENT?.trim().toLowerCase();
  if (envName === 'production') return true;
  if (envName === 'development' || envName === 'test') return false;

  const nodeEnv = typeof process !== 'undefined' ? process.env?.NODE_ENV?.trim().toLowerCase() : undefined;
  if (nodeEnv === 'production') return true;

  const appUrl = env?.APP_URL || (typeof process !== 'undefined' ? process.env?.APP_URL : undefined);
  if (appUrl) {
    try {
      const parsed = new URL(appUrl);
      const host = parsed.hostname.toLowerCase();
      if (
        parsed.protocol === 'https:' &&
        host !== 'localhost' &&
        host !== '127.0.0.1' &&
        host !== '0.0.0.0' &&
        !host.endsWith('.local')
      ) {
        return true;
      }
    } catch {
      // Ignore invalid APP_URL
    }
  }

  if (nodeEnv === 'test' || nodeEnv === 'development') return false;
  return false;
}

function clearCachedAutoEncryptionKey(): void {
  globalThis.__wmFallbackEncKey = undefined;
  globalThis.__wmFallbackEncKeyStore = undefined;
  globalThis.__wmFallbackEncKeyDb = undefined;
  globalThis.__wmAutoEncKeyLoaded = false;
}

function generateRandom256BitHexKey(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function getEncryptionKey(env: WorkerEnv): string {
  const isProd = isProductionRuntime(env);
  const configured = readConfiguredEncryptionKey(env);
  if (configured !== undefined) {
    const check = validateEncryptionKeyMaterial(configured, { strictProduction: isProd });
    if (!check.valid) {
      throw new Error(check.error || 'Configured ENCRYPTION_KEY is invalid.');
    }
    return configured;
  }

  if (isProd) {
    throw new Error(
      'ENCRYPTION_KEY secret must be configured in production. Automatic D1/KV fallback encryption keys are disabled in production.'
    );
  }

  if (env.ALLOW_AUTO_ENCRYPTION_KEY === 'false') {
    throw new Error(
      'ENCRYPTION_KEY is not configured and ALLOW_AUTO_ENCRYPTION_KEY=false.'
    );
  }

  if (
    globalThis.__wmAutoEncKeyLoaded === true &&
    typeof globalThis.__wmFallbackEncKey === 'string' &&
    globalThis.__wmFallbackEncKey.length >= 32 &&
    (!env.APP_KV || !globalThis.__wmFallbackEncKeyStore || globalThis.__wmFallbackEncKeyStore === env.APP_KV) &&
    (!env.DB || !globalThis.__wmFallbackEncKeyDb || globalThis.__wmFallbackEncKeyDb === env.DB)
  ) {
    return globalThis.__wmFallbackEncKey;
  }

  throw new Error(
    'Encryption key is not initialized. Configure ENCRYPTION_KEY or ensure D1/APP_KV key bootstrap succeeded.'
  );
}

export interface DecryptionKeyEntry {
  version: string | null;
  key: string;
}

export function getDecryptionKeyEntries(env: WorkerEnv): DecryptionKeyEntry[] {
  const primary = getEncryptionKey(env);
  const primaryVersion = normalizeKeyVersion(env.ENCRYPTION_KEY_VERSION || 'v1');
  const entries: DecryptionKeyEntry[] = [{ version: primaryVersion, key: primary }];
  const seen = new Set<string>([primary]);

  const procPrev = typeof process !== 'undefined' ? process.env?.ENCRYPTION_KEY_PREVIOUS : undefined;
  const rawPrev = env.ENCRYPTION_KEY_PREVIOUS || procPrev;
  if (!rawPrev) return entries;

  for (const rawPart of rawPrev.split(',')) {
    const trimmed = rawPart.trim();
    if (!trimmed) continue;

    let version: string | null = null;
    let candidateKey = trimmed;
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx > 0 && colonIdx <= 32) {
      const prefix = trimmed.slice(0, colonIdx);
      const rest = trimmed.slice(colonIdx + 1);
      if (/^[a-zA-Z0-9._-]+$/.test(prefix) && rest.length >= 16) {
        version = prefix;
        candidateKey = rest;
      }
    }

    if (candidateKey.length < 16 || seen.has(candidateKey)) continue;
    seen.add(candidateKey);
    entries.push({ version, key: candidateKey });
  }

  return entries;
}

export function getDecryptionKeys(env: WorkerEnv): string[] {
  return getDecryptionKeyEntries(env).map((e) => e.key);
}

export async function decryptSecretWithEnv(
  ciphertext: string,
  iv: string,
  env: WorkerEnv
): Promise<string> {
  const entries = getDecryptionKeyEntries(env);
  let targetVersion: string | null = null;
  try {
    targetVersion = parseCiphertextEnvelope(ciphertext).keyVersion;
  } catch {
    targetVersion = null;
  }

  const ordered = targetVersion
    ? [
        ...entries.filter((e) => e.version === targetVersion),
        ...entries.filter((e) => e.version !== targetVersion),
      ]
    : entries;

  let lastError: unknown;
  for (const entry of ordered) {
    try {
      return await decryptSecret(ciphertext, iv, entry.key);
    } catch (err) {
      lastError = err;
    }
  }
  throw lastError instanceof Error ? lastError : new Error('Failed to decrypt secret');
}

async function readAuthoritativeAutoKeyFromD1(db: D1DatabaseLike): Promise<string | null> {
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS _wm_system_secrets (
        key_name TEXT PRIMARY KEY,
        key_value TEXT NOT NULL,
        created_at TEXT NOT NULL
      )`
    )
    .run();

  const row = await db
    .prepare(`SELECT key_value FROM _wm_system_secrets WHERE key_name = ?`)
    .bind('auto_encryption_key')
    .first<{ key_value: string }>();

  if (row && typeof row.key_value === 'string' && row.key_value.length >= 32) {
    return row.key_value;
  }
  return null;
}

async function coordinateAutoKeyViaD1(db: D1DatabaseLike, candidateKey: string): Promise<string> {
  const existing = await readAuthoritativeAutoKeyFromD1(db);
  if (existing) {
    return existing;
  }

  await db
    .prepare(`INSERT OR IGNORE INTO _wm_system_secrets (key_name, key_value, created_at) VALUES (?, ?, ?)`)
    .bind('auto_encryption_key', candidateKey, new Date().toISOString())
    .run();

  const row = await db
    .prepare(`SELECT key_value FROM _wm_system_secrets WHERE key_name = ?`)
    .bind('auto_encryption_key')
    .first<{ key_value: string }>();

  if (!row || typeof row.key_value !== 'string' || row.key_value.length < 32) {
    throw new Error('Durable encryption key coordination in D1 failed.');
  }
  return row.key_value;
}

/**
 * Validates encryption key readiness at Worker/server initialization.
 *
 * Security invariants (F-01):
 * - Production runtimes MUST configure an explicit external 256-bit `ENCRYPTION_KEY` secret
 *   and ALWAYS refuse automatic D1 or KV key generation/storage (even if `ALLOW_AUTO_ENCRYPTION_KEY=true`).
 * - Legacy `_wm_system_secrets` auto-keys in existing installations must be exported and rotated
 *   using `scripts/encryption-keys.ts` before cutover; runtime production requests never generate or
 *   fall back to D1-stored encryption keys.
 * - Local development / test environments without `ENCRYPTION_KEY` may use an explicit dev-only
 *   auto-key mechanism unless `ALLOW_AUTO_ENCRYPTION_KEY=false`.
 */
export async function ensureAutoEncryptionKey(env: WorkerEnv): Promise<void> {
  const isProd = isProductionRuntime(env);
  const configured = readConfiguredEncryptionKey(env);
  if (configured !== undefined) {
    const check = validateEncryptionKeyMaterial(configured, { strictProduction: isProd });
    if (!check.valid) {
      clearCachedAutoEncryptionKey();
      throw new Error(check.error || 'Configured ENCRYPTION_KEY is invalid.');
    }
    return;
  }

  if (isProd) {
    clearCachedAutoEncryptionKey();
    throw new Error(
      'ENCRYPTION_KEY secret must be configured in production. Automatic D1/KV key generation is refused in production.'
    );
  }

  if (env.ALLOW_AUTO_ENCRYPTION_KEY === 'false') {
    clearCachedAutoEncryptionKey();
    throw new Error(
      'ENCRYPTION_KEY must be configured when ALLOW_AUTO_ENCRYPTION_KEY=false.'
    );
  }

  if (!env.DB && !env.APP_KV) {
    clearCachedAutoEncryptionKey();
    throw new Error('DB or APP_KV binding is required to load or initialize the encryption key.');
  }

  if (
    globalThis.__wmAutoEncKeyLoaded === true &&
    typeof globalThis.__wmFallbackEncKey === 'string' &&
    globalThis.__wmFallbackEncKey.length >= 32 &&
    (!env.APP_KV || globalThis.__wmFallbackEncKeyStore === env.APP_KV) &&
    (!env.DB || globalThis.__wmFallbackEncKeyDb === env.DB)
  ) {
    return;
  }

  const flightKey: object = env.DB ?? env.APP_KV;
  const existingFlight = inFlightAutoKeyBootstrap.get(flightKey);
  if (existingFlight) {
    return existingFlight;
  }

  const bootstrapPromise = (async () => {
    const kvKey = 'system:auto_encryption_key';
    let kvExisting: string | null = null;
    if (env.APP_KV) {
      try {
        kvExisting = await env.APP_KV.get(kvKey);
      } catch (err) {
        clearCachedAutoEncryptionKey();
        throw new Error(
          `Failed to read durable encryption key from APP_KV: ${err instanceof Error ? err.message : 'KV read error'}`
        );
      }
    }

    let resolvedKey: string;
    if (env.DB) {
      let d1Existing: string | null = null;
      try {
        d1Existing = await readAuthoritativeAutoKeyFromD1(env.DB);
      } catch (err) {
        clearCachedAutoEncryptionKey();
        throw new Error(
          `Failed to read authoritative encryption key from D1: ${err instanceof Error ? err.message : 'D1 read error'}`
        );
      }

      if (d1Existing) {
        resolvedKey = d1Existing;
      } else {
        const candidate =
          kvExisting && kvExisting.length >= 32
            ? kvExisting
            : generateRandom256BitHexKey();
        try {
          resolvedKey = await coordinateAutoKeyViaD1(env.DB, candidate);
        } catch (err) {
          clearCachedAutoEncryptionKey();
          throw new Error(
            `Failed to coordinate authoritative encryption key in D1: ${err instanceof Error ? err.message : 'D1 write error'}`
          );
        }
      }

      if (env.APP_KV && kvExisting !== resolvedKey) {
        try {
          await env.APP_KV.put(kvKey, resolvedKey);
        } catch (err) {
          clearCachedAutoEncryptionKey();
          throw new Error(
            kvExisting
              ? `Failed to reconcile APP_KV with authoritative D1 encryption key: ${err instanceof Error ? err.message : 'KV write error'}`
              : `Failed to persist durable encryption key to APP_KV: ${err instanceof Error ? err.message : 'KV write error'}`
          );
        }
      }
    } else {
      if (kvExisting && kvExisting.length >= 32) {
        resolvedKey = kvExisting;
      } else {
        const candidate = generateRandom256BitHexKey();
        const doubleCheck = await env.APP_KV.get(kvKey).catch((err) => {
          clearCachedAutoEncryptionKey();
          throw new Error(
            `Failed to verify durable encryption key in APP_KV: ${err instanceof Error ? err.message : 'KV read error'}`
          );
        });
        resolvedKey = doubleCheck && doubleCheck.length >= 32 ? doubleCheck : candidate;

        try {
          await env.APP_KV.put(kvKey, resolvedKey);
        } catch (err) {
          clearCachedAutoEncryptionKey();
          throw new Error(
            `Failed to persist durable encryption key to APP_KV: ${err instanceof Error ? err.message : 'KV write error'}`
          );
        }

        const confirmed = await env.APP_KV.get(kvKey).catch((err) => {
          clearCachedAutoEncryptionKey();
          throw new Error(
            `Failed to confirm durable encryption key in APP_KV: ${err instanceof Error ? err.message : 'KV verify error'}`
          );
        });
        if (!confirmed || confirmed.length < 32) {
          clearCachedAutoEncryptionKey();
          throw new Error('Encryption key write to APP_KV could not be verified.');
        }
        resolvedKey = confirmed;
      }
    }

    globalThis.__wmFallbackEncKey = resolvedKey;
    globalThis.__wmFallbackEncKeyStore = env.APP_KV;
    globalThis.__wmFallbackEncKeyDb = env.DB;
    globalThis.__wmAutoEncKeyLoaded = true;
  })();

  inFlightAutoKeyBootstrap.set(flightKey, bootstrapPromise);
  try {
    await bootstrapPromise;
  } finally {
    inFlightAutoKeyBootstrap.delete(flightKey);
  }
}

declare global {
  // eslint-disable-next-line no-var
  var __wmFallbackEncKey: string | undefined;
  // eslint-disable-next-line no-var
  var __wmFallbackEncKeyStore: KVNamespaceLike | undefined;
  // eslint-disable-next-line no-var
  var __wmFallbackEncKeyDb: D1DatabaseLike | undefined;
  // eslint-disable-next-line no-var
  var __wmAutoEncKeyLoaded: boolean | undefined;
}


function isHttpsContext(c: Context<{ Bindings: WorkerEnv }>): boolean {
  const origin = c.req.header('Origin');
  if (origin && origin.toLowerCase().startsWith('https://')) {
    return true;
  }
  const transport = resolveRequestTransport({
    request: c.req.raw,
    url: c.req.url,
    headers: c.req.raw.headers,
    env: c.env,
  });
  return transport.isHttps;
}

export function setSessionCookie(c: Context, rawToken: string, expiresAtIso: string): void {
  const expiresDate = new Date(expiresAtIso);
  const https = isHttpsContext(c as unknown as Context<{ Bindings: WorkerEnv }>);
  if (https) {
    setCookie(c, SESSION_COOKIE_NAME, rawToken, {
      httpOnly: true,
      secure: true,
      sameSite: 'None',
      partitioned: true,
      path: '/',
      expires: expiresDate,
    });
  } else {
    setCookie(c, SESSION_COOKIE_NAME, rawToken, {
      httpOnly: true,
      secure: false,
      sameSite: 'Lax',
      path: '/',
      expires: expiresDate,
    });
  }
}

export function clearSessionCookie(c: Context): void {
  const https = isHttpsContext(c as unknown as Context<{ Bindings: WorkerEnv }>);
  if (https) {
    deleteCookie(c, SESSION_COOKIE_NAME, {
      path: '/',
      secure: true,
      sameSite: 'None',
      partitioned: true,
    });
  } else {
    deleteCookie(c, SESSION_COOKIE_NAME, {
      path: '/',
      sameSite: 'Lax',
    });
  }
}

export const ORG_SELECT_COOKIE_NAME = 'wm_org_select';

export function setOrgSelectCookie(c: Context, rawToken: string, maxAgeSeconds = 300): void {
  const https = isHttpsContext(c as unknown as Context<{ Bindings: WorkerEnv }>);
  if (https) {
    setCookie(c, ORG_SELECT_COOKIE_NAME, rawToken, {
      httpOnly: true,
      secure: true,
      sameSite: 'None',
      partitioned: true,
      path: '/',
      maxAge: maxAgeSeconds,
    });
  } else {
    setCookie(c, ORG_SELECT_COOKIE_NAME, rawToken, {
      httpOnly: true,
      secure: false,
      sameSite: 'Lax',
      path: '/',
      maxAge: maxAgeSeconds,
    });
  }
}

export function getOrgSelectCookie(c: Context): string | undefined {
  return getCookie(c, ORG_SELECT_COOKIE_NAME);
}

export function clearOrgSelectCookie(c: Context): void {
  const https = isHttpsContext(c as unknown as Context<{ Bindings: WorkerEnv }>);
  if (https) {
    deleteCookie(c, ORG_SELECT_COOKIE_NAME, {
      path: '/',
      secure: true,
      sameSite: 'None',
      partitioned: true,
    });
  } else {
    deleteCookie(c, ORG_SELECT_COOKIE_NAME, {
      path: '/',
      sameSite: 'Lax',
    });
  }
}

export type RateLimitStore =
  | KVNamespaceLike
  | { DB?: D1DatabaseLike; APP_KV?: KVNamespaceLike; PROXY_KV?: KVNamespaceLike }
  | null
  | undefined;

export async function checkRateLimit(
  store: RateLimitStore,
  key: string,
  limit: number,
  windowSeconds: number
): Promise<{
  allowed: boolean;
  remaining: number;
  unavailable?: boolean;
  retryAfterSeconds?: number;
  resetAt?: number;
}> {
  if (!store || !Number.isFinite(limit) || limit <= 0 || !Number.isFinite(windowSeconds) || windowSeconds <= 0) {
    return { allowed: false, remaining: 0, unavailable: true };
  }

  const nowMs = Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const bucket = Math.floor(nowSec / windowSeconds);
  const prevBucket = bucket - 1;
  const elapsedInBucket = nowSec - bucket * windowSeconds;
  const prevWeight = Math.max(0, (windowSeconds - elapsedInBucket) / windowSeconds);
  const resetAt = (bucket + 1) * windowSeconds;
  const retryAfterSeconds = Math.max(1, resetAt - nowSec);

  const isKvOnly = typeof (store as KVNamespaceLike).get === 'function' && typeof (store as KVNamespaceLike).put === 'function';
  const db = isKvOnly ? undefined : (store as { DB?: D1DatabaseLike }).DB;
  const kv = isKvOnly
    ? (store as KVNamespaceLike)
    : ((store as { PROXY_KV?: KVNamespaceLike; APP_KV?: KVNamespaceLike }).PROXY_KV ??
        (store as { APP_KV?: KVNamespaceLike }).APP_KV);

  if (db) {
    try {
      const expiresAt = (bucket + 2) * windowSeconds + 5;
      const prevRow = await db
        .prepare(`SELECT count FROM rate_limits WHERE rate_key = ? AND bucket = ?`)
        .bind(key, prevBucket)
        .first<{ count: number }>();
      const prevCount = typeof prevRow?.count === 'number' && prevRow.count > 0 ? prevRow.count : 0;

      const row = await db
        .prepare(
          `INSERT INTO rate_limits (rate_key, bucket, count, expires_at)
           VALUES (?, ?, 1, ?)
           ON CONFLICT(rate_key, bucket) DO UPDATE SET count = rate_limits.count + 1
           RETURNING count`
        )
        .bind(key, bucket, expiresAt)
        .first<{ count: number }>();

      if (!row || typeof row.count !== 'number') {
        return { allowed: false, remaining: 0, unavailable: true };
      }

      const prevPruned = lastAppD1PrunedBucket.get(db) ?? -1;
      if (bucket > prevPruned) {
        lastAppD1PrunedBucket.set(db, bucket);
        await db
          .prepare(
            `DELETE FROM rate_limits
             WHERE rowid IN (
               SELECT rowid FROM rate_limits
               WHERE expires_at < ?
               LIMIT 200
             )`
          )
          .bind(nowSec)
          .run()
          .catch(() => {});
      }

      const weightedCount = Math.floor(prevCount * prevWeight) + row.count;
      if (weightedCount > limit) {
        return { allowed: false, remaining: 0, retryAfterSeconds, resetAt };
      }
      return { allowed: true, remaining: Math.max(0, limit - weightedCount), resetAt };
    } catch {
      return { allowed: false, remaining: 0, unavailable: true };
    }
  }

  if (!kv) {
    return { allowed: false, remaining: 0, unavailable: true };
  }

  // Fallback for KV-only contexts (note: Cloudflare KV get/put is not strictly atomic across isolates)
  try {
    const fullKey = `rl:${key}:${bucket}`;
    const prevKey = `rl:${key}:${prevBucket}`;
    const [currentRaw, prevRaw] = await Promise.all([kv.get(fullKey), kv.get(prevKey)]);
    const current = currentRaw ? Number(currentRaw) : 0;
    const prevCount = prevRaw ? Number(prevRaw) : 0;
    if (!Number.isFinite(current) || current < 0 || !Number.isFinite(prevCount) || prevCount < 0) {
      return { allowed: false, remaining: 0, unavailable: true };
    }
    const weightedBefore = Math.floor(prevCount * prevWeight) + current;
    if (weightedBefore >= limit) {
      return { allowed: false, remaining: 0, retryAfterSeconds, resetAt };
    }
    const rateLimitTtl = ensureMinimumKvExpirationTtl(windowSeconds * 2 + 5, `rate limit "${key}"`);
    await putKvWithValidatedTtl(kv, fullKey, String(current + 1), rateLimitTtl, `rate limit "${key}"`);
    return { allowed: true, remaining: Math.max(0, limit - weightedBefore - 1), resetAt };
  } catch {
    return { allowed: false, remaining: 0, unavailable: true };
  }
}

export function getClientIp(c: Context): string {
  const transport = resolveRequestTransport({
    request: c.req.raw,
    url: c.req.url,
    headers: c.req.raw.headers,
    env: c.env as Partial<WorkerEnv>,
  });
  return transport.clientIp;
}

export function parseCustomPermissions(raw: string | null | undefined): Record<string, boolean> {
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const result: Record<string, boolean> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v === 'boolean') result[k] = v;
    }
    return result;
  } catch {
    return {};
  }
}

export type SessionAuthResolution =
  | {
      ok: true;
      auth: AuthContext;
      csrfToken: string;
    }
  | {
      ok: false;
      reason: 'invalid_or_expired' | 'mfa_required' | 'delegation_denied';
      status: 401 | 403;
      error: string;
      code?: string;
      mfaRequired?: boolean;
      clientContextDenied?: boolean;
    };

export async function resolveSessionAuthContext(
  c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>,
  rawToken: string,
  options?: {
    allowUnverifiedMfa?: boolean;
    touchIdle?: boolean;
    allowRevokedDelegatedRecovery?: boolean;
  }
): Promise<SessionAuthResolution> {
  const tokenHash = sha256Hex(rawToken);
  const row = await c.env.DB.prepare(
    `SELECT
      s.id AS session_id,
      s.user_id,
      s.organization_id,
      s.csrf_token,
      s.expires_at,
      s.idle_expires_at,
      s.last_active_at,
      s.mfa_verified,
      s.revoked_at,
      s.active_client_relationship_id,
      s.active_client_organization_id,
      u.email,
      u.full_name,
      u.mfa_enabled,
      u.email_verified,
      o.name AS org_name,
      o.slug AS org_slug,
      m.role,
      m.custom_permissions_json
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    JOIN organizations o ON o.id = s.organization_id
    JOIN organization_members m ON m.organization_id = s.organization_id AND m.user_id = s.user_id
    WHERE s.token_hash = ?`
  )
    .bind(tokenHash)
    .first<{
      session_id: string;
      user_id: string;
      organization_id: string;
      csrf_token: string;
      expires_at: string;
      idle_expires_at: string | null;
      last_active_at: string | null;
      mfa_verified: number;
      revoked_at: string | null;
      active_client_relationship_id: string | null;
      active_client_organization_id: string | null;
      email: string;
      full_name: string;
      mfa_enabled: number;
      email_verified: number;
      org_name: string;
      org_slug: string;
      role: Role;
      custom_permissions_json: string | null;
    }>();

  const nowMs = Date.now();
  const absoluteExpired = !row || new Date(row.expires_at).getTime() <= nowMs;
  const idleExpired = Boolean(row?.idle_expires_at && new Date(row.idle_expires_at).getTime() <= nowMs);

  if (!row || row.revoked_at || absoluteExpired || idleExpired) {
    return {
      ok: false,
      reason: 'invalid_or_expired',
      status: 401,
      error: 'Session expired or invalid',
    };
  }

  if (row.mfa_enabled === 1 && row.mfa_verified === 0 && !options?.allowUnverifiedMfa) {
    return {
      ok: false,
      reason: 'mfa_required',
      status: 403,
      error: 'Multi-factor verification required for this session',
      mfaRequired: true,
    };
  }

  if (options?.touchIdle) {
    const lastActiveMs = row.last_active_at ? new Date(row.last_active_at).getTime() : 0;
    if (nowMs - lastActiveMs > 60_000) {
      const nowIso = new Date(nowMs).toISOString();
      const nextIdleIso = new Date(nowMs + SESSION_IDLE_TTL_MS).toISOString();
      const updatePromise = c.env.DB.prepare(
        `UPDATE sessions SET last_active_at = ?, idle_expires_at = ? WHERE id = ?`
      )
        .bind(nowIso, nextIdleIso, row.session_id)
        .run()
        .catch(() => undefined);
      if (c.env.waitUntil) {
        c.env.waitUntil(updatePromise);
      } else {
        await updatePromise;
      }
    }
  }

  const customPermissions = parseCustomPermissions(row.custom_permissions_json);
  const homePermissions = computeEffectivePermissions(row.role, customPermissions);

  let effectiveOrgId = row.organization_id;
  let effectiveOrgName = row.org_name;
  let effectiveOrgSlug = row.org_slug;
  let effectiveRole: Role = row.role;
  let effectiveCustomPermissions = customPermissions;
  let effectivePermissions = homePermissions;
  let agencyContext: AgencyContextMetadata | null = null;

  const headerClientOrgId = c.req.header('X-ClareOS-Client-Org')?.trim() || null;
  const requestedClientOrgId = headerClientOrgId || row.active_client_organization_id || null;

  if (requestedClientOrgId && !(row.mfa_enabled === 1 && row.mfa_verified === 0)) {
    const delegated = await resolveDelegatedClientContext(c.env, {
      userId: row.user_id,
      homeOrganizationId: row.organization_id,
      homeOrganizationName: row.org_name,
      homeOrganizationSlug: row.org_slug,
      homeRole: row.role,
      homePermissions,
      targetClientOrganizationId: requestedClientOrgId,
    });

    if (!delegated.ok) {
      if (row.active_client_organization_id) {
        await c.env.DB.prepare(
          `UPDATE sessions
           SET active_client_relationship_id = NULL, active_client_organization_id = NULL
           WHERE id = ?`
        )
          .bind(row.session_id)
          .run()
          .catch(() => undefined);
      }

      const isSelfRecoveryPath =
        Boolean(options?.allowRevokedDelegatedRecovery) &&
        !headerClientOrgId &&
        (c.req.path === '/api/auth/me' ||
          c.req.path === '/api/auth/logout' ||
          c.req.path === '/api/auth/switch-organization' ||
          c.req.path === '/api/agency/context/clear');

      if (!isSelfRecoveryPath) {
        await recordAuditLog(c.env, {
          organizationId: row.organization_id,
          actorUserId: row.user_id,
          action: 'authorization.delegated_context_denied',
          resourceType: 'organization',
          resourceId: requestedClientOrgId,
          status: 'denied',
          ipAddress: getClientIp(c),
          details: { code: delegated.code, reason: delegated.error, viaHeader: Boolean(headerClientOrgId) },
        });
        return {
          ok: false,
          reason: 'delegation_denied',
          status: 403,
          error: delegated.error,
          code: delegated.code,
          clientContextDenied: true,
        };
      }
      c.set('revokedClientContextNotice' as never, delegated.error as never);
    } else {
      effectiveOrgId = delegated.agencyContext.clientOrganizationId;
      effectiveOrgName = delegated.agencyContext.clientOrganizationName;
      effectiveOrgSlug = delegated.agencyContext.clientOrganizationSlug;
      effectiveRole = delegated.delegatedRole;
      effectiveCustomPermissions = {};
      effectivePermissions = delegated.effectivePermissions;
      agencyContext = delegated.agencyContext;
    }
  }

  return {
    ok: true,
    csrfToken: row.csrf_token,
    auth: {
      userId: row.user_id,
      email: row.email,
      fullName: row.full_name,
      organizationId: effectiveOrgId,
      organizationName: effectiveOrgName,
      organizationSlug: effectiveOrgSlug,
      role: effectiveRole,
      customPermissions: effectiveCustomPermissions,
      permissions: effectivePermissions,
      mfaEnabled: row.mfa_enabled === 1,
      mfaVerified: row.mfa_verified !== 0,
      emailVerified: row.email_verified === 1,
      sessionId: row.session_id,
      csrfToken: row.csrf_token,
      agencyContext,
    },
  };
}

export function authMiddleware(options?: { allowUnverifiedMfa?: boolean }) {
  return async (c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>, next: Next) => {
    const authHeader = c.req.header('Authorization');
    let rawToken: string | undefined;
    let usedCookie = false;

    if (authHeader && authHeader.startsWith('Bearer ')) {
      rawToken = authHeader.slice(7).trim();
    } else {
      rawToken = getCookie(c, SESSION_COOKIE_NAME);
      usedCookie = Boolean(rawToken);
    }

    if (!rawToken) {
      return c.json({ error: 'Authentication required' }, 401);
    }

    const resolved = await resolveSessionAuthContext(c, rawToken, {
      allowUnverifiedMfa: options?.allowUnverifiedMfa,
      touchIdle: true,
      allowRevokedDelegatedRecovery: true,
    });

    if (!resolved.ok) {
      return c.json(
        {
          error: resolved.error,
          ...(resolved.code ? { code: resolved.code } : {}),
          ...(resolved.mfaRequired ? { mfaRequired: true } : {}),
          ...(resolved.clientContextDenied ? { clientContextDenied: true } : {}),
        },
        resolved.status
      );
    }

    // CSRF protection for cookie-authenticated mutating requests
    const method = c.req.method.toUpperCase();
    if (usedCookie && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
      const csrfHeader = c.req.header('X-CSRF-Token');
      const originHeader = c.req.header('Origin');
      const transport = resolveRequestTransport({
        request: c.req.raw,
        url: c.req.url,
        headers: c.req.raw.headers,
        env: c.env,
      });
      const hostHeader = transport.host;
      const hasValidCsrf = Boolean(csrfHeader && csrfHeader === resolved.csrfToken);
      let hasValidOrigin = false;

      if (originHeader && hostHeader && /^[a-z0-9.-]+(:\d{1,5})?$/.test(hostHeader)) {
        try {
          const originHost = new URL(originHeader).host.toLowerCase();
          hasValidOrigin = originHost === hostHeader;
        } catch {
          hasValidOrigin = false;
        }
      }

      const requestedWith = c.req.header('X-Requested-With');
      if (!hasValidCsrf && !(hasValidOrigin && (requestedWith === 'WorkerManager' || requestedWith === 'ClareOS'))) {
        return c.json({ error: 'CSRF validation failed' }, 403);
      }
    }

    c.set('auth', resolved.auth);
    await next();
  };
}

export function requireRole(minRole: Role) {
  return async (c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>, next: Next) => {
    const auth = c.get('auth');
    if (!auth || !hasMinRole(auth.role, minRole)) {
      await recordAuditLog(c.env, {
        organizationId: auth?.organizationId || 'unknown',
        actorUserId: auth?.userId,
        action: 'authorization.denied',
        resourceType: 'route',
        resourceId: c.req.path,
        status: 'denied',
        ipAddress: getClientIp(c),
        details: { requiredRole: minRole, actualRole: auth?.role || 'none' },
      });
      return c.json({ error: `Forbidden: requires ${minRole} role or higher` }, 403);
    }
    await next();
  };
}

export function requirePermission(permission: PermissionKey) {
  return async (c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>, next: Next) => {
    const auth = c.get('auth');
    if (!hasPermission(auth, permission)) {
      await recordAuditLog(c.env, {
        organizationId: auth?.organizationId || 'unknown',
        actorUserId: auth?.userId,
        action: 'authorization.permission_denied',
        resourceType: 'route',
        resourceId: c.req.path,
        status: 'denied',
        ipAddress: getClientIp(c),
        details: { requiredPermission: permission, actualRole: auth?.role || 'none' },
      });
      return c.json({ error: `Forbidden: missing permission "${permission}"` }, 403);
    }
    await next();
  };
}

export function requireDelegatedAccessLevel(allowedLevels: readonly DelegatedAccessLevel[]) {
  return async (c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>, next: Next) => {
    const auth = c.get('auth');
    if (!hasDelegatedAccessLevel(auth, allowedLevels)) {
      await recordAuditLog(c.env, {
        organizationId: auth?.organizationId || 'unknown',
        actorUserId: auth?.userId,
        action: 'authorization.permission_denied',
        resourceType: 'route',
        resourceId: c.req.path,
        status: 'denied',
        ipAddress: getClientIp(c),
        details: {
          requiredDelegatedLevels: [...allowedLevels],
          effectiveDelegatedLevels: auth?.agencyContext?.effectiveLevels || [],
          actualRole: auth?.role || 'none',
        },
      });
      return c.json(
        { error: `Forbidden: delegated access requires "${allowedLevels.join('" or "')}" level` },
        403
      );
    }
    await next();
  };
}

export type EmailVerificationPolicyMode = 'always' | 'delegation' | 'sensitive';

export interface EmailVerificationPolicyDecision {
  allowed: boolean;
  code?: 'EMAIL_VERIFICATION_REQUIRED' | 'EMAIL_VERIFICATION_UNAVAILABLE';
  status?: 403;
  error?: string;
  emailDeliveryConfigured: boolean;
  strictEnforcement: boolean;
  bypassReason?: 'unconfigured_dev' | 'unconfigured_admin_recovery';
}

export function evaluateEmailVerificationPolicy(
  env: WorkerEnv,
  auth: AuthContext | undefined,
  mode: EmailVerificationPolicyMode = 'sensitive'
): EmailVerificationPolicyDecision {
  const emailDeliveryConfigured = isEmailDeliveryConfigured(env);
  const envForceFlag =
    env.REQUIRE_EMAIL_VERIFICATION?.trim().toLowerCase() === 'true' ||
    (typeof process !== 'undefined' && process.env?.REQUIRE_EMAIL_VERIFICATION?.trim().toLowerCase() === 'true');
  const strictEnforcement = emailDeliveryConfigured || envForceFlag;

  if (!auth) {
    return {
      allowed: false,
      code: 'EMAIL_VERIFICATION_REQUIRED',
      status: 403,
      error: 'Authentication and email verification required.',
      emailDeliveryConfigured,
      strictEnforcement,
    };
  }

  if (auth.emailVerified) {
    return {
      allowed: true,
      emailDeliveryConfigured,
      strictEnforcement,
    };
  }

  if (mode === 'always') {
    return {
      allowed: false,
      code: 'EMAIL_VERIFICATION_REQUIRED',
      status: 403,
      error: 'Email verification is required before completing this action.',
      emailDeliveryConfigured,
      strictEnforcement: true,
    };
  }

  if (strictEnforcement) {
    return {
      allowed: false,
      code: 'EMAIL_VERIFICATION_REQUIRED',
      status: 403,
      error: 'Email verification is required to perform this action. Please verify your email address first.',
      emailDeliveryConfigured,
      strictEnforcement: true,
    };
  }

  // Email delivery is not configured and REQUIRE_EMAIL_VERIFICATION is not enabled.
  if (isProductionRuntime(env)) {
    if (mode === 'delegation') {
      return {
        allowed: false,
        code: 'EMAIL_VERIFICATION_UNAVAILABLE',
        status: 403,
        error:
          'Verified email is required for team invitations, role changes, and organization management in production, but outbound email delivery is not configured.',
        emailDeliveryConfigured: false,
        strictEnforcement: true,
      };
    }

    if (auth.role === 'super_admin' || auth.role === 'org_admin') {
      return {
        allowed: true,
        emailDeliveryConfigured: false,
        strictEnforcement: false,
        bypassReason: 'unconfigured_admin_recovery',
      };
    }

    return {
      allowed: false,
      code: 'EMAIL_VERIFICATION_UNAVAILABLE',
      status: 403,
      error:
        'Verified email is required in production, and outbound email delivery is not configured to verify this account.',
      emailDeliveryConfigured: false,
      strictEnforcement: true,
    };
  }

  return {
    allowed: true,
    emailDeliveryConfigured: false,
    strictEnforcement: false,
    bypassReason: 'unconfigured_dev',
  };
}

export function requireVerifiedEmail(mode: EmailVerificationPolicyMode = 'sensitive') {
  return async (c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>, next: Next) => {
    const auth = c.get('auth');
    const decision = evaluateEmailVerificationPolicy(c.env, auth, mode);

    if (!decision.allowed) {
      await recordAuditLog(c.env, {
        organizationId: auth?.organizationId || 'unknown',
        actorUserId: auth?.userId,
        action: 'authorization.email_verification_denied',
        resourceType: 'route',
        resourceId: c.req.path,
        status: 'denied',
        ipAddress: getClientIp(c),
        details: {
          mode,
          code: decision.code,
          emailVerified: Boolean(auth?.emailVerified),
          emailDeliveryConfigured: decision.emailDeliveryConfigured,
        },
      });
      return c.json(
        {
          error: decision.error || 'Email verification is required.',
          code: decision.code || 'EMAIL_VERIFICATION_REQUIRED',
          emailVerificationRequired: true,
          emailDeliveryConfigured: decision.emailDeliveryConfigured,
        },
        decision.status || 403
      );
    }

    if (decision.bypassReason === 'unconfigured_admin_recovery') {
      c.header('X-Email-Verification-Status', 'unverified-provider-unconfigured');
      await recordAuditLog(c.env, {
        organizationId: auth?.organizationId || 'unknown',
        actorUserId: auth?.userId,
        action: 'authorization.email_verification_bypassed',
        resourceType: 'route',
        resourceId: c.req.path,
        status: 'success',
        ipAddress: getClientIp(c),
        details: {
          mode,
          bypassReason: decision.bypassReason,
          emailDeliveryConfigured: decision.emailDeliveryConfigured,
        },
      });
    } else if (decision.bypassReason === 'unconfigured_dev') {
      c.header('X-Email-Verification-Status', 'unverified-dev-unconfigured');
    }

    await next();
  };
}

/**
 * Validates and normalizes module file paths to block ZIP path traversal (Zip Slip),
 * absolute paths, Windows backslashes, null bytes, and unsupported executable binaries.
 */
export function sanitizeModulePath(rawPath: string): string {
  if (!rawPath || typeof rawPath !== 'string') {
    throw new Error('Invalid file path');
  }
  if (rawPath.includes('\0')) {
    throw new Error('File path contains null byte');
  }
  const normalized = rawPath.replace(/\\/g, '/').replace(/^\.\//, '').trim();
  if (!normalized || normalized.startsWith('/') || /^[a-zA-Z]:/.test(normalized)) {
    throw new Error(`Unsafe absolute path rejected: ${rawPath}`);
  }
  const segments = normalized.split('/').filter(Boolean);
  if (segments.length === 0) {
    throw new Error('Empty file path');
  }
  for (const seg of segments) {
    if (seg === '.' || seg === '..') {
      throw new Error(`Path traversal segment rejected: ${rawPath}`);
    }
    if (!/^[a-zA-Z0-9._-]+$/.test(seg)) {
      throw new Error(`Invalid characters in path segment: ${seg}`);
    }
  }
  const cleanPath = segments.join('/');
  const dotIdx = cleanPath.lastIndexOf('.');
  const ext = dotIdx >= 0 ? cleanPath.slice(dotIdx).toLowerCase() : '';
  if (!ALLOWED_EXTENSIONS.has(ext)) {
    throw new Error(`Unsupported file extension "${ext}" for ${cleanPath}`);
  }
  return cleanPath;
}

export function inferModuleContentType(filePath: string): string {
  const lower = filePath.toLowerCase();
  if (lower.endsWith('.js') || lower.endsWith('.mjs') || lower.endsWith('.ts') || lower.endsWith('.mts') || lower.endsWith('.jsx') || lower.endsWith('.tsx')) {
    return 'application/javascript+module';
  }
  if (lower.endsWith('.cjs')) {
    return 'application/javascript';
  }
  if (lower.endsWith('.json')) {
    return 'application/json';
  }
  if (lower.endsWith('.wasm')) {
    return 'application/wasm';
  }
  if (lower.endsWith('.html')) {
    return 'text/html';
  }
  return 'text/plain';
}

const SAFE_MIME_TYPE_RE =
  /^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}(?:\s*;\s*[a-z0-9_-]{1,32}\s*=\s*(?:"[^"\r\n\0]*"|[a-z0-9!#$&^_.+-]{1,64}))*$/i;

export function validateMimeContentType(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 120 || /[\r\n\0]/.test(trimmed) || !SAFE_MIME_TYPE_RE.test(trimmed)) {
    throw new Error('Invalid MIME contentType');
  }
  return trimmed;
}

const BLOCKED_UPLOAD_EXTENSIONS = new Set([
  '.exe',
  '.dll',
  '.bat',
  '.cmd',
  '.com',
  '.msi',
  '.msp',
  '.scr',
  '.pif',
  '.cpl',
  '.hta',
  '.vbs',
  '.vbe',
  '.wsf',
  '.wsh',
  '.ps1',
  '.psm1',
  '.sh',
  '.bash',
  '.app',
  '.dmg',
  '.pkg',
  '.deb',
  '.rpm',
  '.jar',
]);

export function validateR2BucketName(rawBucket: string): string {
  const bucket = typeof rawBucket === 'string' ? rawBucket.trim() : '';
  if (!/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(bucket)) {
    throw new Error('Invalid R2 bucket name.');
  }
  return bucket;
}

export function validateR2ObjectKey(rawKey: string): string {
  const key = typeof rawKey === 'string' ? rawKey.trim().replace(/^\/+/, '') : '';
  if (!key || key.length > 1024) {
    throw new Error('R2 object key must be between 1 and 1024 characters');
  }
  if (/[\x00-\x1f\x7f\\]/.test(key)) {
    throw new Error('R2 object key contains invalid control characters or backslashes');
  }
  const segments = key.split('/');
  if (segments.some((s) => s === '.' || s === '..')) {
    throw new Error('R2 object key must not contain path traversal segments');
  }
  const lastSeg = (segments[segments.length - 1] || '').toLowerCase();
  const dotIdx = lastSeg.lastIndexOf('.');
  const ext = dotIdx >= 0 ? lastSeg.slice(dotIdx) : '';
  if (ext && BLOCKED_UPLOAD_EXTENSIONS.has(ext)) {
    throw new Error(`Executable or dangerous file extension "${ext}" is not permitted for upload`);
  }
  return key;
}

function hasMagicPrefix(bytes: Uint8Array, prefix: number[]): boolean {
  if (bytes.byteLength < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) {
    if (bytes[i] !== prefix[i]) return false;
  }
  return true;
}

export function hasZipMagicBytes(buffer: ArrayBuffer | Uint8Array): boolean {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  return (
    hasMagicPrefix(bytes, [0x50, 0x4b, 0x03, 0x04]) ||
    hasMagicPrefix(bytes, [0x50, 0x4b, 0x05, 0x06]) ||
    hasMagicPrefix(bytes, [0x50, 0x4b, 0x07, 0x08])
  );
}

export function hasWasmMagicBytes(bytes: Uint8Array): boolean {
  return bytes.byteLength >= 8 && hasMagicPrefix(bytes, [0x00, 0x61, 0x73, 0x6d]);
}

export function validateUploadedContentMatch(keyOrPath: string, rawMime: string, rawData: ArrayBuffer | Uint8Array | string): void {
  const bytes =
    typeof rawData === 'string'
      ? new TextEncoder().encode(rawData)
      : rawData instanceof Uint8Array
        ? rawData
        : new Uint8Array(rawData);

  const mimeBase = validateMimeContentType(rawMime).split(';')[0].trim().toLowerCase();
  const lowerKey = keyOrPath.trim().toLowerCase();
  const dotIdx = lowerKey.lastIndexOf('.');
  const ext = dotIdx >= 0 ? lowerKey.slice(dotIdx) : '';

  const isPng = hasMagicPrefix(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const isJpeg = hasMagicPrefix(bytes, [0xff, 0xd8, 0xff]);
  const isGif = hasMagicPrefix(bytes, [0x47, 0x49, 0x46, 0x38, 0x37, 0x61]) || hasMagicPrefix(bytes, [0x47, 0x49, 0x46, 0x38, 0x39, 0x61]);
  const isWebp =
    bytes.byteLength >= 12 &&
    hasMagicPrefix(bytes, [0x52, 0x49, 0x46, 0x46]) &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50;
  const isPdf = hasMagicPrefix(bytes, [0x25, 0x50, 0x44, 0x46, 0x2d]);
  const isZip =
    hasMagicPrefix(bytes, [0x50, 0x4b, 0x03, 0x04]) ||
    hasMagicPrefix(bytes, [0x50, 0x4b, 0x05, 0x06]);
  const isWasm = hasWasmMagicBytes(bytes);

  if (ext === '.png' || mimeBase === 'image/png') {
    if (!isPng) throw new Error('Uploaded PNG content does not match valid PNG file header');
    return;
  }
  if (ext === '.jpg' || ext === '.jpeg' || mimeBase === 'image/jpeg') {
    if (!isJpeg) throw new Error('Uploaded JPEG content does not match valid JPEG file header');
    return;
  }
  if (ext === '.gif' || mimeBase === 'image/gif') {
    if (!isGif) throw new Error('Uploaded GIF content does not match valid GIF file header');
    return;
  }
  if (ext === '.webp' || mimeBase === 'image/webp') {
    if (!isWebp) throw new Error('Uploaded WebP content does not match valid WebP file header');
    return;
  }
  if (ext === '.pdf' || mimeBase === 'application/pdf') {
    if (!isPdf) throw new Error('Uploaded PDF content does not match valid PDF file header');
    return;
  }
  if (ext === '.wasm' || mimeBase === 'application/wasm') {
    if (!isWasm) throw new Error('Uploaded WASM binary does not contain valid WebAssembly magic header');
    return;
  }
  if (ext === '.zip' || mimeBase === 'application/zip') {
    if (!isZip) throw new Error('Uploaded ZIP file does not contain valid ZIP magic header');
    return;
  }

  if (ext === '.json' || mimeBase === 'application/json') {
    if (bytes.includes(0)) {
      throw new Error('JSON payload contains invalid null bytes');
    }
    try {
      JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    } catch {
      throw new Error('Uploaded JSON payload is not valid JSON');
    }
    return;
  }

  // Block HTML/SVG active markup masquerading under non-HTML extensions or non-HTML MIME types
  const isDeclaredHtmlOrSvg =
    ext === '.html' || ext === '.htm' || ext === '.svg' || mimeBase === 'text/html' || mimeBase === 'image/svg+xml';
  if (!isDeclaredHtmlOrSvg && (mimeBase.startsWith('text/') || mimeBase.includes('javascript') || mimeBase === 'application/octet-stream')) {
    const sample = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, 2048)).trim().toLowerCase();
    if (/^(?:<!doctype\s+html|<html\b|<svg\b|<script\b)/.test(sample)) {
      throw new Error('Active HTML/SVG markup is not permitted under non-HTML extension or MIME type');
    }
  }
}

export class ZipValidationError extends Error {
  status: 400 | 413;
  constructor(message: string, status: 400 | 413 = 400) {
    super(message);
    this.status = status;
  }
}

export async function loadAndValidateZipArchive(buffer: ArrayBuffer | Uint8Array): Promise<JSZip> {
  if (!buffer || buffer.byteLength > MAX_UPLOAD_BYTES) {
    throw new ZipValidationError(`ZIP package exceeds max size limit (${MAX_UPLOAD_BYTES} bytes)`, 413);
  }
  if (!hasZipMagicBytes(buffer)) {
    throw new ZipValidationError('Uploaded file is not a valid ZIP archive (invalid magic bytes)', 400);
  }
  let zip: JSZip;
  try {
    zip = await JSZip.loadAsync(buffer);
  } catch {
    throw new ZipValidationError('Uploaded file is not a valid ZIP archive', 400);
  }
  const fileEntries = Object.values(zip.files).filter((entry) => !entry.dir);
  if (fileEntries.length > MAX_ZIP_ENTRIES) {
    throw new ZipValidationError(`ZIP archive exceeds maximum entry limit (${MAX_ZIP_ENTRIES} files)`, 400);
  }
  return zip;
}

export function getRawZipEntryName(entry: JSZip.JSZipObject, fallbackName?: string): string {
  const raw = (entry as JSZip.JSZipObject & { unsafeOriginalName?: string }).unsafeOriginalName;
  return typeof raw === 'string' && raw.length > 0 ? raw : (fallbackName ?? entry.name);
}

export async function readSafeZipEntry(
  entry: JSZip.JSZipObject,
  cleanPath: string,
  remainingBytes: number
): Promise<{ text: string; bytes: Uint8Array; byteLength: number }> {
  const internalData = (entry as unknown as { _data?: { uncompressedSize?: number } })._data;
  if (
    internalData &&
    typeof internalData.uncompressedSize === 'number' &&
    internalData.uncompressedSize > remainingBytes
  ) {
    throw new ZipValidationError('Extracted ZIP contents exceed 10 MB limit', 413);
  }

  const bytes = await entry.async('uint8array');
  if (bytes.byteLength > remainingBytes) {
    throw new ZipValidationError('Extracted ZIP contents exceed 10 MB limit', 413);
  }

  if (cleanPath.toLowerCase().endsWith('.wasm')) {
    if (!hasWasmMagicBytes(bytes)) {
      throw new ZipValidationError(`Invalid WebAssembly binary header in "${cleanPath}"`, 400);
    }
    const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    return { text, bytes, byteLength: bytes.byteLength };
  }

  if (bytes.includes(0)) {
    throw new ZipValidationError(`Text/source module "${cleanPath}" contains disallowed null bytes`, 400);
  }

  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new ZipValidationError(`Module "${cleanPath}" is not valid UTF-8 text`, 400);
  }

  return { text, bytes, byteLength: bytes.byteLength };
}

const SENSITIVE_AUDIT_KEY_RE =
  /password|passwd|passphrase|passcode|(?:^|[_-])pass(?:$|[_-])|secret|token|apikey|api_key|jwt|authorization|cookie|credential|private_?key/i;
const SENSITIVE_AUDIT_CAMEL_PASS_RE = /(?:^|[^a-z])Pass(?:$|[A-Z0-9_-])/;

export function sanitizeAuditDetails(
  value: unknown,
  depth = 0,
  knownSecrets?: Iterable<string>
): unknown {
  if (depth > 6) return '[TRUNCATED]';
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') {
    return knownSecrets ? redactKnownSecrets(value, knownSecrets) : redactSecrets(value);
  }
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (Array.isArray(value)) {
    return value.slice(0, 50).map((item) => sanitizeAuditDetails(item, depth + 1, knownSecrets));
  }
  if (typeof value === 'object') {
    const clean: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_AUDIT_KEY_RE.test(k) || SENSITIVE_AUDIT_CAMEL_PASS_RE.test(k)) {
        clean[k] = v ? '[REDACTED]' : null;
      } else {
        clean[k] = sanitizeAuditDetails(v, depth + 1, knownSecrets);
      }
    }
    return clean;
  }
  const strVal = String(value);
  return knownSecrets ? redactKnownSecrets(strVal, knownSecrets) : redactSecrets(strVal);
}

export async function recordAuditLog(
  env: WorkerEnv,
  entry: {
    organizationId: string;
    actorUserId?: string;
    action: string;
    resourceType: string;
    resourceId?: string;
    status: 'success' | 'failure' | 'denied';
    ipAddress?: string;
    details?: Record<string, unknown>;
    knownSecrets?: Iterable<string>;
  }
): Promise<void> {
  if (!entry.organizationId || entry.organizationId === 'unknown') return;
  try {
    const id = generateUuid();
    const now = new Date().toISOString();
    const sanitizedDetails = entry.details
      ? (sanitizeAuditDetails(entry.details, 0, entry.knownSecrets) as Record<string, unknown>)
      : {};
    await env.DB.prepare(
      `INSERT INTO audit_logs (id, organization_id, actor_user_id, action, resource_type, resource_id, status, ip_address, details_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        id,
        entry.organizationId,
        entry.actorUserId ?? null,
        entry.action,
        entry.resourceType,
        entry.resourceId ?? null,
        entry.status,
        entry.ipAddress ?? null,
        JSON.stringify(sanitizedDetails),
        now
      )
      .run();
  } catch {
    // Audit logging must not break critical error handlers
  }
}
