import type { KVNamespaceLike } from '../worker/types';

export const MIN_KV_EXPIRATION_TTL_SECONDS = 60;

export class InvalidKvTtlError extends Error {
  public readonly ttlSeconds: number;

  constructor(ttlSeconds: number, message: string) {
    super(message);
    this.name = 'InvalidKvTtlError';
    this.ttlSeconds = ttlSeconds;
  }
}

/**
 * Validates that a Cloudflare KV expiration TTL is a finite number of at least 60 seconds.
 * Rejects invalid values before any write can reach Cloudflare KV.
 */
export function validateKvExpirationTtl(ttlSeconds: number, context?: string): number {
  const scope = context ? ` (${context})` : '';
  if (typeof ttlSeconds !== 'number' || !Number.isFinite(ttlSeconds)) {
    throw new InvalidKvTtlError(
      ttlSeconds,
      `Invalid KV expiration_ttl${scope}: Expiration TTL must be a finite number of at least ${MIN_KV_EXPIRATION_TTL_SECONDS} seconds, got ${String(ttlSeconds)}.`
    );
  }
  const normalized = Math.floor(ttlSeconds);
  if (normalized < MIN_KV_EXPIRATION_TTL_SECONDS) {
    throw new InvalidKvTtlError(
      ttlSeconds,
      `Invalid KV expiration_ttl of ${ttlSeconds}${scope}: Expiration TTL must be at least ${MIN_KV_EXPIRATION_TTL_SECONDS} seconds.`
    );
  }
  return normalized;
}

/**
 * Computes a derived KV expiration TTL (e.g., for internal rate-limit buckets)
 * guaranteed to satisfy Cloudflare KV's 60-second minimum, then validates it.
 */
export function ensureMinimumKvExpirationTtl(ttlSeconds: number, context?: string): number {
  const scope = context ? ` (${context})` : '';
  if (typeof ttlSeconds !== 'number' || !Number.isFinite(ttlSeconds) || ttlSeconds <= 0) {
    throw new InvalidKvTtlError(
      ttlSeconds,
      `Invalid KV expiration_ttl${scope}: expected a positive finite number, got ${String(ttlSeconds)}.`
    );
  }
  const normalized = Math.max(MIN_KV_EXPIRATION_TTL_SECONDS, Math.floor(ttlSeconds));
  return validateKvExpirationTtl(normalized, context);
}

/**
 * Parses an optional positive interval in seconds (used for logical cache refresh
 * intervals, which are independent of Cloudflare KV's 60-second expiration minimum).
 */
export function parsePositiveSeconds(
  raw: string | number | undefined | null,
  defaultSeconds: number,
  context: string
): number {
  if (raw === undefined || raw === null || raw === '') {
    return defaultSeconds;
  }
  const parsed = typeof raw === 'number' ? raw : Number(String(raw).trim());
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`Invalid ${context}: expected a positive number of seconds, got "${String(raw)}".`);
  }
  return parsed;
}

/**
 * Parses an optional configured KV expiration TTL and validates it is >= 60 seconds.
 */
export function parseConfiguredKvExpirationTtl(
  raw: string | number | undefined | null,
  defaultSeconds: number,
  context: string
): number {
  if (raw === undefined || raw === null || raw === '') {
    return validateKvExpirationTtl(defaultSeconds, context);
  }
  const parsed = typeof raw === 'number' ? raw : Number(String(raw).trim());
  return validateKvExpirationTtl(parsed, context);
}

/**
 * Centralized wrapper for KV `.put()` calls that specify an expiration TTL.
 * Ensures invalid TTL values (< 60s, NaN, non-positive) never reach Cloudflare KV.
 */
export async function putKvWithValidatedTtl(
  kv: KVNamespaceLike,
  key: string,
  value: string,
  expirationTtl: number,
  context?: string
): Promise<void> {
  const validatedTtl = validateKvExpirationTtl(expirationTtl, context || `key "${key}"`);
  await kv.put(key, value, { expirationTtl: validatedTtl });
}
