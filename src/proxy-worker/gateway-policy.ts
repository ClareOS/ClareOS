import type { D1DatabaseLike, DurableObjectNamespaceLike, KVNamespaceLike } from '../worker/types';
import { putKvWithValidatedTtl } from './kv-ttl';
import { isValidSha256Hex, validateCorsAllowOrigin, type ProxyGatewayPolicy } from './proxy-config';
import { ProxyError } from './proxy-errors';

const encoder = new TextEncoder();
const MAX_JWT_CLOCK_SKEW_MS = 60_000;
const lastD1PrunedMinuteBucket = new WeakMap<object, number>();

function constantTimeStringEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function sha256HexWebCrypto(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(input));
  const bytes = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function decodeBase64UrlToUint8Array(str: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error('Invalid base64url segment');
  }
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function encodeBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return Boolean(val) && typeof val === 'object' && !Array.isArray(val);
}

async function verifyHs256Signature(signingInput: string, sigB64: string, secret: string): Promise<boolean> {
  if (!secret || !secret.trim()) return false;
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const mac = await crypto.subtle.sign('HMAC', key, encoder.encode(signingInput));
  const expectedSig = encodeBase64Url(new Uint8Array(mac));
  return constantTimeStringEqual(expectedSig, sigB64);
}

async function verifyHs256Jwt(
  token: string,
  secrets: string[],
  policy: ProxyGatewayPolicy
): Promise<{ valid: boolean; reason?: string }> {
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    return { valid: false, reason: 'Malformed JWT format.' };
  }
  const [headerB64, payloadB64, sigB64] = parts;
  try {
    const headerRaw = JSON.parse(new TextDecoder().decode(decodeBase64UrlToUint8Array(headerB64))) as unknown;
    if (!isPlainObject(headerRaw)) {
      return { valid: false, reason: 'Malformed JWT header.' };
    }
    if (headerRaw.crit !== undefined) {
      return { valid: false, reason: 'Unsupported critical JWT header extension.' };
    }
    if (headerRaw.typ !== undefined && (typeof headerRaw.typ !== 'string' || headerRaw.typ.toUpperCase() !== 'JWT')) {
      return { valid: false, reason: 'Unsupported JWT token type.' };
    }
    if (headerRaw.alg !== 'HS256') {
      return { valid: false, reason: 'Unsupported JWT algorithm (expected HS256).' };
    }

    const signingInput = `${headerB64}.${payloadB64}`;
    let signatureMatched = false;
    for (const secret of secrets) {
      if (await verifyHs256Signature(signingInput, sigB64, secret)) {
        signatureMatched = true;
        break;
      }
    }
    if (!signatureMatched) {
      return { valid: false, reason: 'JWT signature mismatch.' };
    }

    const payloadRaw = JSON.parse(new TextDecoder().decode(decodeBase64UrlToUint8Array(payloadB64))) as unknown;
    if (!isPlainObject(payloadRaw)) {
      return { valid: false, reason: 'Malformed JWT claims payload.' };
    }

    const nowMs = Date.now();
    if (typeof payloadRaw.exp !== 'number' || !Number.isFinite(payloadRaw.exp) || payloadRaw.exp <= 0) {
      return { valid: false, reason: 'JWT is missing a valid positive numeric exp claim.' };
    }
    if (payloadRaw.exp * 1000 <= nowMs) {
      return { valid: false, reason: 'JWT has expired.' };
    }
    if (payloadRaw.nbf !== undefined) {
      if (typeof payloadRaw.nbf !== 'number' || !Number.isFinite(payloadRaw.nbf) || payloadRaw.nbf < 0) {
        return { valid: false, reason: 'JWT contains an invalid nbf claim.' };
      }
      if (payloadRaw.nbf >= payloadRaw.exp) {
        return { valid: false, reason: 'JWT nbf claim must precede exp.' };
      }
      if (payloadRaw.nbf * 1000 > nowMs + MAX_JWT_CLOCK_SKEW_MS) {
        return { valid: false, reason: 'JWT is not yet active (nbf).' };
      }
    }
    if (payloadRaw.iat !== undefined) {
      if (typeof payloadRaw.iat !== 'number' || !Number.isFinite(payloadRaw.iat) || payloadRaw.iat < 0) {
        return { valid: false, reason: 'JWT contains an invalid iat claim.' };
      }
      if (payloadRaw.iat * 1000 > nowMs + MAX_JWT_CLOCK_SKEW_MS) {
        return { valid: false, reason: 'JWT iat claim is issued in the future.' };
      }
      if (payloadRaw.iat >= payloadRaw.exp) {
        return { valid: false, reason: 'JWT iat claim must precede exp.' };
      }
    }

    if (payloadRaw.iss !== undefined && (typeof payloadRaw.iss !== 'string' || !payloadRaw.iss.trim())) {
      return { valid: false, reason: 'JWT contains a malformed iss claim.' };
    }
    if (policy.jwtIssuer && policy.jwtIssuer.trim().length > 0) {
      if (typeof payloadRaw.iss !== 'string' || payloadRaw.iss !== policy.jwtIssuer.trim()) {
        return { valid: false, reason: 'JWT issuer validation failed.' };
      }
    }
    if (policy.jwtAudience && policy.jwtAudience.trim().length > 0) {
      const expectedAud = policy.jwtAudience.trim();
      const aud = payloadRaw.aud;
      const matches =
        (typeof aud === 'string' && aud === expectedAud) ||
        (Array.isArray(aud) && aud.some((item) => typeof item === 'string' && item === expectedAud));
      if (!matches) {
        return { valid: false, reason: 'JWT audience validation failed.' };
      }
    }

    return { valid: true };
  } catch {
    return { valid: false, reason: 'Invalid JWT payload or signature.' };
  }
}

export function extractClientIpFromRequest(request: Request): string {
  return (
    request.headers.get('cf-connecting-ip') ||
    request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
    '0.0.0.0'
  );
}

export interface GatewayEvaluationResult {
  preflightResponse?: Response;
  rateLimitRemaining?: number;
  rateLimitMode?: 'durable-object-atomic' | 'd1-atomic' | 'kv-non-atomic';
  rateLimitWarning?: string;
  corsOrigin?: string;
}

function parseIpv4(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const octet = Number(p);
    if (octet < 0 || octet > 255) return null;
    num = ((num << 8) | octet) >>> 0;
  }
  return num >>> 0;
}

function ipMatchesAllowlistEntry(clientIp: string, entry: string): boolean {
  const cleanEntry = entry.trim();
  const cleanClient = clientIp.trim();
  if (!cleanEntry) return false;
  if (cleanEntry === cleanClient) return true;
  const slashIdx = cleanEntry.indexOf('/');
  if (slashIdx === -1) return false;
  const baseIp = parseIpv4(cleanEntry.slice(0, slashIdx));
  const clientNum = parseIpv4(cleanClient);
  const prefix = Number(cleanEntry.slice(slashIdx + 1));
  if (baseIp === null || clientNum === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    return false;
  }
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (baseIp & mask) === (clientNum & mask);
}

async function incrementGatewayRateLimit(
  publicHostname: string,
  clientIp: string,
  limitPerMinute: number,
  kv: KVNamespaceLike | undefined,
  db: D1DatabaseLike | undefined,
  rateLimiterDo: DurableObjectNamespaceLike | undefined,
  strictMode: boolean
): Promise<{
  remaining: number;
  mode: 'durable-object-atomic' | 'd1-atomic' | 'kv-non-atomic';
  warning?: string;
}> {
  const nowSec = Math.floor(Date.now() / 1000);
  const minuteBucket = Math.floor(nowSec / 60);
  const prevBucket = minuteBucket - 1;
  const elapsedInMinute = nowSec - minuteBucket * 60;
  const prevWeight = Math.max(0, (60 - elapsedInMinute) / 60);
  const rateKey = `gw_rl:${publicHostname}:${clientIp}`;

  // 1. Strict atomic single-threaded enforcement via Durable Object when bound
  if (rateLimiterDo) {
    try {
      const stub = rateLimiterDo.get(rateLimiterDo.idFromName(rateKey));
      const doReq = new Request('https://rate-limiter.internal/check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ key: rateKey, limit: limitPerMinute, windowSeconds: 60 }),
      });
      const doRes = await stub.fetch(doReq);
      const data = (await doRes.json().catch(() => null)) as { allowed?: boolean; remaining?: number } | null;
      if (!data || typeof data.allowed !== 'boolean' || typeof data.remaining !== 'number') {
        throw new Error('Invalid Durable Object rate-limit response');
      }
      if (!data.allowed || doRes.status === 429) {
        throw new ProxyError(
          'RATE_LIMIT_EXCEEDED',
          `Rate limit of ${limitPerMinute} req/min exceeded for ${publicHostname}.`,
          429
        );
      }
      if (!doRes.ok) {
        throw new Error('Durable Object rate-limiter error');
      }
      return {
        remaining: Math.max(0, data.remaining),
        mode: 'durable-object-atomic',
      };
    } catch (err) {
      if (err instanceof ProxyError) throw err;
      throw new ProxyError(
        'RATE_LIMIT_UNAVAILABLE',
        'Rate limiting enforcement is temporarily unavailable.',
        503
      );
    }
  }

  // 2. Atomic SQL UPSERT counter via D1 with sliding-window estimation & expired-bucket pruning
  if (db) {
    try {
      const expiresAt = (minuteBucket + 3) * 60;
      const prevRow = await db
        .prepare(`SELECT count FROM rate_limits WHERE rate_key = ? AND bucket = ?`)
        .bind(rateKey, prevBucket)
        .first<{ count: number }>();
      const prevCount = typeof prevRow?.count === 'number' && prevRow.count > 0 ? prevRow.count : 0;

      const row = await db
        .prepare(
          `INSERT INTO rate_limits (rate_key, bucket, count, expires_at)
           VALUES (?, ?, 1, ?)
           ON CONFLICT(rate_key, bucket) DO UPDATE SET count = rate_limits.count + 1
           RETURNING count`
        )
        .bind(rateKey, minuteBucket, expiresAt)
        .first<{ count: number }>();

      if (!row || typeof row.count !== 'number') {
        throw new Error('Missing atomic rate limit count');
      }

      const prevPruned = lastD1PrunedMinuteBucket.get(db) ?? -1;
      if (minuteBucket > prevPruned) {
        lastD1PrunedMinuteBucket.set(db, minuteBucket);
        await db.prepare(`DELETE FROM rate_limits WHERE expires_at < ?`).bind(nowSec).run().catch(() => {});
      }

      const weightedCount = Math.floor(prevCount * prevWeight) + row.count;
      if (weightedCount > limitPerMinute) {
        throw new ProxyError(
          'RATE_LIMIT_EXCEEDED',
          `Rate limit of ${limitPerMinute} req/min exceeded for ${publicHostname}.`,
          429
        );
      }
      return {
        remaining: Math.max(0, limitPerMinute - weightedCount),
        mode: 'd1-atomic',
      };
    } catch (err) {
      if (err instanceof ProxyError) throw err;
      throw new ProxyError(
        'RATE_LIMIT_UNAVAILABLE',
        'Rate limiting enforcement is temporarily unavailable.',
        503
      );
    }
  }

  if (strictMode) {
    throw new ProxyError(
      'RATE_LIMIT_STRICT_DO_REQUIRED',
      'Strict atomic rate limiting requires RATE_LIMITER_DO (Durable Objects) or D1; refusing non-atomic KV fallback.',
      503
    );
  }

  if (!kv) {
    throw new ProxyError(
      'RATE_LIMIT_UNAVAILABLE',
      'Rate limiting is required by policy but storage is unavailable.',
      503
    );
  }

  // 3. KV sliding-window fallback when neither Durable Objects nor D1 are bound
  try {
    const rlKey = `${rateKey}:${minuteBucket}`;
    const prevKey = `${rateKey}:${prevBucket}`;
    const [raw, prevRaw] = await Promise.all([kv.get(rlKey), kv.get(prevKey)]);
    const current = raw ? Number(raw) : 0;
    const prevCount = prevRaw ? Number(prevRaw) : 0;
    if (!Number.isFinite(current) || current < 0 || !Number.isFinite(prevCount) || prevCount < 0) {
      throw new Error('Corrupt KV rate limit state');
    }
    const weightedBefore = Math.floor(prevCount * prevWeight) + current;
    if (weightedBefore >= limitPerMinute) {
      throw new ProxyError(
        'RATE_LIMIT_EXCEEDED',
        `Rate limit of ${limitPerMinute} req/min exceeded for ${publicHostname}.`,
        429
      );
    }
    await putKvWithValidatedTtl(kv, rlKey, String(current + 1), 130, `gateway rate limit for "${publicHostname}"`);
    return {
      remaining: Math.max(0, limitPerMinute - weightedBefore - 1),
      mode: 'kv-non-atomic',
      warning: 'Non-atomic KV rate-limit fallback active; configure RATE_LIMITER_DO for strict atomic limits.',
    };
  } catch (err) {
    if (err instanceof ProxyError) throw err;
    throw new ProxyError(
      'RATE_LIMIT_UNAVAILABLE',
      'Rate limiting enforcement is temporarily unavailable.',
      503
    );
  }
}

/**
 * Evaluates Edge Gateway Policies before forwarding a request to an upstream secondary Worker:
 *   1. IP Allowlist (exact IP or IPv4 CIDR)
 *   2. CORS preflight handling
 *   3. Fail-closed API Key verification (SHA-256 hex)
 *   4. Fail-closed strict HS256 JWT verification (supports active + rotated previous secret)
 *   5. Fail-closed per-hostname rate limit (atomic Durable Object or D1 SQL when present, or fail-closed KV unless strict mode)
 */
export async function enforceGatewayPolicy(
  request: Request,
  publicHostname: string,
  policy: ProxyGatewayPolicy | undefined,
  kv: KVNamespaceLike | undefined,
  correlationId: string,
  db?: D1DatabaseLike,
  rateLimiterDo?: DurableObjectNamespaceLike,
  runtimeFlags?: {
    environment?: string;
    rateLimitStrict?: string;
    proxyStrictRateLimit?: string;
  }
): Promise<GatewayEvaluationResult> {
  if (!policy) {
    return {};
  }

  const corsOrigin = policy.corsEnabled
    ? policy.corsAllowOrigin && policy.corsAllowOrigin.trim().length > 0
      ? validateCorsAllowOrigin(policy.corsAllowOrigin) || undefined
      : '*'
    : undefined;

  // 1. IP Allowlist check
  if (Array.isArray(policy.ipAllowlist) && policy.ipAllowlist.length > 0) {
    const clientIp = extractClientIpFromRequest(request);
    const allowed = policy.ipAllowlist.some((entry) => ipMatchesAllowlistEntry(clientIp, entry));
    if (!allowed) {
      throw new ProxyError(
        'IP_NOT_ALLOWED',
        `Client IP "${clientIp}" is not in the Edge Gateway allowlist for ${publicHostname}.`,
        403
      );
    }
  }

  // 2. CORS Preflight short-circuit
  if (policy.corsEnabled && request.method.toUpperCase() === 'OPTIONS') {
    const headers: Record<string, string> = {
      'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key, X-Correlation-ID',
      'Access-Control-Max-Age': '86400',
      'X-Correlation-ID': correlationId,
    };
    if (corsOrigin) {
      headers['Access-Control-Allow-Origin'] = corsOrigin;
      if (corsOrigin !== '*') headers['Vary'] = 'Origin';
    }
    const preflightResponse = new Response(null, {
      status: 204,
      headers,
    });
    return { preflightResponse, corsOrigin };
  }

  // 3. API Key check (fail closed if missing, empty, or malformed SHA-256 hash)
  if (policy.requireApiKey) {
    if (!isValidSha256Hex(policy.apiKeyHashSha256)) {
      throw new ProxyError('UNAUTHORIZED_API_KEY', 'API key authentication is required but not configured.', 401);
    }
    const authHeader = request.headers.get('authorization') || '';
    const bearerMatch = authHeader.match(/^Bearer\s+(\S+)$/i);
    const headerKey = request.headers.get('x-api-key')?.trim() || bearerMatch?.[1] || '';

    if (!headerKey) {
      throw new ProxyError('UNAUTHORIZED_API_KEY', 'Missing required API key (X-API-Key).', 401);
    }
    const digest = await sha256HexWebCrypto(headerKey);
    if (!constantTimeStringEqual(digest, policy.apiKeyHashSha256.trim().toLowerCase())) {
      throw new ProxyError('UNAUTHORIZED_API_KEY', 'Invalid API key.', 401);
    }
  }

  // 4. HS256 JWT Verification (fail closed if missing/blank signing secret)
  if (policy.requireJwt) {
    const jwtSecret = typeof policy.jwtSecret === 'string' ? policy.jwtSecret.trim() : '';
    const jwtPreviousSecret =
      typeof policy.jwtPreviousSecret === 'string' ? policy.jwtPreviousSecret.trim() : '';
    const secrets = [jwtSecret, jwtPreviousSecret].filter(Boolean);
    if (secrets.length === 0) {
      throw new ProxyError('UNAUTHORIZED_JWT', 'JWT authentication is required but signing secret is unavailable.', 401);
    }
    const authHeader = request.headers.get('authorization') || '';
    const bearerMatch = authHeader.match(/^Bearer\s+(\S+)$/i);
    const token = bearerMatch?.[1] || '';
    if (!token) {
      throw new ProxyError('UNAUTHORIZED_JWT', 'Missing Bearer JWT in Authorization header.', 401);
    }
    const jwtCheck = await verifyHs256Jwt(token, secrets, policy);
    if (!jwtCheck.valid) {
      throw new ProxyError('UNAUTHORIZED_JWT', jwtCheck.reason || 'JWT verification failed.', 401);
    }
  }

  // 5. Fail-closed per-hostname Rate Limiting
  let rateLimitRemaining: number | undefined;
  let rateLimitMode: GatewayEvaluationResult['rateLimitMode'];
  let rateLimitWarning: string | undefined;
  if (typeof policy.rateLimitPerMinute === 'number' && policy.rateLimitPerMinute > 0) {
    const clientIp = extractClientIpFromRequest(request);
    const strictMode =
      Boolean(policy.strictRateLimit) ||
      runtimeFlags?.rateLimitStrict === 'true' ||
      runtimeFlags?.proxyStrictRateLimit === 'true' ||
      runtimeFlags?.environment?.trim().toLowerCase() === 'production';

    const rlResult = await incrementGatewayRateLimit(
      publicHostname,
      clientIp,
      policy.rateLimitPerMinute,
      kv,
      db,
      rateLimiterDo,
      strictMode
    );
    rateLimitRemaining = rlResult.remaining;
    rateLimitMode = rlResult.mode;
    rateLimitWarning = rlResult.warning;
  }

  return { rateLimitRemaining, rateLimitMode, rateLimitWarning, corsOrigin };
}

export function applyGatewayResponseHeaders(
  response: Response,
  evaluation: GatewayEvaluationResult
): Response {
  if (
    !evaluation.corsOrigin &&
    evaluation.rateLimitRemaining === undefined &&
    !evaluation.rateLimitMode
  ) {
    return response;
  }
  const headers = new Headers(response.headers);
  if (evaluation.corsOrigin) {
    headers.set('Access-Control-Allow-Origin', evaluation.corsOrigin);
    headers.set('Vary', 'Origin');
  }
  if (evaluation.rateLimitRemaining !== undefined) {
    headers.set('X-RateLimit-Remaining', String(evaluation.rateLimitRemaining));
  }
  if (evaluation.rateLimitMode) {
    headers.set('X-RateLimit-Mode', evaluation.rateLimitMode);
  }
  if (evaluation.rateLimitWarning) {
    headers.set('X-RateLimit-Warning', evaluation.rateLimitWarning);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}
