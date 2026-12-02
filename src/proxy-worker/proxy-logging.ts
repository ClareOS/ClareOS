import { generateUuid, redactSecrets } from '../worker/crypto';
import type { D1DatabaseLike } from '../worker/types';

export interface ProxyLogRecord {
  organizationId: string;
  mappingId?: string | null;
  correlationId: string;
  publicHostname: string;
  httpMethod: string;
  requestPath: string;
  upstreamHostname?: string | null;
  responseStatus: number;
  latencyMs: number;
  errorCategory?: string | null;
  errorMessage?: string | null;
}

const MAX_LOGS_PER_ORG = 5000;

const SENSITIVE_QUERY_PARAM_EXACT = new Set([
  'token',
  'access_token',
  'id_token',
  'refresh_token',
  'api_key',
  'apikey',
  'key',
  'secret',
  'client_secret',
  'password',
  'passwd',
  'pwd',
  'code',
  'oauth_code',
  'signature',
  'sig',
  'auth',
  'session',
  'session_id',
  'sid',
  'jwt',
  'bearer',
  'credential',
  'private_key',
  'x-amz-signature',
  'x-amz-security-token',
  'x-api-key',
]);

function isSensitiveQueryKey(paramName: string): boolean {
  const lower = paramName.trim().toLowerCase();
  if (SENSITIVE_QUERY_PARAM_EXACT.has(lower)) return true;
  return (
    lower.endsWith('_token') ||
    lower.endsWith('_key') ||
    lower.endsWith('_secret') ||
    lower.endsWith('_password') ||
    lower.endsWith('_signature') ||
    lower.endsWith('_auth') ||
    lower.endsWith('_session')
  );
}

/**
 * Sanitizes incoming URLs / pathnames before storing in request logs:
 *   - Strips fragments (#...) and embedded credentials
 *   - Redacts sensitive query parameter values (token, access_token, api_key, key, secret, password, code, signature, auth, session, etc.)
 *   - Runs secret pattern redaction across the remaining string
 */
export function sanitizeRequestPathForLog(rawRequestPath: string): string {
  const raw = typeof rawRequestPath === 'string' ? rawRequestPath.trim() : '/';
  if (!raw) return '/';

  try {
    const parsed = new URL(raw.startsWith('http://') || raw.startsWith('https://') ? raw : `https://log.local${raw.startsWith('/') ? raw : `/${raw}`}`);
    const pathname = redactSecrets(parsed.pathname || '/');
    const queryParts: string[] = [];
    parsed.searchParams.forEach((value, key) => {
      const encodedKey = encodeURIComponent(key);
      if (isSensitiveQueryKey(key)) {
        queryParts.push(`${encodedKey}=[REDACTED]`);
      } else {
        queryParts.push(`${encodedKey}=${encodeURIComponent(redactSecrets(value))}`);
      }
    });
    const sanitized = queryParts.length > 0 ? `${pathname}?${queryParts.join('&')}` : pathname;
    return sanitized.slice(0, 500);
  } catch {
    const withoutHash = raw.split('#')[0] || '/';
    return redactSecrets(withoutHash).slice(0, 500);
  }
}

/**
 * Persists metadata-only proxy logs to D1.
 * Never logs Authorization, Cookie, API tokens, sensitive query params, request bodies, or response bodies.
 */
export async function recordProxyLog(
  db: D1DatabaseLike | undefined,
  entry: ProxyLogRecord
): Promise<void> {
  if (!db) return;
  if (!entry.organizationId || entry.organizationId === 'unknown' || entry.organizationId === 'standalone') {
    return;
  }

  const safePath = sanitizeRequestPathForLog(entry.requestPath);
  const safeErrorMsg = entry.errorMessage
    ? redactSecrets(entry.errorMessage).slice(0, 300)
    : null;

  try {
    await db
      .prepare(
        `INSERT INTO worker_proxy_logs (
          id, organization_id, mapping_id, correlation_id,
          public_hostname, http_method, request_path, upstream_hostname,
          response_status, latency_ms, error_category, error_message, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .bind(
        generateUuid(),
        entry.organizationId,
        entry.mappingId ?? null,
        entry.correlationId,
        entry.publicHostname.slice(0, 253),
        entry.httpMethod.toUpperCase().slice(0, 12),
        safePath,
        entry.upstreamHostname ? entry.upstreamHostname.slice(0, 253) : null,
        entry.responseStatus,
        Math.max(0, Math.round(entry.latencyMs)),
        entry.errorCategory ?? null,
        safeErrorMsg,
        new Date().toISOString()
      )
      .run();

    // Enforce bounded log retention per organization
    await db
      .prepare(
        `DELETE FROM worker_proxy_logs
         WHERE organization_id = ?
           AND id NOT IN (
             SELECT id FROM worker_proxy_logs
             WHERE organization_id = ?
             ORDER BY created_at DESC
             LIMIT ?
           )`
      )
      .bind(entry.organizationId, entry.organizationId, MAX_LOGS_PER_ORG)
      .run()
      .catch(() => {});
  } catch {
    // Logging errors must never break live proxy responses
  }
}
