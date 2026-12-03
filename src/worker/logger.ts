import { redactKnownSecrets, redactSecrets } from './crypto';
import type { WorkerEnv } from './types';

export type LogLevel = 'info' | 'warn' | 'error';

export interface StructuredLogEntry {
  level: LogLevel;
  event: string;
  requestId?: string;
  method?: string;
  path?: string;
  status?: number;
  code?: string;
  error?: string;
  details?: Record<string, unknown>;
}

function extractEnvSecrets(env?: Partial<WorkerEnv>): string[] {
  if (!env) return [];
  const candidates: Array<unknown> = [
    env.ENCRYPTION_KEY,
    env.ENCRYPTION_KEY_PREVIOUS,
    env.SESSION_SECRET,
    env.RESEND_API_KEY,
    env.EMAIL_WEBHOOK_SECRET,
    env.CLOUDFLARE_OAUTH_CLIENT_SECRET,
    env.AUTH_GOOGLE_CLIENT_SECRET,
    env.AUTH_GITHUB_CLIENT_SECRET,
    env.AUTH_MICROSOFT_CLIENT_SECRET,
    env.GITHUB_INTEGRATION_CLIENT_SECRET,
    env.APP_PRIVATE_KEY_GITHUB,
    env.GITHUB_CATALOG_TOKEN,
    env.GEMINI_API_KEY,
    env.CLOUDFLARE_TURNSTILE_SECRET_KEY,
    env.CLAREOS_INSTALLATION_SECRET,
    env.CLAREOS_INSTALLATION_VERIFICATION_TOKEN,
  ];
  const out: string[] = [];
  for (const item of candidates) {
    if (typeof item === 'string' && item.trim().length >= 6) {
      out.push(item.trim());
    }
  }
  return out;
}

function sanitizeUnknown(value: unknown, env?: Partial<WorkerEnv>): unknown {
  const knownSecrets = extractEnvSecrets(env);
  if (typeof value === 'string') {
    const firstPass = redactSecrets(value);
    return knownSecrets.length > 0 ? redactKnownSecrets(firstPass, knownSecrets) : firstPass;
  }
  if (value instanceof Error) {
    const firstPass = redactSecrets(value.message || value.name || 'Error');
    return knownSecrets.length > 0 ? redactKnownSecrets(firstPass, knownSecrets) : firstPass;
  }
  if (Array.isArray(value)) {
    return value.slice(0, 20).map((item) => sanitizeUnknown(item, env));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (/(secret|password|token|authorization|cookie|encryption_key|api_key|private_key)/i.test(k)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = sanitizeUnknown(v, env);
      }
    }
    return out;
  }
  return value;
}

export function sanitizeErrorMessage(err: unknown, env?: Partial<WorkerEnv>, fallback = 'Internal server error'): string {
  const raw = err instanceof Error ? err.message : typeof err === 'string' ? err : fallback;
  const clean = redactSecrets(raw || fallback);
  const knownSecrets = extractEnvSecrets(env);
  return knownSecrets.length > 0 ? redactKnownSecrets(clean, knownSecrets) : clean;
}

export function logWorkerEvent(entry: StructuredLogEntry, env?: Partial<WorkerEnv>): void {
  const payload: Record<string, unknown> = {
    ts: new Date().toISOString(),
    level: entry.level,
    event: entry.event,
  };
  if (entry.requestId) payload.requestId = entry.requestId;
  if (entry.method) payload.method = entry.method;
  if (entry.path) payload.path = entry.path;
  if (typeof entry.status === 'number') payload.status = entry.status;
  if (entry.code) payload.code = entry.code;
  if (entry.error) payload.error = sanitizeErrorMessage(entry.error, env);
  if (entry.details) payload.details = sanitizeUnknown(entry.details, env);

  const line = JSON.stringify(payload);
  if (entry.level === 'error') {
    console.error(line);
  } else if (entry.level === 'warn') {
    console.warn(line);
  } else {
    console.log(line);
  }
}

export function toSafePublicError(
  err: unknown,
  options?: { requestId?: string; env?: Partial<WorkerEnv>; fallback?: string }
): { error: string; code: string; requestId?: string } {
  const raw = err instanceof Error ? err.message : String(err || '');
  const lower = raw.toLowerCase();

  if (lower.includes('missing required migrations') || lower.includes('no such table') || lower.includes('no such column')) {
    return {
      error: 'Database schema is not initialized or migrations are pending. Apply D1 migrations and retry.',
      code: 'DATABASE_SCHEMA_NOT_READY',
      requestId: options?.requestId,
    };
  }
  if (lower.includes('d1_error') || lower.includes('sqlite_error') || lower.includes('sqlite_busy')) {
    return {
      error: 'Database operation failed temporarily. Please try again.',
      code: 'DATABASE_ERROR',
      requestId: options?.requestId,
    };
  }
  if (lower.includes('encryption_key') || lower.includes('encryption key')) {
    return {
      error: sanitizeErrorMessage(raw, options?.env, 'Encryption configuration error'),
      code: 'ENCRYPTION_NOT_READY',
      requestId: options?.requestId,
    };
  }

  return {
    error: options?.fallback || 'An unexpected server error occurred. Check server logs with the request ID.',
    code: 'INTERNAL_SERVER_ERROR',
    requestId: options?.requestId,
  };
}
