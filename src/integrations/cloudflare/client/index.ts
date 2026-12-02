import Cloudflare from 'cloudflare';
import {
  CLOUDFLARE_API_BASE,
  CloudflareApiClient,
  type CloudflareApiResponse,
} from '../../../worker/cloudflare-api';
import { generateUuid } from '../../../worker/crypto';
import type { WorkerEnv } from '../../../worker/types';
import { CloudflareApiException, normalizeCloudflareError, redactSecrets } from '../errors';

export { CLOUDFLARE_API_BASE };

export interface CloudflareRequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: BodyInit | null;
  timeoutMs?: number;
  maxRetries?: number;
}

export function createCloudflareSdk(
  token: string,
  env?: Pick<WorkerEnv, 'fetchImpl'>,
  options?: { timeoutMs?: number; maxRetries?: number }
): Cloudflare {
  if (!token || !token.trim()) {
    throw new CloudflareApiException('Cloudflare credential token is missing.', 401);
  }
  const fetchFn = env?.fetchImpl ?? globalThis.fetch.bind(globalThis);
  return new Cloudflare({
    apiToken: token.trim(),
    fetch: fetchFn as unknown as NonNullable<ConstructorParameters<typeof Cloudflare>[0]>['fetch'],
    maxRetries: options?.maxRetries ?? 2,
    timeout: options?.timeoutMs ?? 20_000,
  });
}

export function createLegacyCloudflareClient(env?: Pick<WorkerEnv, 'fetchImpl'>): CloudflareApiClient {
  return new CloudflareApiClient({ fetchFn: env?.fetchImpl });
}

export async function cloudflareJsonRequest<T>(
  env: Pick<WorkerEnv, 'fetchImpl'> | undefined,
  token: string,
  path: string,
  options: CloudflareRequestOptions = {}
): Promise<CloudflareApiResponse<T>> {
  const fetchFn = env?.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const url = path.startsWith('http') ? path : `${CLOUDFLARE_API_BASE}${path}`;
  const timeoutMs = options.timeoutMs ?? 20_000;
  const maxRetries = options.maxRetries ?? 2;

  let attempt = 0;
  while (true) {
    attempt++;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const headers = new Headers(options.headers);
      headers.set('Authorization', `Bearer ${token}`);
      if (!headers.has('Content-Type') && typeof options.body === 'string') {
        headers.set('Content-Type', 'application/json');
      }

      const res = await fetchFn(url, {
        method: options.method ?? 'GET',
        headers,
        body: options.body,
        signal: controller.signal,
      });

      const rayId = res.headers.get('cf-ray') ?? undefined;
      if ((res.status === 429 || res.status >= 500) && attempt <= maxRetries) {
        const retryAfter = Number(res.headers.get('retry-after') || '0');
        const delayMs = retryAfter > 0 ? Math.min(retryAfter * 1000, 5000) : Math.min(250 * 2 ** (attempt - 1), 2500);
        await new Promise((resolve) => setTimeout(resolve, delayMs));
        continue;
      }

      const text = await res.text();
      let parsed: CloudflareApiResponse<T>;
      try {
        parsed = JSON.parse(text) as CloudflareApiResponse<T>;
      } catch {
        throw new CloudflareApiException(
          redactSecrets(`Invalid Cloudflare JSON response (HTTP ${res.status}): ${text.slice(0, 200)}`),
          res.status,
          { rayId }
        );
      }

      if (!res.ok || parsed.success === false) {
        const msg = parsed.errors?.[0]?.message || `Cloudflare API error (HTTP ${res.status})`;
        throw new CloudflareApiException(redactSecrets(msg), res.status, {
          cfCode: parsed.errors?.[0]?.code,
          rayId,
        });
      }

      return parsed;
    } catch (err) {
      if (err instanceof CloudflareApiException) {
        throw err;
      }
      if (attempt <= maxRetries) {
        await new Promise((resolve) => setTimeout(resolve, Math.min(250 * 2 ** (attempt - 1), 2000)));
        continue;
      }
      throw normalizeCloudflareError(err);
    } finally {
      clearTimeout(timer);
    }
  }
}

export async function collectPaginated<T>(
  asyncIterable: AsyncIterable<T>,
  maxItems = 250
): Promise<T[]> {
  const items: T[] = [];
  for await (const item of asyncIterable) {
    items.push(item);
    if (items.length >= maxItems) break;
  }
  return items;
}

export async function auditCloudflareAction(
  env: Pick<WorkerEnv, 'DB'>,
  params: {
    organizationId?: string;
    actorUserId?: string;
    action: string;
    resourceType: string;
    resourceId?: string | null;
    status: 'success' | 'failure' | 'denied';
    ipAddress?: string | null;
    details?: Record<string, unknown>;
  }
): Promise<void> {
  if (!params.organizationId) return;
  try {
    const safeDetails = redactSecrets(JSON.stringify(params.details ?? {}));
    await env.DB.prepare(
      `INSERT INTO audit_logs (id, organization_id, actor_user_id, action, resource_type, resource_id, status, ip_address, details_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        generateUuid(),
        params.organizationId,
        params.actorUserId ?? null,
        params.action,
        params.resourceType,
        params.resourceId ?? null,
        params.status,
        params.ipAddress ?? null,
        safeDetails,
        new Date().toISOString()
      )
      .run();
  } catch {
    // Audit logging should not mask upstream errors if DB table is unavailable in unit micro-tests
  }
}
