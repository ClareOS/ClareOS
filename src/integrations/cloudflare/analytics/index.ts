import type { WorkerEnv } from '../../../worker/types';
import { CLOUDFLARE_API_BASE, createLegacyCloudflareClient } from '../client';
import { CloudflareApiException, redactSecrets } from '../errors';

export async function queryWorkersGraphqlAnalytics(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  options: { scriptName?: string; sinceIso: string; untilIso: string }
) {
  return createLegacyCloudflareClient(env).queryWorkerAnalytics(token, accountId, options);
}

const READ_ONLY_ANALYTICS_SQL = /^\s*SELECT\b/i;
const FORBIDDEN_ANALYTICS_SQL = /\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|ATTACH|DETACH|PRAGMA)\b/i;

export async function queryAnalyticsEngineSql(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  sql: string
): Promise<{
  meta: unknown[];
  data: Array<Record<string, unknown>>;
  rows: number;
}> {
  const cleanSql = sql.trim();
  if (!cleanSql || cleanSql.length > 16_000) {
    throw new CloudflareApiException('Analytics Engine SQL query must be between 1 and 16,000 characters.', 400);
  }
  if (!READ_ONLY_ANALYTICS_SQL.test(cleanSql) || FORBIDDEN_ANALYTICS_SQL.test(cleanSql) || cleanSql.includes(';')) {
    throw new CloudflareApiException('Only single read-only SELECT queries are permitted on Workers Analytics Engine.', 400);
  }

  const fetchFn = env.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const res = await fetchFn(
    `${CLOUDFLARE_API_BASE}/accounts/${encodeURIComponent(accountId)}/analytics_engine/sql`,
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'text/plain',
      },
      body: cleanSql,
    }
  );

  const text = await res.text();
  if (!res.ok) {
    throw new CloudflareApiException(
      redactSecrets(`Analytics Engine query failed (HTTP ${res.status}): ${text.slice(0, 240)}`),
      res.status
    );
  }

  try {
    const json = JSON.parse(text) as {
      meta?: unknown[];
      data?: Array<Record<string, unknown>>;
      rows?: number;
    };
    return {
      meta: Array.isArray(json.meta) ? json.meta : [],
      data: Array.isArray(json.data) ? json.data : [],
      rows: typeof json.rows === 'number' ? json.rows : Array.isArray(json.data) ? json.data.length : 0,
    };
  } catch {
    throw new CloudflareApiException('Invalid JSON response from Workers Analytics Engine SQL API.', 502);
  }
}
