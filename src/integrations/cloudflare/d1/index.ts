import type { WorkerEnv } from '../../../worker/types';
import { createLegacyCloudflareClient, cloudflareJsonRequest } from '../client';
import { CloudflareApiException } from '../errors';

export async function listD1Databases(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string) {
  return createLegacyCloudflareClient(env).listD1Databases(token, accountId);
}

export async function getD1Database(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string, databaseId: string) {
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/d1/database/${encodeURIComponent(databaseId)}`
  );
  return res.result;
}

export async function createD1Database(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string, name: string) {
  return createLegacyCloudflareClient(env).createD1Database(token, accountId, name);
}

export async function deleteD1Database(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string, databaseId: string) {
  return createLegacyCloudflareClient(env).deleteD1Database(token, accountId, databaseId);
}

export async function queryD1(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  databaseId: string,
  sql: string,
  params?: unknown[]
) {
  return createLegacyCloudflareClient(env).queryD1Database(token, accountId, databaseId, sql, params);
}

export async function exportD1SchemaAndData(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  databaseId: string,
  dumpFormat: 'sql' = 'sql'
) {
  if (dumpFormat !== 'sql') {
    throw new CloudflareApiException('Unsupported D1 export format', 400);
  }
  const client = createLegacyCloudflareClient(env);
  const schemaRows = await client.queryD1Database(
    token,
    accountId,
    databaseId,
    `SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' ORDER BY CASE type WHEN 'table' THEN 1 WHEN 'index' THEN 2 WHEN 'view' THEN 3 ELSE 4 END, name ASC`
  );
  const statements = (schemaRows[0]?.results || [])
    .map((r) => (typeof r.sql === 'string' ? `${r.sql.trim()};` : ''))
    .filter(Boolean);
  return {
    databaseId,
    objectCount: statements.length,
    sqlDump: `-- ClareOS D1 Schema Export (${new Date().toISOString()})\n${statements.join('\n\n')}\n`,
  };
}
