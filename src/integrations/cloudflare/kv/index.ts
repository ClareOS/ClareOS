import { validateKvExpirationTtl } from '../../../proxy-worker/kv-ttl';
import type { WorkerEnv } from '../../../worker/types';
import { createLegacyCloudflareClient, cloudflareJsonRequest } from '../client';
import { CloudflareApiException } from '../errors';

export async function listKvNamespaces(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string) {
  return createLegacyCloudflareClient(env).listKvNamespaces(token, accountId);
}

export async function createKvNamespace(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string, title: string) {
  return createLegacyCloudflareClient(env).createKvNamespace(token, accountId, title);
}

export async function deleteKvNamespace(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string, namespaceId: string) {
  return createLegacyCloudflareClient(env).deleteKvNamespace(token, accountId, namespaceId);
}

export async function listKvKeys(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  namespaceId: string,
  options?: { prefix?: string; cursor?: string; limit?: number }
) {
  return createLegacyCloudflareClient(env).listKvKeys(token, accountId, namespaceId, options);
}

export async function getKvValue(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string, namespaceId: string, key: string) {
  return createLegacyCloudflareClient(env).getKvValue(token, accountId, namespaceId, key);
}

export async function putKvValue(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  namespaceId: string,
  key: string,
  value: string,
  expirationTtl?: number
) {
  return createLegacyCloudflareClient(env).putKvValue(token, accountId, namespaceId, key, value, expirationTtl);
}

export async function deleteKvValue(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string, namespaceId: string, key: string) {
  return createLegacyCloudflareClient(env).deleteKvValue(token, accountId, namespaceId, key);
}

export async function bulkPutKvPairs(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  namespaceId: string,
  entries: Array<{ key: string; value: string; expiration_ttl?: number; metadata?: Record<string, unknown> }>
) {
  if (!entries.length || entries.length > 1000) {
    throw new CloudflareApiException('Bulk KV write accepts between 1 and 1000 entries per batch.', 400);
  }
  const validatedEntries = entries.map((entry, idx) => {
    if (entry.expiration_ttl === undefined) {
      return entry;
    }
    return {
      ...entry,
      expiration_ttl: validateKvExpirationTtl(
        entry.expiration_ttl,
        `Cloudflare KV bulk entry[${idx}] ("${entry.key}")`
      ),
    };
  });
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/storage/kv/namespaces/${encodeURIComponent(namespaceId)}/bulk`,
    {
      method: 'PUT',
      body: JSON.stringify(validatedEntries),
    }
  );
  return { count: validatedEntries.length, result: res.result };
}

export async function bulkDeleteKvKeys(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  namespaceId: string,
  keys: string[]
) {
  if (!keys.length || keys.length > 1000) {
    throw new CloudflareApiException('Bulk KV delete accepts between 1 and 1000 keys per batch.', 400);
  }
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/storage/kv/namespaces/${encodeURIComponent(namespaceId)}/bulk/delete`,
    {
      method: 'POST',
      body: JSON.stringify(keys),
    }
  );
  return { count: keys.length, result: res.result };
}

export async function getKvNamespaceStats(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  namespaceId: string
) {
  const client = createLegacyCloudflareClient(env);
  const page = await client.listKvKeys(token, accountId, namespaceId, { limit: 1000 });
  const keys = page.keys || [];
  const withExpiration = keys.filter((k) => Boolean(k.expiration)).length;
  return {
    namespaceId,
    sampledKeyCount: keys.length,
    hasMoreKeys: Boolean(page.cursor),
    keysWithExpiration: withExpiration,
  };
}
