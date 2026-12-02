import type { WorkerEnv } from '../../../worker/types';
import { createCloudflareSdk, cloudflareJsonRequest, collectPaginated } from '../client';
import { normalizeCloudflareError } from '../errors';

export interface DurableObjectNamespaceSummary {
  id: string;
  name: string;
  script?: string;
  class?: string;
  useSqlite?: boolean;
}

/**
 * Lists Durable Object namespaces owned by a Cloudflare account (metadata & bindings only).
 * Does not invent unsupported arbitrary runtime state/storage inspection APIs.
 */
export async function listDurableObjectNamespaces(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string
): Promise<DurableObjectNamespaceSummary[]> {
  try {
    const sdk = createCloudflareSdk(token, env);
    const items = await collectPaginated(
      sdk.durableObjects.namespaces.list({ account_id: accountId, per_page: 50 })
    );
    return items.map((item) => ({
      id: item.id || '',
      name: item.name || item.class || item.id || 'unnamed-do',
      script: item.script,
      class: item.class,
      useSqlite: item.use_sqlite,
    }));
  } catch (err) {
    try {
      const res = await cloudflareJsonRequest<Array<Record<string, unknown>>>(
        env,
        token,
        `/accounts/${encodeURIComponent(accountId)}/workers/durable_objects/namespaces?per_page=50`
      );
      return (Array.isArray(res.result) ? res.result : []).map((item) => ({
        id: String(item.id || ''),
        name: String(item.name || item.class || item.id || 'unnamed-do'),
        script: typeof item.script === 'string' ? item.script : undefined,
        class: typeof item.class === 'string' ? item.class : undefined,
        useSqlite: typeof item.use_sqlite === 'boolean' ? item.use_sqlite : undefined,
      }));
    } catch {
      throw normalizeCloudflareError(err, 'Failed to list Durable Object namespaces');
    }
  }
}
