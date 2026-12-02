import type { WorkerEnv } from '../../../worker/types';
import { createCloudflareSdk, createLegacyCloudflareClient, cloudflareJsonRequest, collectPaginated } from '../client';
import { normalizeCloudflareError } from '../errors';

export async function listAuthorizedAccounts(env: Pick<WorkerEnv, 'fetchImpl'>, token: string) {
  try {
    const sdk = createCloudflareSdk(token, env);
    return await collectPaginated(sdk.accounts.list({ per_page: 50 }));
  } catch (err) {
    try {
      const legacy = createLegacyCloudflareClient(env);
      const res = await legacy.listAccounts(token);
      return res.accounts;
    } catch {
      throw normalizeCloudflareError(err, 'Failed to list Cloudflare accounts');
    }
  }
}

export async function getAccountDetails(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string) {
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}`
  );
  return res.result;
}

export async function getWorkersDevSubdomain(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string) {
  const legacy = createLegacyCloudflareClient(env);
  return legacy.getAccountWorkersSubdomain(token, accountId);
}
