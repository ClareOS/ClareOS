import type { WorkerEnv } from '../../../worker/types';
import { resolveAccountToken, type CloudflareAccountRow } from '../../../worker/services/credentials';
import { CloudflareApiException } from '../errors';

export interface ResolvedCloudflareAccountContext {
  id: string;
  organizationId: string;
  cfAccountId: string;
  accountName: string;
  authType: 'api_token' | 'oauth';
  status: string;
  token: string;
}

export async function resolveOrgCloudflareAccount(
  env: WorkerEnv,
  organizationId: string,
  accountId: string
): Promise<ResolvedCloudflareAccountContext> {
  const account = await env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(accountId, organizationId)
    .first<CloudflareAccountRow>();

  if (!account) {
    throw new CloudflareApiException('Cloudflare account connection not found in this organization.', 404);
  }
  if (account.status === 'disconnected') {
    throw new CloudflareApiException('Cloudflare account is disconnected. Reconnect it before performing API actions.', 400);
  }
  if (account.status === 'expired') {
    throw new CloudflareApiException('Cloudflare authorization has expired. Please reauthorize this account.', 401);
  }

  const token = await resolveAccountToken(env, account);
  return {
    id: account.id,
    organizationId: account.organization_id,
    cfAccountId: account.cf_account_id,
    accountName: account.account_name,
    authType: account.auth_type,
    status: account.status,
    token,
  };
}
