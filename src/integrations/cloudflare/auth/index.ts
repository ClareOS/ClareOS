import type { WorkerEnv } from '../../../worker/types';
import { cloudflareJsonRequest } from '../client';

export async function verifyCloudflareApiToken(env: Pick<WorkerEnv, 'fetchImpl'>, token: string) {
  const res = await cloudflareJsonRequest<Record<string, unknown>>(env, token, '/user/tokens/verify');
  return res.result;
}
