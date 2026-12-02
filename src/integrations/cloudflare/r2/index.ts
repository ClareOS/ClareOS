import type { WorkerEnv } from '../../../worker/types';
import { createCloudflareSdk, createLegacyCloudflareClient, cloudflareJsonRequest } from '../client';
import { normalizeCloudflareError } from '../errors';

export async function listR2Buckets(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string) {
  return createLegacyCloudflareClient(env).listR2Buckets(token, accountId);
}

export async function createR2Bucket(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string, name: string) {
  return createLegacyCloudflareClient(env).createR2Bucket(token, accountId, name);
}

export async function deleteR2Bucket(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string, name: string) {
  return createLegacyCloudflareClient(env).deleteR2Bucket(token, accountId, name);
}

export async function listR2Objects(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  bucketName: string,
  options?: { prefix?: string; cursor?: string; limit?: number }
) {
  return createLegacyCloudflareClient(env).listR2Objects(token, accountId, bucketName, options);
}

export async function getR2BucketMetrics(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  bucketName: string
) {
  try {
    const sdk = createCloudflareSdk(token, env);
    return await sdk.r2.buckets.metrics.list({ account_id: accountId });
  } catch {
    const res = await cloudflareJsonRequest<Record<string, unknown>>(
      env,
      token,
      `/accounts/${encodeURIComponent(accountId)}/r2/buckets/${encodeURIComponent(bucketName)}/usage`
    ).catch(() => ({ result: { payloadSize: 0, metadataSize: 0, objectCount: 0 } }));
    return res.result;
  }
}

export async function getR2BucketCors(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string, bucketName: string) {
  try {
    const sdk = createCloudflareSdk(token, env);
    return await sdk.r2.buckets.cors.get(bucketName, { account_id: accountId });
  } catch (err) {
    try {
      const res = await cloudflareJsonRequest<{ rules?: unknown[] }>(
        env,
        token,
        `/accounts/${encodeURIComponent(accountId)}/r2/buckets/${encodeURIComponent(bucketName)}/cors`
      );
      return res.result;
    } catch {
      throw normalizeCloudflareError(err, 'Failed to get R2 CORS configuration');
    }
  }
}

export async function updateR2BucketCors(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  bucketName: string,
  rules: Array<{
    id?: string;
    allowed: {
      methods: Array<'GET' | 'PUT' | 'POST' | 'DELETE' | 'HEAD'>;
      origins: string[];
      headers?: string[];
    };
    exposeHeaders?: string[];
    maxAgeSeconds?: number;
  }>
) {
  try {
    const res = await cloudflareJsonRequest<Record<string, unknown>>(
      env,
      token,
      `/accounts/${encodeURIComponent(accountId)}/r2/buckets/${encodeURIComponent(bucketName)}/cors`,
      {
        method: 'PUT',
        body: JSON.stringify({ rules }),
      }
    );
    return res.result;
  } catch (err) {
    throw normalizeCloudflareError(err, 'Failed to update R2 CORS policy');
  }
}

export async function getR2BucketLifecycle(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string, bucketName: string) {
  try {
    const sdk = createCloudflareSdk(token, env);
    return await sdk.r2.buckets.lifecycle.get(bucketName, { account_id: accountId });
  } catch (err) {
    try {
      const res = await cloudflareJsonRequest<{ rules?: unknown[] }>(
        env,
        token,
        `/accounts/${encodeURIComponent(accountId)}/r2/buckets/${encodeURIComponent(bucketName)}/lifecycle`
      );
      return res.result;
    } catch {
      throw normalizeCloudflareError(err, 'Failed to get R2 lifecycle policy');
    }
  }
}

export async function updateR2BucketLifecycle(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  bucketName: string,
  rules: unknown[]
) {
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/r2/buckets/${encodeURIComponent(bucketName)}/lifecycle`,
    {
      method: 'PUT',
      body: JSON.stringify({ rules }),
    }
  );
  return res.result;
}
