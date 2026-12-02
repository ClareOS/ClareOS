import type { WorkerEnv } from '../../../worker/types';
import { createCloudflareSdk, createLegacyCloudflareClient, cloudflareJsonRequest } from '../client';
import { normalizeCloudflareError } from '../errors';

export async function listQueues(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string) {
  return createLegacyCloudflareClient(env).listQueues(token, accountId);
}

export async function getQueueDetails(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string, queueId: string) {
  try {
    const sdk = createCloudflareSdk(token, env);
    const [queue, metrics] = await Promise.all([
      sdk.queues.get(queueId, { account_id: accountId }),
      cloudflareJsonRequest<Record<string, unknown>>(
        env,
        token,
        `/accounts/${encodeURIComponent(accountId)}/queues/${encodeURIComponent(queueId)}/metrics`
      )
        .then((r) => r.result)
        .catch(() => null),
    ]);
    return { queue, metrics };
  } catch (err) {
    try {
      const res = await cloudflareJsonRequest<Record<string, unknown>>(
        env,
        token,
        `/accounts/${encodeURIComponent(accountId)}/queues/${encodeURIComponent(queueId)}`
      );
      return { queue: res.result, metrics: null };
    } catch {
      throw normalizeCloudflareError(err, 'Failed to get Queue details');
    }
  }
}

export async function createQueue(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string, queueName: string) {
  return createLegacyCloudflareClient(env).createQueue(token, accountId, queueName);
}

export async function deleteQueue(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string, queueId: string) {
  return createLegacyCloudflareClient(env).deleteQueue(token, accountId, queueId);
}

export async function upsertQueueConsumer(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  queueId: string,
  config: {
    scriptName: string;
    type?: 'worker' | 'http_pull';
    batchSize?: number;
    maxRetries?: number;
    maxWaitTimeMs?: number;
    deadLetterQueue?: string;
    consumerId?: string;
  }
) {
  const payload = {
    type: config.type ?? 'worker',
    script_name: config.scriptName,
    dead_letter_queue: config.deadLetterQueue || undefined,
    settings: {
      batch_size: config.batchSize ?? 10,
      max_retries: config.maxRetries ?? 3,
      max_wait_time_ms: config.maxWaitTimeMs ?? 5000,
    },
  };

  if (config.consumerId) {
    const res = await cloudflareJsonRequest<Record<string, unknown>>(
      env,
      token,
      `/accounts/${encodeURIComponent(accountId)}/queues/${encodeURIComponent(queueId)}/consumers/${encodeURIComponent(config.consumerId)}`,
      {
        method: 'PUT',
        body: JSON.stringify(payload),
      }
    );
    return res.result;
  }

  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/queues/${encodeURIComponent(queueId)}/consumers`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
    }
  );
  return res.result;
}
