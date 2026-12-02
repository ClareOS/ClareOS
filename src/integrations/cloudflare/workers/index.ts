import type { WorkerEnv } from '../../../worker/types';
import type { WorkerMetadataPayload, WorkerUploadFile } from '../../../worker/cloudflare-api';
import { createCloudflareSdk, createLegacyCloudflareClient, cloudflareJsonRequest, collectPaginated } from '../client';
import { CloudflareApiException, normalizeCloudflareError } from '../errors';

export function isValidWorkerScriptName(name: string): boolean {
  return /^[a-z0-9][a-z0-9_-]{0,62}$/i.test(name.trim());
}

export async function listWorkers(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string) {
  try {
    const sdk = createCloudflareSdk(token, env);
    return await collectPaginated(sdk.workers.scripts.list({ account_id: accountId }));
  } catch (err) {
    try {
      return await createLegacyCloudflareClient(env).listWorkerScripts(token, accountId);
    } catch {
      throw normalizeCloudflareError(err, 'Failed to list Workers');
    }
  }
}

export async function getWorkerDetails(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string, scriptName: string) {
  if (!isValidWorkerScriptName(scriptName)) {
    throw new CloudflareApiException('Invalid Worker script name', 400);
  }
  const client = createLegacyCloudflareClient(env);
  const [settings, versions, deployments, subdomain] = await Promise.all([
    client.getWorkerSettings(token, accountId, scriptName).catch(() => null),
    client.getWorkerVersions(token, accountId, scriptName).catch(() => []),
    client.getWorkerDeployments(token, accountId, scriptName).catch(() => []),
    client.getAccountWorkersSubdomain(token, accountId).catch(() => null),
  ]);
  return { scriptName, settings, versions, deployments, subdomain };
}

export async function uploadWorkerScript(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  scriptName: string,
  files: WorkerUploadFile[],
  metadata: WorkerMetadataPayload
) {
  if (!isValidWorkerScriptName(scriptName)) {
    throw new CloudflareApiException('Invalid Worker script name', 400);
  }
  return createLegacyCloudflareClient(env).uploadWorkerModule(token, accountId, scriptName, metadata, files);
}

export async function updateWorkerSettings(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  scriptName: string,
  settings: Record<string, unknown>
) {
  if (!isValidWorkerScriptName(scriptName)) {
    throw new CloudflareApiException('Invalid Worker script name', 400);
  }
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/workers/scripts/${encodeURIComponent(scriptName)}/settings`,
    {
      method: 'PATCH',
      body: JSON.stringify(settings),
    }
  );
  return res.result;
}

export async function deleteWorkerScript(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  scriptName: string
) {
  if (!isValidWorkerScriptName(scriptName)) {
    throw new CloudflareApiException('Invalid Worker script name', 400);
  }
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/workers/scripts/${encodeURIComponent(scriptName)}`,
    { method: 'DELETE' }
  );
  return res.result;
}

export async function listWorkerVersions(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string, scriptName: string) {
  if (!isValidWorkerScriptName(scriptName)) {
    throw new CloudflareApiException('Invalid Worker script name', 400);
  }
  return createLegacyCloudflareClient(env).getWorkerVersions(token, accountId, scriptName);
}

export async function listWorkerDeployments(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string, scriptName: string) {
  if (!isValidWorkerScriptName(scriptName)) {
    throw new CloudflareApiException('Invalid Worker script name', 400);
  }
  return createLegacyCloudflareClient(env).getWorkerDeployments(token, accountId, scriptName);
}

export async function rollbackWorkerToVersion(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  scriptName: string,
  versionId: string,
  message?: string
) {
  if (!isValidWorkerScriptName(scriptName)) {
    throw new CloudflareApiException('Invalid Worker script name', 400);
  }
  if (!versionId || !versionId.trim()) {
    throw new CloudflareApiException('Target versionId is required', 400);
  }
  return createLegacyCloudflareClient(env).createPercentageWorkerDeployment(
    token,
    accountId,
    scriptName,
    [{ version_id: versionId.trim(), percentage: 100 }],
    message?.trim() || `Rollback to version ${versionId.trim()} via ClareOS`
  );
}

export async function listWorkerCustomDomains(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string) {
  try {
    const sdk = createCloudflareSdk(token, env);
    return await collectPaginated(sdk.workers.domains.list({ account_id: accountId }));
  } catch (err) {
    try {
      const res = await cloudflareJsonRequest<unknown[]>(
        env,
        token,
        `/accounts/${encodeURIComponent(accountId)}/workers/domains/records`
      );
      return Array.isArray(res.result) ? res.result : [];
    } catch {
      throw normalizeCloudflareError(err, 'Failed to list Worker custom domains');
    }
  }
}

export async function listZoneWorkerRoutes(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, zoneId: string) {
  return createLegacyCloudflareClient(env).listWorkerRoutes(token, zoneId);
}

export async function createZoneWorkerRoute(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  zoneId: string,
  pattern: string,
  scriptName: string
) {
  return createLegacyCloudflareClient(env).createWorkerRoute(token, zoneId, pattern, scriptName);
}

export async function deleteZoneWorkerRoute(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  zoneId: string,
  routeId: string
) {
  return createLegacyCloudflareClient(env).deleteWorkerRoute(token, zoneId, routeId);
}

export async function createWorkerTail(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  scriptName: string
) {
  return createLegacyCloudflareClient(env).createWorkerTail(token, accountId, scriptName);
}

export async function deleteWorkerTail(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  scriptName: string,
  tailId: string
) {
  return createLegacyCloudflareClient(env).deleteWorkerTail(token, accountId, scriptName, tailId);
}
