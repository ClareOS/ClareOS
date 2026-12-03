import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import { redactSecrets, validateEncryptionKeyMaterial } from '../../src/worker/crypto';
import type { CloudflareAuthVerificationResult } from './auth';
import {
  CONFIG_MANIFEST,
  resolveCanonicalInputsFromEnv,
  validateConfigEntryValue,
} from './config-manifest';
import {
  type CliRunnerFn,
  createScopedCliRunner,
  defaultRunCli,
  type DeployCliOptions,
  type DeployEnvironment,
  type DeployMode,
  findMatchingKvNamespaces,
  getKvTitleCandidates,
  isPlaceholderValue,
  resolveCliInvocation,
  runJsonCommand,
  validateRemoteResourcesAndSecrets,
  type WranglerEnvironmentConfig,
} from './validation';

export type CloudflareDiscoveryErrorCode =
  | 'AUTH_ERROR'
  | 'PERMISSION_ERROR'
  | 'RATE_LIMIT'
  | 'NETWORK_ERROR'
  | 'ACCOUNT_MISMATCH'
  | 'AMBIGUOUS_RESOURCE'
  | 'IDENTITY_MISMATCH'
  | 'NOT_FOUND'
  | 'MALFORMED_RESPONSE';

export class CloudflareDiscoveryError extends Error {
  readonly code: CloudflareDiscoveryErrorCode;
  readonly statusCode?: number;

  constructor(code: CloudflareDiscoveryErrorCode, message: string, statusCode?: number) {
    super(message);
    this.name = 'CloudflareDiscoveryError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export function classifyCloudflareError(params: {
  statusCode?: number;
  output?: string;
  err?: unknown;
}): { code: CloudflareDiscoveryErrorCode; detail: string } {
  const errMsg = params.err instanceof Error ? params.err.message : params.err ? String(params.err) : '';
  const combined = redactSecrets(`${params.output || ''}\n${errMsg}`.trim());
  const status = params.statusCode;

  if (
    status === 401 ||
    /\b10000\b|authentication error|not authenticated|wrangler login|invalid access token|expired token|invalid request headers/i.test(
      combined
    )
  ) {
    return {
      code: 'AUTH_ERROR',
      detail: combined || 'Cloudflare authentication error (HTTP 401)',
    };
  }

  if (
    status === 403 ||
    /\b9109\b|unauthorized|insufficient permissions|permission denied|forbidden|does not have permission|not authorized|missing.*permission/i.test(
      combined
    )
  ) {
    return {
      code: 'PERMISSION_ERROR',
      detail: combined || 'Cloudflare API permission denied (HTTP 403)',
    };
  }

  if (status === 429 || /\b10013\b|rate limit|too many requests/i.test(combined)) {
    return {
      code: 'RATE_LIMIT',
      detail: combined || 'Cloudflare API rate limit exceeded (HTTP 429)',
    };
  }

  if (
    (status !== undefined && status >= 500) ||
    /ECONNREFUSED|ECONNRESET|ENOTFOUND|ETIMEDOUT|EAI_AGAIN|fetch failed|network|socket hang up|timed out|abort/i.test(
      combined
    )
  ) {
    return {
      code: 'NETWORK_ERROR',
      detail: combined || `Cloudflare API network/upstream error${status ? ` (HTTP ${status})` : ''}`,
    };
  }

  if (status === 404 || /\b10007\b|\b7404\b|does not exist|not found/i.test(combined)) {
    return {
      code: 'NOT_FOUND',
      detail: combined || 'Cloudflare resource not found (HTTP 404)',
    };
  }

  return {
    code: 'MALFORMED_RESPONSE',
    detail: combined || (status ? `HTTP ${status}` : 'Unknown Cloudflare API failure'),
  };
}

export interface CloudflareD1Record {
  uuid: string;
  name: string;
}

export interface CloudflareKvRecord {
  id: string;
  title: string;
}

export interface CloudflareR2Record {
  name: string;
  creation_date?: string;
}

export type LiveWorkerBindingState = 'bound' | 'unbound' | 'not_found' | 'unknown';

export interface LiveWorkerBindingSummary {
  workerExists: boolean;
  bindingState: LiveWorkerBindingState;
  d1DatabaseId: string | null;
  d1DatabaseName: string | null;
  kvNamespaceId: string | null;
  secretNames?: string[];
  plainTextVars?: Record<string, string>;
  inspectedVia: 'api' | 'cli';
}

export interface ResourceDiscoveryResult {
  verifiedAccountId: string;
  auth: CloudflareAuthVerificationResult;
  resolvedConfig: WranglerEnvironmentConfig;
  resolvedFromRemote: boolean;
  d1InventoryVerified: boolean;
  d1Databases: CloudflareD1Record[];
  kvNamespaces: CloudflareKvRecord[];
  r2CapabilityEnabled?: boolean;
  r2Buckets?: CloudflareR2Record[];
  r2Error?: string;
  missingD1Name: string | null;
  missingKvTitle: string | null;
  missingR2Buckets: string[];
  liveWorkerD1BindingId?: string | null;
  liveWorkerBindingState?: LiveWorkerBindingState;
  reconciledReason?: string | null;
  errors: string[];
}

export interface FirstTimeProvisioningDecision {
  allowed: boolean;
  createD1: boolean;
  createKv: boolean;
  createR2Buckets: string[];
  fallbackR2ToD1: boolean;
  errors: string[];
}

export interface PlannedSecretProvision {
  name: string;
  value: string;
  source: 'env' | 'generated' | 'deployed-url';
}

export { findMatchingKvNamespaces, getKvTitleCandidates };

export function isR2NotEnabledError(output?: string): boolean {
  if (!output) return false;
  return /enable r2|r2[\s\S]*not enabled|\b10042\b|r2 subscription|activate r2|please enable r2/i.test(output);
}

export function parseWranglerKvNamespaceListOutput(output: string): CloudflareKvRecord[] {
  const trimmed = output.trim();
  if (!trimmed) {
    throw new Error(
      'Wrangler returned empty output for KV namespace list; refusing to continue without verified KV inventory.'
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    const isAuthHint = /not authenticated|wrangler login|CLOUDFLARE_API_TOKEN|authentication error|10000/i.test(
      trimmed
    );
    throw new Error(
      isAuthHint
        ? `Wrangler KV namespace list failed authentication or authorization (${trimmed.slice(0, 240)}).`
        : 'Wrangler returned malformed or non-JSON KV namespace list output; refusing to continue with unverified Cloudflare resource state.'
    );
  }

  if (!Array.isArray(parsed)) {
    throw new Error(
      'Wrangler KV namespace list returned non-array JSON; refusing to continue with unverified Cloudflare resource state.'
    );
  }

  const records: CloudflareKvRecord[] = [];
  for (const item of parsed) {
    if (
      !item ||
      typeof item !== 'object' ||
      typeof (item as { id?: unknown }).id !== 'string' ||
      (item as { id: string }).id.trim().length === 0 ||
      typeof (item as { title?: unknown }).title !== 'string'
    ) {
      throw new Error(
        'Wrangler KV namespace list contained a malformed namespace record (expected string id and title).'
      );
    }
    records.push({
      id: (item as { id: string }).id.trim(),
      title: (item as { title: string }).title.trim(),
    });
  }

  return records;
}

export function parseWranglerR2BucketListOutput(output: string): CloudflareR2Record[] {
  const trimmed = output.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed) as Array<{ name?: string; creation_date?: string }>;
      if (Array.isArray(parsed)) {
        return parsed
          .filter((b): b is { name: string; creation_date?: string } => Boolean(b?.name))
          .map((b) => ({ name: b.name, creation_date: b.creation_date }));
      }
    } catch {
      // Fall back to plain-text Wrangler output parsing
    }
  }
  const buckets: CloudflareR2Record[] = [];
  let current: CloudflareR2Record | null = null;
  for (const rawLine of trimmed.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const nameMatch = line.match(/^name:\s*(.+)$/i);
    if (nameMatch) {
      if (current) buckets.push(current);
      current = { name: nameMatch[1].trim() };
      continue;
    }
    const dateMatch = line.match(/^creation_date:\s*(.+)$/i);
    if (dateMatch && current) {
      current.creation_date = dateMatch[1].trim();
    }
  }
  if (current) buckets.push(current);
  return buckets;
}

function normalizeD1Name(name: string): string {
  return name.trim().toLowerCase().replace(/[_\s]+/g, '-');
}

function isDatabaseReservedForOtherEnv(dbName: string, currentEnv: DeployEnvironment): boolean {
  const normalized = normalizeD1Name(dbName);
  if (currentEnv === 'production') {
    return /(^|-)staging$/.test(normalized) || /(^|-)preview$/.test(normalized);
  }
  return normalized === 'clareos-db';
}

function mergeD1Records(
  primary: CloudflareD1Record[],
  extra: CloudflareD1Record[]
): CloudflareD1Record[] {
  const byUuid = new Map<string, CloudflareD1Record>();
  for (const rec of [...primary, ...extra]) {
    if (!rec?.uuid || !rec?.name) continue;
    const key = rec.uuid.trim().toLowerCase();
    if (!byUuid.has(key)) {
      byUuid.set(key, { uuid: rec.uuid.trim(), name: rec.name.trim() });
    }
  }
  return [...byUuid.values()];
}

function throwClassifiedInventoryFailure(
  prefix: string,
  detail: string,
  statusCode?: number
): never {
  const classified = classifyCloudflareError({ statusCode, output: detail });
  const guidance =
    classified.code === 'PERMISSION_ERROR'
      ? ' Ensure the token/session grants D1:Edit, Workers Scripts:Edit, and Workers KV Storage:Edit.'
      : classified.code === 'AUTH_ERROR'
        ? ' Verify Cloudflare Workers Builds integration or re-run `wrangler login`.'
        : classified.code === 'RATE_LIMIT'
          ? ' Cloudflare API rate limit hit; treating inventory state as unknown.'
          : classified.code === 'NETWORK_ERROR'
            ? ' Network or Cloudflare API error; treating inventory state as unknown.'
            : '';
  throw new CloudflareDiscoveryError(
    classified.code,
    `${prefix} (${classified.detail}).${guidance}`,
    statusCode
  );
}

interface CloudflareResultInfo {
  page?: number;
  per_page?: number;
  total_pages?: number;
  count?: number;
  total_count?: number;
}

async function fetchCloudflareApiJson<T>(params: {
  url: string;
  apiToken: string;
  fetchFn?: typeof fetch;
  resourceLabel: string;
  timeoutMs?: number;
  retryDelaysMs?: readonly number[];
}): Promise<{
  ok: boolean;
  status: number;
  result?: T;
  resultInfo?: CloudflareResultInfo;
  errorDetail?: string;
}> {
  const fetchImpl = params.fetchFn ?? fetch;
  const timeoutMs = params.timeoutMs ?? 15_000;
  const retryDelays = params.retryDelaysMs ?? [25, 50];

  interface CloudflareApiEnvelope<U> {
    success?: boolean;
    errors?: Array<{ code?: number; message?: string }>;
    result?: U;
    result_info?: CloudflareResultInfo;
  }

  let lastResponse: Response | null = null;
  let lastBody: CloudflareApiEnvelope<T> | null = null;
  let lastJsonMalformed = false;

  for (let attempt = 0; attempt <= retryDelays.length; attempt++) {
    if (attempt > 0) {
      await new Promise((resolve) => setTimeout(resolve, retryDelays[attempt - 1]));
    }

    let response: Response;
    try {
      const signal =
        typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
          ? AbortSignal.timeout(timeoutMs)
          : undefined;
      response = await fetchImpl(params.url, {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${params.apiToken}`,
          'Content-Type': 'application/json',
        },
        ...(signal ? { signal } : {}),
      });
    } catch (err) {
      if (attempt < retryDelays.length) {
        continue;
      }
      const classified = classifyCloudflareError({ err });
      throw new CloudflareDiscoveryError(
        classified.code,
        `Failed to query ${params.resourceLabel} via Cloudflare API (${classified.detail}). Treating resource state as unknown.`
      );
    }

    let body: CloudflareApiEnvelope<T> | null = null;
    let jsonMalformed = false;
    try {
      body = (await response.json()) as CloudflareApiEnvelope<T>;
    } catch {
      body = null;
      jsonMalformed = true;
    }

    lastResponse = response;
    lastBody = body;
    lastJsonMalformed = jsonMalformed;

    if ((response.status === 429 || response.status >= 500) && attempt < retryDelays.length) {
      continue;
    }
    break;
  }

  const response = lastResponse!;
  const body = lastBody;

  const errDetail = redactSecrets(
    body?.errors?.map((e) => `${e.message || 'error'}${e.code ? ` [code: ${e.code}]` : ''}`).join('; ') ||
      `HTTP ${response.status}`
  );

  if (!response.ok || body?.success === false) {
    return {
      ok: false,
      status: response.status,
      errorDetail: errDetail,
    };
  }

  if (lastJsonMalformed || !body || body.result === undefined) {
    throw new CloudflareDiscoveryError(
      'MALFORMED_RESPONSE',
      `Cloudflare API returned malformed payload for ${params.resourceLabel}; refusing to assume resource absence.`,
      response.status
    );
  }

  return {
    ok: true,
    status: response.status,
    result: body.result,
    resultInfo: body.result_info,
  };
}

export async function fetchAccountScopedD1ViaApi(params: {
  accountId: string;
  apiToken: string;
  targetDatabaseName?: string | null;
  targetDatabaseId?: string | null;
  fetchFn?: typeof fetch;
}): Promise<CloudflareD1Record[]> {
  let collected: CloudflareD1Record[] = [];
  let page = 1;
  const perPage = 100;
  let expectedTotalCount: number | undefined;
  let expectedTotalPages: number | undefined;
  const maxPages = 20;

  while (true) {
    const apiRes = await fetchCloudflareApiJson<Array<{ uuid?: unknown; name?: unknown }>>({
      url: `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(params.accountId)}/d1/database?per_page=${perPage}&page=${page}`,
      apiToken: params.apiToken,
      fetchFn: params.fetchFn,
      resourceLabel: 'Cloudflare D1 databases',
    });

    if (!apiRes.ok) {
      throwClassifiedInventoryFailure(
        'Failed to query Cloudflare D1 databases via Cloudflare API',
        apiRes.errorDetail || `HTTP ${apiRes.status}`,
        apiRes.status
      );
    }

    if (!Array.isArray(apiRes.result)) {
      throw new CloudflareDiscoveryError(
        'MALFORMED_RESPONSE',
        'Cloudflare API returned non-array D1 database list; refusing to assume database absence.'
      );
    }

    if (typeof apiRes.resultInfo?.page === 'number' && apiRes.resultInfo.page !== page) {
      throw new CloudflareDiscoveryError(
        'MALFORMED_RESPONSE',
        `Incomplete paginated Cloudflare D1 response: requested page ${page}, received page ${apiRes.resultInfo.page}.`
      );
    }

    if (typeof apiRes.resultInfo?.total_count === 'number') {
      expectedTotalCount = apiRes.resultInfo.total_count;
    }
    const totalPages = apiRes.resultInfo?.total_pages;
    if (typeof totalPages === 'number') {
      if (expectedTotalPages !== undefined && totalPages < page && page <= expectedTotalPages) {
        throw new CloudflareDiscoveryError(
          'MALFORMED_RESPONSE',
          `Incomplete paginated Cloudflare D1 response: total_pages shrunk from ${expectedTotalPages} to ${totalPages} at page ${page}.`
        );
      }
      expectedTotalPages = totalPages;
    }

    const pageRecords: CloudflareD1Record[] = apiRes.result
      .filter(
        (item): item is { uuid: string; name: string } =>
          typeof item?.uuid === 'string' &&
          item.uuid.trim().length > 0 &&
          typeof item?.name === 'string' &&
          item.name.trim().length > 0
      )
      .map((item) => ({ uuid: item.uuid.trim(), name: item.name.trim() }));

    collected = mergeD1Records(collected, pageRecords);

    if (typeof totalPages === 'number' && page < totalPages) {
      if (pageRecords.length === 0) {
        throw new CloudflareDiscoveryError(
          'MALFORMED_RESPONSE',
          `Incomplete paginated Cloudflare D1 response: page ${page} of ${totalPages} returned zero records.`
        );
      }
      if (page >= maxPages) {
        throw new CloudflareDiscoveryError(
          'MALFORMED_RESPONSE',
          `Incomplete paginated Cloudflare D1 response: exceeded ${maxPages} pages while total_pages=${totalPages}.`
        );
      }
      page += 1;
      continue;
    }
    if (pageRecords.length >= perPage && totalPages === undefined) {
      if (page >= maxPages) {
        throw new CloudflareDiscoveryError(
          'MALFORMED_RESPONSE',
          `Incomplete paginated Cloudflare D1 response: exceeded ${maxPages} pages without total_pages metadata.`
        );
      }
      page += 1;
      continue;
    }
    break;
  }

  if (typeof expectedTotalCount === 'number' && collected.length < expectedTotalCount) {
    throw new CloudflareDiscoveryError(
      'MALFORMED_RESPONSE',
      `Incomplete paginated Cloudflare D1 response: received ${collected.length} of ${expectedTotalCount} total databases.`
    );
  }

  const directLookups = [params.targetDatabaseId, params.targetDatabaseName].filter(
    (v): v is string => Boolean(v && v.trim())
  );
  for (const identifier of directLookups) {
    const alreadyPresent = collected.some(
      (d) => d.uuid.toLowerCase() === identifier.toLowerCase() || d.name === identifier
    );
    if (alreadyPresent) continue;

    const directRes = await fetchCloudflareApiJson<{ uuid?: unknown; name?: unknown }>({
      url: `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(params.accountId)}/d1/database/${encodeURIComponent(identifier)}`,
      apiToken: params.apiToken,
      fetchFn: params.fetchFn,
      resourceLabel: `Cloudflare D1 database "${identifier}"`,
    });

    if (directRes.ok && directRes.result && typeof directRes.result.uuid === 'string' && typeof directRes.result.name === 'string') {
      collected = mergeD1Records(collected, [
        { uuid: directRes.result.uuid.trim(), name: directRes.result.name.trim() },
      ]);
    } else if (!directRes.ok) {
      const classified = classifyCloudflareError({
        statusCode: directRes.status,
        output: directRes.errorDetail,
      });
      if (classified.code !== 'NOT_FOUND') {
        throwClassifiedInventoryFailure(
          `Failed direct Cloudflare D1 lookup for "${identifier}"`,
          directRes.errorDetail || `HTTP ${directRes.status}`,
          directRes.status
        );
      }
    }
  }

  return collected;
}

export async function inspectLiveWorkerBindingsViaApi(params: {
  accountId: string;
  workerName: string;
  apiToken: string;
  fetchFn?: typeof fetch;
}): Promise<LiveWorkerBindingSummary> {
  const res = await fetchCloudflareApiJson<{
    bindings?: Array<{
      type?: unknown;
      name?: unknown;
      text?: unknown;
      id?: unknown;
      namespace_id?: unknown;
      database_name?: unknown;
    }>;
  }>({
    url: `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(params.accountId)}/workers/scripts/${encodeURIComponent(params.workerName)}/settings`,
    apiToken: params.apiToken,
    fetchFn: params.fetchFn,
    resourceLabel: `Worker "${params.workerName}" settings`,
  });

  if (!res.ok) {
    const classified = classifyCloudflareError({
      statusCode: res.status,
      output: res.errorDetail,
    });
    if (classified.code === 'NOT_FOUND') {
      return {
        workerExists: false,
        bindingState: 'not_found',
        d1DatabaseId: null,
        d1DatabaseName: null,
        kvNamespaceId: null,
        inspectedVia: 'api',
      };
    }
    throwClassifiedInventoryFailure(
      `Failed to inspect Worker "${params.workerName}" on account ${params.accountId}`,
      res.errorDetail || `HTTP ${res.status}`,
      res.status
    );
  }

  const bindings = Array.isArray(res.result?.bindings) ? res.result!.bindings : [];
  const d1Binding = bindings.find(
    (b) => b?.type === 'd1' && b?.name === 'DB' && typeof b?.id === 'string' && b.id.trim().length > 0
  );
  const kvBinding = bindings.find(
    (b) =>
      b?.type === 'kv_namespace' &&
      b?.name === 'APP_KV' &&
      typeof (b?.namespace_id ?? b?.id) === 'string'
  );
  const secretNames = bindings
    .filter((b) => b?.type === 'secret_text' && typeof b?.name === 'string')
    .map((b) => String(b.name));
  const plainTextVars: Record<string, string> = {};
  for (const b of bindings) {
    if (b?.type === 'plain_text' && typeof b?.name === 'string' && typeof b?.text === 'string') {
      plainTextVars[b.name] = b.text;
    }
  }

  return {
    workerExists: true,
    bindingState: d1Binding ? 'bound' : 'unbound',
    d1DatabaseId: d1Binding ? String(d1Binding.id).trim() : null,
    d1DatabaseName:
      d1Binding && typeof d1Binding.database_name === 'string' ? d1Binding.database_name.trim() : null,
    kvNamespaceId: kvBinding ? String(kvBinding.namespace_id ?? kvBinding.id).trim() : null,
    secretNames,
    plainTextVars,
    inspectedVia: 'api',
  };
}

export async function fetchAccountScopedKvViaApi(params: {
  accountId: string;
  apiToken: string;
  fetchFn?: typeof fetch;
}): Promise<CloudflareKvRecord[]> {
  const records: CloudflareKvRecord[] = [];
  let page = 1;
  const perPage = 100;
  let expectedTotalCount: number | undefined;
  let expectedTotalPages: number | undefined;
  const maxPages = 20;

  while (true) {
    const res = await fetchCloudflareApiJson<Array<{ id?: unknown; title?: unknown }>>({
      url: `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(params.accountId)}/storage/kv/namespaces?per_page=${perPage}&page=${page}`,
      apiToken: params.apiToken,
      fetchFn: params.fetchFn,
      resourceLabel: 'Cloudflare KV namespaces',
    });

    if (!res.ok) {
      throwClassifiedInventoryFailure(
        'Failed to query Cloudflare KV namespaces via Cloudflare API',
        res.errorDetail || `HTTP ${res.status}`,
        res.status
      );
    }

    if (!Array.isArray(res.result)) {
      throw new CloudflareDiscoveryError(
        'MALFORMED_RESPONSE',
        'Cloudflare API returned non-array KV namespace list; refusing to continue.'
      );
    }

    if (typeof res.resultInfo?.page === 'number' && res.resultInfo.page !== page) {
      throw new CloudflareDiscoveryError(
        'MALFORMED_RESPONSE',
        `Incomplete paginated Cloudflare KV response: requested page ${page}, received page ${res.resultInfo.page}.`
      );
    }

    if (typeof res.resultInfo?.total_count === 'number') {
      expectedTotalCount = res.resultInfo.total_count;
    }
    const totalPages = res.resultInfo?.total_pages;
    if (typeof totalPages === 'number') {
      if (expectedTotalPages !== undefined && totalPages < page && page <= expectedTotalPages) {
        throw new CloudflareDiscoveryError(
          'MALFORMED_RESPONSE',
          `Incomplete paginated Cloudflare KV response: total_pages shrunk from ${expectedTotalPages} to ${totalPages} at page ${page}.`
        );
      }
      expectedTotalPages = totalPages;
    }

    for (const item of res.result) {
      if (typeof item?.id === 'string' && item.id.trim() && typeof item?.title === 'string') {
        records.push({ id: item.id.trim(), title: item.title.trim() });
      }
    }

    if (typeof totalPages === 'number' && page < totalPages) {
      if (res.result.length === 0) {
        throw new CloudflareDiscoveryError(
          'MALFORMED_RESPONSE',
          `Incomplete paginated Cloudflare KV response: page ${page} of ${totalPages} returned zero records.`
        );
      }
      if (page >= maxPages) {
        throw new CloudflareDiscoveryError(
          'MALFORMED_RESPONSE',
          `Incomplete paginated Cloudflare KV response: exceeded ${maxPages} pages while total_pages=${totalPages}.`
        );
      }
      page += 1;
      continue;
    }
    if (res.result.length >= perPage && totalPages === undefined) {
      if (page >= maxPages) {
        throw new CloudflareDiscoveryError(
          'MALFORMED_RESPONSE',
          `Incomplete paginated Cloudflare KV response: exceeded ${maxPages} pages without total_pages metadata.`
        );
      }
      page += 1;
      continue;
    }
    break;
  }

  if (typeof expectedTotalCount === 'number' && records.length < expectedTotalCount) {
    throw new CloudflareDiscoveryError(
      'MALFORMED_RESPONSE',
      `Incomplete paginated Cloudflare KV response: received ${records.length} of ${expectedTotalCount} total namespaces.`
    );
  }

  return records;
}

export function lookupD1DatabaseViaWrangler(
  identifier: string,
  runCli: CliRunnerFn = defaultRunCli
): CloudflareD1Record | null {
  const res = runJsonCommand<{ uuid?: unknown; name?: unknown }>(
    'bunx',
    ['--no-install', 'wrangler', 'd1', 'info', identifier, '--json'],
    runCli
  );

  if (res.ok && res.data && typeof res.data.uuid === 'string' && typeof res.data.name === 'string') {
    const uuid = res.data.uuid.trim();
    const name = res.data.name.trim();
    if (uuid && name) {
      return { uuid, name };
    }
    return null;
  }

  if (res.status !== 0 && res.stderr) {
    const classified = classifyCloudflareError({ output: res.stderr });
    if (
      classified.code === 'AUTH_ERROR' ||
      classified.code === 'PERMISSION_ERROR' ||
      classified.code === 'RATE_LIMIT' ||
      classified.code === 'NETWORK_ERROR'
    ) {
      throwClassifiedInventoryFailure(
        `Failed to inspect Cloudflare D1 database "${identifier}" via Wrangler`,
        res.stderr
      );
    }
  }

  return null;
}

export function resolveMissingResourceIdsFromRemote(input: {
  config: WranglerEnvironmentConfig;
  d1Databases: CloudflareD1Record[];
  kvNamespaces: CloudflareKvRecord[];
  kvTitle?: string;
  explicitDatabaseId?: string | null;
  liveWorkerD1BindingId?: string | null;
}): {
  config: WranglerEnvironmentConfig;
  resolvedFromRemote: boolean;
  missingD1Name: string | null;
  missingKvTitle: string | null;
  reconciledReason: string | null;
  errors: string[];
} {
  const errors: string[] = [];
  let resolvedFromRemote = false;
  let missingD1Name: string | null = null;
  let missingKvTitle: string | null = null;
  let reconciledReason: string | null = null;
  const next: WranglerEnvironmentConfig = { ...input.config };

  const targetDbName = next.databaseName || (next.env === 'production' ? 'clareos-db' : `clareos-db-${next.env}`);
  const explicitId =
    input.explicitDatabaseId?.trim() ||
    (next.databaseId && !isPlaceholderValue(next.databaseId) ? next.databaseId.trim() : null);

  if (explicitId) {
    const matchedById = input.d1Databases.find((d) => d.uuid.toLowerCase() === explicitId.toLowerCase());
    if (!matchedById) {
      errors.push(
        `[${next.env}] Explicit D1 database_id "${explicitId}" was not found on the authenticated Cloudflare account.`
      );
    } else if (isDatabaseReservedForOtherEnv(matchedById.name, next.env)) {
      errors.push(
        `[${next.env}] D1 environment isolation violation: database "${matchedById.name}" (${matchedById.uuid}) belongs to another environment.`
      );
    } else {
      const nameMatches = input.d1Databases.filter((d) => d.name === targetDbName);
      if (
        nameMatches.length === 1 &&
        nameMatches[0].uuid.toLowerCase() !== matchedById.uuid.toLowerCase()
      ) {
        errors.push(
          `[${next.env}] D1 database identity mismatch: requested database_id "${explicitId}" ("${matchedById.name}"), but "${targetDbName}" on this account has UUID "${nameMatches[0].uuid}".`
        );
      } else if (
        input.liveWorkerD1BindingId &&
        input.liveWorkerD1BindingId.toLowerCase() !== matchedById.uuid.toLowerCase()
      ) {
        const boundDb = input.d1Databases.find(
          (d) => d.uuid.toLowerCase() === input.liveWorkerD1BindingId!.toLowerCase()
        );
        errors.push(
          `[${next.env}] D1 database identity mismatch: requested database_id "${explicitId}" ("${matchedById.name}"), but live Worker "${next.workerName || 'clareos'}" binds DB to "${input.liveWorkerD1BindingId}"${boundDb ? ` ("${boundDb.name}")` : ''}.`
        );
      } else if (
        !input.explicitDatabaseId &&
        matchedById.name !== targetDbName &&
        normalizeD1Name(matchedById.name) !== normalizeD1Name(targetDbName)
      ) {
        errors.push(
          `[${next.env}] D1 database identity mismatch: wrangler.toml database_id "${explicitId}" belongs to "${matchedById.name}", expected "${targetDbName}".`
        );
      } else {
        next.databaseId = matchedById.uuid;
        if (matchedById.name !== targetDbName) {
          reconciledReason = `Resolved logical binding DB via explicit ID ${matchedById.uuid} (remote database name "${matchedById.name}")`;
          next.databaseName = matchedById.name;
        }
        if (
          !input.config.databaseId ||
          isPlaceholderValue(input.config.databaseId) ||
          next.databaseName !== input.config.databaseName
        ) {
          resolvedFromRemote = true;
        }
      }
    }
  } else {
    const exactMatches = input.d1Databases.filter((d) => d.name === targetDbName);
    if (exactMatches.length === 1) {
      next.databaseId = exactMatches[0].uuid;
      resolvedFromRemote = true;

      if (
        input.liveWorkerD1BindingId &&
        input.liveWorkerD1BindingId.toLowerCase() !== exactMatches[0].uuid.toLowerCase()
      ) {
        const boundDb = input.d1Databases.find(
          (d) => d.uuid.toLowerCase() === input.liveWorkerD1BindingId!.toLowerCase()
        );
        errors.push(
          `[${next.env}] D1 database identity mismatch: live Worker "${next.workerName || 'clareos'}" DB binding points to ${input.liveWorkerD1BindingId}${boundDb ? ` ("${boundDb.name}")` : ''}, while "${targetDbName}" has UUID ${exactMatches[0].uuid}. Resolve binding ambiguity before deploying.`
        );
      }
    } else if (exactMatches.length > 1) {
      errors.push(
        `[${next.env}] Ambiguous D1 databases named "${targetDbName}" (${exactMatches.map((d) => d.uuid).join(', ')}). Refusing to guess.`
      );
    } else {
      const normalizedTarget = normalizeD1Name(targetDbName);
      const normalizedMatches = input.d1Databases.filter(
        (d) => !isDatabaseReservedForOtherEnv(d.name, next.env) && normalizeD1Name(d.name) === normalizedTarget
      );

      if (normalizedMatches.length === 1) {
        next.databaseId = normalizedMatches[0].uuid;
        next.databaseName = normalizedMatches[0].name;
        resolvedFromRemote = true;
        reconciledReason = `Reconciled logical binding DB to normalized database "${normalizedMatches[0].name}" (${normalizedMatches[0].uuid})`;
      } else if (normalizedMatches.length > 1) {
        errors.push(
          `[${next.env}] Ambiguous D1 databases matching "${targetDbName}" (${normalizedMatches.map((d) => `${d.name}:${d.uuid}`).join(', ')}). Refusing to guess.`
        );
      } else if (input.liveWorkerD1BindingId) {
        const boundDb = input.d1Databases.find(
          (d) => d.uuid.toLowerCase() === input.liveWorkerD1BindingId!.toLowerCase()
        );
        if (!boundDb) {
          errors.push(
            `[${next.env}] Existing Worker "${next.workerName || 'clareos'}" binds DB to "${input.liveWorkerD1BindingId}", which could not be resolved on the authenticated Cloudflare account.`
          );
        } else if (isDatabaseReservedForOtherEnv(boundDb.name, next.env)) {
          errors.push(
            `[${next.env}] D1 environment isolation violation: existing Worker DB binding points to "${boundDb.name}" (${boundDb.uuid}), which is reserved for a non-${next.env} environment.`
          );
        } else {
          next.databaseId = boundDb.uuid;
          next.databaseName = boundDb.name;
          resolvedFromRemote = true;
          reconciledReason = `Reconciled logical binding DB from existing live Worker binding ("${boundDb.name}" -> ${boundDb.uuid})`;
        }
      } else {
        missingD1Name = targetDbName;
        errors.push(
          `[${next.env}] No existing D1 database named "${targetDbName}" found on Cloudflare account, and database_id is unset.`
        );
      }
    }
  }

  if (!next.kvNamespaceId || isPlaceholderValue(next.kvNamespaceId)) {
    const candidates = getKvTitleCandidates(next, input.kvTitle);
    const primaryKvTitle = candidates[0];
    const matches = findMatchingKvNamespaces(input.kvNamespaces, candidates);

    if (matches.length === 1) {
      next.kvNamespaceId = matches[0].id;
      resolvedFromRemote = true;
    } else if (matches.length > 1) {
      errors.push(
        `[${next.env}] Ambiguous KV namespaces matching [${candidates.join(', ')}] (${matches.map((ns) => `${ns.title}:${ns.id}`).join(', ')}). Clean up duplicates before deploying.`
      );
    } else {
      missingKvTitle = primaryKvTitle;
      errors.push(
        `[${next.env}] No existing KV namespace titled "${primaryKvTitle}" found on Cloudflare account, and id is unset.`
      );
    }
  }

  return {
    config: next,
    resolvedFromRemote,
    missingD1Name,
    missingKvTitle,
    reconciledReason,
    errors,
  };
}

export function fetchRemoteCloudflareInventory(options?: {
  runCli?: CliRunnerFn;
  targetDatabaseName?: string | null;
  targetDatabaseId?: string | null;
  liveWorkerD1BindingId?: string | null;
}): {
  d1Databases: CloudflareD1Record[];
  kvNamespaces: CloudflareKvRecord[];
} {
  const runCli = options?.runCli ?? defaultRunCli;

  const d1ListRes = runJsonCommand<CloudflareD1Record[]>(
    'bunx',
    ['--no-install', 'wrangler', 'd1', 'list', '--json'],
    runCli
  );
  if (!d1ListRes.ok) {
    throwClassifiedInventoryFailure(
      'Failed to query Cloudflare D1 databases via Wrangler',
      d1ListRes.stderr || 'authentication required'
    );
  }
  if (!Array.isArray(d1ListRes.data)) {
    throw new CloudflareDiscoveryError(
      'MALFORMED_RESPONSE',
      'Wrangler returned non-array JSON for Cloudflare D1 databases; refusing to continue with unverified resource state.'
    );
  }

  let d1Databases = mergeD1Records([], d1ListRes.data);

  const probeIds = [
    options?.liveWorkerD1BindingId,
    options?.targetDatabaseId,
    options?.targetDatabaseName,
  ].filter((v): v is string => Boolean(v && v.trim()));

  for (const identifier of probeIds) {
    const alreadyPresent = d1Databases.some(
      (d) => d.uuid.toLowerCase() === identifier.toLowerCase() || d.name === identifier
    );
    if (alreadyPresent) continue;
    const probed = lookupD1DatabaseViaWrangler(identifier, runCli);
    if (probed) {
      d1Databases = mergeD1Records(d1Databases, [probed]);
    }
  }

  const kvRawRes = runCli('bunx', ['--no-install', 'wrangler', 'kv', 'namespace', 'list']);
  if (kvRawRes.status !== 0) {
    const errDetail = (kvRawRes.stderr || kvRawRes.stdout || '').trim();
    throwClassifiedInventoryFailure(
      'Failed to query Cloudflare KV namespaces via Wrangler',
      errDetail || 'authentication required'
    );
  }

  const kvNamespaces = parseWranglerKvNamespaceListOutput(kvRawRes.stdout || '');

  return {
    d1Databases,
    kvNamespaces,
  };
}

export function fetchRemoteR2Inventory(
  bucketNames: string[],
  options?: { runCli?: CliRunnerFn }
): {
  capabilityEnabled: boolean;
  buckets: CloudflareR2Record[];
  error?: string;
} {
  const runCli = options?.runCli ?? defaultRunCli;
  const res = runCli('bunx', ['--no-install', 'wrangler', 'r2', 'bucket', 'list']);
  const combined = `${res.stdout || ''}\n${res.stderr || ''}`.trim();
  if (res.status !== 0) {
    if (isR2NotEnabledError(combined)) {
      return { capabilityEnabled: false, buckets: [], error: combined };
    }
    throwClassifiedInventoryFailure(
      'Failed to query Cloudflare R2 buckets via Wrangler',
      combined || 'authentication or R2 permission required'
    );
  }

  const buckets = parseWranglerR2BucketListOutput(res.stdout || '');
  const seen = new Set(buckets.map((b) => b.name));

  for (const name of bucketNames) {
    if (seen.has(name)) continue;
    const infoRes = runJsonCommand<{ name?: string; creation_date?: string }>(
      'bunx',
      ['--no-install', 'wrangler', 'r2', 'bucket', 'info', name, '--json'],
      runCli
    );
    if (infoRes.ok && infoRes.data?.name) {
      buckets.push({ name: infoRes.data.name, creation_date: infoRes.data.creation_date });
      seen.add(infoRes.data.name);
    } else if (isR2NotEnabledError(infoRes.stderr)) {
      return { capabilityEnabled: false, buckets, error: infoRes.stderr };
    }
  }

  return { capabilityEnabled: true, buckets };
}

export function discoverCloudflareResources(options: {
  config: WranglerEnvironmentConfig;
  auth: CloudflareAuthVerificationResult;
  kvTitle?: string;
  includeR2?: boolean;
  explicitDatabaseId?: string | null;
  liveWorkerD1BindingId?: string | null;
  liveWorkerBindingState?: LiveWorkerBindingState;
  prefetchedD1Databases?: CloudflareD1Record[];
  prefetchedKvNamespaces?: CloudflareKvRecord[];
  runCli?: CliRunnerFn;
}): ResourceDiscoveryResult {
  const cliInventory =
    options.prefetchedD1Databases && options.prefetchedKvNamespaces
      ? {
          d1Databases: options.prefetchedD1Databases,
          kvNamespaces: options.prefetchedKvNamespaces,
        }
      : fetchRemoteCloudflareInventory({
          runCli: options.runCli,
          targetDatabaseName: options.config.databaseName,
          targetDatabaseId: options.explicitDatabaseId ?? options.config.databaseId,
          liveWorkerD1BindingId: options.liveWorkerD1BindingId,
        });

  const d1Databases = options.prefetchedD1Databases
    ? mergeD1Records(options.prefetchedD1Databases, cliInventory.d1Databases)
    : cliInventory.d1Databases;
  const kvNamespaces = cliInventory.kvNamespaces;

  let r2Inventory:
    | { capabilityEnabled: boolean; buckets: CloudflareR2Record[]; error?: string }
    | undefined;
  if (options.includeR2 && options.config.r2Enabled && options.config.bucketNames.length > 0) {
    r2Inventory = fetchRemoteR2Inventory(options.config.bucketNames, { runCli: options.runCli });
  }

  const resolved = resolveMissingResourceIdsFromRemote({
    config: options.config,
    d1Databases,
    kvNamespaces,
    kvTitle: options.kvTitle,
    explicitDatabaseId: options.explicitDatabaseId,
    liveWorkerD1BindingId: options.liveWorkerD1BindingId,
  });

  const missingR2Buckets =
    r2Inventory && r2Inventory.capabilityEnabled
      ? options.config.bucketNames.filter((name) => !r2Inventory!.buckets.some((b) => b.name === name))
      : [];

  const liveWorkerBindingState: LiveWorkerBindingState =
    options.liveWorkerBindingState ??
    (options.liveWorkerD1BindingId ? 'bound' : 'unknown');

  return {
    verifiedAccountId: options.auth.accountId,
    auth: options.auth,
    resolvedConfig: resolved.config,
    resolvedFromRemote: resolved.resolvedFromRemote,
    d1InventoryVerified: true,
    d1Databases,
    kvNamespaces,
    r2CapabilityEnabled: r2Inventory?.capabilityEnabled,
    r2Buckets: r2Inventory?.buckets,
    r2Error: r2Inventory?.error,
    missingD1Name: resolved.missingD1Name,
    missingKvTitle: resolved.missingKvTitle,
    missingR2Buckets,
    liveWorkerD1BindingId: options.liveWorkerD1BindingId ?? null,
    liveWorkerBindingState,
    reconciledReason: resolved.reconciledReason,
    errors: resolved.errors,
  };
}

export function evaluateFirstTimeProvisioningSafety(params: {
  mode: DeployMode;
  autoCreate: boolean;
  env: DeployEnvironment;
  workerExistedBefore: boolean;
  discovery: ResourceDiscoveryResult;
}): FirstTimeProvisioningDecision {
  const { mode, autoCreate, env, workerExistedBefore, discovery } = params;
  const errors: string[] = [];

  const nonMissingErrors = discovery.errors.filter(
    (msg) =>
      !msg.startsWith(`[${env}] No existing D1 database`) &&
      !msg.startsWith(`[${env}] No existing KV namespace`)
  );
  if (nonMissingErrors.length > 0) {
    errors.push(...nonMissingErrors);
  }

  let fallbackR2ToD1 = false;
  if (discovery.r2CapabilityEnabled === false && discovery.resolvedConfig.r2Enabled) {
    if (autoCreate && (mode === 'install' || mode === 'upgrade' || mode === 'repair')) {
      fallbackR2ToD1 = true;
    } else {
      errors.push(
        `[${env}] Cloudflare R2 is not enabled on account ${discovery.verifiedAccountId} (${redactSecrets(discovery.r2Error || 'enable R2 in the Cloudflare Dashboard or remove [[r2_buckets]] from wrangler.toml')}).`
      );
    }
  }

  let createD1 = false;
  let createKv = false;
  const createR2Buckets: string[] = [];

  if (discovery.missingD1Name) {
    const visibleDbs =
      discovery.d1Databases.length > 0
        ? discovery.d1Databases.map((d) => `${d.name} (${d.uuid})`).join(', ')
        : 'none';
    const bindingState =
      discovery.liveWorkerBindingState ??
      (discovery.liveWorkerD1BindingId ? 'bound' : 'unknown');

    if (!autoCreate) {
      errors.push(
        `[${env}] Refusing to automatically create or replace ${env === 'production' ? 'production ' : ''}D1 database "${discovery.missingD1Name}" because --no-auto-create is active. Verify CLOUDFLARE_ACCOUNT_ID (${discovery.verifiedAccountId}) and existing D1 databases via \`wrangler d1 list\` (visible: ${visibleDbs}).`
      );
    } else if (mode !== 'install' && mode !== 'repair') {
      errors.push(
        `[${env}] Refusing to automatically create D1 database "${discovery.missingD1Name}" in "${mode}" mode. Automatic D1 provisioning is restricted to install/repair deployments.`
      );
    } else if (!discovery.d1InventoryVerified) {
      errors.push(
        `[${env}] Refusing to provision D1 database "${discovery.missingD1Name}" without a verified remote D1 inventory response.`
      );
    } else if (env === 'production' && workerExistedBefore && bindingState === 'unbound') {
      // Worker exists on the account WITHOUT a live DB binding (incomplete install / dashboard-created stub
      // or unrelated D1 databases only): safe to provision ClareOS D1 and reconcile bindings cleanly.
      createD1 = true;
    } else if (env === 'production' && workerExistedBefore) {
      errors.push(
        `[production] Worker "${discovery.resolvedConfig.workerName || 'clareos'}" already exists on Cloudflare account ${discovery.verifiedAccountId}, yet D1 database "${discovery.missingD1Name}" was not found. Refusing to create a replacement production database. Diagnostics: authSource=${discovery.auth.authSource}, bindingState=${bindingState}, liveWorkerDB=${discovery.liveWorkerD1BindingId || 'unbound'}, accountD1Databases=[${visibleDbs}]. Verify that the Workers Builds / token account matches your production database account and has D1:Read permission, or pass --db-id=<uuid> if the production database uses a custom name.`
      );
    } else {
      createD1 = true;
    }
  }

  if (discovery.missingKvTitle) {
    if (!autoCreate || mode === 'migrate' || mode === 'prepare') {
      errors.push(
        `[${env}] No existing KV namespace titled "${discovery.missingKvTitle}" found on Cloudflare account ${discovery.verifiedAccountId}.`
      );
    } else {
      createKv = true;
    }
  }

  if (discovery.missingR2Buckets.length > 0 && !fallbackR2ToD1) {
    if (!autoCreate || mode === 'migrate' || mode === 'prepare') {
      for (const bucketName of discovery.missingR2Buckets) {
        errors.push(
          `[${env}] Configured R2 bucket "${bucketName}" does not exist on Cloudflare account ${discovery.verifiedAccountId}.`
        );
      }
    } else {
      createR2Buckets.push(...discovery.missingR2Buckets);
    }
  }

  return {
    allowed: errors.length === 0,
    createD1,
    createKv,
    createR2Buckets,
    fallbackR2ToD1,
    errors,
  };
}

function runProvisionCommand(
  command: string,
  args: string[],
  runCli: CliRunnerFn = defaultRunCli
): { ok: boolean; output: string } {
  const res = runCli(command, args);
  const combined = `${res.stdout || ''}\n${res.stderr || ''}`.trim();
  return { ok: res.status === 0, output: combined };
}

export function autoCreateMissingCloudflareResources(params: {
  env: DeployEnvironment;
  missingD1Name: string | null;
  missingKvTitle: string | null;
  missingR2Buckets?: string[];
  allowProductionD1Create?: boolean;
  allowR2FallbackOnDisabled?: boolean;
  runCli?: CliRunnerFn;
}): { r2DisabledFallback: boolean } {
  const runCli = params.runCli ?? createScopedCliRunner({ CLOUDFLARE_ENV: '' });
  let r2DisabledFallback = false;

  if (params.missingD1Name) {
    if (params.env === 'production' && !params.allowProductionD1Create) {
      throw new Error(
        `[production] Automatically creating or replacing production D1 database "${params.missingD1Name}" is forbidden.`
      );
    }
    console.log(`[auto-provision] Creating missing D1 database "${params.missingD1Name}"...`);
    const created = runProvisionCommand('bunx', ['--no-install', 'wrangler', 'd1', 'create', params.missingD1Name], runCli);
    if (!created.ok) {
      if (/\b7406\b|maximum number of d1 databases/i.test(created.output)) {
        throw new Error(
          `Failed to auto-create D1 database "${params.missingD1Name}": Cloudflare D1 database limit reached on this account (${redactSecrets(created.output)}). Delete an unused D1 database or pass --db-id=<uuid> to reuse an existing database.`
        );
      }
      if (!/already exists|\b7502\b/i.test(created.output)) {
        throw new Error(
          `Failed to auto-create D1 database "${params.missingD1Name}": ${redactSecrets(created.output || 'unknown error')}`
        );
      }
    }
    console.log(`[auto-provision] Provisioned D1 database "${params.missingD1Name}".`);
  }

  if (params.missingKvTitle) {
    console.log(`[auto-provision] Creating missing KV namespace "${params.missingKvTitle}"...`);
    const created = runProvisionCommand(
      'bunx',
      ['--no-install', 'wrangler', 'kv', 'namespace', 'create', params.missingKvTitle],
      runCli
    );
    if (!created.ok && !/10014|already exists/i.test(created.output)) {
      throw new Error(
        `Failed to auto-create KV namespace "${params.missingKvTitle}": ${redactSecrets(created.output || 'unknown error')}`
      );
    }
    console.log(`[auto-provision] Provisioned KV namespace "${params.missingKvTitle}".`);
  }

  for (const bucketName of params.missingR2Buckets ?? []) {
    console.log(`[auto-provision] Creating missing R2 bucket "${bucketName}"...`);
    const created = runProvisionCommand(
      'bunx',
      ['--no-install', 'wrangler', 'r2', 'bucket', 'create', bucketName],
      runCli
    );
    if (!created.ok) {
      if (isR2NotEnabledError(created.output) && params.allowR2FallbackOnDisabled) {
        r2DisabledFallback = true;
        console.log(
          `[auto-provision] Cloudflare R2 is not enabled on this account; activating D1/KV source storage fallback for "${params.env}".`
        );
        break;
      }
      if (!/10004|already exists/i.test(created.output)) {
        throw new Error(
          `Failed to auto-create R2 bucket "${bucketName}": ${redactSecrets(created.output || 'unknown error')}`
        );
      }
    }
    console.log(`[auto-provision] Provisioned R2 bucket "${bucketName}".`);
  }

  return { r2DisabledFallback };
}

const OPTIONAL_DEPLOY_SECRET_KEYS = [
  'ENCRYPTION_KEY_PREVIOUS',
  'RESEND_API_KEY',
  'EMAIL_FROM',
  'EMAIL_WEBHOOK_URL',
  'EMAIL_WEBHOOK_SECRET',
  'CLOUDFLARE_OAUTH_CLIENT_ID',
  'CLOUDFLARE_OAUTH_CLIENT_SECRET',
  'AUTH_GOOGLE_CLIENT_ID',
  'AUTH_GOOGLE_CLIENT_SECRET',
  'AUTH_GITHUB_CLIENT_ID',
  'AUTH_GITHUB_CLIENT_SECRET',
  'AUTH_MICROSOFT_CLIENT_ID',
  'AUTH_MICROSOFT_CLIENT_SECRET',
  'GITHUB_INTEGRATION_CLIENT_ID',
  'GITHUB_INTEGRATION_CLIENT_SECRET',
  'APP_PRIVATE_KEY_GITHUB',
  'GITHUB_CATALOG_TOKEN',
  'CLOUDFLARE_TURNSTILE_SECRET_KEY',
  'GEMINI_API_KEY',
  'CLAREOS_INSTALLATION_SECRET',
  'CLAREOS_INSTALLATION_VERIFICATION_TOKEN',
] as const;

export function planOneClickSecrets(input: {
  env: DeployEnvironment;
  existingSecretNames: string[];
  existingPlainTextVars?: Record<string, string>;
  envVars: Record<string, string | undefined>;
  appUrlOverride?: string | null;
  deployedWorkerUrl?: string | null;
  allowKeyGeneration: boolean;
}): { toProvision: PlannedSecretProvision[]; resolvedAppUrl: string | null; errors: string[] } {
  const presentSecrets = new Set(input.existingSecretNames);
  const presentVars = new Set(Object.keys(input.existingPlainTextVars ?? {}));
  const isPresentOnCloudflare = (name: string) => presentSecrets.has(name) || presentVars.has(name);
  const toProvision: PlannedSecretProvision[] = [];
  const errors: string[] = [];

  const canonical = resolveCanonicalInputsFromEnv(input.envVars);
  for (const conflict of canonical.aliasConflicts) {
    errors.push(conflict.message);
  }

  if (!presentSecrets.has('ENCRYPTION_KEY')) {
    const suppliedKey = canonical.values.ENCRYPTION_KEY?.value ?? input.envVars.ENCRYPTION_KEY?.trim();
    if (suppliedKey) {
      const check = validateEncryptionKeyMaterial(suppliedKey, { strictProduction: true });
      if (!check.valid) {
        errors.push(
          `[${input.env}] Supplied ENCRYPTION_KEY is invalid (${check.error || 'must be 32-byte base64 or 64-char hex'}).`
        );
      } else {
        toProvision.push({ name: 'ENCRYPTION_KEY', value: suppliedKey, source: 'env' });
      }
    } else if (input.allowKeyGeneration) {
      toProvision.push({
        name: 'ENCRYPTION_KEY',
        value: crypto.randomBytes(32).toString('base64'),
        source: 'generated',
      });
    } else {
      errors.push(
        `[${input.env}] Missing required Cloudflare Worker secret ENCRYPTION_KEY. Provide ENCRYPTION_KEY in the environment or allow initial auto-provisioning.`
      );
    }
  }

  if (!presentSecrets.has('SESSION_SECRET')) {
    const suppliedSession = canonical.values.SESSION_SECRET?.value ?? input.envVars.SESSION_SECRET?.trim();
    if (suppliedSession) {
      const check = validateConfigEntryValue('SESSION_SECRET', suppliedSession, input.env);
      if (!check.valid) {
        errors.push(check.error!);
      } else {
        toProvision.push({ name: 'SESSION_SECRET', value: check.normalizedValue!, source: 'env' });
      }
    } else if (input.allowKeyGeneration) {
      toProvision.push({
        name: 'SESSION_SECRET',
        value: crypto.randomBytes(32).toString('base64'),
        source: 'generated',
      });
    }
  }

  const envAppUrl =
    input.appUrlOverride?.trim() || canonical.values.APP_URL?.value || input.envVars.APP_URL?.trim() || null;
  const liveVarAppUrl = input.existingPlainTextVars?.APP_URL?.trim() || null;
  const candidateAppUrl = envAppUrl || liveVarAppUrl || input.deployedWorkerUrl || null;
  let resolvedAppUrl: string | null = liveVarAppUrl;
  if (candidateAppUrl) {
    const appUrlCheck = validateConfigEntryValue('APP_URL', candidateAppUrl, input.env);
    if (!appUrlCheck.valid) {
      errors.push(appUrlCheck.error!);
    } else {
      resolvedAppUrl = appUrlCheck.normalizedValue!;
    }
  }

  if (!isPresentOnCloudflare('APP_URL')) {
    if (resolvedAppUrl) {
      toProvision.push({
        name: 'APP_URL',
        value: resolvedAppUrl,
        source: envAppUrl ? 'env' : 'deployed-url',
      });
    } else if (input.env === 'production') {
      errors.push(
        `[production] Could not determine canonical APP_URL for Worker secret setup. Set APP_URL or pass --app-url=https://your-domain.com.`
      );
    }
  }

  for (const key of OPTIONAL_DEPLOY_SECRET_KEYS) {
    if (isPresentOnCloudflare(key)) continue;
    const rawVal = canonical.values[key]?.value ?? input.envVars[key]?.trim();
    if (!rawVal) continue;
    const manifestEntry = CONFIG_MANIFEST.find((e) => e.workerBindingName === key);
    if (manifestEntry) {
      const check = validateConfigEntryValue(key, rawVal, input.env);
      if (!check.valid) {
        errors.push(check.error!);
        continue;
      }
      toProvision.push({ name: key, value: check.normalizedValue!, source: 'env' });
    } else {
      toProvision.push({ name: key, value: rawVal, source: 'env' });
    }
  }

  return { toProvision, resolvedAppUrl, errors };
}

export function listWorkerSecrets(params: {
  env: DeployEnvironment;
  resolvedConfigPath: string | null;
  workerName?: string | null;
  runCli?: CliRunnerFn;
}): { ok: boolean; names: string[]; stderr?: string } {
  const envArgs = params.env === 'production' ? [] : ['--env', params.env];
  const cfgArgs = params.resolvedConfigPath ? ['--config', params.resolvedConfigPath] : [];
  const nameArgs = !params.resolvedConfigPath && params.workerName ? ['--name', params.workerName] : [];
  const res = runJsonCommand<Array<{ name: string }>>(
    'bunx',
    [
      '--no-install',
      'wrangler',
      'secret',
      'list',
      '--format',
      'json',
      ...nameArgs,
      ...cfgArgs,
      ...(nameArgs.length > 0 ? [] : envArgs),
    ],
    params.runCli ?? defaultRunCli
  );
  if (!res.ok) {
    return { ok: false, names: [], stderr: res.stderr };
  }
  return {
    ok: true,
    names: Array.isArray(res.data) ? res.data.map((s) => s.name) : [],
  };
}

export function putWorkerSecret(params: {
  name: string;
  value: string;
  env: DeployEnvironment;
  resolvedConfigPath: string | null;
  accountId?: string | null;
  workerName?: string | null;
  runSecretPutCli?: (args: string[], stdinValue: string) => { status: number | null; stdout: string; stderr: string };
}): void {
  const envArgs = params.env === 'production' ? [] : ['--env', params.env];
  const cfgArgs = params.resolvedConfigPath ? ['--config', params.resolvedConfigPath] : [];
  const nameArgs = !params.resolvedConfigPath && params.workerName ? ['--name', params.workerName] : [];
  const rawArgs = [
    'secret',
    'put',
    params.name,
    ...nameArgs,
    ...cfgArgs,
    ...(nameArgs.length > 0 ? [] : envArgs),
  ];
  const res = params.runSecretPutCli
    ? params.runSecretPutCli(rawArgs, params.value)
    : (() => {
        const resolved = resolveCliInvocation('wrangler', rawArgs);
        const spawnEnv: NodeJS.ProcessEnv = {
          ...process.env,
          CLOUDFLARE_ENV: '',
        };
        if (params.accountId?.trim()) {
          spawnEnv.CLOUDFLARE_ACCOUNT_ID = params.accountId.trim();
        }
        const proc = spawnSync(resolved.cmd, resolved.args, {
          input: params.value,
          encoding: 'utf8',
          env: spawnEnv,
          shell: false,
        });
        return {
          status: proc.status,
          stdout: proc.stdout || '',
          stderr: proc.stderr || '',
        };
      })();

  if (res.status !== 0) {
    throw new Error(
      `Failed to set Worker secret "${params.name}" for "${params.env}": ${redactSecrets((res.stderr || res.stdout || '').trim()) || 'unknown error'}`
    );
  }
}

export async function provisionAndVerifyRequiredSecrets(params: {
  opts: DeployCliOptions;
  resolvedConfig: WranglerEnvironmentConfig;
  resolvedConfigPath: string | null;
  d1Databases: CloudflareD1Record[];
  kvNamespaces: CloudflareKvRecord[];
  deployedWorkerUrl: string | null;
  workerExistedBefore: boolean;
  accountId?: string | null;
  existingPlainTextVars?: Record<string, string>;
  runCli?: CliRunnerFn;
  runSecretPutCli?: (args: string[], stdinValue: string) => { status: number | null; stdout: string; stderr: string };
  envVars?: Record<string, string | undefined>;
}): Promise<string | null> {
  const envVars = params.envVars ?? process.env;
  const effectiveAccountId = params.accountId?.trim() || envVars.CLOUDFLARE_ACCOUNT_ID?.trim() || null;
  const scopedRunCli =
    params.runCli ??
    createScopedCliRunner({
      ...(effectiveAccountId ? { CLOUDFLARE_ACCOUNT_ID: effectiveAccountId } : {}),
      CLOUDFLARE_ENV: '',
    });

  const secretList = listWorkerSecrets({
    env: params.opts.env,
    resolvedConfigPath: params.resolvedConfigPath,
    workerName: params.resolvedConfig.workerName,
    runCli: scopedRunCli,
  });
  if (!secretList.ok) {
    throw new Error(
      `Failed to verify Worker secrets after deployment for "${params.opts.env}": ${redactSecrets(secretList.stderr || 'unknown error')}`
    );
  }

  const effectivePlainTextVars = {
    ...(params.resolvedConfig.vars ?? {}),
    ...(params.existingPlainTextVars ?? {}),
  };

  const plan = planOneClickSecrets({
    env: params.opts.env,
    existingSecretNames: secretList.names,
    existingPlainTextVars: effectivePlainTextVars,
    envVars,
    appUrlOverride: params.opts.appUrl,
    deployedWorkerUrl: params.deployedWorkerUrl,
    allowKeyGeneration: params.opts.autoSecrets || !params.workerExistedBefore || params.opts.mode === 'install',
  });

  if (plan.errors.length > 0) {
    throw new Error(plan.errors.join('\n'));
  }

  for (const item of plan.toProvision) {
    putWorkerSecret({
      name: item.name,
      value: item.value,
      env: params.opts.env,
      resolvedConfigPath: params.resolvedConfigPath,
      accountId: effectiveAccountId,
      workerName: params.resolvedConfig.workerName,
      runSecretPutCli: params.runSecretPutCli,
    });
    const sourceLabel =
      item.source === 'generated'
        ? 'auto-generated 256-bit key'
        : item.source === 'deployed-url'
          ? `auto-detected Worker origin (${item.value})`
          : 'configured from environment';
    console.log(`[secret-provision] Configured Worker secret ${item.name} (${sourceLabel}).`);
  }

  const verifiedList = listWorkerSecrets({
    env: params.opts.env,
    resolvedConfigPath: params.resolvedConfigPath,
    workerName: params.resolvedConfig.workerName,
    runCli: scopedRunCli,
  });
  if (!verifiedList.ok) {
    throw new Error(
      `Failed to confirm provisioned Worker secrets for "${params.opts.env}": ${redactSecrets(verifiedList.stderr || 'unknown error')}`
    );
  }

  const finalCheck = validateRemoteResourcesAndSecrets({
    config: params.resolvedConfig,
    expectedAccountId: effectiveAccountId || undefined,
    d1Databases: params.d1Databases,
    kvNamespaces: params.kvNamespaces,
    kvTitle: params.opts.kvTitle,
    secretNames: verifiedList.names,
    plainTextVars: effectivePlainTextVars,
  });

  if (!finalCheck.valid) {
    throw new Error(finalCheck.errors.join('\n'));
  }

  console.log(
    `[secret-check] Confirmed required secrets active on "${params.opts.env}" (${verifiedList.names.join(', ') || 'none'}).`
  );

  return plan.resolvedAppUrl || params.deployedWorkerUrl;
}
