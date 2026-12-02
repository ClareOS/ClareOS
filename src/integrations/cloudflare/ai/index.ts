import type { WorkerEnv } from '../../../worker/types';
import { createCloudflareSdk, cloudflareJsonRequest, collectPaginated } from '../client';
import { CloudflareApiException, normalizeCloudflareError, redactSecrets } from '../errors';

export interface AiGatewayProviderMeta {
  id:
    | 'workers-ai'
    | 'openai'
    | 'anthropic'
    | 'google-ai-studio'
    | 'groq'
    | 'mistral'
    | 'cohere'
    | 'perplexity'
    | 'azure-openai'
    | 'aws-bedrock'
    | 'custom';
  displayName: string;
  description: string;
  authMethods: Array<'api_key' | 'cf_account_token' | 'header_token'>;
  requiresBaseUrl: boolean;
  supportsDirectVerification: boolean;
  gatewaySlug: string;
  docsHint: string;
}

export const SUPPORTED_AI_GATEWAY_PROVIDERS: readonly AiGatewayProviderMeta[] = [
  {
    id: 'workers-ai',
    displayName: 'Cloudflare Workers AI',
    description: 'Native serverless GPU inference on Cloudflare edge using your connected Cloudflare account token.',
    authMethods: ['cf_account_token', 'api_key'],
    requiresBaseUrl: false,
    supportsDirectVerification: true,
    gatewaySlug: 'workers-ai',
    docsHint: 'Uses Cloudflare Account AI Run API or /v1/{account_id}/{gateway_id}/workers-ai',
  },
  {
    id: 'openai',
    displayName: 'OpenAI',
    description: 'Route GPT & embedding models through Cloudflare AI Gateway caching and rate limiting.',
    authMethods: ['api_key'],
    requiresBaseUrl: false,
    supportsDirectVerification: true,
    gatewaySlug: 'openai',
    docsHint: 'Standard Bearer API key encrypted at rest in ClareOS.',
  },
  {
    id: 'anthropic',
    displayName: 'Anthropic',
    description: 'Route Claude messages API calls through Cloudflare AI Gateway with logging & retries.',
    authMethods: ['api_key'],
    requiresBaseUrl: false,
    supportsDirectVerification: false,
    gatewaySlug: 'anthropic',
    docsHint: 'Standard x-api-key header credential encrypted at rest.',
  },
  {
    id: 'google-ai-studio',
    displayName: 'Google AI Studio (Gemini)',
    description: 'Route Gemini API calls through Cloudflare AI Gateway.',
    authMethods: ['api_key'],
    requiresBaseUrl: false,
    supportsDirectVerification: true,
    gatewaySlug: 'google-ai-studio',
    docsHint: 'Google AI Studio API key encrypted at rest.',
  },
  {
    id: 'groq',
    displayName: 'Groq',
    description: 'High-speed LPU inference routed via Cloudflare AI Gateway.',
    authMethods: ['api_key'],
    requiresBaseUrl: false,
    supportsDirectVerification: false,
    gatewaySlug: 'groq',
    docsHint: 'Groq Bearer API key encrypted at rest.',
  },
  {
    id: 'mistral',
    displayName: 'Mistral AI',
    description: 'Mistral models routed via Cloudflare AI Gateway.',
    authMethods: ['api_key'],
    requiresBaseUrl: false,
    supportsDirectVerification: false,
    gatewaySlug: 'mistral',
    docsHint: 'Mistral API key encrypted at rest.',
  },
  {
    id: 'cohere',
    displayName: 'Cohere',
    description: 'Command & Embed models routed via Cloudflare AI Gateway.',
    authMethods: ['api_key'],
    requiresBaseUrl: false,
    supportsDirectVerification: false,
    gatewaySlug: 'cohere',
    docsHint: 'Cohere API key encrypted at rest.',
  },
  {
    id: 'perplexity',
    displayName: 'Perplexity',
    description: 'Sonar search-grounded models routed via Cloudflare AI Gateway.',
    authMethods: ['api_key'],
    requiresBaseUrl: false,
    supportsDirectVerification: false,
    gatewaySlug: 'perplexity-ai',
    docsHint: 'Perplexity API key encrypted at rest.',
  },
  {
    id: 'azure-openai',
    displayName: 'Azure OpenAI',
    description: 'Azure OpenAI resource endpoint routed via Cloudflare AI Gateway.',
    authMethods: ['api_key'],
    requiresBaseUrl: true,
    supportsDirectVerification: false,
    gatewaySlug: 'azure-openai',
    docsHint: 'Requires HTTPS resource endpoint URL and Azure API key.',
  },
  {
    id: 'aws-bedrock',
    displayName: 'AWS Bedrock',
    description: 'Amazon Bedrock endpoint routed via Cloudflare AI Gateway.',
    authMethods: ['api_key', 'header_token'],
    requiresBaseUrl: true,
    supportsDirectVerification: false,
    gatewaySlug: 'aws-bedrock',
    docsHint: 'Requires Bedrock region/endpoint URL and signed credential.',
  },
  {
    id: 'custom',
    displayName: 'Custom OpenAI-Compatible Endpoint',
    description: 'Self-hosted or third-party HTTPS OpenAI-compatible provider routed through AI Gateway.',
    authMethods: ['api_key', 'header_token'],
    requiresBaseUrl: true,
    supportsDirectVerification: false,
    gatewaySlug: 'custom',
    docsHint: 'Requires validated public HTTPS base URL.',
  },
];

export const AI_PROVIDER_IDS = SUPPORTED_AI_GATEWAY_PROVIDERS.map((p) => p.id) as [
  AiGatewayProviderMeta['id'],
  ...AiGatewayProviderMeta['id'][],
];

export interface WorkersAiAvailabilityResult {
  available: boolean;
  status: 'available' | 'permission_denied' | 'unavailable';
  reason: string | null;
  checkedAt: string;
  sampleModelsCount: number;
  permissionsHint: string | null;
}

export interface NormalizedWorkersAiModel {
  id: string;
  name: string;
  description: string;
  taskName: string | null;
  task: { id: string | null; name: string; description: string } | null;
  tags: string[];
  properties: Array<{ property_id: string; value: unknown }>;
}

export interface WorkersAiCatalogResult {
  available: boolean;
  status: 'available' | 'permission_denied' | 'unavailable';
  reason: string | null;
  models: NormalizedWorkersAiModel[];
  taskCategories: Array<{ name: string; count: number }>;
  totalCount: number;
}

export interface AiGatewayNormalized {
  id: string;
  account_id?: string;
  account_tag?: string;
  collect_logs: boolean;
  cache_invalidate_on_update: boolean;
  cache_ttl: number | null;
  rate_limiting_interval: number | null;
  rate_limiting_limit: number | null;
  rate_limiting_technique: 'fixed' | 'sliding';
  authentication?: boolean;
  log_management?: number | null;
  log_management_strategy?: string | null;
  created_at?: string;
  modified_at?: string;
}

export interface AiGatewayLogEntry {
  id: string;
  cached: boolean;
  created_at: string;
  duration: number | null;
  model: string;
  path: string;
  provider: string;
  success: boolean;
  tokens_in: number | null;
  tokens_out: number | null;
  cost: number | null;
  status_code: number | null;
  model_type: string | null;
  request_type: string | null;
  error_message?: string | null;
}

export interface AiGatewayAnalyticsSummary {
  gatewayId: string;
  hours: number;
  sinceIso: string;
  untilIso: string;
  logsAvailable: boolean;
  unavailableReason: string | null;
  metrics: {
    requestCount: number;
    successCount: number;
    failureCount: number;
    successRatePercent: number | null;
    cacheHits: number;
    cacheMisses: number;
    cacheHitRatePercent: number | null;
    avgDurationMs: number | null;
    p95DurationMs: number | null;
    totalTokensIn: number | null;
    totalTokensOut: number | null;
    totalTokens: number | null;
    tokenMetricsAvailable: boolean;
    totalCost: number | null;
    estimatedCostUsd: number | null;
    costMetricsAvailable: boolean;
  };
  byProvider: Array<{
    provider: string;
    requests: number;
    successCount: number;
    failureCount: number;
    cacheHits: number;
    avgDurationMs: number | null;
  }>;
  byModel: Array<{
    model: string;
    provider: string;
    requests: number;
    successCount: number;
    failureCount: number;
    avgDurationMs: number | null;
  }>;
  errorCategories: Array<{
    category: string;
    count: number;
  }>;
  recentLogs: AiGatewayLogEntry[];
}

function normalizeWorkersAiModel(raw: Record<string, unknown>): NormalizedWorkersAiModel {
  const name = String(raw.name || raw.id || '');
  const taskObj =
    raw.task && typeof raw.task === 'object'
      ? {
          id: typeof (raw.task as { id?: unknown }).id === 'string' ? (raw.task as { id: string }).id : null,
          name: String((raw.task as { name?: unknown }).name || 'Uncategorized'),
          description: String((raw.task as { description?: unknown }).description || ''),
        }
      : null;
  const properties = Array.isArray(raw.properties)
    ? raw.properties
        .filter((p): p is Record<string, unknown> => Boolean(p && typeof p === 'object'))
        .map((p) => ({
          property_id: String(p.property_id || ''),
          value: p.value,
        }))
    : [];
  const tags = Array.isArray(raw.tags) ? raw.tags.map((t) => String(t)) : [];
  return {
    id: String(raw.id || name),
    name,
    description: String(raw.description || ''),
    taskName: taskObj?.name || null,
    task: taskObj,
    tags,
    properties,
  };
}

export async function checkWorkersAiAvailability(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string
): Promise<WorkersAiAvailabilityResult> {
  const checkedAt = new Date().toISOString();
  try {
    const res = await cloudflareJsonRequest<Array<Record<string, unknown>>>(
      env,
      token,
      `/accounts/${encodeURIComponent(accountId)}/ai/models/search?per_page=1`,
      { timeoutMs: 12_000, maxRetries: 1 }
    );
    const items = Array.isArray(res.result) ? res.result : [];
    return {
      available: true,
      status: 'available',
      reason: null,
      checkedAt,
      sampleModelsCount: items.length,
      permissionsHint: null,
    };
  } catch (err) {
    const norm = normalizeCloudflareError(err, 'Workers AI capability check failed');
    const isPerm = norm.status === 401 || norm.status === 403;
    const isRateLimited = norm.status === 429;
    return {
      available: false,
      status: isPerm ? 'permission_denied' : 'unavailable',
      reason: redactSecrets(norm.message),
      checkedAt,
      sampleModelsCount: 0,
      permissionsHint: isPerm
        ? 'Ensure the connected Cloudflare API token or OAuth session includes Workers AI Read / Run permissions.'
        : isRateLimited
          ? 'Cloudflare API rate limit reached while probing Workers AI. Wait briefly and retry.'
          : null,
    };
  }
}

export async function listWorkersAiModels(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  options?: { search?: string; task?: string; perPage?: number; page?: number }
) {
  const perPage = Math.max(1, Math.min(100, options?.perPage ?? 50));
  const qs = new URLSearchParams({ per_page: String(perPage) });
  if (options?.page && options.page > 1) qs.set('page', String(options.page));
  if (options?.search) qs.set('search', options.search);
  if (options?.task) qs.set('task', options.task);

  const res = await cloudflareJsonRequest<Array<Record<string, unknown>>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/ai/models/search?${qs.toString()}`
  );
  return Array.isArray(res.result) ? res.result : [];
}

export async function discoverWorkersAiCatalog(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  options?: { search?: string; task?: string; perPage?: number }
): Promise<WorkersAiCatalogResult> {
  try {
    const rawModels = await listWorkersAiModels(env, token, accountId, {
      search: options?.search,
      task: options?.task,
      perPage: options?.perPage ?? 100,
    });
    const models = rawModels
      .filter((m): m is Record<string, unknown> => Boolean(m && typeof m === 'object'))
      .map(normalizeWorkersAiModel)
      .filter((m) => m.name.length > 0);

    const categoryMap = new Map<string, number>();
    for (const model of models) {
      const cat = model.task?.name?.trim() || 'Uncategorized';
      categoryMap.set(cat, (categoryMap.get(cat) ?? 0) + 1);
    }
    const taskCategories = Array.from(categoryMap.entries())
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));

    return {
      available: true,
      status: 'available',
      reason: null,
      models,
      taskCategories,
      totalCount: models.length,
    };
  } catch (err) {
    const norm = normalizeCloudflareError(err, 'Failed to discover Workers AI models');
    const isPerm = norm.status === 401 || norm.status === 403;
    return {
      available: false,
      status: isPerm ? 'permission_denied' : 'unavailable',
      reason: redactSecrets(norm.message),
      models: [],
      taskCategories: [],
      totalCount: 0,
    };
  }
}

export async function getWorkersAiModelDetail(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  modelName: string
): Promise<{
  available: boolean;
  model: NormalizedWorkersAiModel | null;
  schema: Record<string, unknown> | null;
  unavailableReason: string | null;
}> {
  const cleanModel = modelName.trim();
  if (!cleanModel || !cleanModel.startsWith('@') || cleanModel.includes('..')) {
    throw new CloudflareApiException('Invalid Workers AI model identifier.', 400);
  }

  let matchedModel: NormalizedWorkersAiModel | null = null;
  try {
    const matches = await listWorkersAiModels(env, token, accountId, {
      search: cleanModel,
      perPage: 20,
    });
    const exact = matches.find((m) => String((m as { name?: unknown }).name || '') === cleanModel);
    if (exact) {
      matchedModel = normalizeWorkersAiModel(exact);
    }
  } catch {
    // Continue to schema probe if search fails
  }

  try {
    const schemaRes = await cloudflareJsonRequest<Record<string, unknown>>(
      env,
      token,
      `/accounts/${encodeURIComponent(accountId)}/ai/models/schema?model=${encodeURIComponent(cleanModel)}`,
      { timeoutMs: 12_000, maxRetries: 1 }
    );
    return {
      available: true,
      model: matchedModel,
      schema: schemaRes.result && typeof schemaRes.result === 'object' ? schemaRes.result : null,
      unavailableReason: null,
    };
  } catch (err) {
    const norm = normalizeCloudflareError(err, 'Model schema unavailable');
    if (matchedModel) {
      return {
        available: true,
        model: matchedModel,
        schema: null,
        unavailableReason: `Schema details unavailable (${redactSecrets(norm.message)}).`,
      };
    }
    return {
      available: false,
      model: null,
      schema: null,
      unavailableReason: redactSecrets(norm.message),
    };
  }
}

export function extractWorkersAiUsageMetadata(result: unknown): {
  promptTokens: number | null;
  completionTokens: number | null;
  totalTokens: number | null;
} | null {
  if (!result || typeof result !== 'object') return null;
  const usageRaw = (result as { usage?: unknown }).usage;
  if (!usageRaw || typeof usageRaw !== 'object') return null;
  const u = usageRaw as Record<string, unknown>;
  const prompt = typeof u.prompt_tokens === 'number' ? u.prompt_tokens : typeof u.input_tokens === 'number' ? u.input_tokens : null;
  const completion =
    typeof u.completion_tokens === 'number'
      ? u.completion_tokens
      : typeof u.output_tokens === 'number'
        ? u.output_tokens
        : null;
  const total =
    typeof u.total_tokens === 'number'
      ? u.total_tokens
      : prompt !== null && completion !== null
        ? prompt + completion
        : null;
  if (prompt === null && completion === null && total === null) return null;
  return {
    promptTokens: prompt,
    completionTokens: completion,
    totalTokens: total,
  };
}

export async function runWorkersAiInference(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  modelName: string,
  input: Record<string, unknown>,
  options?: { timeoutMs?: number }
) {
  const cleanModel = modelName.trim();
  if (!cleanModel || !cleanModel.startsWith('@') || cleanModel.includes('..')) {
    throw new CloudflareApiException('Invalid Workers AI model identifier.', 400);
  }
  const encodedPath = cleanModel
    .split('/')
    .map((segment) => encodeURIComponent(segment))
    .join('/');

  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/ai/run/${encodedPath}`,
    {
      method: 'POST',
      body: JSON.stringify(input),
      timeoutMs: options?.timeoutMs ?? 25_000,
      maxRetries: 0,
    }
  );
  return res.result;
}

function normalizeGateway(raw: Record<string, unknown>): AiGatewayNormalized {
  const technique = raw.rate_limiting_technique === 'sliding' ? 'sliding' : 'fixed';
  return {
    id: String(raw.id || ''),
    account_id: typeof raw.account_id === 'string' ? raw.account_id : undefined,
    account_tag: typeof raw.account_tag === 'string' ? raw.account_tag : undefined,
    collect_logs: Boolean(raw.collect_logs ?? true),
    cache_invalidate_on_update: Boolean(raw.cache_invalidate_on_update ?? true),
    cache_ttl: typeof raw.cache_ttl === 'number' ? raw.cache_ttl : raw.cache_ttl === null ? null : 0,
    rate_limiting_interval:
      typeof raw.rate_limiting_interval === 'number' ? raw.rate_limiting_interval : raw.rate_limiting_interval === null ? null : 0,
    rate_limiting_limit:
      typeof raw.rate_limiting_limit === 'number' ? raw.rate_limiting_limit : raw.rate_limiting_limit === null ? null : 0,
    rate_limiting_technique: technique,
    authentication: typeof raw.authentication === 'boolean' ? raw.authentication : undefined,
    log_management: typeof raw.log_management === 'number' ? raw.log_management : null,
    log_management_strategy:
      typeof raw.log_management_strategy === 'string' ? raw.log_management_strategy : null,
    created_at: typeof raw.created_at === 'string' ? raw.created_at : undefined,
    modified_at: typeof raw.modified_at === 'string' ? raw.modified_at : undefined,
  };
}

export async function listAiGateways(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string) {
  try {
    const sdk = createCloudflareSdk(token, env);
    const items = await collectPaginated(sdk.aiGateway.list({ account_id: accountId }));
    return items.map((item) => normalizeGateway(item as unknown as Record<string, unknown>));
  } catch (err) {
    try {
      const res = await cloudflareJsonRequest<unknown[]>(
        env,
        token,
        `/accounts/${encodeURIComponent(accountId)}/ai-gateway/gateways`
      );
      const list = Array.isArray(res.result) ? res.result : [];
      return list
        .filter((x): x is Record<string, unknown> => Boolean(x && typeof x === 'object'))
        .map(normalizeGateway);
    } catch {
      throw normalizeCloudflareError(err, 'Failed to list AI Gateways');
    }
  }
}

export async function getAiGateway(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  gatewayId: string
): Promise<AiGatewayNormalized> {
  const cleanId = gatewayId.trim();
  try {
    const sdk = createCloudflareSdk(token, env);
    const gw = await sdk.aiGateway.get(cleanId, { account_id: accountId });
    return normalizeGateway(gw as unknown as Record<string, unknown>);
  } catch (err) {
    try {
      const res = await cloudflareJsonRequest<Record<string, unknown>>(
        env,
        token,
        `/accounts/${encodeURIComponent(accountId)}/ai-gateway/gateways/${encodeURIComponent(cleanId)}`
      );
      return normalizeGateway((res.result || {}) as Record<string, unknown>);
    } catch {
      throw normalizeCloudflareError(err, 'Failed to fetch AI Gateway details');
    }
  }
}

export async function createAiGateway(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  input: {
    id: string;
    collectLogs?: boolean;
    cacheInvalidateOnUpdate?: boolean;
    cacheTtl?: number | null;
    rateLimitingInterval?: number | null;
    rateLimitingLimit?: number | null;
    rateLimitingTechnique?: 'fixed' | 'sliding';
    authentication?: boolean;
    logManagement?: number | null;
    logManagementStrategy?: 'STOP_INSERTING' | 'DELETE_OLDEST' | null;
  }
) {
  const gatewayId = input.id.trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9-]{1,62}$/.test(gatewayId)) {
    throw new CloudflareApiException('AI Gateway ID must contain lowercase letters, numbers, and hyphens only.', 400);
  }

  try {
    const sdk = createCloudflareSdk(token, env);
    const created = await sdk.aiGateway.create({
      account_id: accountId,
      id: gatewayId,
      collect_logs: input.collectLogs ?? true,
      cache_invalidate_on_update: input.cacheInvalidateOnUpdate ?? true,
      cache_ttl: input.cacheTtl ?? 0,
      rate_limiting_interval: input.rateLimitingInterval ?? 0,
      rate_limiting_limit: input.rateLimitingLimit ?? 0,
      rate_limiting_technique: input.rateLimitingTechnique ?? 'fixed',
      ...(input.authentication !== undefined ? { authentication: input.authentication } : {}),
      ...(input.logManagement !== undefined ? { log_management: input.logManagement } : {}),
      ...(input.logManagementStrategy !== undefined
        ? { log_management_strategy: input.logManagementStrategy }
        : {}),
    });
    return normalizeGateway(created as unknown as Record<string, unknown>);
  } catch (err) {
    try {
      const res = await cloudflareJsonRequest<Record<string, unknown>>(
        env,
        token,
        `/accounts/${encodeURIComponent(accountId)}/ai-gateway/gateways`,
        {
          method: 'POST',
          body: JSON.stringify({
            id: gatewayId,
            collect_logs: input.collectLogs ?? true,
            cache_invalidate_on_update: input.cacheInvalidateOnUpdate ?? true,
            cache_ttl: input.cacheTtl ?? 0,
            rate_limiting_interval: input.rateLimitingInterval ?? 0,
            rate_limiting_limit: input.rateLimitingLimit ?? 0,
            rate_limiting_technique: input.rateLimitingTechnique ?? 'fixed',
            ...(input.authentication !== undefined ? { authentication: input.authentication } : {}),
          }),
        }
      );
      return normalizeGateway((res.result || {}) as Record<string, unknown>);
    } catch {
      throw normalizeCloudflareError(err, 'Failed to create AI Gateway');
    }
  }
}

export async function updateAiGateway(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  gatewayId: string,
  patch: {
    collectLogs?: boolean;
    cacheInvalidateOnUpdate?: boolean;
    cacheTtl?: number | null;
    rateLimitingInterval?: number | null;
    rateLimitingLimit?: number | null;
    rateLimitingTechnique?: 'fixed' | 'sliding';
    authentication?: boolean;
    logManagement?: number | null;
    logManagementStrategy?: 'STOP_INSERTING' | 'DELETE_OLDEST' | null;
  }
): Promise<AiGatewayNormalized> {
  const existing = await getAiGateway(env, token, accountId, gatewayId);
  const merged = {
    collect_logs: patch.collectLogs ?? existing.collect_logs,
    cache_invalidate_on_update: patch.cacheInvalidateOnUpdate ?? existing.cache_invalidate_on_update,
    cache_ttl: patch.cacheTtl !== undefined ? patch.cacheTtl : (existing.cache_ttl ?? 0),
    rate_limiting_interval:
      patch.rateLimitingInterval !== undefined
        ? patch.rateLimitingInterval
        : (existing.rate_limiting_interval ?? 0),
    rate_limiting_limit:
      patch.rateLimitingLimit !== undefined ? patch.rateLimitingLimit : (existing.rate_limiting_limit ?? 0),
    rate_limiting_technique: patch.rateLimitingTechnique ?? existing.rate_limiting_technique ?? 'fixed',
    ...(patch.authentication !== undefined
      ? { authentication: patch.authentication }
      : existing.authentication !== undefined
        ? { authentication: existing.authentication }
        : {}),
    ...(patch.logManagement !== undefined ? { log_management: patch.logManagement } : {}),
    ...(patch.logManagementStrategy !== undefined
      ? { log_management_strategy: patch.logManagementStrategy }
      : {}),
  };

  try {
    const sdk = createCloudflareSdk(token, env);
    const updated = await sdk.aiGateway.update(gatewayId, {
      account_id: accountId,
      ...merged,
    });
    return normalizeGateway(updated as unknown as Record<string, unknown>);
  } catch (err) {
    try {
      const res = await cloudflareJsonRequest<Record<string, unknown>>(
        env,
        token,
        `/accounts/${encodeURIComponent(accountId)}/ai-gateway/gateways/${encodeURIComponent(gatewayId)}`,
        {
          method: 'PUT',
          body: JSON.stringify(merged),
        }
      );
      return normalizeGateway((res.result || {}) as Record<string, unknown>);
    } catch {
      throw normalizeCloudflareError(err, 'Failed to update AI Gateway');
    }
  }
}

export async function deleteAiGateway(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  gatewayId: string
) {
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/ai-gateway/gateways/${encodeURIComponent(gatewayId)}`,
    { method: 'DELETE' }
  );
  return res.result;
}

function normalizeGatewayLogEntry(raw: Record<string, unknown>): AiGatewayLogEntry {
  return {
    id: String(raw.id || ''),
    cached: Boolean(raw.cached),
    created_at: String(raw.created_at || ''),
    duration: typeof raw.duration === 'number' && Number.isFinite(raw.duration) ? raw.duration : null,
    model: String(raw.model || 'unknown'),
    path: String(raw.path || ''),
    provider: String(raw.provider || 'unknown'),
    success: raw.success === undefined ? (typeof raw.status_code === 'number' ? raw.status_code < 400 : true) : Boolean(raw.success),
    tokens_in: typeof raw.tokens_in === 'number' && Number.isFinite(raw.tokens_in) ? raw.tokens_in : null,
    tokens_out: typeof raw.tokens_out === 'number' && Number.isFinite(raw.tokens_out) ? raw.tokens_out : null,
    cost: typeof raw.cost === 'number' && Number.isFinite(raw.cost) ? raw.cost : null,
    status_code: typeof raw.status_code === 'number' && Number.isFinite(raw.status_code) ? raw.status_code : null,
    model_type: typeof raw.model_type === 'string' ? raw.model_type : null,
    request_type: typeof raw.request_type === 'string' ? raw.request_type : null,
    error_message: typeof raw.error_message === 'string' ? redactSecrets(raw.error_message) : null,
  };
}

export async function listAiGatewayLogs(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  gatewayId: string,
  options?: {
    perPage?: number;
    page?: number;
    search?: string;
    cached?: boolean;
    success?: boolean;
    provider?: string;
    model?: string;
    startDate?: string;
    endDate?: string;
  }
): Promise<AiGatewayLogEntry[]> {
  const qs = new URLSearchParams({
    per_page: String(Math.max(1, Math.min(100, options?.perPage ?? 50))),
  });
  if (options?.page && options.page > 1) qs.set('page', String(options.page));
  if (options?.search) qs.set('search', options.search);
  if (options?.cached !== undefined) qs.set('cached', String(options.cached));
  if (options?.success !== undefined) qs.set('success', String(options.success));
  if (options?.provider) qs.set('provider', options.provider);
  if (options?.model) qs.set('model', options.model);
  if (options?.startDate) qs.set('start_date', options.startDate);
  if (options?.endDate) qs.set('end_date', options.endDate);

  const res = await cloudflareJsonRequest<unknown[]>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/ai-gateway/gateways/${encodeURIComponent(gatewayId)}/logs?${qs.toString()}`
  );
  const raw = Array.isArray(res.result) ? res.result : [];
  return raw
    .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === 'object'))
    .map(normalizeGatewayLogEntry);
}

export function aggregateAiGatewayMetrics(
  gatewayId: string,
  logs: AiGatewayLogEntry[],
  options: {
    hours: number;
    sinceIso: string;
    untilIso: string;
    logsAvailable: boolean;
    unavailableReason: string | null;
    providerFilter?: string;
    modelFilter?: string;
  }
): AiGatewayAnalyticsSummary {
  const sinceMs = new Date(options.sinceIso).getTime();
  const filtered = logs.filter((log) => {
    if (log.created_at) {
      const ts = new Date(log.created_at).getTime();
      if (Number.isFinite(ts) && ts < sinceMs) return false;
    }
    if (options.providerFilter && log.provider.toLowerCase() !== options.providerFilter.toLowerCase()) {
      return false;
    }
    if (options.modelFilter && !log.model.toLowerCase().includes(options.modelFilter.toLowerCase())) {
      return false;
    }
    return true;
  });

  const requestCount = filtered.length;
  let successCount = 0;
  let failureCount = 0;
  let cacheHits = 0;
  let cacheMisses = 0;
  const durations: number[] = [];
  let tokensInSum = 0;
  let tokensOutSum = 0;
  let hasTokens = false;
  let costSum = 0;
  let hasCost = false;

  const providerBuckets = new Map<
    string,
    { provider: string; requests: number; successCount: number; failureCount: number; cacheHits: number; durations: number[] }
  >();
  const modelBuckets = new Map<
    string,
    { model: string; provider: string; requests: number; successCount: number; failureCount: number; durations: number[] }
  >();
  const errorCategoryCounts = new Map<string, number>();

  for (const log of filtered) {
    if (log.success) {
      successCount++;
    } else {
      failureCount++;
      const statusCat =
        log.status_code && log.status_code >= 400
          ? `HTTP ${log.status_code}`
          : log.error_message
            ? 'Provider / Gateway Error'
            : 'Failed Request';
      errorCategoryCounts.set(statusCat, (errorCategoryCounts.get(statusCat) ?? 0) + 1);
    }

    if (log.cached) cacheHits++;
    else cacheMisses++;

    if (typeof log.duration === 'number' && Number.isFinite(log.duration)) {
      durations.push(log.duration);
    }
    if (typeof log.tokens_in === 'number' && Number.isFinite(log.tokens_in)) {
      tokensInSum += log.tokens_in;
      hasTokens = true;
    }
    if (typeof log.tokens_out === 'number' && Number.isFinite(log.tokens_out)) {
      tokensOutSum += log.tokens_out;
      hasTokens = true;
    }
    if (typeof log.cost === 'number' && Number.isFinite(log.cost)) {
      costSum += log.cost;
      hasCost = true;
    }

    const pKey = log.provider || 'unknown';
    const pBucket = providerBuckets.get(pKey) || {
      provider: pKey,
      requests: 0,
      successCount: 0,
      failureCount: 0,
      cacheHits: 0,
      durations: [],
    };
    pBucket.requests++;
    if (log.success) pBucket.successCount++;
    else pBucket.failureCount++;
    if (log.cached) pBucket.cacheHits++;
    if (typeof log.duration === 'number' && Number.isFinite(log.duration)) pBucket.durations.push(log.duration);
    providerBuckets.set(pKey, pBucket);

    const mKey = `${pKey}::${log.model || 'unknown'}`;
    const mBucket = modelBuckets.get(mKey) || {
      model: log.model || 'unknown',
      provider: pKey,
      requests: 0,
      successCount: 0,
      failureCount: 0,
      durations: [],
    };
    mBucket.requests++;
    if (log.success) mBucket.successCount++;
    else mBucket.failureCount++;
    if (typeof log.duration === 'number' && Number.isFinite(log.duration)) mBucket.durations.push(log.duration);
    modelBuckets.set(mKey, mBucket);
  }

  durations.sort((a, b) => a - b);
  const avgDurationMs =
    durations.length > 0 ? Math.round(durations.reduce((acc, val) => acc + val, 0) / durations.length) : null;
  const p95DurationMs =
    durations.length > 0
      ? Math.round(durations[Math.min(durations.length - 1, Math.floor(durations.length * 0.95))])
      : null;

  return {
    gatewayId,
    hours: options.hours,
    sinceIso: options.sinceIso,
    untilIso: options.untilIso,
    logsAvailable: options.logsAvailable,
    unavailableReason: options.unavailableReason,
    metrics: {
      requestCount,
      successCount,
      failureCount,
      successRatePercent: requestCount > 0 ? Number(((successCount / requestCount) * 100).toFixed(1)) : null,
      cacheHits,
      cacheMisses,
      cacheHitRatePercent: requestCount > 0 ? Number(((cacheHits / requestCount) * 100).toFixed(1)) : null,
      avgDurationMs,
      p95DurationMs,
      totalTokensIn: hasTokens ? tokensInSum : null,
      totalTokensOut: hasTokens ? tokensOutSum : null,
      totalTokens: hasTokens ? tokensInSum + tokensOutSum : null,
      tokenMetricsAvailable: hasTokens,
      totalCost: hasCost ? Number(costSum.toFixed(6)) : null,
      estimatedCostUsd: hasCost ? Number(costSum.toFixed(6)) : null,
      costMetricsAvailable: hasCost,
    },
    byProvider: Array.from(providerBuckets.values())
      .map((p) => ({
        provider: p.provider,
        requests: p.requests,
        successCount: p.successCount,
        failureCount: p.failureCount,
        cacheHits: p.cacheHits,
        avgDurationMs:
          p.durations.length > 0
            ? Math.round(p.durations.reduce((a, b) => a + b, 0) / p.durations.length)
            : null,
      }))
      .sort((a, b) => b.requests - a.requests),
    byModel: Array.from(modelBuckets.values())
      .map((m) => ({
        model: m.model,
        provider: m.provider,
        requests: m.requests,
        successCount: m.successCount,
        failureCount: m.failureCount,
        avgDurationMs:
          m.durations.length > 0
            ? Math.round(m.durations.reduce((a, b) => a + b, 0) / m.durations.length)
            : null,
      }))
      .sort((a, b) => b.requests - a.requests),
    errorCategories: Array.from(errorCategoryCounts.entries())
      .map(([category, count]) => ({ category, count }))
      .sort((a, b) => b.count - a.count),
    recentLogs: filtered.slice(0, 50),
  };
}

export async function runAiGatewayPlaygroundInference(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  cfAccountId: string,
  params: {
    gatewayId?: string;
    provider: AiGatewayProviderMeta['id'];
    model: string;
    input: Record<string, unknown>;
    providerApiKey?: string;
    customBaseUrl?: string;
    timeoutMs?: number;
  }
): Promise<{
  routeMode: 'workers_ai_direct' | 'ai_gateway_workers_ai' | 'ai_gateway_provider';
  model: string;
  provider: string;
  gatewayId: string | null;
  latencyMs: number;
  cacheStatus: string | null;
  usage: { promptTokens: number | null; completionTokens: number | null; totalTokens: number | null } | null;
  result: unknown;
}> {
  const timeoutMs = Math.max(2000, Math.min(30_000, params.timeoutMs ?? 20_000));
  const startedAt = Date.now();

  if (!params.gatewayId) {
    if (params.provider !== 'workers-ai') {
      throw new CloudflareApiException(
        'Select an AI Gateway to route third-party provider calls, or use Workers AI direct mode.',
        400
      );
    }
    const result = await runWorkersAiInference(env, token, cfAccountId, params.model, params.input, {
      timeoutMs,
    });
    return {
      routeMode: 'workers_ai_direct',
      model: params.model,
      provider: 'workers-ai',
      gatewayId: null,
      latencyMs: Date.now() - startedAt,
      cacheStatus: null,
      usage: extractWorkersAiUsageMetadata(result),
      result,
    };
  }

  const gatewayId = params.gatewayId.trim();
  const fetchFn = env.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    let targetUrl: string;
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    let payload: unknown = params.input;

    if (params.provider === 'workers-ai') {
      const cleanModel = params.model.trim();
      if (!cleanModel.startsWith('@') || cleanModel.includes('..')) {
        throw new CloudflareApiException('Invalid Workers AI model identifier.', 400);
      }
      const encodedModel = cleanModel
        .split('/')
        .map((seg) => encodeURIComponent(seg))
        .join('/');
      targetUrl = `https://gateway.ai.cloudflare.com/v1/${encodeURIComponent(cfAccountId)}/${encodeURIComponent(gatewayId)}/workers-ai/${encodedModel}`;
      headers['Authorization'] = `Bearer ${token}`;
      headers['cf-aig-authorization'] = `Bearer ${token}`;
    } else if (params.provider === 'openai' || params.provider === 'groq' || params.provider === 'mistral' || params.provider === 'perplexity') {
      const providerMeta = SUPPORTED_AI_GATEWAY_PROVIDERS.find((p) => p.id === params.provider);
      const slug = providerMeta?.gatewaySlug || params.provider;
      targetUrl = `https://gateway.ai.cloudflare.com/v1/${encodeURIComponent(cfAccountId)}/${encodeURIComponent(gatewayId)}/${slug}/chat/completions`;
      if (!params.providerApiKey) {
        throw new CloudflareApiException(
          `No encrypted ${providerMeta?.displayName || params.provider} credential is configured for this account.`,
          400
        );
      }
      headers['Authorization'] = `Bearer ${params.providerApiKey}`;
      headers['cf-aig-authorization'] = `Bearer ${token}`;
      payload = {
        model: params.model,
        ...params.input,
      };
    } else if (params.provider === 'anthropic') {
      targetUrl = `https://gateway.ai.cloudflare.com/v1/${encodeURIComponent(cfAccountId)}/${encodeURIComponent(gatewayId)}/anthropic/v1/messages`;
      if (!params.providerApiKey) {
        throw new CloudflareApiException('No encrypted Anthropic credential is configured for this account.', 400);
      }
      headers['x-api-key'] = params.providerApiKey;
      headers['anthropic-version'] = '2023-06-01';
      headers['cf-aig-authorization'] = `Bearer ${token}`;
      payload = {
        model: params.model,
        max_tokens: typeof params.input.max_tokens === 'number' ? params.input.max_tokens : 512,
        ...params.input,
      };
    } else if (params.provider === 'google-ai-studio') {
      const cleanModel = params.model.trim().replace(/^models\//, '');
      if (!/^[a-zA-Z0-9._-]{2,120}$/.test(cleanModel)) {
        throw new CloudflareApiException('Invalid Google AI Studio model identifier.', 400);
      }
      targetUrl = `https://gateway.ai.cloudflare.com/v1/${encodeURIComponent(cfAccountId)}/${encodeURIComponent(gatewayId)}/google-ai-studio/v1beta/models/${encodeURIComponent(cleanModel)}:generateContent`;
      if (!params.providerApiKey) {
        throw new CloudflareApiException('No encrypted Google AI Studio credential is configured for this account.', 400);
      }
      headers['x-goog-api-key'] = params.providerApiKey;
      headers['cf-aig-authorization'] = `Bearer ${token}`;
      payload = params.input;
    } else {
      throw new CloudflareApiException(
        `Playground direct routing for provider "${params.provider}" is not supported without a compatible schema endpoint; configure it in AI Gateway or use Workers AI / OpenAI / Anthropic / Google AI Studio / OpenAI-compatible providers.`,
        400
      );
    }

    const res = await fetchFn(targetUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    const cacheStatus = res.headers.get('cf-aig-cache-status');
    const rayId = res.headers.get('cf-ray') ?? undefined;
    const text = await res.text();
    let parsed: unknown = null;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text.slice(0, 2000);
    }

    if (!res.ok) {
      const errDetail =
        parsed && typeof parsed === 'object'
          ? String(
              (parsed as { error?: { message?: unknown } | string; message?: unknown }).message ||
                (typeof (parsed as { error?: unknown }).error === 'object'
                  ? ((parsed as { error?: { message?: unknown } }).error?.message ?? '')
                  : (parsed as { error?: unknown }).error) ||
                `AI Gateway provider request failed (HTTP ${res.status})`
            )
          : `AI Gateway provider request failed (HTTP ${res.status})`;
      throw new CloudflareApiException(redactSecrets(errDetail), res.status, { rayId });
    }

    const innerResult =
      parsed && typeof parsed === 'object' && 'result' in (parsed as Record<string, unknown>)
        ? (parsed as Record<string, unknown>).result
        : parsed;

    return {
      routeMode: params.provider === 'workers-ai' ? 'ai_gateway_workers_ai' : 'ai_gateway_provider',
      model: params.model,
      provider: params.provider,
      gatewayId,
      latencyMs: Date.now() - startedAt,
      cacheStatus,
      usage: extractWorkersAiUsageMetadata(innerResult) || extractWorkersAiUsageMetadata(parsed),
      result: innerResult,
    };
  } catch (err) {
    if (err instanceof CloudflareApiException) throw err;
    if (err instanceof Error && err.name === 'AbortError') {
      throw new CloudflareApiException(`AI Playground request timed out after ${Math.round(timeoutMs / 1000)}s.`, 504);
    }
    throw normalizeCloudflareError(err, 'AI Gateway playground execution failed');
  } finally {
    clearTimeout(timer);
  }
}
