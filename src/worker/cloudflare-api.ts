import { validateKvExpirationTtl } from '../proxy-worker/kv-ttl';
import { redactKnownSecrets, redactSecrets } from './crypto';

export const CLOUDFLARE_API_BASE = 'https://api.cloudflare.com/client/v4';
export const CLOUDFLARE_OAUTH_AUTH_URL = 'https://dash.cloudflare.com/oauth2/auth';
export const CLOUDFLARE_OAUTH_TOKEN_URL = 'https://dash.cloudflare.com/oauth2/token';
export const CLOUDFLARE_OAUTH_USERINFO_URL = 'https://dash.cloudflare.com/oauth2/userinfo';
export const CLOUDFLARE_OAUTH_REVOKE_URL = 'https://dash.cloudflare.com/oauth2/revoke';
export const CLOUDFLARE_OAUTH_OPENID_CONFIG_URL = 'https://dash.cloudflare.com/.well-known/openid-configuration';

export interface CloudflareApiErrorItem {
  code: number;
  message: string;
}

export interface CloudflareApiResponse<T> {
  success: boolean;
  errors: CloudflareApiErrorItem[];
  messages: Array<{ code?: number; message: string }>;
  result: T;
  result_info?: {
    page: number;
    per_page: number;
    total_pages: number;
    count: number;
    total_count: number;
  };
}

export class CloudflareApiException extends Error {
  public readonly status: number;
  public readonly cfCode?: number;
  public readonly rayId?: string;
  public readonly retryAfterSeconds?: number;

  constructor(
    message: string,
    status: number,
    options?: { cfCode?: number; rayId?: string; retryAfterSeconds?: number }
  ) {
    super(redactSecrets(message));
    this.name = 'CloudflareApiException';
    this.status = status;
    this.cfCode = options?.cfCode;
    this.rayId = options?.rayId;
    this.retryAfterSeconds = options?.retryAfterSeconds;
  }
}

export interface WorkerUploadFile {
  filePath: string;
  content: string | Uint8Array;
  contentType: string;
}

export interface WorkerMetadataPayload {
  main_module: string;
  compatibility_date: string;
  compatibility_flags?: string[];
  observability?: { enabled: boolean };
  bindings?: Array<Record<string, unknown>>;
  migrations?: Record<string, unknown>;
}

export interface CfScriptSummary {
  id: string;
  etag?: string;
  handlers?: string[];
  modified_on?: string;
  created_on?: string;
  usage_model?: string;
  compatibility_date?: string;
  compatibility_flags?: string[];
}

export interface CfAccountDetails {
  id: string;
  name: string;
  type?: string;
  settings?: Record<string, unknown>;
}

export interface CfVersionItem {
  id: string;
  number?: number;
  metadata?: Record<string, unknown>;
  resources?: Record<string, unknown>;
  created_on?: string;
}

export interface CfDeploymentItem {
  id: string;
  created_on?: string;
  source?: string;
  strategy?: string;
  versions?: Array<{ version_id: string; percentage: number }>;
  annotations?: Record<string, string>;
}

export class CloudflareApiClient {
  private readonly fetchFn: typeof fetch;
  private readonly maxRateLimitRetries: number;

  constructor(options?: { fetchFn?: typeof fetch; maxRateLimitRetries?: number }) {
    this.fetchFn = options?.fetchFn ?? globalThis.fetch.bind(globalThis);
    this.maxRateLimitRetries = options?.maxRateLimitRetries ?? 2;
  }

  private async request<T>(
    path: string,
    token: string,
    init: RequestInit = {},
    timeoutMs = 20000
  ): Promise<{ data: CloudflareApiResponse<T>; status: number; rayId?: string }> {
    const url = path.startsWith('http') ? path : `${CLOUDFLARE_API_BASE}${path}`;
    let attempt = 0;

    while (true) {
      attempt++;
      const externalSignal = init.signal ?? undefined;
      if (externalSignal?.aborted) {
        const abortReason = externalSignal.reason instanceof Error
          ? externalSignal.reason
          : new Error('Cloudflare API request aborted');
        if (abortReason instanceof CloudflareApiException) throw abortReason;
        throw new CloudflareApiException(abortReason.message, 499);
      }

      const controller = new AbortController();
      const onExternalAbort = () => {
        controller.abort(externalSignal?.reason);
      };
      if (externalSignal) {
        externalSignal.addEventListener('abort', onExternalAbort, { once: true });
      }
      const timer = setTimeout(() => controller.abort(new Error(`Request timed out after ${timeoutMs}ms`)), timeoutMs);

      try {
        const headers = new Headers(init.headers);
        headers.set('Authorization', `Bearer ${token}`);
        if (!headers.has('Content-Type') && !(init.body instanceof FormData)) {
          headers.set('Content-Type', 'application/json');
        }

        const response = await this.fetchFn(url, {
          ...init,
          headers,
          signal: controller.signal,
        });

        const rayId = response.headers.get('cf-ray') ?? undefined;

        if (response.status === 429 && attempt <= this.maxRateLimitRetries) {
          const retryAfterRaw = response.headers.get('Retry-After');
          const retrySec = retryAfterRaw ? Math.min(Number(retryAfterRaw) || 2, 10) : 2;
          const jitterMs = Math.floor(Math.random() * 350);
          await new Promise((r) => setTimeout(r, retrySec * 1000 + jitterMs));
          continue;
        }

        const rawText = await response.text();
        let parsed: CloudflareApiResponse<T>;
        try {
          parsed = JSON.parse(rawText) as CloudflareApiResponse<T>;
        } catch {
          throw new CloudflareApiException(
            `Cloudflare API returned non-JSON response (HTTP ${response.status})`,
            response.status,
            { rayId }
          );
        }

        if (!response.ok || !parsed.success) {
          const firstErr = parsed.errors?.[0];
          const retryAfterRaw = response.headers.get('Retry-After');
          throw new CloudflareApiException(
            firstErr?.message || `Cloudflare API error (HTTP ${response.status})`,
            response.status,
            {
              cfCode: firstErr?.code,
              rayId,
              retryAfterSeconds: retryAfterRaw ? Number(retryAfterRaw) : undefined,
            }
          );
        }

        return { data: parsed, status: response.status, rayId };
      } catch (err) {
        if (err instanceof CloudflareApiException) {
          throw err;
        }
        if (externalSignal?.aborted && externalSignal.reason instanceof Error) {
          throw externalSignal.reason;
        }
        const message = err instanceof Error ? err.message : 'Network error calling Cloudflare API';
        throw new CloudflareApiException(message, 502);
      } finally {
        clearTimeout(timer);
        if (externalSignal) {
          externalSignal.removeEventListener('abort', onExternalAbort);
        }
      }
    }
  }

  /**
   * Verifies a User API token or Account-owned API token and checks account access.
   */
  async verifyTokenAndAccount(token: string, accountId: string): Promise<{
    tokenStatus: string;
    tokenId?: string;
    account: CfAccountDetails;
    permissions: string[];
  }> {
    let tokenStatus = 'unknown';
    let tokenId: string | undefined;

    // 1. Try user-level token verify, then fall back to account-owned token verify
    try {
      const userVerify = await this.request<{ id: string; status: string }>('/user/tokens/verify', token);
      tokenStatus = userVerify.data.result.status;
      tokenId = userVerify.data.result.id;
    } catch {
      const acctVerify = await this.request<{ id: string; status: string }>(
        `/accounts/${encodeURIComponent(accountId)}/tokens/verify`,
        token
      );
      tokenStatus = acctVerify.data.result.status;
      tokenId = acctVerify.data.result.id;
    }

    if (tokenStatus !== 'active') {
      throw new CloudflareApiException(`API token status is "${tokenStatus}", expected "active"`, 401);
    }

    // 2. Verify account access via GET /accounts/{account_id}
    const permissions: string[] = [];
    let account: CfAccountDetails;
    try {
      const acctRes = await this.request<CfAccountDetails>(`/accounts/${encodeURIComponent(accountId)}`, token);
      account = acctRes.data.result;
      if (!account?.id || account.id.toLowerCase() !== accountId.trim().toLowerCase()) {
        throw new CloudflareApiException(
          `Cloudflare account mismatch: expected ${accountId}, got ${account?.id || 'unknown'}.`,
          409
        );
      }
      permissions.push('account:read');
    } catch (err) {
      if (err instanceof CloudflareApiException && err.cfCode === 9109) {
        throw new CloudflareApiException(
          'Token is active but lacks Account Settings:Read or access to this Account ID (error 9109).',
          403,
          { cfCode: 9109 }
        );
      }
      throw err;
    }

    // 3. Probe Workers Scripts Read permission
    try {
      await this.request<CfScriptSummary[]>(`/accounts/${encodeURIComponent(accountId)}/workers/scripts`, token);
      permissions.push('workers_scripts:read');
    } catch (err) {
      if (err instanceof CloudflareApiException && (err.status === 401 || err.status === 403 || err.cfCode === 9109)) {
        throw new CloudflareApiException(
          'Token can read the account, but lacks Workers Scripts:Read permission required for ClareOS.',
          403,
          { cfCode: err.cfCode }
        );
      }
      throw err;
    }

    return { tokenStatus, tokenId, account, permissions };
  }

  async listAccounts(token: string, page = 1, perPage = 50): Promise<{
    accounts: CfAccountDetails[];
    totalPages: number;
  }> {
    const res = await this.request<CfAccountDetails[]>(
      `/accounts?page=${page}&per_page=${perPage}`,
      token
    );
    return {
      accounts: res.data.result || [],
      totalPages: res.data.result_info?.total_pages ?? 1,
    };
  }

  async listWorkerScripts(
    token: string,
    accountId: string,
    options?: { signal?: AbortSignal }
  ): Promise<CfScriptSummary[]> {
    const res = await this.request<CfScriptSummary[]>(
      `/accounts/${encodeURIComponent(accountId)}/workers/scripts`,
      token,
      { signal: options?.signal }
    );
    return res.data.result || [];
  }

  async getWorkerSettings(token: string, accountId: string, scriptName: string): Promise<Record<string, unknown> | null> {
    try {
      const res = await this.request<Record<string, unknown>>(
        `/accounts/${encodeURIComponent(accountId)}/workers/scripts/${encodeURIComponent(scriptName)}/settings`,
        token
      );
      return res.data.result;
    } catch (err) {
      if (err instanceof CloudflareApiException && err.status === 404) {
        return null;
      }
      throw err;
    }
  }

  async getWorkerVersions(
    token: string,
    accountId: string,
    scriptName: string,
    options?: { signal?: AbortSignal }
  ): Promise<CfVersionItem[]> {
    try {
      const res = await this.request<{ items?: CfVersionItem[] } | CfVersionItem[]>(
        `/accounts/${encodeURIComponent(accountId)}/workers/scripts/${encodeURIComponent(scriptName)}/versions`,
        token,
        { signal: options?.signal }
      );
      if (Array.isArray(res.data.result)) {
        return res.data.result;
      }
      return res.data.result?.items || [];
    } catch (err) {
      if (err instanceof CloudflareApiException && err.status === 404) {
        return [];
      }
      throw err;
    }
  }

  async getWorkerDeployments(
    token: string,
    accountId: string,
    scriptName: string,
    options?: { signal?: AbortSignal }
  ): Promise<CfDeploymentItem[]> {
    try {
      const res = await this.request<{ deployments?: CfDeploymentItem[] } | CfDeploymentItem[]>(
        `/accounts/${encodeURIComponent(accountId)}/workers/scripts/${encodeURIComponent(scriptName)}/deployments`,
        token,
        { signal: options?.signal }
      );
      if (Array.isArray(res.data.result)) {
        return res.data.result;
      }
      return res.data.result?.deployments || [];
    } catch (err) {
      if (err instanceof CloudflareApiException && err.status === 404) {
        return [];
      }
      throw err;
    }
  }

  async scriptExists(
    token: string,
    accountId: string,
    scriptName: string,
    options?: { signal?: AbortSignal }
  ): Promise<boolean> {
    const scripts = await this.listWorkerScripts(token, accountId, options);
    return scripts.some((s) => s.id === scriptName);
  }

  async uploadWorkerModule(
    token: string,
    accountId: string,
    scriptName: string,
    metadata: WorkerMetadataPayload,
    files: WorkerUploadFile[],
    options?: { signal?: AbortSignal }
  ): Promise<{ id: string; etag?: string; rayId?: string; status: number }> {
    const form = new FormData();
    form.append(
      'metadata',
      new Blob([JSON.stringify(metadata)], { type: 'application/json' }),
      'metadata.json'
    );

    for (const file of files) {
      const blobPart: BlobPart =
        typeof file.content === 'string'
          ? file.content
          : (file.content.buffer.slice(
              file.content.byteOffset,
              file.content.byteOffset + file.content.byteLength
            ) as ArrayBuffer);
      const blob = new Blob([blobPart], { type: file.contentType });
      form.append(file.filePath, blob, file.filePath);
    }

    const res = await this.request<{ id: string; etag?: string }>(
      `/accounts/${encodeURIComponent(accountId)}/workers/scripts/${encodeURIComponent(scriptName)}`,
      token,
      {
        method: 'PUT',
        body: form,
        signal: options?.signal,
      },
      30000
    );

    return {
      id: res.data.result?.id || scriptName,
      etag: res.data.result?.etag,
      rayId: res.rayId,
      status: res.status,
    };
  }

  async putWorkerSecret(
    token: string,
    accountId: string,
    scriptName: string,
    secretName: string,
    secretValue: string,
    options?: { signal?: AbortSignal }
  ): Promise<void> {
    try {
      await this.request(
        `/accounts/${encodeURIComponent(accountId)}/workers/scripts/${encodeURIComponent(scriptName)}/secrets`,
        token,
        {
          method: 'PUT',
          signal: options?.signal,
          body: JSON.stringify({
            name: secretName,
            text: secretValue,
            type: 'secret_text',
          }),
        }
      );
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : 'Cloudflare API secret update failed';
      const safeMsg = redactKnownSecrets(rawMsg, [secretValue]);
      if (err instanceof CloudflareApiException) {
        throw new CloudflareApiException(safeMsg, err.status, {
          cfCode: err.cfCode,
          rayId: err.rayId,
          retryAfterSeconds: err.retryAfterSeconds,
        });
      }
      if (err instanceof Error && err.name === 'DeploymentLeaseLostError') {
        throw err;
      }
      throw new CloudflareApiException(safeMsg, 502);
    }
  }

  async createWorkerDeployment(
    token: string,
    accountId: string,
    scriptName: string,
    versionId: string,
    message: string
  ): Promise<{ id: string; rayId?: string }> {
    const res = await this.request<{ id: string }>(
      `/accounts/${encodeURIComponent(accountId)}/workers/scripts/${encodeURIComponent(scriptName)}/deployments`,
      token,
      {
        method: 'POST',
        body: JSON.stringify({
          strategy: 'percentage',
          versions: [{ version_id: versionId, percentage: 100 }],
          annotations: { 'workers/message': message },
        }),
      }
    );
    return { id: res.data.result?.id || '', rayId: res.rayId };
  }

  async exchangeOAuthCode(params: {
    clientId: string;
    clientSecret?: string;
    code: string;
    redirectUri: string;
    codeVerifier: string;
  }): Promise<{
    access_token: string;
    refresh_token?: string;
    expires_in?: number;
    scope?: string;
    token_type?: string;
    id_token?: string;
  }> {
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: params.clientId,
      code: params.code,
      redirect_uri: params.redirectUri,
      code_verifier: params.codeVerifier,
    });
    if (params.clientSecret && params.clientSecret.trim()) {
      body.set('client_secret', params.clientSecret.trim());
    }

    const response = await this.fetchFn(CLOUDFLARE_OAUTH_TOKEN_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: body.toString(),
    });

    const json = (await response.json().catch(() => ({}))) as Record<string, unknown>;
    if (!response.ok || !json.access_token) {
      throw new CloudflareApiException(
        String(json.error_description || json.error || 'OAuth code exchange failed'),
        response.status || 400
      );
    }

    return json as {
      access_token: string;
      refresh_token?: string;
      expires_in?: number;
      scope?: string;
      token_type?: string;
      id_token?: string;
    };
  }

  async refreshOAuthToken(params: {
    clientId: string;
    clientSecret?: string;
    refreshToken: string;
  }): Promise<{
    access_token: string;
    refresh_token?: string;
    expires_in?: number;
    scope?: string;
  }> {
    const body = new URLSearchParams({
      grant_type: 'refresh_token',
      client_id: params.clientId,
      refresh_token: params.refreshToken,
    });
    if (params.clientSecret && params.clientSecret.trim()) {
      body.set('client_secret', params.clientSecret.trim());
    }

    const response = await this.fetchFn(CLOUDFLARE_OAUTH_TOKEN_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: body.toString(),
    });

    const json = (await response.json().catch(() => ({}))) as Record<string, unknown>;
    if (!response.ok || !json.access_token) {
      throw new CloudflareApiException(
        String(json.error_description || json.error || 'OAuth token refresh failed'),
        response.status || 400
      );
    }

    return json as {
      access_token: string;
      refresh_token?: string;
      expires_in?: number;
      scope?: string;
    };
  }

  async getOAuthUserInfo(accessToken: string): Promise<{ email?: string; sub?: string; name?: string }> {
    const response = await this.fetchFn(CLOUDFLARE_OAUTH_USERINFO_URL, {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: 'application/json',
      },
    });
    if (!response.ok) return {};
    return (await response.json().catch(() => ({}))) as { email?: string; sub?: string; name?: string };
  }

  async revokeOAuthToken(params: {
    clientId: string;
    clientSecret?: string;
    token: string;
    tokenTypeHint?: 'access_token' | 'refresh_token';
  }): Promise<{ ok: boolean; status: number }> {
    const body = new URLSearchParams({
      client_id: params.clientId,
      token: params.token,
    });
    if (params.clientSecret && params.clientSecret.trim()) {
      body.set('client_secret', params.clientSecret.trim());
    }
    if (params.tokenTypeHint) {
      body.set('token_type_hint', params.tokenTypeHint);
    }
    const response = await this.fetchFn(CLOUDFLARE_OAUTH_REVOKE_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });
    return {
      ok: response.ok,
      status: response.status,
    };
  }

  // --- Workers Subdomain (workers.dev) Endpoints ---

  async getAccountWorkersSubdomain(
    token: string,
    accountId: string,
    options?: { signal?: AbortSignal }
  ): Promise<string | null> {
    try {
      const res = await this.request<{ subdomain?: string }>(
        `/accounts/${encodeURIComponent(accountId)}/workers/subdomain`,
        token,
        { signal: options?.signal }
      );
      return res.data.result?.subdomain || null;
    } catch (err) {
      if (err instanceof CloudflareApiException && err.status === 404) {
        return null;
      }
      throw err;
    }
  }

  async getScriptSubdomain(
    token: string,
    accountId: string,
    scriptName: string,
    options?: { signal?: AbortSignal }
  ): Promise<{ enabled: boolean; previews_enabled?: boolean }> {
    try {
      const res = await this.request<{ enabled?: boolean; previews_enabled?: boolean }>(
        `/accounts/${encodeURIComponent(accountId)}/workers/scripts/${encodeURIComponent(scriptName)}/subdomain`,
        token,
        { signal: options?.signal }
      );
      return {
        enabled: Boolean(res.data.result?.enabled),
        previews_enabled: res.data.result?.previews_enabled,
      };
    } catch (err) {
      if (err instanceof CloudflareApiException && err.status === 404) {
        return { enabled: false };
      }
      throw err;
    }
  }

  async setScriptSubdomain(
    token: string,
    accountId: string,
    scriptName: string,
    enabled: boolean
  ): Promise<{ enabled: boolean }> {
    const res = await this.request<{ enabled?: boolean }>(
      `/accounts/${encodeURIComponent(accountId)}/workers/scripts/${encodeURIComponent(scriptName)}/subdomain`,
      token,
      {
        method: 'POST',
        body: JSON.stringify({ enabled }),
      }
    );
    return { enabled: Boolean(res.data.result?.enabled ?? enabled) };
  }

  // --- Zones & Worker Routes Endpoints ---

  async listZones(
    token: string,
    accountId: string
  ): Promise<Array<{ id: string; name: string; status: string; account?: { id: string; name?: string } }>> {
    const MAX_ZONE_PAGES = 100;
    const perPage = 50;
    const byId = new Map<
      string,
      { id: string; name: string; status: string; account?: { id: string; name?: string } }
    >();

    for (let page = 1; page <= MAX_ZONE_PAGES; page++) {
      const res = await this.request<
        Array<{ id: string; name: string; status: string; account?: { id: string; name?: string } }>
      >(
        `/zones?account.id=${encodeURIComponent(accountId)}&per_page=${perPage}&page=${page}`,
        token
      );
      const batch = res.data.result || [];
      for (const zone of batch) {
        if (zone?.id) {
          byId.set(zone.id, zone);
        }
      }
      const totalPages = res.data.result_info?.total_pages;
      if (batch.length === 0) break;
      if (typeof totalPages === 'number' && totalPages > 0) {
        if (page >= totalPages) break;
      } else if (batch.length < perPage) {
        break;
      }
    }

    return Array.from(byId.values());
  }

  async getZone(
    token: string,
    zoneId: string
  ): Promise<{
    id: string;
    name: string;
    status: string;
    type?: string;
    paused?: boolean;
    name_servers?: string[];
    original_name_servers?: string[];
    activated_on?: string | null;
    plan?: { id?: string; name?: string };
    account?: { id: string; name?: string };
  }> {
    const res = await this.request<{
      id: string;
      name: string;
      status: string;
      type?: string;
      paused?: boolean;
      name_servers?: string[];
      original_name_servers?: string[];
      activated_on?: string | null;
      plan?: { id?: string; name?: string };
      account?: { id: string; name?: string };
    }>(`/zones/${encodeURIComponent(zoneId)}`, token);
    return res.data.result;
  }

  async triggerZoneActivationCheck(
    token: string,
    zoneId: string
  ): Promise<{ id?: string; status?: string }> {
    const res = await this.request<{ id?: string; status?: string }>(
      `/zones/${encodeURIComponent(zoneId)}/activation_check`,
      token,
      { method: 'PUT', body: JSON.stringify({}) }
    );
    return res.data.result || {};
  }

  async getZoneSslOverview(
    token: string,
    zoneId: string
  ): Promise<{
    available: boolean;
    mode: string | null;
    certificateStatus: string | null;
    universalSslEnabled: boolean | null;
    reason?: string;
  }> {
    let available = false;
    let mode: string | null = null;
    let certificateStatus: string | null = null;
    let universalSslEnabled: boolean | null = null;
    const reasons: string[] = [];

    try {
      const sslSetting = await this.request<{ value?: string }>(
        `/zones/${encodeURIComponent(zoneId)}/settings/ssl`,
        token
      );
      available = true;
      mode = sslSetting.data.result?.value || null;
    } catch (err) {
      if (err instanceof CloudflareApiException && (err.status === 401 || err.status === 403 || err.status === 404)) {
        reasons.push('SSL settings unavailable for current API token permissions.');
      } else {
        reasons.push(err instanceof Error ? err.message : 'SSL settings query failed.');
      }
    }

    try {
      const universal = await this.request<{ enabled?: boolean }>(
        `/zones/${encodeURIComponent(zoneId)}/ssl/universal/settings`,
        token
      );
      available = true;
      universalSslEnabled = typeof universal.data.result?.enabled === 'boolean' ? universal.data.result.enabled : null;
    } catch (err) {
      if (err instanceof CloudflareApiException && (err.status === 401 || err.status === 403 || err.status === 404)) {
        reasons.push('Universal SSL status unavailable for current token or zone plan.');
      }
    }

    try {
      const verification = await this.request<Array<{ certificate_status?: string; validation_method?: string }>>(
        `/zones/${encodeURIComponent(zoneId)}/ssl/verification`,
        token
      );
      available = true;
      const items = Array.isArray(verification.data.result) ? verification.data.result : [];
      if (items.length > 0) {
        certificateStatus = items[0]?.certificate_status || null;
      }
    } catch {
      // Optional depending on token scope / zone activation status
    }

    if (!certificateStatus && available && universalSslEnabled === true) {
      certificateStatus = 'active';
    }

    return {
      available,
      mode,
      certificateStatus,
      universalSslEnabled,
      ...(reasons.length > 0 ? { reason: reasons[0] } : {}),
    };
  }

  async listWorkerRoutes(
    token: string,
    zoneId: string
  ): Promise<Array<{ id: string; pattern: string; script?: string }>> {
    const res = await this.request<Array<{ id: string; pattern: string; script?: string }>>(
      `/zones/${encodeURIComponent(zoneId)}/workers/routes`,
      token
    );
    return res.data.result || [];
  }

  async createWorkerRoute(
    token: string,
    zoneId: string,
    pattern: string,
    script: string
  ): Promise<{ id: string; pattern: string; script?: string }> {
    const res = await this.request<{ id: string; pattern: string; script?: string }>(
      `/zones/${encodeURIComponent(zoneId)}/workers/routes`,
      token,
      {
        method: 'POST',
        body: JSON.stringify({ pattern, script }),
      }
    );
    return res.data.result;
  }

  async updateWorkerRoute(
    token: string,
    zoneId: string,
    routeId: string,
    pattern: string,
    script: string
  ): Promise<{ id: string; pattern: string; script?: string }> {
    const res = await this.request<{ id: string; pattern: string; script?: string }>(
      `/zones/${encodeURIComponent(zoneId)}/workers/routes/${encodeURIComponent(routeId)}`,
      token,
      {
        method: 'PUT',
        body: JSON.stringify({ pattern, script }),
      }
    );
    return res.data.result;
  }

  async deleteWorkerRoute(token: string, zoneId: string, routeId: string): Promise<void> {
    await this.request(
      `/zones/${encodeURIComponent(zoneId)}/workers/routes/${encodeURIComponent(routeId)}`,
      token,
      { method: 'DELETE' }
    );
  }

  async listCustomDomains(
    token: string,
    accountId: string
  ): Promise<Array<{ id: string; hostname: string; zone_id: string; zone_name: string; service: string; environment?: string }>> {
    try {
      const res = await this.request<
        Array<{ id: string; hostname: string; zone_id: string; zone_name: string; service: string; environment?: string }>
      >(`/accounts/${encodeURIComponent(accountId)}/workers/domains`, token);
      return res.data.result || [];
    } catch (err) {
      if (err instanceof CloudflareApiException && (err.status === 404 || err.status === 403)) {
        return [];
      }
      throw err;
    }
  }

  async attachCustomDomain(
    token: string,
    accountId: string,
    input: { hostname: string; zoneId: string; service: string; environment?: string }
  ): Promise<{ id: string; hostname: string; zone_id: string; zone_name?: string; service: string; environment?: string }> {
    const res = await this.request<{
      id: string;
      hostname: string;
      zone_id: string;
      zone_name?: string;
      service: string;
      environment?: string;
    }>(`/accounts/${encodeURIComponent(accountId)}/workers/domains`, token, {
      method: 'PUT',
      body: JSON.stringify({
        hostname: input.hostname,
        zone_id: input.zoneId,
        service: input.service,
        environment: input.environment || 'production',
      }),
    });
    return res.data.result;
  }

  async deleteCustomDomain(token: string, accountId: string, domainId: string): Promise<void> {
    await this.request(
      `/accounts/${encodeURIComponent(accountId)}/workers/domains/${encodeURIComponent(domainId)}`,
      token,
      { method: 'DELETE' }
    );
  }

  // --- Zone DNS Inspection & Optional Proxied Record Creation ---

  async listDnsRecords(
    token: string,
    zoneId: string,
    name?: string
  ): Promise<Array<{ id: string; type: string; name: string; content: string; proxied?: boolean }>> {
    const qs = new URLSearchParams({ per_page: '100' });
    if (name) qs.set('name', name);
    const res = await this.request<
      Array<{ id: string; type: string; name: string; content: string; proxied?: boolean }>
    >(`/zones/${encodeURIComponent(zoneId)}/dns_records?${qs.toString()}`, token);
    return res.data.result || [];
  }

  async createDnsRecord(
    token: string,
    zoneId: string,
    record: { type: 'A' | 'AAAA' | 'CNAME'; name: string; content: string; proxied: boolean; ttl?: number }
  ): Promise<{ id: string; type: string; name: string; content: string; proxied?: boolean }> {
    const res = await this.request<{
      id: string;
      type: string;
      name: string;
      content: string;
      proxied?: boolean;
    }>(`/zones/${encodeURIComponent(zoneId)}/dns_records`, token, {
      method: 'POST',
      body: JSON.stringify({
        type: record.type,
        name: record.name,
        content: record.content,
        proxied: record.proxied,
        ttl: record.ttl ?? 1,
      }),
    });
    return res.data.result;
  }

  // --- Gradual Percentage Deployments (Canary Rollouts) ---

  async createPercentageWorkerDeployment(
    token: string,
    accountId: string,
    scriptName: string,
    versions: Array<{ version_id: string; percentage: number }>,
    message: string
  ): Promise<{ id: string; strategy?: string; versions?: Array<{ version_id: string; percentage: number }>; rayId?: string }> {
    const res = await this.request<{
      id: string;
      strategy?: string;
      versions?: Array<{ version_id: string; percentage: number }>;
    }>(
      `/accounts/${encodeURIComponent(accountId)}/workers/scripts/${encodeURIComponent(scriptName)}/deployments`,
      token,
      {
        method: 'POST',
        body: JSON.stringify({
          strategy: 'percentage',
          versions,
          annotations: { 'workers/message': message },
        }),
      }
    );
    return {
      id: res.data.result?.id || '',
      strategy: res.data.result?.strategy,
      versions: res.data.result?.versions || versions,
      rayId: res.rayId,
    };
  }

  // --- Managed Cloudflare Account Resources (D1, R2, KV, Queues) ---

  async listD1Databases(
    token: string,
    accountId: string
  ): Promise<Array<{ uuid: string; name: string; version?: string; created_at?: string; num_tables?: number; file_size?: number }>> {
    const res = await this.request<
      Array<{ uuid: string; name: string; version?: string; created_at?: string; num_tables?: number; file_size?: number }>
    >(`/accounts/${encodeURIComponent(accountId)}/d1/database?per_page=100`, token);
    return res.data.result || [];
  }

  async createD1Database(
    token: string,
    accountId: string,
    name: string,
    primaryLocationHint?: string
  ): Promise<{ uuid: string; name: string; version?: string; created_at?: string }> {
    const res = await this.request<{ uuid: string; name: string; version?: string; created_at?: string }>(
      `/accounts/${encodeURIComponent(accountId)}/d1/database`,
      token,
      {
        method: 'POST',
        body: JSON.stringify(
          primaryLocationHint ? { name, primary_location_hint: primaryLocationHint } : { name }
        ),
      }
    );
    return res.data.result;
  }

  async deleteD1Database(token: string, accountId: string, databaseId: string): Promise<void> {
    await this.request(
      `/accounts/${encodeURIComponent(accountId)}/d1/database/${encodeURIComponent(databaseId)}`,
      token,
      { method: 'DELETE' }
    );
  }

  async listR2Buckets(
    token: string,
    accountId: string
  ): Promise<Array<{ name: string; creation_date?: string; location?: string }>> {
    const res = await this.request<
      { buckets?: Array<{ name: string; creation_date?: string; location?: string }> } | Array<{ name: string; creation_date?: string; location?: string }>
    >(`/accounts/${encodeURIComponent(accountId)}/r2/buckets`, token);
    if (Array.isArray(res.data.result)) {
      return res.data.result;
    }
    return res.data.result?.buckets || [];
  }

  async createR2Bucket(
    token: string,
    accountId: string,
    name: string,
    locationHint?: string
  ): Promise<{ name: string; creation_date?: string; location?: string }> {
    const res = await this.request<{ name: string; creation_date?: string; location?: string }>(
      `/accounts/${encodeURIComponent(accountId)}/r2/buckets`,
      token,
      {
        method: 'POST',
        body: JSON.stringify(locationHint ? { name, locationHint } : { name }),
      }
    );
    return res.data.result;
  }

  async deleteR2Bucket(token: string, accountId: string, bucketName: string): Promise<void> {
    await this.request(
      `/accounts/${encodeURIComponent(accountId)}/r2/buckets/${encodeURIComponent(bucketName)}`,
      token,
      { method: 'DELETE' }
    );
  }

  async listKvNamespaces(
    token: string,
    accountId: string
  ): Promise<Array<{ id: string; title: string; supports_url_encoding?: boolean }>> {
    const res = await this.request<Array<{ id: string; title: string; supports_url_encoding?: boolean }>>(
      `/accounts/${encodeURIComponent(accountId)}/storage/kv/namespaces?per_page=100`,
      token
    );
    return res.data.result || [];
  }

  async createKvNamespace(
    token: string,
    accountId: string,
    title: string
  ): Promise<{ id: string; title: string }> {
    const res = await this.request<{ id: string; title: string }>(
      `/accounts/${encodeURIComponent(accountId)}/storage/kv/namespaces`,
      token,
      {
        method: 'POST',
        body: JSON.stringify({ title }),
      }
    );
    return res.data.result;
  }

  async deleteKvNamespace(token: string, accountId: string, namespaceId: string): Promise<void> {
    await this.request(
      `/accounts/${encodeURIComponent(accountId)}/storage/kv/namespaces/${encodeURIComponent(namespaceId)}`,
      token,
      { method: 'DELETE' }
    );
  }

  async listQueues(
    token: string,
    accountId: string
  ): Promise<Array<{ queue_id: string; queue_name: string; created_on?: string; producers_total_count?: number; consumers_total_count?: number }>> {
    try {
      const res = await this.request<
        Array<{ queue_id: string; queue_name: string; created_on?: string; producers_total_count?: number; consumers_total_count?: number }>
      >(`/accounts/${encodeURIComponent(accountId)}/queues`, token);
      return res.data.result || [];
    } catch (err) {
      if (err instanceof CloudflareApiException && (err.status === 403 || err.status === 404)) {
        return [];
      }
      throw err;
    }
  }

  async createQueue(
    token: string,
    accountId: string,
    queueName: string
  ): Promise<{ queue_id: string; queue_name: string; created_on?: string }> {
    const res = await this.request<{ queue_id: string; queue_name: string; created_on?: string }>(
      `/accounts/${encodeURIComponent(accountId)}/queues`,
      token,
      {
        method: 'POST',
        body: JSON.stringify({ queue_name: queueName }),
      }
    );
    return res.data.result;
  }

  async deleteQueue(token: string, accountId: string, queueId: string): Promise<void> {
    await this.request(
      `/accounts/${encodeURIComponent(accountId)}/queues/${encodeURIComponent(queueId)}`,
      token,
      { method: 'DELETE' }
    );
  }

  // --- D1 SQL Query Execution ---

  async queryD1Database(
    token: string,
    accountId: string,
    databaseId: string,
    sql: string,
    params: unknown[] = []
  ): Promise<
    Array<{
      results: Array<Record<string, unknown>>;
      success: boolean;
      meta?: Record<string, unknown>;
    }>
  > {
    const res = await this.request<
      Array<{
        results?: Array<Record<string, unknown>>;
        success: boolean;
        meta?: Record<string, unknown>;
      }>
    >(
      `/accounts/${encodeURIComponent(accountId)}/d1/database/${encodeURIComponent(databaseId)}/query`,
      token,
      {
        method: 'POST',
        body: JSON.stringify({ sql, params }),
      },
      30000
    );
    return (res.data.result || []).map((item) => ({
      results: item.results || [],
      success: item.success,
      meta: item.meta,
    }));
  }

  // --- KV Key-Value Operations ---

  async listKvKeys(
    token: string,
    accountId: string,
    namespaceId: string,
    options?: { prefix?: string; cursor?: string; limit?: number }
  ): Promise<{
    keys: Array<{ name: string; expiration?: number; metadata?: Record<string, unknown> }>;
    cursor?: string;
  }> {
    const qs = new URLSearchParams();
    if (options?.prefix) qs.set('prefix', options.prefix);
    if (options?.cursor) qs.set('cursor', options.cursor);
    if (options?.limit) qs.set('limit', String(options.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    const res = await this.request<
      Array<{ name: string; expiration?: number; metadata?: Record<string, unknown> }>
    >(
      `/accounts/${encodeURIComponent(accountId)}/storage/kv/namespaces/${encodeURIComponent(namespaceId)}/keys${suffix}`,
      token
    );
    return {
      keys: res.data.result || [],
      cursor: (res.data as { result_info?: { cursor?: string } }).result_info?.cursor,
    };
  }

  async getKvValue(
    token: string,
    accountId: string,
    namespaceId: string,
    keyName: string
  ): Promise<{ value: string; contentType: string; sizeBytes: number }> {
    const url = `${CLOUDFLARE_API_BASE}/accounts/${encodeURIComponent(accountId)}/storage/kv/namespaces/${encodeURIComponent(namespaceId)}/values/${encodeURIComponent(keyName)}`;
    const response = await this.fetchFn(url, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!response.ok) {
      throw new CloudflareApiException(`Failed to read KV key "${keyName}" (HTTP ${response.status})`, response.status);
    }
    const text = await response.text();
    return {
      value: text,
      contentType: response.headers.get('content-type') || 'text/plain',
      sizeBytes: new TextEncoder().encode(text).length,
    };
  }

  async putKvValue(
    token: string,
    accountId: string,
    namespaceId: string,
    keyName: string,
    value: string,
    expirationTtl?: number
  ): Promise<void> {
    const validatedTtl =
      expirationTtl !== undefined
        ? validateKvExpirationTtl(expirationTtl, `Cloudflare KV key "${keyName}"`)
        : undefined;
    const qs = validatedTtl !== undefined ? `?expiration_ttl=${validatedTtl}` : '';
    const url = `${CLOUDFLARE_API_BASE}/accounts/${encodeURIComponent(accountId)}/storage/kv/namespaces/${encodeURIComponent(namespaceId)}/values/${encodeURIComponent(keyName)}${qs}`;
    const response = await this.fetchFn(url, {
      method: 'PUT',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'text/plain; charset=utf-8',
      },
      body: value,
    });
    if (!response.ok) {
      const detail = await response.text().catch(() => '');
      throw new CloudflareApiException(
        `Failed to write KV key "${keyName}" (HTTP ${response.status})${detail ? `: ${redactSecrets(detail.slice(0, 300))}` : ''}`,
        response.status
      );
    }
  }

  async deleteKvValue(
    token: string,
    accountId: string,
    namespaceId: string,
    keyName: string
  ): Promise<void> {
    await this.request(
      `/accounts/${encodeURIComponent(accountId)}/storage/kv/namespaces/${encodeURIComponent(namespaceId)}/values/${encodeURIComponent(keyName)}`,
      token,
      { method: 'DELETE' }
    );
  }

  // --- R2 Object Browser & Operations ---

  async listR2Objects(
    token: string,
    accountId: string,
    bucketName: string,
    options?: { prefix?: string; cursor?: string; limit?: number }
  ): Promise<{
    objects: Array<{ key: string; size: number; etag?: string; uploaded?: string; http_metadata?: { contentType?: string } }>;
    truncated?: boolean;
    cursor?: string;
  }> {
    const qs = new URLSearchParams();
    if (options?.prefix) qs.set('prefix', options.prefix);
    if (options?.cursor) qs.set('cursor', options.cursor);
    qs.set('per_page', String(options?.limit ?? 100));
    const res = await this.request<
      | Array<{ key: string; size: number; etag?: string; uploaded?: string; http_metadata?: { contentType?: string } }>
      | { objects?: Array<{ key: string; size: number; etag?: string; uploaded?: string; http_metadata?: { contentType?: string } }>; truncated?: boolean; cursor?: string }
    >(
      `/accounts/${encodeURIComponent(accountId)}/r2/buckets/${encodeURIComponent(bucketName)}/objects?${qs.toString()}`,
      token
    );
    const result = res.data.result;
    if (Array.isArray(result)) {
      return {
        objects: result,
        cursor: (res.data as { result_info?: { cursor?: string } }).result_info?.cursor,
      };
    }
    return {
      objects: result?.objects || [],
      truncated: result?.truncated,
      cursor: result?.cursor,
    };
  }

  async getR2Object(
    token: string,
    accountId: string,
    bucketName: string,
    objectKey: string
  ): Promise<{ bytes: ArrayBuffer; contentType: string }> {
    const encodedKey = objectKey.split('/').map(encodeURIComponent).join('/');
    const url = `${CLOUDFLARE_API_BASE}/accounts/${encodeURIComponent(accountId)}/r2/buckets/${encodeURIComponent(bucketName)}/objects/${encodedKey}`;
    const response = await this.fetchFn(url, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!response.ok) {
      throw new CloudflareApiException(`Failed to fetch R2 object "${objectKey}" (HTTP ${response.status})`, response.status);
    }
    return {
      bytes: await response.arrayBuffer(),
      contentType: response.headers.get('content-type') || 'application/octet-stream',
    };
  }

  async putR2Object(
    token: string,
    accountId: string,
    bucketName: string,
    objectKey: string,
    body: ArrayBuffer | Uint8Array | string,
    contentType = 'application/octet-stream'
  ): Promise<void> {
    const encodedKey = objectKey.split('/').map(encodeURIComponent).join('/');
    const url = `${CLOUDFLARE_API_BASE}/accounts/${encodeURIComponent(accountId)}/r2/buckets/${encodeURIComponent(bucketName)}/objects/${encodedKey}`;
    const payload: BodyInit =
      typeof body === 'string'
        ? body
        : body instanceof Uint8Array
        ? (body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength) as ArrayBuffer)
        : body;
    const response = await this.fetchFn(url, {
      method: 'PUT',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': contentType,
      },
      body: payload,
    });
    if (!response.ok) {
      throw new CloudflareApiException(`Failed to upload R2 object "${objectKey}" (HTTP ${response.status})`, response.status);
    }
  }

  async deleteR2Object(
    token: string,
    accountId: string,
    bucketName: string,
    objectKey: string
  ): Promise<void> {
    const encodedKey = objectKey.split('/').map(encodeURIComponent).join('/');
    await this.request(
      `/accounts/${encodeURIComponent(accountId)}/r2/buckets/${encodeURIComponent(bucketName)}/objects/${encodedKey}`,
      token,
      { method: 'DELETE' }
    );
  }

  // --- Durable Objects Namespaces ---

  async listDurableObjectNamespaces(
    token: string,
    accountId: string
  ): Promise<Array<{ id: string; name: string; script?: string; class?: string; use_sqlite?: boolean }>> {
    try {
      const res = await this.request<
        Array<{ id: string; name: string; script?: string; class?: string; use_sqlite?: boolean }>
      >(`/accounts/${encodeURIComponent(accountId)}/workers/durable_objects/namespaces`, token);
      return res.data.result || [];
    } catch (err) {
      if (err instanceof CloudflareApiException && (err.status === 403 || err.status === 404)) {
        return [];
      }
      throw err;
    }
  }

  // --- Workers Live Tail Sessions ---

  async listWorkerTails(
    token: string,
    accountId: string,
    scriptName: string
  ): Promise<Array<{ id: string; url: string; expires_at: string }>> {
    try {
      const res = await this.request<Array<{ id: string; url: string; expires_at: string }>>(
        `/accounts/${encodeURIComponent(accountId)}/workers/scripts/${encodeURIComponent(scriptName)}/tails`,
        token
      );
      return res.data.result || [];
    } catch (err) {
      if (err instanceof CloudflareApiException && err.status === 404) {
        return [];
      }
      throw err;
    }
  }

  async createWorkerTail(
    token: string,
    accountId: string,
    scriptName: string
  ): Promise<{ id: string; url: string; expires_at: string }> {
    const res = await this.request<{ id: string; url: string; expires_at: string }>(
      `/accounts/${encodeURIComponent(accountId)}/workers/scripts/${encodeURIComponent(scriptName)}/tails`,
      token,
      {
        method: 'POST',
        body: JSON.stringify({}),
      }
    );
    return res.data.result;
  }

  async deleteWorkerTail(
    token: string,
    accountId: string,
    scriptName: string,
    tailId: string
  ): Promise<void> {
    await this.request(
      `/accounts/${encodeURIComponent(accountId)}/workers/scripts/${encodeURIComponent(scriptName)}/tails/${encodeURIComponent(tailId)}`,
      token,
      { method: 'DELETE' }
    );
  }

  // --- Cloudflare GraphQL Analytics API (workersInvocationsAdaptive) ---

  async queryWorkerAnalytics(
    token: string,
    accountId: string,
    options: { scriptName?: string; sinceIso: string; untilIso: string }
  ): Promise<{
    buckets: Array<{
      datetimeHour: string;
      scriptName: string;
      status: string;
      requests: number;
      errors: number;
      subrequests: number;
      cpuTimeP50Us: number;
      cpuTimeP99Us: number;
      durationP50Us: number;
      durationP99Us: number;
    }>;
  }> {
    const filterObj: Record<string, unknown> = {
      datetime_geq: options.sinceIso,
      datetime_leq: options.untilIso,
    };
    if (options.scriptName) {
      filterObj.scriptName = options.scriptName;
    }

    const query = `query WorkerAnalytics($accountTag: string!, $filter: AccountWorkersInvocationsAdaptiveFilter_InputObject!) {
      viewer {
        accounts(filter: { accountTag: $accountTag }) {
          workersInvocationsAdaptive(limit: 200, filter: $filter, orderBy: [datetimeHour_ASC]) {
            sum {
              requests
              errors
              subrequests
            }
            quantiles {
              cpuTimeP50
              cpuTimeP99
              durationP50
              durationP99
            }
            dimensions {
              datetimeHour
              scriptName
              status
            }
          }
        }
      }
    }`;

    const response = await this.fetchFn(`${CLOUDFLARE_API_BASE}/graphql`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        query,
        variables: { accountTag: accountId, filter: filterObj },
      }),
    });

    const json = (await response.json()) as {
      data?: {
        viewer?: {
          accounts?: Array<{
            workersInvocationsAdaptive?: Array<{
              sum?: { requests?: number; errors?: number; subrequests?: number };
              quantiles?: { cpuTimeP50?: number; cpuTimeP99?: number; durationP50?: number; durationP99?: number };
              dimensions?: { datetimeHour?: string; scriptName?: string; status?: string };
            }>;
          }>;
        };
      };
      errors?: Array<{ message?: string }>;
    };

    if (!response.ok || (json.errors && json.errors.length > 0 && !json.data)) {
      throw new CloudflareApiException(
        json.errors?.[0]?.message || `GraphQL Analytics query failed (HTTP ${response.status})`,
        response.status
      );
    }

    const rawRows = json.data?.viewer?.accounts?.[0]?.workersInvocationsAdaptive || [];
    return {
      buckets: rawRows.map((row) => ({
        datetimeHour: row.dimensions?.datetimeHour || '',
        scriptName: row.dimensions?.scriptName || options.scriptName || 'all',
        status: row.dimensions?.status || 'success',
        requests: row.sum?.requests ?? 0,
        errors: row.sum?.errors ?? 0,
        subrequests: row.sum?.subrequests ?? 0,
        cpuTimeP50Us: Math.round(row.quantiles?.cpuTimeP50 ?? 0),
        cpuTimeP99Us: Math.round(row.quantiles?.cpuTimeP99 ?? 0),
        durationP50Us: Math.round(row.quantiles?.durationP50 ?? 0),
        durationP99Us: Math.round(row.quantiles?.durationP99 ?? 0),
      })),
    };
  }
}
