import { z } from 'zod';
import { isDisallowedIpAddress } from '../../proxy-worker/proxy-config';
import { generateSecureToken, redactSecrets, sha256Hex, toBase64Url } from '../../worker/crypto';

const textEncoder = new TextEncoder();

export const DEFAULT_CLAREOS_BROKER_BASE_URL = '';
export const MAX_BROKER_RESPONSE_BYTES = 1024 * 1024; // 1 MiB
export const DEFAULT_BROKER_TIMEOUT_MS = 10_000;

export const BROKER_PATHS = {
  registerInstallation: '/api/v1/broker/installations/register',
  verifyDomain: (installationId: string) =>
    `/api/v1/broker/installations/${encodeURIComponent(installationId)}/verify-domain`,
  rotateSecret: (installationId: string) =>
    `/api/v1/broker/installations/${encodeURIComponent(installationId)}/rotate-secret`,
  oauthCloudflareInit: '/api/v1/broker/oauth/cloudflare/init',
  oauthHandoffRedeem: '/api/v1/broker/oauth/handoff/redeem',
  oauthCloudflareRefresh: '/api/v1/broker/oauth/cloudflare/refresh',
  oauthCloudflareRevoke: '/api/v1/broker/oauth/cloudflare/revoke',
} as const;

// ---------------------------------------------------------------------------
// Zod DTO Schemas matching ClareOS/auth contract verbatim
// ---------------------------------------------------------------------------

export const brokerRegisterInstallationResponseSchema = z.object({
  installationId: z.string().min(1),
  installationSecret: z.string().min(16),
  domain: z.string().min(1),
  origin: z.string().url(),
  callbackUrl: z.string().url(),
  status: z.enum(['pending_verification', 'verified', 'revoked', 'suspended', 'migrated']),
  verificationChallenge: z.object({
    token: z.string().min(8),
    expiresAt: z.string().min(1),
    dnsTxt: z.object({
      recordName: z.string().min(1),
      recordValue: z.string().min(1),
    }),
    httpWellKnown: z.object({
      url: z.string().url(),
      expectedPayload: z.object({
        service: z.literal('clareos-auth'),
        installationId: z.string().min(1),
        domain: z.string().min(1),
        challengeToken: z.string().min(8),
      }),
    }),
  }),
});

export type BrokerRegisterInstallationResponse = z.infer<typeof brokerRegisterInstallationResponseSchema>;

export const brokerVerifyDomainResponseSchema = z.object({
  verified: z.literal(true),
  installationId: z.string().min(1),
  domain: z.string().min(1),
  origin: z.string().url(),
  status: z.literal('verified'),
  method: z.enum(['http_well_known', 'dns_txt']),
  verifiedAt: z.string().min(1),
});

export type BrokerVerifyDomainResponse = z.infer<typeof brokerVerifyDomainResponseSchema>;

export const brokerRotateSecretResponseSchema = z.object({
  installationId: z.string().min(1),
  installationSecret: z.string().min(16),
  rotatedAt: z.string().min(1),
});

export type BrokerRotateSecretResponse = z.infer<typeof brokerRotateSecretResponseSchema>;

export const brokerOAuthInitResponseSchema = z.object({
  transactionId: z.string().min(1),
  authorizeUrl: z.string().url(),
  expiresAt: z.string().min(1),
  scopes: z.array(z.string()),
  authorizationMode: z.enum(['connect_account', 'upgrade_scopes', 'reconnect']).optional(),
});

export type BrokerOAuthInitResponse = z.infer<typeof brokerOAuthInitResponseSchema>;

export const brokerRedeemedPayloadSchema = z.object({
  installationId: z.string().min(1),
  purpose: z.enum(['connect_account', 'reconnect', 'upgrade_scopes']),
  authorizationMode: z.enum(['connect_account', 'reconnect', 'upgrade_scopes']).optional(),
  cloudflareSub: z.string().min(1),
  email: z.string().min(1),
  name: z.string().min(1),
  twoFactorEnabled: z.boolean(),
  requestedScopes: z.array(z.string()),
  requestedCapabilities: z.array(z.string()).default([]),
  grantedScopes: z.array(z.string()),
  missingScopes: z.array(z.string()),
  scopeGrantStatus: z.enum(['full', 'partial', 'unknown_omitted']),
  accessToken: z.string().min(1),
  refreshToken: z.string().nullable(),
  tokenExpiresAt: z.string().nullable(),
  accounts: z.array(
    z.object({
      id: z.string().min(1),
      name: z.string(),
    })
  ),
});

export type BrokerRedeemedPayload = z.infer<typeof brokerRedeemedPayloadSchema>;

export const brokerRefreshResponseSchema = z.object({
  accessToken: z.string().min(1),
  refreshToken: z.string().nullable(),
  tokenExpiresAt: z.string().nullable(),
  grantedScopes: z.array(z.string()).nullable(),
});

export type BrokerRefreshResponse = z.infer<typeof brokerRefreshResponseSchema>;

export const brokerRevokeResponseSchema = z.object({
  upstreamStatus: z.enum(['upstream_confirmed', 'upstream_unsupported', 'upstream_failed']),
  upstreamConfirmed: z.boolean(),
  upstreamHttpStatus: z.number().nullable(),
  errorCode: z.string().nullable(),
  message: z.string(),
  retryable: z.boolean(),
  revokedAt: z.string().nullable(),
});

export type BrokerRevokeResponse = z.infer<typeof brokerRevokeResponseSchema>;

// ---------------------------------------------------------------------------
// Signing helper matching ClareOS/auth/src/lib/crypto/hash.ts verbatim
// ---------------------------------------------------------------------------

export function canonicalizeBrokerPathname(rawPathname: string): string {
  const trimmed = rawPathname.trim();
  if (!trimmed.startsWith('/')) {
    throw new BrokerClientError({
      message: 'Broker request pathname must start with /.',
      status: 400,
      code: 'INVALID_BROKER_PATHNAME',
    });
  }
  if (trimmed.includes('?') || trimmed.includes('#')) {
    throw new BrokerClientError({
      message: 'Signed broker request pathname must not include query string or fragment.',
      status: 400,
      code: 'INVALID_BROKER_PATHNAME',
    });
  }
  return new URL(trimmed, 'https://clareos.invalid').pathname;
}

export async function buildCanonicalBrokerRequestString(params: {
  method: string;
  pathname: string;
  installationId: string;
  timestamp: string;
  nonce: string;
  bodyText: string;
}): Promise<string> {
  const bodyHash = sha256Hex(params.bodyText);
  const canonicalPath = canonicalizeBrokerPathname(params.pathname);
  return [
    params.method.toUpperCase(),
    canonicalPath,
    params.installationId.trim(),
    params.timestamp.trim(),
    params.nonce.trim(),
    bodyHash,
  ].join('\n');
}

export async function signClareOsBrokerRequest(params: {
  installationId: string;
  installationSecret: string;
  method: string;
  pathname: string;
  bodyText: string;
  timestamp?: string;
  nonce?: string;
}): Promise<{
  timestamp: string;
  nonce: string;
  signature: string;
  headers: Record<string, string>;
}> {
  const timestamp = params.timestamp?.trim() || String(Math.floor(Date.now() / 1000));
  if (!/^\d{9,12}$/.test(timestamp)) {
    throw new BrokerClientError({
      message: 'Broker request timestamp must be a valid Unix epoch seconds string.',
      status: 400,
      code: 'INVALID_BROKER_TIMESTAMP',
    });
  }
  const nonce = params.nonce?.trim() || generateSecureToken(24);
  if (nonce.length < 8 || /[\r\n]/.test(nonce)) {
    throw new BrokerClientError({
      message: 'Broker request nonce must be a non-empty opaque token without newlines.',
      status: 400,
      code: 'INVALID_BROKER_NONCE',
    });
  }
  const installationId = params.installationId.trim();
  const installationSecret = params.installationSecret.trim();
  if (!installationId || !installationSecret) {
    throw new BrokerClientError({
      message: 'Installation credentials are required for broker request signing.',
      status: 400,
      code: 'MISSING_INSTALLATION_CREDENTIALS',
    });
  }
  const secretHash = sha256Hex(installationSecret);

  const canonical = await buildCanonicalBrokerRequestString({
    method: params.method,
    pathname: params.pathname,
    installationId,
    timestamp,
    nonce,
    bodyText: params.bodyText,
  });

  const baseKey = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(secretHash),
    { name: 'HKDF' },
    false,
    ['deriveKey']
  );

  const signingKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: textEncoder.encode('clareos-auth-hkdf-v1'),
      info: textEncoder.encode('clareos-auth/v1/broker-signed-request-v1'),
    },
    baseKey,
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    false,
    ['sign']
  );

  const rawSig = await crypto.subtle.sign('HMAC', signingKey, textEncoder.encode(canonical));
  const signature = toBase64Url(new Uint8Array(rawSig));

  return {
    timestamp,
    nonce,
    signature,
    headers: {
      'X-ClareOS-Installation-Id': installationId,
      'X-ClareOS-Installation-Secret': installationSecret,
      'X-ClareOS-Timestamp': timestamp,
      'X-ClareOS-Nonce': nonce,
      'X-ClareOS-Signature': signature,
    },
  };
}

// ---------------------------------------------------------------------------
// Transport + Strict Error Handling
// ---------------------------------------------------------------------------

export class BrokerClientError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly transient: boolean;
  public readonly revoked: boolean;

  constructor(params: {
    message: string;
    status: number;
    code?: string;
    transient?: boolean;
    revoked?: boolean;
  }) {
    super(redactSecrets(params.message));
    this.name = 'BrokerClientError';
    this.status = params.status;
    this.code = params.code || 'BROKER_ERROR';
    this.transient = Boolean(params.transient);
    this.revoked = Boolean(params.revoked);
  }
}

export interface BrokerCredentials {
  installationId: string;
  installationSecret: string;
}

export interface BrokerClientOptions {
  baseUrl?: string;
  allowLocalHttp?: boolean;
  isProduction?: boolean;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
  correlationId?: string;
}

function isLocalHostname(hostname: string): boolean {
  const clean = hostname.toLowerCase();
  return (
    clean === 'localhost' ||
    clean === '127.0.0.1' ||
    clean === '::1' ||
    clean === '[::1]' ||
    clean.endsWith('.local') ||
    clean.endsWith('.test')
  );
}

function isIpLiteralHostname(hostname: string): boolean {
  const clean = hostname.trim().replace(/^\[|\]$/g, '');
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean) || clean.includes(':');
}

export function normalizeBrokerBaseUrl(
  rawUrl: string | undefined,
  options?: { allowLocalHttp?: boolean; isProduction?: boolean }
): string {
  const candidate = (rawUrl || DEFAULT_CLAREOS_BROKER_BASE_URL).trim().replace(/\/+$/, '');
  if (!candidate) {
    throw new BrokerClientError({
      message: 'CLAREOS_BROKER_BASE_URL is not configured.',
      status: 500,
      code: 'INVALID_BROKER_URL',
    });
  }
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new BrokerClientError({
      message: 'CLAREOS_BROKER_BASE_URL is not a valid URL.',
      status: 500,
      code: 'INVALID_BROKER_URL',
    });
  }

  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new BrokerClientError({
      message: 'CLAREOS_BROKER_BASE_URL must be a clean origin URL without credentials, query, or hash.',
      status: 500,
      code: 'INVALID_BROKER_URL',
    });
  }

  if (parsed.pathname && parsed.pathname !== '/') {
    throw new BrokerClientError({
      message: 'CLAREOS_BROKER_BASE_URL must not contain a base path prefix.',
      status: 500,
      code: 'INVALID_BROKER_URL',
    });
  }

  const allowLocal = Boolean(options?.allowLocalHttp) && !options?.isProduction;
  const hostname = parsed.hostname.toLowerCase();

  if (parsed.protocol === 'https:') {
    if (isIpLiteralHostname(hostname) && isDisallowedIpAddress(hostname)) {
      if (!(allowLocal && isLocalHostname(hostname))) {
        throw new BrokerClientError({
          message: 'CLAREOS_BROKER_BASE_URL cannot target private, loopback, or link-local IP addresses.',
          status: 500,
          code: 'SSRF_BLOCKED_BROKER_URL',
        });
      }
    }
    if (options?.isProduction && (isLocalHostname(hostname) || hostname.endsWith('.internal'))) {
      throw new BrokerClientError({
        message: 'CLAREOS_BROKER_BASE_URL cannot target localhost or internal hostnames in production.',
        status: 500,
        code: 'SSRF_BLOCKED_BROKER_URL',
      });
    }
    return parsed.origin;
  }

  const allowHttp = allowLocal && isLocalHostname(hostname);
  if (parsed.protocol === 'http:' && allowHttp) {
    return parsed.origin;
  }

  throw new BrokerClientError({
    message: 'Broker endpoint must use HTTPS (local HTTP is permitted only in non-production test environments).',
    status: 500,
    code: 'INSECURE_BROKER_URL',
  });
}

async function readResponseTextBounded(res: Response, maxBytes: number): Promise<string> {
  const declared = Number(res.headers.get('content-length') || 0);
  if (Number.isFinite(declared) && declared > maxBytes) {
    await res.body?.cancel().catch(() => undefined);
    throw new BrokerClientError({
      message: `Broker response exceeded maximum allowed size (${maxBytes} bytes).`,
      status: 502,
      code: 'BROKER_RESPONSE_TOO_LARGE',
    });
  }

  if (!res.body) {
    return res.text();
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined);
          throw new BrokerClientError({
            message: `Broker response exceeded maximum allowed size (${maxBytes} bytes).`,
            status: 502,
            code: 'BROKER_RESPONSE_TOO_LARGE',
          });
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

function parseBrokerErrorPayload(rawText: string): { code?: string; message?: string; revoked?: boolean } {
  if (!rawText) return {};
  try {
    const parsed = JSON.parse(rawText) as {
      code?: string;
      error?: string | { code?: string; message?: string };
      message?: string;
      details?: { revoked?: boolean };
    };
    const nestedErr = typeof parsed.error === 'object' && parsed.error !== null ? parsed.error : null;
    const code = nestedErr?.code || parsed.code || (typeof parsed.error === 'string' ? parsed.error : undefined);
    const message =
      nestedErr?.message ||
      parsed.message ||
      (typeof parsed.error === 'string' ? parsed.error : undefined);
    const revoked = Boolean(parsed.details?.revoked || code === 'OAUTH_REVOKED');
    return { code, message, revoked };
  } catch {
    return { message: rawText.slice(0, 300) };
  }
}

export class ClareOsBrokerClient {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly fetchFn: typeof fetch;
  private readonly correlationId?: string;

  constructor(options: BrokerClientOptions = {}) {
    this.baseUrl = normalizeBrokerBaseUrl(options.baseUrl, {
      allowLocalHttp: options.allowLocalHttp,
      isProduction: options.isProduction,
    });
    this.timeoutMs = Math.max(1000, Math.min(30_000, options.timeoutMs ?? DEFAULT_BROKER_TIMEOUT_MS));
    this.fetchFn = options.fetchFn ?? fetch;
    this.correlationId = options.correlationId;
  }

  private async postJson<T>(params: {
    pathname: string;
    body: unknown;
    schema: z.ZodType<T>;
    credentials?: BrokerCredentials;
  }): Promise<T> {
    const canonicalPathname = canonicalizeBrokerPathname(params.pathname);
    const targetUrl = `${this.baseUrl}${canonicalPathname}`;
    const bodyText = JSON.stringify(params.body ?? {});

    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    };

    if (this.correlationId) {
      headers['X-Request-Id'] = this.correlationId;
    }

    if (params.credentials) {
      const signed = await signClareOsBrokerRequest({
        installationId: params.credentials.installationId,
        installationSecret: params.credentials.installationSecret,
        method: 'POST',
        pathname: params.pathname,
        bodyText,
      });
      Object.assign(headers, signed.headers);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    let res: Response;
    try {
      res = await this.fetchFn(targetUrl, {
        method: 'POST',
        headers,
        body: bodyText,
        redirect: 'manual',
        signal: controller.signal,
      });
    } catch (err) {
      const isTimeout = err instanceof Error && err.name === 'AbortError';
      throw new BrokerClientError({
        message: isTimeout
          ? `ClareOS Auth broker request timed out after ${this.timeoutMs}ms`
          : `Failed to reach ClareOS Auth broker: ${err instanceof Error ? err.message : 'network error'}`,
        status: isTimeout ? 504 : 502,
        code: isTimeout ? 'BROKER_TIMEOUT' : 'BROKER_UNREACHABLE',
        transient: true,
      });
    } finally {
      clearTimeout(timer);
    }

    if ((res.status >= 300 && res.status < 400) || res.type === 'opaqueredirect') {
      await res.body?.cancel().catch(() => undefined);
      throw new BrokerClientError({
        message: 'ClareOS Auth broker responded with an unexpected HTTP redirect',
        status: 502,
        code: 'BROKER_REDIRECT_REJECTED',
      });
    }

    const rawText = await readResponseTextBounded(res, MAX_BROKER_RESPONSE_BYTES);

    if (!res.ok) {
      const parsedErr = parseBrokerErrorPayload(rawText);
      const isRevoked =
        Boolean(parsedErr.revoked) ||
        parsedErr.code === 'OAUTH_REVOKED' ||
        (res.status === 401 && /revok|invalid_grant/i.test(parsedErr.message || ''));
      throw new BrokerClientError({
        message: parsedErr.message || `Broker returned HTTP ${res.status}`,
        status: res.status,
        code: parsedErr.code || `HTTP_${res.status}`,
        transient: res.status >= 500 || res.status === 429,
        revoked: isRevoked,
      });
    }

    let json: unknown;
    try {
      json = rawText ? JSON.parse(rawText) : {};
    } catch {
      throw new BrokerClientError({
        message: 'ClareOS Auth broker returned malformed JSON response',
        status: 502,
        code: 'BROKER_INVALID_JSON',
      });
    }

    const parsed = params.schema.safeParse(json);
    if (!parsed.success) {
      throw new BrokerClientError({
        message: 'ClareOS Auth broker response failed schema validation',
        status: 502,
        code: 'BROKER_SCHEMA_MISMATCH',
      });
    }

    return parsed.data;
  }

  async registerInstallation(input: {
    origin: string;
    callbackUrl: string;
    label?: string;
  }): Promise<BrokerRegisterInstallationResponse> {
    return this.postJson({
      pathname: BROKER_PATHS.registerInstallation,
      body: {
        origin: input.origin,
        callbackUrl: input.callbackUrl,
        ...(input.label ? { label: input.label } : {}),
      },
      schema: brokerRegisterInstallationResponseSchema,
    });
  }

  async verifyInstallationDomain(
    credentials: BrokerCredentials,
    input: { method: 'http_well_known' | 'dns_txt' }
  ): Promise<BrokerVerifyDomainResponse> {
    return this.postJson({
      pathname: BROKER_PATHS.verifyDomain(credentials.installationId),
      credentials,
      body: { method: input.method },
      schema: brokerVerifyDomainResponseSchema,
    });
  }

  async rotateInstallationSecret(
    credentials: BrokerCredentials
  ): Promise<BrokerRotateSecretResponse> {
    return this.postJson({
      pathname: BROKER_PATHS.rotateSecret(credentials.installationId),
      credentials,
      body: {},
      schema: brokerRotateSecretResponseSchema,
    });
  }

  async initCloudflareOAuth(
    credentials: BrokerCredentials,
    input: {
      callbackUrl: string;
      installationState: string;
      nonce: string;
      codeChallenge: string;
      codeChallengeMethod: 'S256';
      purpose: 'connect_account' | 'reconnect' | 'upgrade_scopes';
      authorizationMode?: 'connect_account' | 'reconnect' | 'upgrade_scopes';
      requestedScopes: string[];
      requestedCapabilities?: string[];
      confirmHighRisk?: boolean;
    }
  ): Promise<BrokerOAuthInitResponse> {
    return this.postJson({
      pathname: BROKER_PATHS.oauthCloudflareInit,
      credentials,
      body: input,
      schema: brokerOAuthInitResponseSchema,
    });
  }

  async redeemBrokerHandoff(
    credentials: BrokerCredentials,
    input: {
      handoffCode: string;
      installationState: string;
      nonce: string;
      codeVerifier: string;
    }
  ): Promise<BrokerRedeemedPayload> {
    return this.postJson({
      pathname: BROKER_PATHS.oauthHandoffRedeem,
      credentials,
      body: input,
      schema: brokerRedeemedPayloadSchema,
    });
  }

  async refreshCloudflareToken(
    credentials: BrokerCredentials,
    input: { refreshToken: string }
  ): Promise<BrokerRefreshResponse> {
    return this.postJson({
      pathname: BROKER_PATHS.oauthCloudflareRefresh,
      credentials,
      body: input,
      schema: brokerRefreshResponseSchema,
    });
  }

  async revokeCloudflareToken(
    credentials: BrokerCredentials,
    input: {
      token: string;
      tokenTypeHint?: 'refresh_token' | 'access_token';
      installationId?: string;
      connectionId?: string;
      cloudflareAccountId?: string;
    }
  ): Promise<BrokerRevokeResponse> {
    return this.postJson({
      pathname: BROKER_PATHS.oauthCloudflareRevoke,
      credentials,
      body: input,
      schema: brokerRevokeResponseSchema,
    });
  }
}
