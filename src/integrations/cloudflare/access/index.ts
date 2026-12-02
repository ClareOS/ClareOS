import type { MiddlewareHandler } from 'hono';
import { putKvWithValidatedTtl } from '../../../proxy-worker/kv-ttl';
import type { AppVariables, WorkerEnv } from '../../../worker/types';
import { createCloudflareSdk, cloudflareJsonRequest, collectPaginated } from '../client';
import { CloudflareApiException, normalizeCloudflareError } from '../errors';
import type { CloudflareAccessClaims } from '../types';

interface AccessJwksDocument {
  keys?: Array<JsonWebKey & { kid?: string; alg?: string; kty?: string }>;
  fetchedAt?: number;
}

const memoryJwksCache = new Map<string, { keys: Array<JsonWebKey & { kid?: string; alg?: string; kty?: string }>; fetchedAt: number }>();
const JWKS_CACHE_TTL_SECONDS = 300;

export function normalizeAccessTeamDomain(raw: string): string {
  let clean = raw.trim().toLowerCase();
  clean = clean.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  if (!clean) {
    throw new CloudflareApiException('Cloudflare Access team domain is required.', 400);
  }
  if (!clean.includes('.')) {
    clean = `${clean}.cloudflareaccess.com`;
  }
  if (!/^[a-z0-9.-]+$/.test(clean)) {
    throw new CloudflareApiException('Invalid Cloudflare Access team domain.', 400);
  }
  return clean;
}

function base64UrlToUint8Array(input: string): Uint8Array {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + '='.repeat(padLen);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function decodeBase64UrlJson<T>(segment: string): T {
  const bytes = base64UrlToUint8Array(segment);
  const text = new TextDecoder().decode(bytes);
  return JSON.parse(text) as T;
}

async function fetchAccessJwks(
  teamDomain: string,
  env?: Pick<WorkerEnv, 'APP_KV' | 'fetchImpl'>,
  forceRefresh = false
): Promise<Array<JsonWebKey & { kid?: string; alg?: string; kty?: string }>> {
  const normalized = normalizeAccessTeamDomain(teamDomain);
  const cacheKey = `cf_access_jwks:${normalized}`;
  const nowMs = Date.now();

  if (!forceRefresh) {
    const mem = memoryJwksCache.get(normalized);
    if (mem && nowMs - mem.fetchedAt < JWKS_CACHE_TTL_SECONDS * 1000) {
      return mem.keys;
    }

    if (env?.APP_KV) {
      try {
        const kvRaw = await env.APP_KV.get(cacheKey);
        if (kvRaw) {
          const parsed = JSON.parse(kvRaw) as AccessJwksDocument;
          if (Array.isArray(parsed.keys) && parsed.keys.length > 0) {
            memoryJwksCache.set(normalized, { keys: parsed.keys, fetchedAt: parsed.fetchedAt ?? nowMs });
            return parsed.keys;
          }
        }
      } catch {
        // Ignore KV cache read error
      }
    }
  }

  const fetchFn = env?.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const certsUrl = `https://${normalized}/cdn-cgi/access/certs`;
  const res = await fetchFn(certsUrl, { method: 'GET' });
  if (!res.ok) {
    throw new CloudflareApiException(`Failed to fetch Cloudflare Access certs (HTTP ${res.status})`, 502);
  }

  const body = (await res.json().catch(() => null)) as AccessJwksDocument | null;
  const keys = Array.isArray(body?.keys) ? body.keys : [];
  if (keys.length === 0) {
    throw new CloudflareApiException('Cloudflare Access certs response contained no signing keys.', 502);
  }

  memoryJwksCache.set(normalized, { keys, fetchedAt: nowMs });
  if (env?.APP_KV) {
    await putKvWithValidatedTtl(
      env.APP_KV,
      cacheKey,
      JSON.stringify({ keys, fetchedAt: nowMs }),
      JWKS_CACHE_TTL_SECONDS,
      `Cloudflare Access JWKS (${normalized})`
    ).catch(() => undefined);
  }

  return keys;
}

async function importAccessJwk(jwk: JsonWebKey & { kid?: string; alg?: string; kty?: string }, alg: string): Promise<CryptoKey> {
  if (alg === 'RS256' || jwk.kty === 'RSA') {
    return crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify']
    );
  }
  if (alg === 'ES256' || jwk.kty === 'EC') {
    return crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'ECDSA', namedCurve: jwk.crv || 'P-256' },
      false,
      ['verify']
    );
  }
  throw new CloudflareApiException(`Unsupported Cloudflare Access JWT algorithm: ${alg}`, 401);
}

export async function verifyCloudflareAccessJwt(
  jwt: string,
  options: {
    teamDomain: string;
    audienceTag: string;
    env?: Pick<WorkerEnv, 'APP_KV' | 'fetchImpl'>;
    nowSeconds?: number;
  }
): Promise<CloudflareAccessClaims> {
  const parts = jwt.trim().split('.');
  if (parts.length !== 3) {
    throw new CloudflareApiException('Malformed Cloudflare Access JWT assertion.', 401);
  }

  const [headerB64, payloadB64, sigB64] = parts;
  let header: { alg?: string; kid?: string; typ?: string };
  let payload: Record<string, unknown>;
  try {
    header = decodeBase64UrlJson(headerB64);
    payload = decodeBase64UrlJson(payloadB64);
  } catch {
    throw new CloudflareApiException('Unparseable Cloudflare Access JWT encoding.', 401);
  }

  const alg = header.alg || '';
  if (alg !== 'RS256' && alg !== 'ES256') {
    throw new CloudflareApiException(`Unsupported Cloudflare Access JWT signing algorithm "${alg || 'none'}".`, 401);
  }

  const teamDomain = normalizeAccessTeamDomain(options.teamDomain);
  let keys = await fetchAccessJwks(teamDomain, options.env, false);
  let matchingJwk = header.kid ? keys.find((k) => k.kid === header.kid) : keys[0];

  // Key rotation support: if kid is unknown, force-refresh certs once before failing closed
  if (!matchingJwk && header.kid) {
    keys = await fetchAccessJwks(teamDomain, options.env, true);
    matchingJwk = keys.find((k) => k.kid === header.kid);
  }

  if (!matchingJwk) {
    throw new CloudflareApiException('Cloudflare Access signing key ID (kid) not found in team JWKS.', 401);
  }

  const cryptoKey = await importAccessJwk(matchingJwk, alg);
  const signingInput = new Uint8Array(new TextEncoder().encode(`${headerB64}.${payloadB64}`));
  const rawSig = base64UrlToUint8Array(sigB64);
  const signatureBytes = new Uint8Array(rawSig.length);
  signatureBytes.set(rawSig);

  const verifyAlgo: AlgorithmIdentifier | EcdsaParams =
    alg === 'ES256' ? { name: 'ECDSA', hash: 'SHA-256' } : { name: 'RSASSA-PKCS1-v1_5' };

  const signatureValid = await crypto.subtle.verify(verifyAlgo, cryptoKey, signatureBytes, signingInput);
  if (!signatureValid) {
    throw new CloudflareApiException('Invalid Cloudflare Access JWT cryptographic signature.', 401);
  }

  const expectedIssuer = `https://${teamDomain}`;
  const actualIssuer = typeof payload.iss === 'string' ? payload.iss.replace(/\/$/, '').toLowerCase() : '';
  if (actualIssuer !== expectedIssuer) {
    throw new CloudflareApiException('Cloudflare Access JWT issuer mismatch.', 401);
  }

  const audList = Array.isArray(payload.aud)
    ? payload.aud.filter((v): v is string => typeof v === 'string')
    : typeof payload.aud === 'string'
      ? [payload.aud]
      : [];
  if (!audList.includes(options.audienceTag)) {
    throw new CloudflareApiException('Cloudflare Access JWT audience (aud) mismatch.', 403);
  }

  const nowSec = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const clockSkew = 30;
  const exp = typeof payload.exp === 'number' ? payload.exp : Number(payload.exp);
  if (!Number.isFinite(exp) || exp + clockSkew < nowSec) {
    throw new CloudflareApiException('Cloudflare Access JWT has expired.', 401);
  }

  if (payload.nbf !== undefined) {
    const nbf = typeof payload.nbf === 'number' ? payload.nbf : Number(payload.nbf);
    if (!Number.isFinite(nbf) || nbf - clockSkew > nowSec) {
      throw new CloudflareApiException('Cloudflare Access JWT is not yet valid.', 401);
    }
  }

  return {
    sub: String(payload.sub || ''),
    email: typeof payload.email === 'string' ? payload.email.toLowerCase() : undefined,
    name: typeof payload.name === 'string' ? payload.name : undefined,
    aud: audList,
    iss: actualIssuer,
    exp,
    iat: typeof payload.iat === 'number' ? payload.iat : undefined,
    nbf: typeof payload.nbf === 'number' ? payload.nbf : undefined,
    identityNonce: typeof payload.identity_nonce === 'string' ? payload.identity_nonce : undefined,
    custom: typeof payload.custom === 'object' && payload.custom ? (payload.custom as Record<string, unknown>) : undefined,
  };
}

/**
 * Optional Zero Trust Cloudflare Access guard for protected/admin surfaces.
 * Never trusts bare Cf-Access-Authenticated-User-Email headers without verifying Cf-Access-Jwt-Assertion.
 */
export function requireCloudflareAccess(options?: {
  overrideTeamDomain?: string;
  overrideAudience?: string;
}): MiddlewareHandler<{ Bindings: WorkerEnv; Variables: AppVariables & { cfAccessClaims?: CloudflareAccessClaims } }> {
  return async (c, next) => {
    const enabled = c.env.CF_ACCESS_ENABLED === 'true';
    const bareEmailHeader = c.req.header('Cf-Access-Authenticated-User-Email');
    const assertionJwt =
      c.req.header('Cf-Access-Jwt-Assertion') ||
      c.req.header('cf-access-jwt-assertion');

    // Never allow identity spoofing via bare email header alone
    if (bareEmailHeader && !assertionJwt) {
      return c.json(
        { error: 'Cloudflare Access email header rejected without verified Cf-Access-Jwt-Assertion.' },
        401
      );
    }

    if (!enabled) {
      if (assertionJwt && (options?.overrideTeamDomain || c.env.CF_ACCESS_TEAM_DOMAIN) && (options?.overrideAudience || c.env.CF_ACCESS_AUD)) {
        try {
          const claims = await verifyCloudflareAccessJwt(assertionJwt, {
            teamDomain: options?.overrideTeamDomain || c.env.CF_ACCESS_TEAM_DOMAIN!,
            audienceTag: options?.overrideAudience || c.env.CF_ACCESS_AUD!,
            env: c.env,
          });
          c.set('cfAccessClaims', claims);
        } catch (err) {
          return c.json({ error: err instanceof Error ? err.message : 'Invalid Access JWT' }, 401);
        }
      }
      await next();
      return;
    }

    const teamDomain = options?.overrideTeamDomain || c.env.CF_ACCESS_TEAM_DOMAIN;
    const audienceTag = options?.overrideAudience || c.env.CF_ACCESS_AUD;
    if (!teamDomain || !audienceTag) {
      return c.json({ error: 'Cloudflare Access is enabled but CF_ACCESS_TEAM_DOMAIN / CF_ACCESS_AUD are not configured.' }, 503);
    }

    if (!assertionJwt) {
      return c.json({ error: 'Missing required Cf-Access-Jwt-Assertion header.' }, 401);
    }

    try {
      const claims = await verifyCloudflareAccessJwt(assertionJwt, {
        teamDomain,
        audienceTag,
        env: c.env,
      });
      c.set('cfAccessClaims', claims);
      await next();
    } catch (err) {
      const status = err instanceof CloudflareApiException && err.status === 403 ? 403 : 401;
      return c.json({ error: err instanceof Error ? err.message : 'Cloudflare Access verification failed' }, status);
    }
  };
}

// --- Cloudflare Access Zero Trust Management (Apps, Policies, IdPs) ---

export async function listAccessApplications(env: Pick<WorkerEnv, 'fetchImpl'>, token: string, accountId: string) {
  try {
    const sdk = createCloudflareSdk(token, env);
    return await collectPaginated(sdk.zeroTrust.access.applications.list({ account_id: accountId }));
  } catch (err) {
    try {
      const res = await cloudflareJsonRequest<unknown[]>(
        env,
        token,
        `/accounts/${encodeURIComponent(accountId)}/access/apps`
      );
      return Array.isArray(res.result) ? res.result : [];
    } catch {
      throw normalizeCloudflareError(err, 'Failed to list Access applications');
    }
  }
}

export async function getAccessApplication(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  appId: string
) {
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/access/apps/${encodeURIComponent(appId)}`
  );
  return res.result;
}

export async function createAccessApplication(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  input: {
    name: string;
    domain: string;
    type?: 'self_hosted' | 'saas' | 'ssh' | 'vnc' | 'app_launcher' | 'warp' | 'biso' | 'bookmark' | 'dash_sso';
    sessionDuration?: string;
    allowedIdps?: string[];
  }
) {
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/access/apps`,
    {
      method: 'POST',
      body: JSON.stringify({
        name: input.name.trim(),
        domain: input.domain.trim(),
        type: input.type ?? 'self_hosted',
        session_duration: input.sessionDuration ?? '24h',
        allowed_idps: input.allowedIdps,
      }),
    }
  );
  return res.result;
}

export async function updateAccessApplication(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  appId: string,
  input: {
    name: string;
    domain: string;
    type?: 'self_hosted' | 'saas' | 'ssh' | 'vnc' | 'app_launcher' | 'warp' | 'biso' | 'bookmark' | 'dash_sso';
    sessionDuration?: string;
    allowedIdps?: string[];
  }
) {
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/access/apps/${encodeURIComponent(appId)}`,
    {
      method: 'PUT',
      body: JSON.stringify({
        name: input.name.trim(),
        domain: input.domain.trim(),
        type: input.type ?? 'self_hosted',
        session_duration: input.sessionDuration ?? '24h',
        ...(input.allowedIdps ? { allowed_idps: input.allowedIdps } : {}),
      }),
    }
  );
  return res.result;
}

export async function deleteAccessApplication(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  appId: string
) {
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/access/apps/${encodeURIComponent(appId)}`,
    { method: 'DELETE' }
  );
  return res.result;
}

export interface AccessPolicyValidationResult {
  valid: boolean;
  errors: string[];
}

const KNOWN_ACCESS_SELECTOR_KEYS = new Set([
  'email',
  'email_domain',
  'email_list',
  'everyone',
  'ip',
  'ip_list',
  'geo',
  'country',
  'group',
  'service_token',
  'any_valid_service_token',
  'certificate',
  'common_name',
  'auth_method',
  'okta',
  'azureAD',
  'google',
  'github',
  'saml',
  'oidc',
]);

export function validateAccessPolicyInput(input: {
  name: string;
  decision: 'allow' | 'deny' | 'non_identity' | 'bypass';
  include: Array<Record<string, unknown>>;
  exclude?: Array<Record<string, unknown>>;
  require?: Array<Record<string, unknown>>;
  precedence?: number;
}): AccessPolicyValidationResult {
  const errors: string[] = [];
  if (!input.name || input.name.trim().length < 2) {
    errors.push('Policy name must be at least 2 characters.');
  }
  if (!Array.isArray(input.include) || input.include.length === 0) {
    errors.push('At least one include rule is required on an Access policy.');
  } else {
    for (let i = 0; i < input.include.length; i++) {
      const rule = input.include[i];
      if (!rule || typeof rule !== 'object' || Object.keys(rule).length === 0) {
        errors.push(`Include rule #${i + 1} must specify at least one selector.`);
        continue;
      }
      for (const [key, val] of Object.entries(rule)) {
        if (!KNOWN_ACCESS_SELECTOR_KEYS.has(key)) {
          errors.push(`Unsupported Access selector "${key}" in include rule #${i + 1}.`);
        }
        if (key === 'email') {
          const emailVal = typeof (val as { email?: unknown })?.email === 'string' ? (val as { email: string }).email.trim() : '';
          if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(emailVal)) {
            errors.push(`Include rule #${i + 1} requires a valid email address.`);
          }
        }
        if (key === 'email_domain') {
          const domVal = typeof (val as { domain?: unknown })?.domain === 'string' ? (val as { domain: string }).domain.trim() : '';
          if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(domVal)) {
            errors.push(`Include rule #${i + 1} requires a valid email domain (for example company.com).`);
          }
        }
        if (key === 'ip') {
          const ipVal = typeof (val as { ip?: unknown })?.ip === 'string' ? (val as { ip: string }).ip.trim() : '';
          if (!ipVal) {
            errors.push(`Include rule #${i + 1} requires a valid IP/CIDR value.`);
          }
        }
        if (key === 'geo' || key === 'country') {
          const cc =
            typeof (val as { country_code?: unknown })?.country_code === 'string'
              ? (val as { country_code: string }).country_code.trim()
              : '';
          if (!/^[A-Z]{2}$/i.test(cc)) {
            errors.push(`Include rule #${i + 1} requires a 2-letter ISO country code.`);
          }
        }
      }
    }
  }
  if (input.precedence !== undefined && (!Number.isInteger(input.precedence) || input.precedence < 1 || input.precedence > 1000)) {
    errors.push('Policy precedence must be an integer between 1 and 1000.');
  }
  return { valid: errors.length === 0, errors };
}

export async function listAccessPolicies(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  appId: string
) {
  const res = await cloudflareJsonRequest<unknown[]>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/access/apps/${encodeURIComponent(appId)}/policies`
  );
  return Array.isArray(res.result) ? res.result : [];
}

export async function createAccessPolicy(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  appId: string,
  input: {
    name: string;
    decision: 'allow' | 'deny' | 'non_identity' | 'bypass';
    include: Array<Record<string, unknown>>;
    exclude?: Array<Record<string, unknown>>;
    require?: Array<Record<string, unknown>>;
    precedence?: number;
  }
) {
  const validation = validateAccessPolicyInput(input);
  if (!validation.valid) {
    throw new CloudflareApiException(validation.errors[0] || 'Invalid Access policy payload', 400);
  }
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/access/apps/${encodeURIComponent(appId)}/policies`,
    {
      method: 'POST',
      body: JSON.stringify({
        name: input.name.trim(),
        decision: input.decision,
        include: input.include,
        exclude: input.exclude ?? [],
        require: input.require ?? [],
        precedence: input.precedence ?? 1,
      }),
    }
  );
  return res.result;
}

export async function updateAccessPolicy(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  appId: string,
  policyId: string,
  input: {
    name: string;
    decision: 'allow' | 'deny' | 'non_identity' | 'bypass';
    include: Array<Record<string, unknown>>;
    exclude?: Array<Record<string, unknown>>;
    require?: Array<Record<string, unknown>>;
    precedence?: number;
  }
) {
  const validation = validateAccessPolicyInput(input);
  if (!validation.valid) {
    throw new CloudflareApiException(validation.errors[0] || 'Invalid Access policy payload', 400);
  }
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/access/apps/${encodeURIComponent(appId)}/policies/${encodeURIComponent(policyId)}`,
    {
      method: 'PUT',
      body: JSON.stringify({
        name: input.name.trim(),
        decision: input.decision,
        include: input.include,
        exclude: input.exclude ?? [],
        require: input.require ?? [],
        precedence: input.precedence ?? 1,
      }),
    }
  );
  return res.result;
}

export async function deleteAccessPolicy(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string,
  appId: string,
  policyId: string
) {
  const res = await cloudflareJsonRequest<Record<string, unknown>>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/access/apps/${encodeURIComponent(appId)}/policies/${encodeURIComponent(policyId)}`,
    { method: 'DELETE' }
  );
  return res.result;
}

export interface SanitizedAccessIdentityProvider {
  id: string;
  name: string;
  type: string;
  hasClientSecret: boolean;
  hasScimSecret: boolean;
  scimEnabled: boolean;
  configuredSummary: Record<string, string | boolean>;
}

const SECRET_KEY_PATTERN = /secret|token|password|private_key|cert|key$/i;

export function sanitizeAccessIdentityProvider(raw: unknown): SanitizedAccessIdentityProvider {
  const obj = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const config = (obj.config && typeof obj.config === 'object' ? obj.config : {}) as Record<string, unknown>;
  const scim = (obj.scim_config && typeof obj.scim_config === 'object' ? obj.scim_config : {}) as Record<string, unknown>;

  let hasClientSecret = false;
  const configuredSummary: Record<string, string | boolean> = {};
  for (const [k, v] of Object.entries(config)) {
    if (SECRET_KEY_PATTERN.test(k)) {
      if (v) hasClientSecret = true;
      continue;
    }
    if (typeof v === 'string' && v.trim()) {
      configuredSummary[k] = v;
    } else if (typeof v === 'boolean') {
      configuredSummary[k] = v;
    }
  }

  return {
    id: String(obj.id || ''),
    name: String(obj.name || 'Unnamed Identity Provider'),
    type: String(obj.type || 'unknown'),
    hasClientSecret,
    hasScimSecret: Boolean(scim.secret || scim.scim_secret),
    scimEnabled: Boolean(scim.enabled),
    configuredSummary,
  };
}

export async function listAccessIdentityProviders(
  env: Pick<WorkerEnv, 'fetchImpl'>,
  token: string,
  accountId: string
) {
  const res = await cloudflareJsonRequest<unknown[]>(
    env,
    token,
    `/accounts/${encodeURIComponent(accountId)}/access/identity_providers`
  );
  const rawList = Array.isArray(res.result) ? res.result : [];
  return rawList.map(sanitizeAccessIdentityProvider);
}

export function evaluateAccessAppVerification(
  app: Record<string, unknown> | null,
  policies: Array<Record<string, unknown>>
): {
  status: 'protected' | 'partially_configured' | 'not_configured' | 'configuration_error';
  policyCount: number;
  issues: string[];
  warnings: string[];
} {
  const issues: string[] = [];
  const warnings: string[] = [];

  if (!app || !app.id) {
    return {
      status: 'configuration_error',
      policyCount: 0,
      issues: ['Access application record could not be loaded from Cloudflare.'],
      warnings: [],
    };
  }

  const domain = typeof app.domain === 'string' ? app.domain.trim() : '';
  if (!domain) {
    issues.push('Application is missing a protected hostname or domain.');
  }

  const policyCount = Array.isArray(policies) ? policies.length : 0;
  if (policyCount === 0) {
    issues.push('No Zero Trust Access policies are attached to this application yet.');
    return {
      status: 'not_configured',
      policyCount: 0,
      issues,
      warnings,
    };
  }

  const hasRestrictiveAllow = policies.some((p) => {
    const decision = String(p.decision || '').toLowerCase();
    if (decision !== 'allow') return false;
    const include = Array.isArray(p.include) ? p.include : [];
    const usesEveryoneOnly = include.length > 0 && include.every((r) => Boolean((r as { everyone?: unknown }).everyone));
    return !usesEveryoneOnly;
  });

  const hasBypassEveryone = policies.some((p) => {
    const decision = String(p.decision || '').toLowerCase();
    const include = Array.isArray(p.include) ? p.include : [];
    return decision === 'bypass' && include.some((r) => Boolean((r as { everyone?: unknown }).everyone));
  });

  if (hasBypassEveryone) {
    warnings.push('A "bypass everyone" policy is present — traffic matching that rule skips Access authentication.');
  }
  if (!hasRestrictiveAllow) {
    warnings.push('No identity-restricted Allow policy found; verify your allow/bypass rules are intentional.');
  }

  if (issues.length > 0) {
    return { status: 'configuration_error', policyCount, issues, warnings };
  }
  if (warnings.length > 0) {
    return { status: 'partially_configured', policyCount, issues, warnings };
  }
  return { status: 'protected', policyCount, issues, warnings };
}

