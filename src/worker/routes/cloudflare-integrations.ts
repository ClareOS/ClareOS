import { Hono, type Context } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import { z } from 'zod';
import {
  CLOUDFLARE_BUILT_IN_PROFILE_MAP,
  CLOUDFLARE_OAUTH_FEATURES,
  CLOUDFLARE_OAUTH_OPENID_CONFIG_URL,
  CloudflareScopeAggregationError,
  MAX_CONFIGURABLE_AUTHORIZE_URL_LENGTH,
  MIN_AUTHORIZE_URL_LENGTH,
  aggregateCloudflareOAuthScopes,
  buildScopeDiscrepancySummary,
  deriveScopeGrantMetadata,
  evaluateGrantedFeatureAccess,
  formatCloudflareScopeStatusMessage,
  parseScopeString,
  partitionExistingCloudflareScopes,
  resolveCloudflareTokenScopeResponse,
  type CloudflareScopeDiscrepancySummary,
} from '../../integrations/cloudflare/oauth';
import {
  ACCOUNTS_CONNECT_DEFAULT_EXTRA_SCOPES,
  buildPermissionRegistryPayload,
  buildSelectedCustomProfileInputs,
  createCustomPermissionProfile,
  listCustomPermissionProfiles,
  resolveEffectiveCloudflareOAuthScopes,
  saveActivePermissionConfig,
  updateCustomPermissionProfile,
  type CloudflareScopeResolutionMode,
} from '../services/cloudflare-oauth-permissions';
import {
  CLOUDFLARE_OAUTH_AUTH_URL,
  CLOUDFLARE_OAUTH_REVOKE_URL,
  CLOUDFLARE_OAUTH_TOKEN_URL,
  CLOUDFLARE_OAUTH_USERINFO_URL,
  CloudflareApiClient,
  CloudflareApiException,
} from '../cloudflare-api';
import {
  sha256Hex,
  redactKnownSecrets,
  redactSecrets,
  generateUuid,
  generateSecureToken,
  generatePkcePair,
  encryptSecret,
  hmacSha256Hex,
  verifyHmacSha256Hex,
} from '../crypto';
import { ensureD1SchemaBootstrapped } from '../d1-bootstrap';
import {
  SESSION_COOKIE_NAME,
  authMiddleware,
  checkRateLimit,
  decryptSecretWithEnv,
  getClientIp,
  getDecryptionKeyEntries,
  getEncryptionKey,
  isProductionRuntime,
  recordAuditLog,
  requirePermission,
  requireVerifiedEmail,
  resolveSessionAuthContext,
} from '../security';
import { setNoncedHtmlSecurityHeaders } from '../security-headers';
import { getAllowedHosts, isHostAllowed, resolveCanonicalAppBaseUrl, resolveRequestTransport } from '../trusted-proxy';
import { hasPermission, type AppVariables, type D1PreparedStatementLike, type WorkerEnv } from '../types';

const cloudflareIntegrationsRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

export const CLOUDFLARE_INTEGRATIONS_CALLBACK_PATH = '/api/integrations/cloudflare/callback';
export const CLOUDFLARE_OAUTH_TX_COOKIE_PREFIX = 'clareos_cf_oauth_tx_';
const CLOUDFLARE_OAUTH_TX_TTL_SECONDS = 10 * 60;
const CLOUDFLARE_OAUTH_TX_STATE_ID_RE = /^[A-Za-z0-9_-]{8,128}$/;
const CLOUDFLARE_OAUTH_TX_NONCE_RE = /^[A-Za-z0-9_-]{32,128}$/;
const CLOUDFLARE_OAUTH_TX_MAC_RE = /^[a-f0-9]{64}$/;

export function getCloudflareOAuthTransactionCookieName(stateId: string): string {
  if (!CLOUDFLARE_OAUTH_TX_STATE_ID_RE.test(stateId)) {
    throw new Error('Invalid OAuth state ID for transaction cookie binding');
  }
  return `${CLOUDFLARE_OAUTH_TX_COOKIE_PREFIX}${stateId}`;
}

function getOAuthTransactionBindingKeys(env: WorkerEnv): string[] {
  const sessionSecret = (
    env.SESSION_SECRET ||
    (typeof process !== 'undefined' ? process.env?.SESSION_SECRET : undefined) ||
    ''
  ).trim();
  const encEntries = getDecryptionKeyEntries(env);
  return encEntries.map((entry) =>
    sha256Hex(`clareos:cf-oauth-tx-binding:v1:${sessionSecret}:${entry.key}`)
  );
}

function buildOAuthTransactionCanonicalMessage(params: {
  stateId: string;
  stateHash: string;
  userId: string;
  organizationId: string;
  expiresAtMs: number;
  nonce: string;
}): string {
  return [
    'clareos-cf-oauth-tx-v1',
    params.stateId,
    params.stateHash,
    params.userId,
    params.organizationId,
    String(params.expiresAtMs),
    params.nonce,
  ].join('|');
}

async function createOAuthTransactionProofToken(
  env: WorkerEnv,
  params: {
    stateId: string;
    stateHash: string;
    userId: string;
    organizationId: string;
    expiresAtMs: number;
  }
): Promise<string> {
  const nonce = generateSecureToken(32);
  const keys = getOAuthTransactionBindingKeys(env);
  const message = buildOAuthTransactionCanonicalMessage({ ...params, nonce });
  const macHex = await hmacSha256Hex(keys[0], message);
  return `${nonce}.${params.expiresAtMs}.${macHex}`;
}

async function verifyOAuthTransactionProofToken(
  env: WorkerEnv,
  rawCookie: string | undefined,
  expected: {
    stateId: string;
    stateHash: string;
    userId: string;
    organizationId: string;
    stateExpiresAtIso: string;
  }
): Promise<{ valid: true } | { valid: false; reason: string }> {
  if (!rawCookie) {
    return { valid: false, reason: 'missing_browser_binding_cookie' };
  }
  const parts = rawCookie.split('.');
  if (parts.length !== 3) {
    return { valid: false, reason: 'malformed_browser_binding_cookie' };
  }
  const [nonce, expiresRaw, macHex] = parts;
  if (
    !CLOUDFLARE_OAUTH_TX_NONCE_RE.test(nonce) ||
    !/^\d{10,16}$/.test(expiresRaw) ||
    !CLOUDFLARE_OAUTH_TX_MAC_RE.test(macHex)
  ) {
    return { valid: false, reason: 'malformed_browser_binding_cookie' };
  }

  const proofExpiresAtMs = Number(expiresRaw);
  const stateExpiresAtMs = new Date(expected.stateExpiresAtIso).getTime();
  if (!Number.isSafeInteger(proofExpiresAtMs) || !Number.isFinite(stateExpiresAtMs)) {
    return { valid: false, reason: 'invalid_browser_binding_expiry' };
  }
  if (proofExpiresAtMs <= Date.now()) {
    return { valid: false, reason: 'expired_browser_binding_cookie' };
  }
  if (proofExpiresAtMs > stateExpiresAtMs) {
    return { valid: false, reason: 'browser_binding_expiry_exceeds_state' };
  }

  const keys = getOAuthTransactionBindingKeys(env);
  const message = buildOAuthTransactionCanonicalMessage({
    stateId: expected.stateId,
    stateHash: expected.stateHash,
    userId: expected.userId,
    organizationId: expected.organizationId,
    expiresAtMs: proofExpiresAtMs,
    nonce,
  });

  for (const key of keys) {
    if (await verifyHmacSha256Hex(key, message, macHex)) {
      return { valid: true };
    }
  }
  return { valid: false, reason: 'browser_binding_state_mismatch' };
}

function isHttpsRequest(c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>): boolean {
  return resolveRequestTransport({
    request: c.req.raw,
    url: c.req.url,
    headers: c.req.raw.headers,
    env: c.env,
  }).isHttps;
}

function setCloudflareOAuthTransactionCookie(
  c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>,
  stateId: string,
  token: string,
  maxAgeSeconds = CLOUDFLARE_OAUTH_TX_TTL_SECONDS
): void {
  setCookie(c, getCloudflareOAuthTransactionCookieName(stateId), token, {
    httpOnly: true,
    secure: isHttpsRequest(c),
    sameSite: 'Lax',
    path: CLOUDFLARE_INTEGRATIONS_CALLBACK_PATH,
    maxAge: maxAgeSeconds,
  });
}

function clearCloudflareOAuthTransactionCookie(
  c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>,
  stateId: string
): void {
  deleteCookie(c, getCloudflareOAuthTransactionCookieName(stateId), {
    path: CLOUDFLARE_INTEGRATIONS_CALLBACK_PATH,
    secure: isHttpsRequest(c),
    sameSite: 'Lax',
  });
}

interface CloudflareOAuthConnectionRow {
  id: string;
  organization_id: string;
  user_id: string;
  provider: string;
  auth_method: string;
  status: 'connected' | 'expired' | 'revoked' | 'disconnected' | 'error';
  status_message: string | null;
  subject_id: string | null;
  subject_email: string | null;
  subject_name: string | null;
  requested_scopes_json: string;
  granted_scopes_json: string;
  requested_features_json: string;
  authorized_account_ids_json: string;
  authorized_accounts_json: string;
  encrypted_access_token: string | null;
  access_token_iv: string | null;
  encrypted_refresh_token: string | null;
  refresh_token_iv: string | null;
  key_version: string;
  token_expires_at: string | null;
  redirect_uri: string | null;
  connected_at: string;
  last_synced_at: string | null;
  last_refreshed_at: string | null;
  revoked_at: string | null;
  disconnected_at: string | null;
  created_at: string;
  updated_at: string;
}

interface AuthorizedAccountSummary {
  id: string;
  name: string;
  type: string | null;
}

async function ensureCloudflareIntegrationTables(env: WorkerEnv): Promise<void> {
  if (!env.DB) return;
  await ensureD1SchemaBootstrapped(env.DB, {
    disableRuntimeMutations: env.DISABLE_RUNTIME_MIGRATIONS === 'true',
  });
}

function getOAuthClientCredentials(env: WorkerEnv) {
  const clientId = (env.CLOUDFLARE_OAUTH_CLIENT_ID || process.env.CLOUDFLARE_OAUTH_CLIENT_ID || '').trim();
  const clientSecret = (env.CLOUDFLARE_OAUTH_CLIENT_SECRET || process.env.CLOUDFLARE_OAUTH_CLIENT_SECRET || '').trim() || undefined;
  return {
    clientId,
    clientSecret,
    configured: Boolean(clientId),
    authMethod: clientSecret ? 'pkce_confidential' : 'pkce_public',
    tokenEndpointAuthMethod: clientSecret ? 'client_secret_post' : 'none',
  } as const;
}

function resolveIntegrationRedirectUri(
  c: { env: WorkerEnv; req: { url: string; raw?: Request; header: (name: string) => string | undefined } },
  explicit?: string
): string {
  const canonicalBase = resolveCanonicalAppBaseUrl(c, { requireInProduction: true });
  const envRedirectRaw = (
    c.env.CLOUDFLARE_OAUTH_REDIRECT_URI ||
    process.env.CLOUDFLARE_OAUTH_REDIRECT_URI ||
    ''
  ).trim();

  let envRedirectOrigin: string | null = null;
  if (envRedirectRaw) {
    const parsedEnv = new URL(envRedirectRaw);
    if (isProductionRuntime(c.env) && parsedEnv.protocol !== 'https:') {
      throw new Error('CLOUDFLARE_OAUTH_REDIRECT_URI must use HTTPS in production');
    }
    envRedirectOrigin = parsedEnv.origin;
  }

  if (explicit) {
    const parsedExplicit = new URL(explicit);
    const validPath =
      parsedExplicit.pathname === CLOUDFLARE_INTEGRATIONS_CALLBACK_PATH ||
      parsedExplicit.pathname === `${CLOUDFLARE_INTEGRATIONS_CALLBACK_PATH}/`;
    if (!validPath) {
      throw new Error('Untrusted OAuth redirectUri path');
    }
    const expectedOrigin = new URL(canonicalBase).origin;
    const prod = isProductionRuntime(c.env);
    const explicitlyAllowedHost =
      getAllowedHosts(c.env).length > 0 &&
      parsedExplicit.protocol === 'https:' &&
      isHostAllowed(parsedExplicit.host, c.env);

    if (prod) {
      if (parsedExplicit.protocol !== 'https:') {
        throw new Error('OAuth redirectUri must use HTTPS in production');
      }
      if (
        parsedExplicit.origin !== expectedOrigin &&
        parsedExplicit.origin !== envRedirectOrigin &&
        !explicitlyAllowedHost
      ) {
        throw new Error('Untrusted OAuth redirectUri');
      }
    } else {
      const reqOrigin = new URL(c.req.url).origin;
      if (
        parsedExplicit.origin !== expectedOrigin &&
        parsedExplicit.origin !== reqOrigin &&
        parsedExplicit.origin !== envRedirectOrigin &&
        !explicitlyAllowedHost
      ) {
        throw new Error('Untrusted OAuth redirectUri');
      }
    }
    return parsedExplicit.toString();
  }

  if (envRedirectRaw) {
    return new URL(envRedirectRaw).toString();
  }

  return `${canonicalBase}${CLOUDFLARE_INTEGRATIONS_CALLBACK_PATH}`;
}

function safeJsonParseArray<T>(raw: string | null | undefined, fallback: T[] = []): T[] {
  if (!raw) return fallback;
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as T[]) : fallback;
  } catch {
    return fallback;
  }
}

function computeTokenHealth(status: string, tokenExpiresAt: string | null): 'healthy' | 'expiring_soon' | 'expired' | 'revoked' | 'disconnected' | 'error' {
  if (status === 'revoked') return 'revoked';
  if (status === 'disconnected') return 'disconnected';
  if (status === 'expired') return 'expired';
  if (status === 'error') return 'error';
  if (tokenExpiresAt) {
    const msLeft = new Date(tokenExpiresAt).getTime() - Date.now();
    if (msLeft <= 0) return 'expired';
    if (msLeft < 10 * 60 * 1000) return 'expiring_soon';
  }
  return 'healthy';
}

interface LinkedAccountScopeRow {
  id: string;
  cf_account_id: string;
  oauth_connection_id: string | null;
  status: string;
  scope_grant_status: string | null;
  granted_scopes_json: string | null;
  missing_scopes_json: string | null;
  token_expires_at: string | null;
  updated_at: string;
}

interface LinkedAccountScopeMeta {
  scope_grant_status: string | null;
  missing_scopes_json: string | null;
  hasLinkedAccounts: boolean;
  allLinkedAccountsDisconnected: boolean;
  hasErrorOrExpiredAccount: boolean;
  hasAuthoritativeMetadata: boolean;
  inconsistent: boolean;
}

function normalizeScopeGrantStatusForCompare(status: string | null | undefined): string {
  if (!status) return 'unknown_unconfirmed';
  if (status === 'partial') return 'provider_confirmed_partial';
  if (status === 'unknown_omitted') return 'omitted_identical_inferred';
  return status;
}

function scopeGrantConservativeRank(status: string | null | undefined): number {
  switch (normalizeScopeGrantStatusForCompare(status)) {
    case 'explicit_empty_unconfirmed':
      return 1;
    case 'invalid_provider_scope':
      return 2;
    case 'omitted_identical_inferred':
      return 3;
    case 'provider_confirmed_partial':
      return 4;
    case 'provider_confirmed_full':
      return 5;
    default:
      return 0;
  }
}

async function fetchLinkedAccountScopeMetaMap(
  db: WorkerEnv['DB'],
  organizationId: string,
  connections: readonly Pick<CloudflareOAuthConnectionRow, 'id' | 'authorized_account_ids_json'>[]
): Promise<Map<string, LinkedAccountScopeMeta>> {
  const result = new Map<string, LinkedAccountScopeMeta>();
  const uniqueIds = Array.from(new Set(connections.map((c) => c.id).filter(Boolean)));
  if (uniqueIds.length === 0) return result;
  const placeholders = uniqueIds.map(() => '?').join(', ');
  const rows = await db
    .prepare(
      `SELECT id, cf_account_id, oauth_connection_id, status, scope_grant_status, granted_scopes_json, missing_scopes_json, token_expires_at, updated_at
       FROM cloudflare_accounts
       WHERE organization_id = ?
         AND oauth_connection_id IN (${placeholders})
         AND auth_type = 'oauth'
         AND COALESCE(connection_origin, 'direct') != 'broker'
       ORDER BY updated_at DESC`
    )
    .bind(organizationId, ...uniqueIds)
    .all<LinkedAccountScopeRow>();

  const rowsByConnId = new Map<string, LinkedAccountScopeRow[]>();
  for (const row of rows.results) {
    if (!row.oauth_connection_id) continue;
    const list = rowsByConnId.get(row.oauth_connection_id) ?? [];
    list.push(row);
    rowsByConnId.set(row.oauth_connection_id, list);
  }

  for (const conn of connections) {
    if (result.has(conn.id)) continue;
    const linkedRows = rowsByConnId.get(conn.id) ?? [];
    const authorizedIds = safeJsonParseArray<string>(conn.authorized_account_ids_json).map((x) =>
      x.toLowerCase()
    );
    const linkedCfIdSet = new Set(linkedRows.map((r) => r.cf_account_id.toLowerCase()));
    const missingAuthorizedLinks =
      authorizedIds.length > 0 && authorizedIds.some((id) => !linkedCfIdSet.has(id));

    if (linkedRows.length === 0) {
      result.set(conn.id, {
        scope_grant_status: null,
        missing_scopes_json: null,
        hasLinkedAccounts: false,
        allLinkedAccountsDisconnected: false,
        hasErrorOrExpiredAccount: false,
        hasAuthoritativeMetadata: false,
        inconsistent: true,
      });
      continue;
    }

    const nonDisconnectedRows = linkedRows.filter((r) => r.status !== 'disconnected');
    const allLinkedAccountsDisconnected = nonDisconnectedRows.length === 0;
    const rowsToInspect = allLinkedAccountsDisconnected ? linkedRows : nonDisconnectedRows;

    const hasErrorOrExpiredAccount = nonDisconnectedRows.some(
      (r) =>
        r.status === 'error' ||
        r.status === 'expired' ||
        (r.status === 'connected' &&
          Boolean(r.token_expires_at && new Date(r.token_expires_at).getTime() <= Date.now()))
    );

    const distinctNormalizedStatuses = new Set(
      rowsToInspect.map((r) => normalizeScopeGrantStatusForCompare(r.scope_grant_status))
    );
    const distinctMissingSets = new Set(
      rowsToInspect.map((r) => JSON.stringify([...safeJsonParseArray<string>(r.missing_scopes_json)].sort()))
    );
    const distinctGrantedSets = new Set(
      rowsToInspect.map((r) => JSON.stringify([...safeJsonParseArray<string>(r.granted_scopes_json)].sort()))
    );

    const anyMissingStatus = rowsToInspect.some((r) => !r.scope_grant_status);
    let mostConservativeRow = rowsToInspect[0];
    let minRank = scopeGrantConservativeRank(mostConservativeRow.scope_grant_status);
    for (const candidate of rowsToInspect) {
      const rank = scopeGrantConservativeRank(candidate.scope_grant_status);
      if (rank < minRank) {
        minRank = rank;
        mostConservativeRow = candidate;
      }
    }

    const unionedMissing = Array.from(
      new Set(rowsToInspect.flatMap((r) => safeJsonParseArray<string>(r.missing_scopes_json)))
    );

    const inconsistent =
      missingAuthorizedLinks ||
      distinctNormalizedStatuses.size > 1 ||
      distinctMissingSets.size > 1 ||
      distinctGrantedSets.size > 1 ||
      hasErrorOrExpiredAccount;

    result.set(conn.id, {
      scope_grant_status: mostConservativeRow.scope_grant_status,
      missing_scopes_json: unionedMissing.length > 0 ? JSON.stringify(unionedMissing) : null,
      hasLinkedAccounts: true,
      allLinkedAccountsDisconnected,
      hasErrorOrExpiredAccount,
      hasAuthoritativeMetadata: !allLinkedAccountsDisconnected && !anyMissingStatus,
      inconsistent,
    });
  }

  return result;
}

function sanitizeConnectionForClient(
  row: CloudflareOAuthConnectionRow,
  linkedAccountMeta?: LinkedAccountScopeMeta
) {
  const requestedScopes = safeJsonParseArray<string>(row.requested_scopes_json);
  const storedGrantedScopes = safeJsonParseArray<string>(row.granted_scopes_json);
  const explicitMissing = linkedAccountMeta?.missing_scopes_json
    ? safeJsonParseArray<string>(linkedAccountMeta.missing_scopes_json)
    : undefined;
  const rawTokenHealth = computeTokenHealth(row.status, row.token_expires_at);
  const effectiveStatus =
    row.status === 'connected' && linkedAccountMeta?.allLinkedAccountsDisconnected
      ? 'disconnected'
      : row.status === 'connected' && rawTokenHealth === 'expired'
        ? 'expired'
        : row.status === 'connected' && linkedAccountMeta?.hasErrorOrExpiredAccount
          ? 'error'
          : row.status;
  const tokenHealth = computeTokenHealth(effectiveStatus, row.token_expires_at);
  const isInactive =
    effectiveStatus === 'disconnected' ||
    effectiveStatus === 'revoked' ||
    effectiveStatus === 'error' ||
    effectiveStatus === 'expired' ||
    tokenHealth === 'expired' ||
    !linkedAccountMeta ||
    !linkedAccountMeta.hasLinkedAccounts ||
    linkedAccountMeta.allLinkedAccountsDisconnected ||
    linkedAccountMeta.hasErrorOrExpiredAccount;

  const scopeMeta = deriveScopeGrantMetadata({
    storedScopeGrantStatus: linkedAccountMeta?.scope_grant_status ?? null,
    status: effectiveStatus,
    requestedScopes,
    grantedScopes: storedGrantedScopes,
    missingScopes: explicitMissing,
    hasAuthoritativeMetadata: linkedAccountMeta?.hasAuthoritativeMetadata ?? false,
    metadataInconsistent: linkedAccountMeta?.inconsistent ?? false,
  });

  const isFailClosedScopeStatus =
    scopeMeta.scopeGrantStatus === 'explicit_empty_unconfirmed' ||
    scopeMeta.scopeGrantStatus === 'invalid_provider_scope';

  const hasActivePermissions = !isInactive && !isFailClosedScopeStatus;
  const activeGrantedScopes = hasActivePermissions ? storedGrantedScopes : [];
  const storedFeatureEval = evaluateGrantedFeatureAccess(storedGrantedScopes);
  const activeFeatureEval = hasActivePermissions
    ? storedFeatureEval
    : {
        grantedFeatures: [] as ReturnType<typeof evaluateGrantedFeatureAccess>['grantedFeatures'],
        missingFeatures: [] as ReturnType<typeof evaluateGrantedFeatureAccess>['missingFeatures'],
      };

  const requestedFeatures = safeJsonParseArray<string>(row.requested_features_json);
  const authorizedAccountIds = safeJsonParseArray<string>(row.authorized_account_ids_json);
  const authorizedAccounts = safeJsonParseArray<AuthorizedAccountSummary>(row.authorized_accounts_json);

  return {
    id: row.id,
    organizationId: row.organization_id,
    userId: row.user_id,
    provider: row.provider,
    authMethod: row.auth_method,
    status: effectiveStatus,
    statusMessage: row.status_message,
    tokenHealth,
    hasActivePermissions,
    subjectId: row.subject_id,
    subjectEmail: row.subject_email,
    subjectName: row.subject_name,
    requestedScopes,
    grantedScopes: activeGrantedScopes,
    historicalGrantedScopes: hasActivePermissions ? [] : storedGrantedScopes,
    missingRequestedScopes: scopeMeta.missingRequestedScopes,
    scopeGrantStatus: scopeMeta.scopeGrantStatus,
    historicalScopeGrantStatus: hasActivePermissions ? null : scopeMeta.historicalScopeGrantStatus,
    scopeResponseProvenance: scopeMeta.scopeResponseProvenance,
    scopeConfirmedByProvider: hasActivePermissions ? scopeMeta.scopeConfirmedByProvider : false,
    needsUserAttention: hasActivePermissions ? scopeMeta.needsUserAttention : true,
    requestedFeatures,
    grantedFeatures: activeFeatureEval.grantedFeatures,
    historicalGrantedFeatures: hasActivePermissions ? [] : storedFeatureEval.grantedFeatures,
    missingFeatures: activeFeatureEval.missingFeatures,
    authorizedAccountIds,
    authorizedAccounts,
    tokenExpiresAt: row.token_expires_at,
    hasRefreshToken: Boolean(row.encrypted_refresh_token && row.refresh_token_iv),
    redirectUri: row.redirect_uri,
    connectedAt: row.connected_at,
    lastSyncedAt: row.last_synced_at,
    lastRefreshedAt: row.last_refreshed_at,
    revokedAt: row.revoked_at,
    disconnectedAt: row.disconnected_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function escapeHtml(value: string): string {
  return value.replace(/[<>&"']/g, (ch) => {
    switch (ch) {
      case '<':
        return '&lt;';
      case '>':
        return '&gt;';
      case '&':
        return '&amp;';
      case '"':
        return '&quot;';
      case "'":
        return '&#39;';
      default:
        return ch;
    }
  });
}

function safeJsonForInlineScript(payload: Record<string, unknown>): string {
  return JSON.stringify(payload)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

const connectBodySchema = z.object({
  features: z.array(z.string()).optional(),
  additionalFeatures: z.array(z.string()).optional(),
  profiles: z.array(z.string()).optional(),
  customProfileIds: z.array(z.string()).optional(),
  groups: z.array(z.string()).optional(),
  scopes: z.array(z.string()).optional(),
  excludedScopes: z.array(z.string()).optional(),
  redirectUri: z.string().url().optional(),
  mode: z.enum(['json', 'redirect']).optional(),
  responseMode: z.enum(['popup', 'redirect']).optional(),
  connectionId: z.string().uuid().optional(),
  intent: z.enum(['grant_additional_scopes', 'reauthorize']).optional(),
});

const permissionConfigBodySchema = z.object({
  activeProfileIds: z.array(z.string().min(1).max(80)).max(20).default([]),
  customProfileIds: z.array(z.string().uuid()).max(20).default([]),
  selectedGroups: z.array(z.string().min(1).max(80)).max(20).default([]),
  includedScopes: z.array(z.string().min(1).max(120)).max(500).default([]),
  excludedScopes: z.array(z.string().min(1).max(120)).max(500).default([]),
  maxAuthorizeUrlLength: z
    .number()
    .int()
    .min(MIN_AUTHORIZE_URL_LENGTH)
    .max(MAX_CONFIGURABLE_AUTHORIZE_URL_LENGTH)
    .optional(),
});

const customProfileCreateSchema = z.object({
  name: z.string().trim().min(2).max(80),
  description: z.string().trim().max(400).optional(),
  baseProfileIds: z.array(z.string().min(1).max(80)).max(20).default([]),
  selectedGroups: z.array(z.string().min(1).max(80)).max(20).default([]),
  includedScopes: z.array(z.string().min(1).max(120)).max(500).default([]),
  excludedScopes: z.array(z.string().min(1).max(120)).max(500).default([]),
});

const customProfileUpdateSchema = customProfileCreateSchema.partial().refine(
  (data) => Object.keys(data).length > 0,
  'At least one field must be provided to update a permission profile.'
);

const permissionPreviewSchema = z.object({
  activeProfileIds: z.array(z.string()).default([]),
  customProfileIds: z.array(z.string().uuid()).default([]),
  selectedGroups: z.array(z.string()).default([]),
  featureIds: z.array(z.string()).default([]),
  includedScopes: z.array(z.string()).default([]),
  excludedScopes: z.array(z.string()).default([]),
  maxAuthorizeUrlLength: z
    .number()
    .int()
    .min(MIN_AUTHORIZE_URL_LENGTH)
    .max(MAX_CONFIGURABLE_AUTHORIZE_URL_LENGTH)
    .optional(),
  fallbackToDefaultProfile: z.boolean().optional(),
  allowEmpty: z.boolean().optional(),
});

const connectionActionSchema = z.object({
  connectionId: z.string().min(1).max(128).optional(),
});

const verifyAccountAccessSchema = z.object({
  cfAccountId: z.string().min(1).max(128),
  connectionId: z.string().min(1).max(128).optional(),
});

async function handleStatusRequest(c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>) {
  await ensureCloudflareIntegrationTables(c.env);
  const auth = c.get('auth');
  const creds = getOAuthClientCredentials(c.env);
  const redirectUri = resolveIntegrationRedirectUri(c);
  const effective = await resolveEffectiveCloudflareOAuthScopes({
    env: c.env,
    organizationId: auth.organizationId,
    userId: auth.userId,
    redirectUri,
    fallbackStrategy: 'default_profile',
    mode: 'auto',
  });

  const rows = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_oauth_connections
     WHERE user_id = ? AND organization_id = ?
     ORDER BY created_at DESC`
  )
    .bind(auth.userId, auth.organizationId)
    .all<CloudflareOAuthConnectionRow>();

  const linkedMetaMap = await fetchLinkedAccountScopeMetaMap(
    c.env.DB,
    auth.organizationId,
    rows.results
  );
  const connections = rows.results.map((r) => sanitizeConnectionForClient(r, linkedMetaMap.get(r.id)));
  const activeConnections = connections.filter(
    (conn) => conn.status === 'connected' && conn.hasActivePermissions
  );

  const defaultProfileDef = CLOUDFLARE_BUILT_IN_PROFILE_MAP.get(effective.config.defaultProfileId);
  const featureScopeSet = new Set(CLOUDFLARE_OAUTH_FEATURES.flatMap((f) => f.scopes));
  const nonFeatureScopes = effective.resolved.scopes.filter((s) => !featureScopeSet.has(s));
  const selectedCustomProfiles = effective.config.customProfileIds
    .map((id) => effective.customProfiles.find((p) => p.id === id))
    .filter((p): p is NonNullable<typeof p> => Boolean(p))
    .map((p) => ({
      id: p.id,
      name: p.name,
      slug: p.slug,
      resolvedScopeCount: p.resolvedScopeCount,
    }));

  return c.json({
    configured: creds.configured,
    clientIdConfigured: creds.configured,
    authMethod: creds.authMethod,
    tokenEndpointAuthMethod: creds.tokenEndpointAuthMethod,
    redirectUri,
    callbackPath: CLOUDFLARE_INTEGRATIONS_CALLBACK_PATH,
    description:
      'Authorize ClareOS via Cloudflare OAuth 2.0 (Authorization Code + PKCE). Only accounts explicitly granted during consent will be connected.',
    endpoints: {
      authorization: CLOUDFLARE_OAUTH_AUTH_URL,
      token: CLOUDFLARE_OAUTH_TOKEN_URL,
      revoke: CLOUDFLARE_OAUTH_REVOKE_URL,
      userinfo: CLOUDFLARE_OAUTH_USERINFO_URL,
      openidConfiguration: CLOUDFLARE_OAUTH_OPENID_CONFIG_URL,
    },
    featureCatalog: CLOUDFLARE_OAUTH_FEATURES,
    defaultProfileId: effective.config.defaultProfileId,
    defaultProfile: defaultProfileDef
      ? {
          id: defaultProfileDef.id,
          name: defaultProfileDef.name,
          description: defaultProfileDef.description,
          scopes: [...defaultProfileDef.scopes],
          scopeCount: defaultProfileDef.scopes.length,
        }
      : null,
    defaultFeatures: effective.resolved.featureIds,
    defaultScopes: effective.resolved.scopes,
    effectivePermissionPreview: {
      mode: effective.mode,
      source: effective.source,
      isDefault: effective.config.isDefault,
      defaultProfileId: effective.config.defaultProfileId,
      profileIds: effective.resolved.profileIds,
      groupIds: effective.resolved.groupIds,
      featureIds: effective.resolved.featureIds,
      scopes: effective.resolved.scopes,
      nonFeatureScopes,
      scopeCount: effective.resolved.scopeCount,
      scopeBytes: effective.resolved.scopeBytes,
      estimatedAuthorizeUrlLength: effective.resolved.estimatedAuthorizeUrlLength,
      maxAuthorizeUrlLength: effective.resolved.maxAuthorizeUrlLength,
      fallbackStrategy: 'default_profile',
      accountsConnectLegacyExtraScopes: [...ACCOUNTS_CONNECT_DEFAULT_EXTRA_SCOPES],
    },
    activePermissionSummary: {
      mode: effective.mode,
      source: effective.source,
      isDefault: effective.config.isDefault,
      defaultProfileId: effective.config.defaultProfileId,
      activeProfileIds: effective.config.activeProfileIds,
      customProfileIds: effective.config.customProfileIds,
      customProfiles: selectedCustomProfiles,
      selectedGroups: effective.config.selectedGroups,
      includedScopesCount: effective.config.includedScopes.length,
      excludedScopesCount: effective.config.excludedScopes.length,
      profileIds: effective.resolved.profileIds,
      groupIds: effective.resolved.groupIds,
      featureIds: effective.resolved.featureIds,
      scopeCount: effective.resolved.scopeCount,
      scopeBytes: effective.resolved.scopeBytes,
      estimatedAuthorizeUrlLength: effective.resolved.estimatedAuthorizeUrlLength,
      maxAuthorizeUrlLength: effective.resolved.maxAuthorizeUrlLength,
    },
    connections,
    activeConnection: activeConnections[0] ?? null,
  });
}

cloudflareIntegrationsRoutes.get(
  '/api/integrations/cloudflare/status',
  authMiddleware(),
  requirePermission('accounts.read'),
  handleStatusRequest
);

cloudflareIntegrationsRoutes.get(
  '/api/integrations/cloudflare/config',
  authMiddleware(),
  requirePermission('accounts.read'),
  handleStatusRequest
);

function parseFeatureQueryParam(
  raw: string | undefined,
  paramName: string
): { ok: true; values: string[] | undefined } | { ok: false; error: string; code: 'UNKNOWN_FEATURE' } {
  if (raw === undefined) {
    return { ok: true, values: undefined };
  }
  if (raw.trim() === '') {
    // Explicit empty parameter (e.g. ?features=) must NOT clear or replace saved permissions.
    return { ok: true, values: undefined };
  }
  const parts = raw.split(',').map((s) => s.trim());
  if (parts.some((s) => s.length === 0)) {
    return {
      ok: false,
      code: 'UNKNOWN_FEATURE',
      error: `Malformed ${paramName} parameter: empty feature identifier inside non-empty list is not permitted.`,
    };
  }
  return { ok: true, values: Array.from(new Set(parts)) };
}

function validateFeatureBodyArray(
  values: string[] | undefined,
  fieldName: string
): { ok: true; values: string[] | undefined } | { ok: false; error: string; code: 'UNKNOWN_FEATURE' } {
  if (values === undefined) {
    return { ok: true, values: undefined };
  }
  if (values.length === 0) {
    return { ok: true, values: undefined };
  }
  const normalized: string[] = [];
  for (const item of values) {
    const trimmed = item.trim();
    if (!trimmed) {
      return {
        ok: false,
        code: 'UNKNOWN_FEATURE',
        error: `Malformed ${fieldName} array: empty or blank feature identifier is not permitted.`,
      };
    }
    normalized.push(trimmed);
  }
  return { ok: true, values: Array.from(new Set(normalized)) };
}

async function handleConnectRequest(c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>) {
  await ensureCloudflareIntegrationTables(c.env);
  const auth = c.get('auth');
  const ip = getClientIp(c);

  const rl = await checkRateLimit(c.env, `cf_oauth_connect:${auth.organizationId}:${auth.userId}`, 20, 60);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Too many Cloudflare OAuth connection attempts. Please wait a moment.' }, 429);
  }

  let input: z.infer<typeof connectBodySchema> = {};
  if (c.req.method === 'POST') {
    const raw = await c.req.json().catch(() => ({}));
    const parsed = connectBodySchema.safeParse(raw ?? {});
    if (!parsed.success) {
      return c.json(
        {
          error: 'Invalid OAuth connect request',
          code: 'INVALID_CONNECT_REQUEST',
          issues: parsed.error.flatten(),
        },
        400
      );
    }
    const featuresCheck = validateFeatureBodyArray(parsed.data.features, 'features');
    if (!featuresCheck.ok) {
      return c.json({ error: featuresCheck.error, code: featuresCheck.code }, 400);
    }
    const additionalFeaturesCheck = validateFeatureBodyArray(
      parsed.data.additionalFeatures,
      'additionalFeatures'
    );
    if (!additionalFeaturesCheck.ok) {
      return c.json({ error: additionalFeaturesCheck.error, code: additionalFeaturesCheck.code }, 400);
    }
    input = {
      ...parsed.data,
      features: featuresCheck.values,
      additionalFeatures: additionalFeaturesCheck.values,
    };
  } else {
    const parseCsv = (paramName: string) =>
      (c.req.query(paramName) || '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    const parseSpaceOrCsv = (paramName: string) =>
      (c.req.query(paramName) || '')
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);

    const featuresParsed = parseFeatureQueryParam(c.req.query('features'), 'features');
    if (!featuresParsed.ok) {
      return c.json({ error: featuresParsed.error, code: featuresParsed.code }, 400);
    }
    const additionalFeaturesParsed = parseFeatureQueryParam(
      c.req.query('additionalFeatures'),
      'additionalFeatures'
    );
    if (!additionalFeaturesParsed.ok) {
      return c.json({ error: additionalFeaturesParsed.error, code: additionalFeaturesParsed.code }, 400);
    }

    const intentParam = c.req.query('intent');
    if (
      intentParam !== undefined &&
      intentParam !== '' &&
      intentParam !== 'grant_additional_scopes' &&
      intentParam !== 'reauthorize'
    ) {
      return c.json(
        {
          error: `Unsupported OAuth connect intent "${intentParam}". Allowed values are "grant_additional_scopes" or "reauthorize".`,
          code: 'INVALID_CONNECT_INTENT',
        },
        400
      );
    }

    const profilesQuery = parseCsv('profiles');
    const customProfilesQuery = parseCsv('customProfileIds');
    const groupsQuery = parseCsv('groups');
    const scopesQuery = parseSpaceOrCsv('scopes');
    const excludedQuery = parseSpaceOrCsv('excludedScopes');
    const modeParam = c.req.query('mode');
    const responseModeParam = c.req.query('responseMode');
    const redirectUriParam = c.req.query('redirectUri');
    const connectionIdParam = c.req.query('connectionId');

    input = {
      features: featuresParsed.values,
      additionalFeatures: additionalFeaturesParsed.values,
      profiles: profilesQuery.length > 0 ? profilesQuery : undefined,
      customProfileIds: customProfilesQuery.length > 0 ? customProfilesQuery : undefined,
      groups: groupsQuery.length > 0 ? groupsQuery : undefined,
      scopes: scopesQuery.length > 0 ? scopesQuery : undefined,
      excludedScopes: excludedQuery.length > 0 ? excludedQuery : undefined,
      redirectUri: redirectUriParam || undefined,
      mode: modeParam === 'json' || modeParam === 'redirect' ? modeParam : undefined,
      responseMode: responseModeParam === 'popup' || responseModeParam === 'redirect' ? responseModeParam : undefined,
      connectionId: connectionIdParam || undefined,
      intent:
        intentParam === 'grant_additional_scopes' || intentParam === 'reauthorize'
          ? intentParam
          : undefined,
    };
  }

  let redirectUri: string;
  try {
    redirectUri = resolveIntegrationRedirectUri(c, input.redirectUri);
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : 'Invalid OAuth redirectUri' }, 400);
  }

  const mergedRequestedFeatures =
    input.features || input.additionalFeatures
      ? Array.from(new Set([...(input.features ?? []), ...(input.additionalFeatures ?? [])]))
      : undefined;

  if ((input.intent === 'grant_additional_scopes' || input.intent === 'reauthorize') && !input.connectionId) {
    return c.json(
      {
        error: 'A target connectionId is required for this OAuth authorization operation.',
        code: 'CONNECTION_ID_REQUIRED',
      },
      400
    );
  }

  let ownedConnection: {
    id: string;
    granted_scopes_json: string;
    requested_scopes_json: string;
    status: string;
  } | null = null;

  if (input.connectionId) {
    ownedConnection = await c.env.DB.prepare(
      `SELECT id, granted_scopes_json, requested_scopes_json, status
       FROM cloudflare_oauth_connections
       WHERE id = ? AND user_id = ? AND organization_id = ?`
    )
      .bind(input.connectionId, auth.userId, auth.organizationId)
      .first<{
        id: string;
        granted_scopes_json: string;
        requested_scopes_json: string;
        status: string;
      }>();
    if (!ownedConnection) {
      return c.json({ error: 'Cloudflare OAuth connection not found' }, 404);
    }
  }

  const hasAdditiveSelections = Boolean(
    (mergedRequestedFeatures && mergedRequestedFeatures.length > 0) ||
      (input.profiles && input.profiles.length > 0) ||
      (input.customProfileIds && input.customProfileIds.length > 0) ||
      (input.groups && input.groups.length > 0) ||
      (input.scopes && input.scopes.length > 0)
  );
  const hasExcludedSelections = Boolean(input.excludedScopes && input.excludedScopes.length > 0);

  if (input.intent === 'reauthorize' && (hasAdditiveSelections || hasExcludedSelections)) {
    return c.json(
      {
        error:
          'Re-authorization resolves permissions from your saved configuration and cannot be combined with ad-hoc scope or feature overrides.',
        code: 'CONFLICTING_OAUTH_PARAMETERS',
      },
      400
    );
  }

  if (input.connectionId && hasExcludedSelections) {
    return c.json(
      {
        error:
          'Cannot pass excludedScopes when upgrading or re-authorizing an existing connection. Update your saved permission configuration instead.',
        code: 'CONFLICTING_OAUTH_PARAMETERS',
      },
      400
    );
  }

  const creds = getOAuthClientCredentials(c.env);
  if (!creds.configured) {
    return c.json(
      {
        error:
          'Cloudflare OAuth is not configured on this server. Set CLOUDFLARE_OAUTH_CLIENT_ID after registering a PKCE OAuth 2.0 client in your Cloudflare Dashboard.',
        configured: false,
        redirectUri,
      },
      400
    );
  }

  let resolutionMode: 'auto' | CloudflareScopeResolutionMode = 'auto';
  let existingGrantedScopes: string[] | undefined;

  if (ownedConnection) {
    if (
      input.intent === 'grant_additional_scopes' ||
      (input.intent !== 'reauthorize' && hasAdditiveSelections)
    ) {
      resolutionMode = 'additional_scopes';
      existingGrantedScopes = safeJsonParseArray<string>(ownedConnection.granted_scopes_json);
    } else {
      resolutionMode = 'saved_configuration';
    }
  }

  let effective;
  try {
    effective = await resolveEffectiveCloudflareOAuthScopes({
      env: c.env,
      organizationId: auth.organizationId,
      userId: auth.userId,
      mode: resolutionMode,
      existingGrantedScopes,
      redirectUri,
      fallbackStrategy: 'default_profile',
      override: {
        profileIds: input.profiles,
        customProfileIds: input.customProfileIds,
        groupIds: input.groups,
        featureIds: mergedRequestedFeatures,
        includedScopes: input.scopes,
        excludedScopes: input.excludedScopes,
      },
    });
  } catch (err) {
    if (err instanceof CloudflareScopeAggregationError) {
      return c.json({ error: err.message, code: err.code, details: err.details }, 400);
    }
    return c.json(
      { error: err instanceof Error ? err.message : 'Failed to resolve Cloudflare OAuth permission scopes' },
      400
    );
  }

  const scopeResolution = effective.resolved;
  const stateId = generateUuid();
  const state = generateSecureToken(32);
  const stateHash = sha256Hex(state);
  const pkce = await generatePkcePair();
  const encKey = getEncryptionKey(c.env);
  const encVerifier = await encryptSecret(pkce.codeVerifier, encKey, c.env.ENCRYPTION_KEY_VERSION || 'v1');
  const now = new Date();
  const expiresAtMs = now.getTime() + CLOUDFLARE_OAUTH_TX_TTL_SECONDS * 1000;
  const expiresAt = new Date(expiresAtMs).toISOString();
  const responseMode = input.responseMode || (input.mode === 'redirect' ? 'redirect' : 'popup');

  const authParams = new URLSearchParams({
    client_id: creds.clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: scopeResolution.scopeString,
    state,
    code_challenge: pkce.codeChallenge,
    code_challenge_method: 'S256',
  });
  const url = `${CLOUDFLARE_OAUTH_AUTH_URL}?${authParams.toString()}`;

  if (url.length > scopeResolution.maxAuthorizeUrlLength) {
    return c.json(
      {
        error: `Authorize URL length (${url.length} chars) exceeds maximum allowed limit (${scopeResolution.maxAuthorizeUrlLength} chars). Split selected permissions into smaller profiles or groups.`,
        code: 'OAUTH_SCOPE_LIMIT_EXCEEDED',
        details: {
          estimatedAuthorizeUrlLength: url.length,
          maxAuthorizeUrlLength: scopeResolution.maxAuthorizeUrlLength,
          scopeCount: scopeResolution.scopeCount,
          scopeBytes: scopeResolution.scopeBytes,
        },
      },
      400
    );
  }

  await c.env.DB.prepare(
    `INSERT INTO oauth_states (
      id, organization_id, user_id, state_hash, code_verifier_encrypted,
      code_verifier_iv, redirect_uri, scopes, expires_at, created_at,
      flow_source, requested_features_json, select_accounts, response_mode, target_connection_id
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'integrations', ?, 0, ?, ?)`
  )
    .bind(
      stateId,
      auth.organizationId,
      auth.userId,
      stateHash,
      encVerifier.ciphertext,
      encVerifier.iv,
      redirectUri,
      scopeResolution.scopeString,
      expiresAt,
      now.toISOString(),
      JSON.stringify(scopeResolution.featureIds),
      responseMode,
      input.connectionId ?? null
    )
    .run();

  const txProofToken = await createOAuthTransactionProofToken(c.env, {
    stateId,
    stateHash,
    userId: auth.userId,
    organizationId: auth.organizationId,
    expiresAtMs,
  });
  setCloudflareOAuthTransactionCookie(c, stateId, txProofToken, CLOUDFLARE_OAUTH_TX_TTL_SECONDS);
  c.header('Cache-Control', 'no-store');

  await recordAuditLog(c.env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'cloudflare_integration.oauth_started',
    resourceType: 'cloudflare_oauth_connection',
    resourceId: input.connectionId ?? undefined,
    status: 'success',
    ipAddress: ip,
    details: {
      authMethod: creds.authMethod,
      resolutionMode: effective.mode,
      source: effective.source,
      profiles: scopeResolution.profileIds,
      groups: scopeResolution.groupIds,
      features: scopeResolution.featureIds,
      scopeCount: scopeResolution.scopeCount,
      scopeBytes: scopeResolution.scopeBytes,
      additiveDetails: effective.additiveDetails ?? null,
    },
  });

  const acceptHeader = (c.req.header('Accept') || '').toLowerCase();
  const wantsJson =
    input.mode === 'json' ||
    c.req.method === 'POST' ||
    (input.mode !== 'redirect' && acceptHeader.includes('application/json') && !acceptHeader.includes('text/html'));

  if (wantsJson) {
    return c.json({
      configured: true,
      authMethod: creds.authMethod,
      tokenEndpointAuthMethod: creds.tokenEndpointAuthMethod,
      url,
      redirectUri,
      scopes: scopeResolution.scopeString,
      scopeList: scopeResolution.scopes,
      scopeCount: scopeResolution.scopeCount,
      scopeBytes: scopeResolution.scopeBytes,
      estimatedAuthorizeUrlLength: url.length,
      maxAuthorizeUrlLength: scopeResolution.maxAuthorizeUrlLength,
      profiles: scopeResolution.profileIds,
      groups: scopeResolution.groupIds,
      features: scopeResolution.featureIds,
      source: effective.source,
      resolutionMode: effective.mode,
      additiveDetails: effective.additiveDetails ?? null,
    });
  }

  return c.redirect(url, 302);
}

cloudflareIntegrationsRoutes.get(
  '/api/integrations/cloudflare/connect',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('accounts.write'),
  handleConnectRequest
);

cloudflareIntegrationsRoutes.post(
  '/api/integrations/cloudflare/connect',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('accounts.write'),
  handleConnectRequest
);

type OptionalSessionIdentityResult =
  | { present: false }
  | { present: true; valid: true; userId: string; organizationId: string; canWriteAccounts: boolean }
  | { present: true; valid: false; status: 401 | 403; error: string };

async function resolveOptionalSessionIdentity(
  c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>
): Promise<OptionalSessionIdentityResult> {
  const rawToken = getCookie(c, SESSION_COOKIE_NAME);
  if (!rawToken) return { present: false };

  const resolved = await resolveSessionAuthContext(c, rawToken, { touchIdle: false });
  if (!resolved.ok) {
    return {
      present: true,
      valid: false,
      status: resolved.status,
      error: resolved.error,
    };
  }

  return {
    present: true,
    valid: true,
    userId: resolved.auth.userId,
    organizationId: resolved.auth.organizationId,
    canWriteAccounts: hasPermission(resolved.auth, 'accounts.write'),
  };
}

async function handleIntegrationCallback(c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>) {
  await ensureCloudflareIntegrationTables(c.env);

  const code = c.req.query('code');
  const state = c.req.query('state');
  const errorParam = c.req.query('error');
  const errorDesc = c.req.query('error_description');

  const renderCallbackResult = (options: {
    success: boolean;
    message: string;
    status?: number;
    responseMode?: string;
    connectionId?: string;
    accountsConnected?: number;
    clearTxStateId?: string;
    downgradeBlocked?: boolean;
    scopeDiscrepancy?: CloudflareScopeDiscrepancySummary;
  }) => {
    const safeMsg = escapeHtml(options.message);
    const payload = safeJsonForInlineScript({
      type: 'CLOUDFLARE_OAUTH_RESULT',
      oauthEvent: options.success ? 'OAUTH_AUTH_SUCCESS' : 'OAUTH_AUTH_ERROR',
      success: options.success,
      message: options.message,
      connectionId: options.connectionId ?? null,
      accountsConnected: options.accountsConnected ?? 0,
      downgradeBlocked: Boolean(options.downgradeBlocked),
      scopeDiscrepancy: options.scopeDiscrepancy ?? null,
    });
    const legacyPayload = safeJsonForInlineScript({
      type: options.success ? 'OAUTH_AUTH_SUCCESS' : 'OAUTH_AUTH_ERROR',
      message: options.message,
      connectionId: options.connectionId ?? null,
      accountsConnected: options.accountsConnected ?? 0,
      downgradeBlocked: Boolean(options.downgradeBlocked),
      scopeDiscrepancy: options.scopeDiscrepancy ?? null,
    });

    const redirectTarget = new URL('/?tab=settings', 'https://clareos.local');
    redirectTarget.searchParams.set('cf_oauth', options.success ? 'connected' : 'error');
    if (options.connectionId) {
      redirectTarget.searchParams.set('connection_id', options.connectionId);
    }
    if (typeof options.accountsConnected === 'number' && options.success) {
      redirectTarget.searchParams.set('accounts', String(options.accountsConnected));
    }
    if (!options.success) {
      redirectTarget.searchParams.set('cf_oauth_message', options.message.slice(0, 240));
    }
    const relativeRedirect = `${redirectTarget.pathname}${redirectTarget.search}`;
    const safeRedirectJson = JSON.stringify(relativeRedirect);

    const nonce = generateSecureToken(16);
    setNoncedHtmlSecurityHeaders(c, nonce);
    if (options.clearTxStateId) {
      clearCloudflareOAuthTransactionCookie(c, options.clearTxStateId);
    }
    c.status((options.status ?? (options.success ? 200 : 400)) as 200 | 400 | 401 | 403 | 409 | 500);
    return c.html(`<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <title>Cloudflare OAuth Integration — ClareOS</title>
    <style nonce="${nonce}">
      body{font-family:system-ui,-apple-system,sans-serif;padding:32px;background:#120c09;color:#f8fafc;line-height:1.5;}
      .card{max-width:460px;margin:24px auto;padding:24px;border-radius:14px;border:1px solid #35241a;background:#1b120d;}
      h2{margin:0 0 8px;font-size:18px;}
      p{margin:0 0 16px;color:#d6d3d1;font-size:14px;}
      a{color:#fb923c;text-decoration:none;font-size:13px;font-weight:600;}
    </style>
  </head>
  <body>
    <div class="card">
      <h2>${options.success ? 'Cloudflare Account Connected' : 'Cloudflare Authorization Failed'}</h2>
      <p>${safeMsg}</p>
      <a href="${escapeHtml(relativeRedirect)}">Return to ClareOS Settings</a>
    </div>
    <script nonce="${nonce}">
      (function () {
        if (window.opener) {
          try {
            window.opener.postMessage(${payload}, window.location.origin);
            window.opener.postMessage(${legacyPayload}, window.location.origin);
          } catch (e) {}
          setTimeout(function () { window.close(); }, 600);
        } else {
          window.location.replace(${safeRedirectJson});
        }
      })();
    </script>
  </body>
</html>`);
  };

  if (errorParam) {
    return renderCallbackResult({
      success: false,
      message: errorDesc || errorParam || 'Cloudflare authorization was cancelled or denied.',
      status: 400,
    });
  }

  if (!code || !state) {
    return renderCallbackResult({
      success: false,
      message: 'Missing OAuth authorization code or state parameter.',
      status: 400,
    });
  }

  const stateHash = sha256Hex(state);
  const existingState = await c.env.DB.prepare(
    `SELECT id, organization_id, user_id, redirect_uri, scopes, expires_at, consumed_at,
            flow_source, requested_features_json, response_mode, target_connection_id
     FROM oauth_states
     WHERE state_hash = ? AND flow_source = 'integrations'`
  )
    .bind(stateHash)
    .first<{
      id: string;
      organization_id: string;
      user_id: string;
      redirect_uri: string;
      scopes: string;
      expires_at: string;
      consumed_at: string | null;
      flow_source: string;
      requested_features_json: string | null;
      response_mode: string | null;
      target_connection_id: string | null;
    }>();

  if (!existingState || existingState.consumed_at || new Date(existingState.expires_at).getTime() <= Date.now()) {
    return renderCallbackResult({
      success: false,
      message: 'OAuth state is invalid, expired, or has already been used.',
      status: 400,
    });
  }

  // If browser sent a ClareOS session cookie, validate session + effective delegated organization context before consuming state.
  // Invalid/expired/revoked session cookies NEVER silently downgrade to cookie-less mode.
  const activeSession = await resolveOptionalSessionIdentity(c);
  if (activeSession.present) {
    if (!activeSession.valid) {
      await recordAuditLog(c.env, {
        organizationId: existingState.organization_id,
        actorUserId: existingState.user_id,
        action: 'cloudflare_integration.oauth_denied',
        resourceType: 'cloudflare_oauth_connection',
        status: 'denied',
        ipAddress: getClientIp(c),
        details: { reason: activeSession.error, status: activeSession.status },
      });
      return renderCallbackResult({
        success: false,
        message: 'OAuth callback session mismatch or expired. Please restart the connection flow from your active ClareOS session.',
        status: activeSession.status === 401 ? 403 : activeSession.status,
        responseMode: existingState.response_mode || 'popup',
      });
    }
    if (
      activeSession.userId !== existingState.user_id ||
      activeSession.organizationId !== existingState.organization_id ||
      !activeSession.canWriteAccounts
    ) {
      await recordAuditLog(c.env, {
        organizationId: activeSession.organizationId,
        actorUserId: activeSession.userId,
        action: 'cloudflare_integration.oauth_denied',
        resourceType: 'cloudflare_oauth_connection',
        status: 'denied',
        ipAddress: getClientIp(c),
        details: {
          reason: !activeSession.canWriteAccounts
            ? 'missing_accounts_write_permission'
            : 'session_user_or_effective_org_mismatch',
        },
      });
      return renderCallbackResult({
        success: false,
        message: 'OAuth callback session mismatch. Please restart the connection flow from your active ClareOS session.',
        status: 403,
        responseMode: existingState.response_mode || 'popup',
      });
    }
  } else {
    // Cookie-less fallback requires a valid per-state browser-bound OAuth transaction cookie cryptographically bound to this state
    let rawTxCookie: string | undefined;
    try {
      rawTxCookie = getCookie(c, getCloudflareOAuthTransactionCookieName(existingState.id));
    } catch {
      rawTxCookie = undefined;
    }
    const txProof = await verifyOAuthTransactionProofToken(c.env, rawTxCookie, {
      stateId: existingState.id,
      stateHash,
      userId: existingState.user_id,
      organizationId: existingState.organization_id,
      stateExpiresAtIso: existingState.expires_at,
    });
    if (!txProof.valid) {
      await recordAuditLog(c.env, {
        organizationId: existingState.organization_id,
        actorUserId: existingState.user_id,
        action: 'cloudflare_integration.oauth_denied',
        resourceType: 'cloudflare_oauth_connection',
        status: 'denied',
        ipAddress: getClientIp(c),
        details: { reason: txProof.reason },
      });
      return renderCallbackResult({
        success: false,
        message:
          'OAuth browser verification failed or expired. Please restart the Cloudflare connection flow from your active ClareOS browser.',
        status: 403,
        responseMode: existingState.response_mode || 'popup',
      });
    }
  }

  // Single-use atomic state consumption
  const nowIso = new Date().toISOString();
  const consumedRow = await c.env.DB.prepare(
    `UPDATE oauth_states
     SET consumed_at = ?
     WHERE id = ? AND consumed_at IS NULL AND expires_at > ?
     RETURNING id, organization_id, user_id, code_verifier_encrypted, code_verifier_iv,
               redirect_uri, scopes, requested_features_json, response_mode, target_connection_id`
  )
    .bind(nowIso, existingState.id, nowIso)
    .first<{
      id: string;
      organization_id: string;
      user_id: string;
      code_verifier_encrypted: string;
      code_verifier_iv: string;
      redirect_uri: string;
      scopes: string;
      requested_features_json: string | null;
      response_mode: string | null;
      target_connection_id: string | null;
    }>();

  if (!consumedRow) {
    return renderCallbackResult({
      success: false,
      message: 'OAuth state is invalid, expired, or has already been consumed.',
      status: 400,
    });
  }

  // Immediately scrub encrypted verifier and IV in finally so even decryption failure cannot leave stale ciphertext/IV
  let codeVerifier = '';
  let decryptFailed = false;
  let decryptErrorSafe: string | null = null;
  let scrubErrorSafe: string | null = null;
  const knownStateSecrets = [
    consumedRow.code_verifier_encrypted,
    consumedRow.code_verifier_iv,
    code,
    state,
  ].filter(Boolean);

  try {
    codeVerifier = await decryptSecretWithEnv(
      consumedRow.code_verifier_encrypted,
      consumedRow.code_verifier_iv,
      c.env
    );
  } catch (err) {
    decryptFailed = true;
    decryptErrorSafe = redactKnownSecrets(
      err instanceof Error ? err.message : 'Failed to decrypt OAuth PKCE verifier.',
      knownStateSecrets
    );
  } finally {
    try {
      await c.env.DB.prepare(
        `UPDATE oauth_states SET code_verifier_encrypted = '[CONSUMED]', code_verifier_iv = '' WHERE id = ?`
      )
        .bind(consumedRow.id)
        .run();
    } catch (scrubErr) {
      scrubErrorSafe = redactKnownSecrets(
        scrubErr instanceof Error ? scrubErr.message : 'Failed to scrub consumed OAuth PKCE verifier.',
        knownStateSecrets
      );
    }
  }

  if (decryptFailed || scrubErrorSafe !== null || !codeVerifier) {
    const cleanupAuditSecrets = codeVerifier ? [...knownStateSecrets, codeVerifier] : knownStateSecrets;
    const reasonCode = decryptFailed
      ? 'pkce_verifier_decryption_failed'
      : scrubErrorSafe !== null
        ? 'pkce_verifier_cleanup_failed'
        : 'pkce_verifier_missing';
    const combinedSafeError = redactKnownSecrets(
      [decryptErrorSafe, scrubErrorSafe].filter(Boolean).join(' | ') ||
        'OAuth PKCE verifier cleanup failed.',
      cleanupAuditSecrets
    );
    await recordAuditLog(c.env, {
      organizationId: consumedRow.organization_id,
      actorUserId: consumedRow.user_id,
      action: 'cloudflare_integration.oauth_failed',
      resourceType: 'cloudflare_oauth_connection',
      status: 'failure',
      ipAddress: getClientIp(c),
      details: {
        reason: reasonCode,
        error: combinedSafeError,
      },
      knownSecrets: cleanupAuditSecrets,
    });
    return renderCallbackResult({
      success: false,
      message:
        'OAuth verification could not be completed safely. Please restart the Cloudflare connection flow.',
      status: 500,
      responseMode: consumedRow.response_mode || 'popup',
      clearTxStateId: consumedRow.id,
    });
  }

  const creds = getOAuthClientCredentials(c.env);
  if (!creds.configured) {
    return renderCallbackResult({
      success: false,
      message: 'Cloudflare OAuth client ID is not configured on the server.',
      status: 400,
      responseMode: consumedRow.response_mode || 'popup',
      clearTxStateId: consumedRow.id,
    });
  }

  const cf = new CloudflareApiClient({ fetchFn: c.env.fetchImpl });

  try {
    const tokenRes = await cf.exchangeOAuthCode({
      clientId: creds.clientId,
      clientSecret: creds.clientSecret,
      code,
      redirectUri: consumedRow.redirect_uri,
      codeVerifier,
    });

    const userInfo = await cf
      .getOAuthUserInfo(tokenRes.access_token)
      .catch(() => ({} as { email?: string; sub?: string; name?: string }));

    const { accounts } = await cf.listAccounts(tokenRes.access_token);

    // Explicit consent guarantee: if zero Cloudflare accounts were granted, store nothing and return error
    if (!Array.isArray(accounts) || accounts.length === 0) {
      await recordAuditLog(c.env, {
        organizationId: consumedRow.organization_id,
        actorUserId: consumedRow.user_id,
        action: 'cloudflare_integration.oauth_no_accounts',
        resourceType: 'cloudflare_oauth_connection',
        status: 'failure',
        ipAddress: getClientIp(c),
        details: { reason: 'Zero Cloudflare accounts returned by consent grant' },
      });
      return renderCallbackResult({
        success: false,
        message:
          'No Cloudflare accounts were authorized during consent. Select at least one Cloudflare account when authorizing ClareOS.',
        status: 400,
        responseMode: consumedRow.response_mode || 'popup',
        clearTxStateId: consumedRow.id,
      });
    }

    const requestedScopes = parseScopeString(consumedRow.scopes);
    const requestedFeatures = safeJsonParseArray<string>(consumedRow.requested_features_json);

    const authorizedAccountSummaries: AuthorizedAccountSummary[] = accounts.map((acct) => ({
      id: acct.id,
      name: acct.name || acct.id,
      type: acct.type ?? null,
    }));
    const authorizedAccountIds = authorizedAccountSummaries.map((a) => a.id);

    // Locate existing target/subject connection before deciding whether to activate, protect, or fail closed.
    let existingConnectionRow: {
      id: string;
      status: string;
      granted_scopes_json: string;
    } | null = null;
    if (consumedRow.target_connection_id) {
      const targetRow = await c.env.DB.prepare(
        `SELECT id, status, granted_scopes_json FROM cloudflare_oauth_connections WHERE id = ? AND user_id = ? AND organization_id = ?`
      )
        .bind(consumedRow.target_connection_id, consumedRow.user_id, consumedRow.organization_id)
        .first<{ id: string; status: string; granted_scopes_json: string }>();
      if (targetRow) {
        existingConnectionRow = targetRow;
      }
    }

    if (!existingConnectionRow && userInfo.sub) {
      const existingBySubject = await c.env.DB.prepare(
        `SELECT id, status, granted_scopes_json FROM cloudflare_oauth_connections
         WHERE user_id = ? AND organization_id = ? AND subject_id = ?
         ORDER BY created_at DESC LIMIT 1`
      )
        .bind(consumedRow.user_id, consumedRow.organization_id, userInfo.sub)
        .first<{ id: string; status: string; granted_scopes_json: string }>();
      if (existingBySubject) {
        existingConnectionRow = existingBySubject;
      }
    }

    const previousGrantedScopes = existingConnectionRow
      ? safeJsonParseArray<string>(existingConnectionRow.granted_scopes_json)
      : [];
    const previousCanonicalScopes = partitionExistingCloudflareScopes(previousGrantedScopes).validCanonicalScopes;
    const requestedCanonicalScopes = partitionExistingCloudflareScopes(requestedScopes).validCanonicalScopes;
    const requestedScopeSet = new Set(
      requestedCanonicalScopes.length > 0 ? requestedCanonicalScopes : requestedScopes
    );
    const isAdditiveUpgrade = Boolean(
      existingConnectionRow &&
        existingConnectionRow.status === 'connected' &&
        previousCanonicalScopes.length > 0 &&
        previousCanonicalScopes.every((scope) => requestedScopeSet.has(scope))
    );

    const scopeResolution = resolveCloudflareTokenScopeResponse({
      providerScope: tokenRes.scope,
      requestedScopes,
      previousGrantedScopes: isAdditiveUpgrade ? previousGrantedScopes : [],
      omittedFallbackScopes: isAdditiveUpgrade ? previousGrantedScopes : undefined,
    });
    const scopeDiscrepancy = buildScopeDiscrepancySummary(scopeResolution);

    const shouldProtectExistingConnection = Boolean(
      existingConnectionRow &&
        existingConnectionRow.status === 'connected' &&
        (scopeResolution.failClosed ||
          (isAdditiveUpgrade && scopeResolution.lostPreviouslyGrantedScopes.length > 0))
    );

    if (shouldProtectExistingConnection && existingConnectionRow) {
      const downgradeReasonMessage = scopeResolution.failClosed
        ? formatCloudflareScopeStatusMessage(scopeResolution, authorizedAccountSummaries.length)
        : `Cloudflare returned ${scopeResolution.effectiveGrantedScopes.length} scope(s) and omitted ${scopeResolution.lostPreviouslyGrantedScopes.length} previously granted scope(s). Preserved your existing working connection without downgrading permissions.`;

      await recordAuditLog(c.env, {
        organizationId: consumedRow.organization_id,
        actorUserId: consumedRow.user_id,
        action: 'cloudflare_integration.oauth_upgrade_downgrade_blocked',
        resourceType: 'cloudflare_oauth_connection',
        resourceId: existingConnectionRow.id,
        status: 'failure',
        ipAddress: getClientIp(c),
        details: {
          authMethod: creds.authMethod,
          scopeGrantStatus: scopeResolution.scopeGrantStatus,
          provenance: scopeResolution.provenance,
          scopeConfirmedByProvider: scopeResolution.scopeConfirmedByProvider,
          downgradeBlocked: true,
          isAdditiveUpgrade,
          requestedScopes: scopeResolution.requestedScopes,
          effectiveGrantedScopes: scopeResolution.effectiveGrantedScopes,
          missingRequestedScopes: scopeResolution.missingRequestedScopes,
          lostPreviouslyGrantedScopes: scopeResolution.lostPreviouslyGrantedScopes,
          extraGrantedScopes: scopeResolution.extraGrantedScopes,
          rejectedProviderScopes: scopeResolution.rejectedProviderScopes,
          preservedPreviousScopes: previousCanonicalScopes,
        },
        knownSecrets: [tokenRes.access_token, tokenRes.refresh_token || '', codeVerifier].filter(Boolean),
      });

      return renderCallbackResult({
        success: false,
        message: downgradeReasonMessage,
        status: 409,
        responseMode: consumedRow.response_mode || 'popup',
        connectionId: existingConnectionRow.id,
        accountsConnected: 0,
        clearTxStateId: consumedRow.id,
        downgradeBlocked: true,
        scopeDiscrepancy,
      });
    }

    const syncTimestamp = new Date().toISOString();

    // Fail closed when Cloudflare returns an explicit empty string or zero valid canonical scopes
    // and there is no active working connection to protect.
    if (scopeResolution.failClosed) {
      const errorMessage = formatCloudflareScopeStatusMessage(
        scopeResolution,
        authorizedAccountSummaries.length
      );
      const targetConnectionId = existingConnectionRow?.id ?? generateUuid();
      const batchStatements: D1PreparedStatementLike[] = [];

      if (existingConnectionRow) {
        batchStatements.push(
          c.env.DB.prepare(
            `UPDATE cloudflare_oauth_connections SET
              auth_method = ?,
              status = 'error',
              status_message = ?,
              subject_id = COALESCE(?, subject_id),
              subject_email = COALESCE(?, subject_email),
              subject_name = COALESCE(?, subject_name),
              requested_scopes_json = ?,
              granted_scopes_json = '[]',
              requested_features_json = ?,
              authorized_account_ids_json = ?,
              authorized_accounts_json = ?,
              encrypted_access_token = NULL,
              access_token_iv = NULL,
              encrypted_refresh_token = NULL,
              refresh_token_iv = NULL,
              token_expires_at = NULL,
              redirect_uri = ?,
              last_synced_at = ?,
              updated_at = ?
            WHERE id = ? AND user_id = ? AND organization_id = ?`
          ).bind(
            creds.authMethod,
            errorMessage,
            userInfo.sub ?? null,
            userInfo.email ?? null,
            userInfo.name ?? null,
            JSON.stringify(scopeResolution.requestedScopes),
            JSON.stringify(requestedFeatures),
            JSON.stringify(authorizedAccountIds),
            JSON.stringify(authorizedAccountSummaries),
            consumedRow.redirect_uri,
            syncTimestamp,
            syncTimestamp,
            targetConnectionId,
            consumedRow.user_id,
            consumedRow.organization_id
          )
        );
      } else {
        batchStatements.push(
          c.env.DB.prepare(
            `INSERT INTO cloudflare_oauth_connections (
              id, organization_id, user_id, provider, auth_method, status, status_message,
              subject_id, subject_email, subject_name,
              requested_scopes_json, granted_scopes_json, requested_features_json,
              authorized_account_ids_json, authorized_accounts_json,
              encrypted_access_token, access_token_iv, encrypted_refresh_token, refresh_token_iv,
              key_version, token_expires_at, redirect_uri,
              connected_at, last_synced_at, created_at, updated_at
            ) VALUES (?, ?, ?, 'cloudflare', ?, 'error', ?, ?, ?, ?, ?, '[]', ?, ?, ?, NULL, NULL, NULL, NULL, ?, NULL, ?, ?, ?, ?, ?)`
          ).bind(
            targetConnectionId,
            consumedRow.organization_id,
            consumedRow.user_id,
            creds.authMethod,
            errorMessage,
            userInfo.sub ?? null,
            userInfo.email ?? null,
            userInfo.name ?? null,
            JSON.stringify(scopeResolution.requestedScopes),
            JSON.stringify(requestedFeatures),
            JSON.stringify(authorizedAccountIds),
            JSON.stringify(authorizedAccountSummaries),
            c.env.ENCRYPTION_KEY_VERSION || 'v1',
            consumedRow.redirect_uri,
            syncTimestamp,
            syncTimestamp,
            syncTimestamp,
            syncTimestamp
          )
        );
      }

      for (const acct of authorizedAccountSummaries) {
        const existingAcct = await c.env.DB.prepare(
          `SELECT id FROM cloudflare_accounts WHERE organization_id = ? AND LOWER(cf_account_id) = LOWER(?)`
        )
          .bind(consumedRow.organization_id, acct.id)
          .first<{ id: string }>();

        if (existingAcct) {
          batchStatements.push(
            c.env.DB.prepare(
              `UPDATE cloudflare_accounts SET
                account_name = ?,
                cf_account_type = ?,
                auth_type = 'oauth',
                connection_origin = 'direct',
                broker_installation_id = NULL,
                cloudflare_sub = ?,
                status = 'error',
                status_message = ?,
                encrypted_api_token = NULL,
                api_token_iv = NULL,
                encrypted_access_token = NULL,
                access_token_iv = NULL,
                encrypted_refresh_token = NULL,
                refresh_token_iv = NULL,
                token_expires_at = NULL,
                oauth_scopes = '',
                oauth_subject_email = ?,
                oauth_redirect_uri = ?,
                oauth_connection_id = ?,
                requested_scopes_json = ?,
                granted_scopes_json = '[]',
                missing_scopes_json = ?,
                scope_grant_status = ?,
                authorized_features_json = '[]',
                permissions_json = '[]',
                upstream_revocation_status = NULL,
                upstream_revoked_at = NULL,
                upstream_revocation_error = NULL,
                updated_at = ?
              WHERE id = ? AND organization_id = ?`
            ).bind(
              acct.name,
              acct.type,
              userInfo.sub ?? null,
              errorMessage,
              userInfo.email ?? null,
              consumedRow.redirect_uri,
              targetConnectionId,
              JSON.stringify(scopeResolution.requestedScopes),
              JSON.stringify(scopeResolution.missingRequestedScopes),
              scopeResolution.scopeGrantStatus,
              syncTimestamp,
              existingAcct.id,
              consumedRow.organization_id
            )
          );
        } else {
          batchStatements.push(
            c.env.DB.prepare(
              `INSERT INTO cloudflare_accounts (
                id, organization_id, account_name, cf_account_id, cf_account_type,
                auth_type, status, status_message,
                encrypted_access_token, access_token_iv,
                encrypted_refresh_token, refresh_token_iv,
                key_version, token_expires_at, oauth_scopes, oauth_subject_email,
                oauth_redirect_uri, oauth_connection_id,
                requested_scopes_json, granted_scopes_json, missing_scopes_json, scope_grant_status,
                authorized_features_json, permissions_json, created_by, created_at, updated_at
              ) VALUES (?, ?, ?, ?, ?, 'oauth', 'error', ?, NULL, NULL, NULL, NULL, ?, NULL, '', ?, ?, ?, ?, '[]', ?, ?, '[]', '[]', ?, ?, ?)`
            ).bind(
              generateUuid(),
              consumedRow.organization_id,
              acct.name,
              acct.id,
              acct.type,
              errorMessage,
              c.env.ENCRYPTION_KEY_VERSION || 'v1',
              userInfo.email ?? null,
              consumedRow.redirect_uri,
              targetConnectionId,
              JSON.stringify(scopeResolution.requestedScopes),
              JSON.stringify(scopeResolution.missingRequestedScopes),
              scopeResolution.scopeGrantStatus,
              consumedRow.user_id,
              syncTimestamp,
              syncTimestamp
            )
          );
        }
      }

      await c.env.DB.batch(batchStatements);

      await recordAuditLog(c.env, {
        organizationId: consumedRow.organization_id,
        actorUserId: consumedRow.user_id,
        action: 'cloudflare_integration.oauth_scope_rejected',
        resourceType: 'cloudflare_oauth_connection',
        resourceId: targetConnectionId,
        status: 'failure',
        ipAddress: getClientIp(c),
        details: {
          authMethod: creds.authMethod,
          scopeGrantStatus: scopeResolution.scopeGrantStatus,
          provenance: scopeResolution.provenance,
          scopeConfirmedByProvider: scopeResolution.scopeConfirmedByProvider,
          requestedScopes: scopeResolution.requestedScopes,
          effectiveGrantedScopes: scopeResolution.effectiveGrantedScopes,
          missingRequestedScopes: scopeResolution.missingRequestedScopes,
          rejectedProviderScopes: scopeResolution.rejectedProviderScopes,
        },
        knownSecrets: [tokenRes.access_token, tokenRes.refresh_token || '', codeVerifier].filter(Boolean),
      });

      return renderCallbackResult({
        success: false,
        message: errorMessage,
        status: 400,
        responseMode: consumedRow.response_mode || 'popup',
        connectionId: targetConnectionId,
        accountsConnected: 0,
        clearTxStateId: consumedRow.id,
        scopeDiscrepancy,
      });
    }

    const encKey = getEncryptionKey(c.env);
    const keyVersion = c.env.ENCRYPTION_KEY_VERSION || 'v1';
    const encAccess = await encryptSecret(tokenRes.access_token, encKey, keyVersion);
    const encRefresh = tokenRes.refresh_token
      ? await encryptSecret(tokenRes.refresh_token, encKey, keyVersion)
      : null;

    const tokenExpiresAt = tokenRes.expires_in
      ? new Date(Date.now() + tokenRes.expires_in * 1000).toISOString()
      : null;

    const grantedScopes = scopeResolution.effectiveGrantedScopes;
    const featureEval = evaluateGrantedFeatureAccess(grantedScopes);
    const missingRequestedScopes = scopeResolution.missingRequestedScopes;
    const lostPreviouslyGrantedScopes = scopeResolution.lostPreviouslyGrantedScopes;
    const hasScopeDiscrepancy = scopeResolution.needsUserAttention;
    const connectionStatusMessage = formatCloudflareScopeStatusMessage(
      scopeResolution,
      authorizedAccountSummaries.length
    );

    const connectionId = existingConnectionRow?.id ?? generateUuid();
    const batchStatements: D1PreparedStatementLike[] = [];

    if (existingConnectionRow) {
      batchStatements.push(
        c.env.DB.prepare(
          `UPDATE cloudflare_oauth_connections SET
            auth_method = ?,
            status = 'connected',
            status_message = ?,
            subject_id = COALESCE(?, subject_id),
            subject_email = COALESCE(?, subject_email),
            subject_name = COALESCE(?, subject_name),
            requested_scopes_json = ?,
            granted_scopes_json = ?,
            requested_features_json = ?,
            authorized_account_ids_json = ?,
            authorized_accounts_json = ?,
            encrypted_access_token = ?,
            access_token_iv = ?,
            encrypted_refresh_token = COALESCE(?, encrypted_refresh_token),
            refresh_token_iv = COALESCE(?, refresh_token_iv),
            key_version = ?,
            token_expires_at = ?,
            redirect_uri = ?,
            connected_at = ?,
            last_synced_at = ?,
            revoked_at = NULL,
            disconnected_at = NULL,
            updated_at = ?
          WHERE id = ? AND user_id = ? AND organization_id = ?`
        ).bind(
          creds.authMethod,
          connectionStatusMessage,
          userInfo.sub ?? null,
          userInfo.email ?? null,
          userInfo.name ?? null,
          JSON.stringify(scopeResolution.requestedScopes),
          JSON.stringify(grantedScopes),
          JSON.stringify(requestedFeatures),
          JSON.stringify(authorizedAccountIds),
          JSON.stringify(authorizedAccountSummaries),
          encAccess.ciphertext,
          encAccess.iv,
          encRefresh?.ciphertext ?? null,
          encRefresh?.iv ?? null,
          keyVersion,
          tokenExpiresAt,
          consumedRow.redirect_uri,
          syncTimestamp,
          syncTimestamp,
          syncTimestamp,
          connectionId,
          consumedRow.user_id,
          consumedRow.organization_id
        )
      );
    } else {
      batchStatements.push(
        c.env.DB.prepare(
          `INSERT INTO cloudflare_oauth_connections (
            id, organization_id, user_id, provider, auth_method, status, status_message,
            subject_id, subject_email, subject_name,
            requested_scopes_json, granted_scopes_json, requested_features_json,
            authorized_account_ids_json, authorized_accounts_json,
            encrypted_access_token, access_token_iv, encrypted_refresh_token, refresh_token_iv,
            key_version, token_expires_at, redirect_uri,
            connected_at, last_synced_at, created_at, updated_at
          ) VALUES (?, ?, ?, 'cloudflare', ?, 'connected', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).bind(
          connectionId,
          consumedRow.organization_id,
          consumedRow.user_id,
          creds.authMethod,
          connectionStatusMessage,
          userInfo.sub ?? null,
          userInfo.email ?? null,
          userInfo.name ?? null,
          JSON.stringify(scopeResolution.requestedScopes),
          JSON.stringify(grantedScopes),
          JSON.stringify(requestedFeatures),
          JSON.stringify(authorizedAccountIds),
          JSON.stringify(authorizedAccountSummaries),
          encAccess.ciphertext,
          encAccess.iv,
          encRefresh?.ciphertext ?? null,
          encRefresh?.iv ?? null,
          keyVersion,
          tokenExpiresAt,
          consumedRow.redirect_uri,
          syncTimestamp,
          syncTimestamp,
          syncTimestamp,
          syncTimestamp
        )
      );
    }

    // Reconcile cloudflare_accounts linked to this connection: disconnect any previously linked account no longer consented
    const previouslyLinked = await c.env.DB.prepare(
      `SELECT id, cf_account_id FROM cloudflare_accounts
       WHERE organization_id = ? AND oauth_connection_id = ?
         AND auth_type = 'oauth' AND COALESCE(connection_origin, 'direct') != 'broker'`
    )
      .bind(consumedRow.organization_id, connectionId)
      .all<{ id: string; cf_account_id: string }>();

    const grantedIdSet = new Set(authorizedAccountIds.map((id) => id.toLowerCase()));
    for (const prev of previouslyLinked.results) {
      if (!grantedIdSet.has(prev.cf_account_id.toLowerCase())) {
        batchStatements.push(
          c.env.DB.prepare(
            `UPDATE cloudflare_accounts SET
              status = 'disconnected',
              status_message = 'Cloudflare account removed from OAuth consent grant',
              encrypted_access_token = NULL,
              access_token_iv = NULL,
              encrypted_refresh_token = NULL,
              refresh_token_iv = NULL,
              updated_at = ?
            WHERE id = ? AND organization_id = ? AND oauth_connection_id = ?
              AND auth_type = 'oauth' AND COALESCE(connection_origin, 'direct') != 'broker'`
          ).bind(syncTimestamp, prev.id, consumedRow.organization_id, connectionId)
        );
      }
    }

    // Upsert ONLY explicitly authorized Cloudflare accounts atomically in the same batch
    for (const acct of authorizedAccountSummaries) {
      const existingAcct = await c.env.DB.prepare(
        `SELECT id FROM cloudflare_accounts WHERE organization_id = ? AND LOWER(cf_account_id) = LOWER(?)`
      )
        .bind(consumedRow.organization_id, acct.id)
        .first<{ id: string }>();

      const acctId = existingAcct?.id || generateUuid();
      if (existingAcct) {
        batchStatements.push(
          c.env.DB.prepare(
            `UPDATE cloudflare_accounts SET
              account_name = ?,
              cf_account_type = ?,
              auth_type = 'oauth',
              connection_origin = 'direct',
              broker_installation_id = NULL,
              cloudflare_sub = ?,
              status = 'connected',
              status_message = ?,
              encrypted_api_token = NULL,
              api_token_iv = NULL,
              encrypted_access_token = ?,
              access_token_iv = ?,
              encrypted_refresh_token = COALESCE(?, encrypted_refresh_token),
              refresh_token_iv = COALESCE(?, refresh_token_iv),
              key_version = ?,
              token_expires_at = ?,
              oauth_scopes = ?,
              oauth_subject_email = ?,
              oauth_redirect_uri = ?,
              oauth_connection_id = ?,
              requested_scopes_json = ?,
              granted_scopes_json = ?,
              missing_scopes_json = ?,
              scope_grant_status = ?,
              authorized_features_json = ?,
              permissions_json = ?,
              upstream_revocation_status = NULL,
              upstream_revoked_at = NULL,
              upstream_revocation_error = NULL,
              last_verified_at = ?,
              last_synced_at = ?,
              updated_at = ?
            WHERE id = ? AND organization_id = ?`
          ).bind(
            acct.name,
            acct.type,
            userInfo.sub ?? null,
            connectionStatusMessage,
            encAccess.ciphertext,
            encAccess.iv,
            encRefresh?.ciphertext ?? null,
            encRefresh?.iv ?? null,
            keyVersion,
            tokenExpiresAt,
            scopeResolution.grantedScopeString,
            userInfo.email ?? null,
            consumedRow.redirect_uri,
            connectionId,
            JSON.stringify(scopeResolution.requestedScopes),
            JSON.stringify(grantedScopes),
            JSON.stringify(missingRequestedScopes),
            scopeResolution.scopeGrantStatus,
            JSON.stringify(featureEval.grantedFeatures),
            JSON.stringify(grantedScopes),
            syncTimestamp,
            syncTimestamp,
            syncTimestamp,
            acctId,
            consumedRow.organization_id
          )
        );
      } else {
        batchStatements.push(
          c.env.DB.prepare(
            `INSERT INTO cloudflare_accounts (
              id, organization_id, account_name, cf_account_id, cf_account_type,
              auth_type, status, status_message,
              encrypted_access_token, access_token_iv,
              encrypted_refresh_token, refresh_token_iv,
              key_version, token_expires_at, oauth_scopes, oauth_subject_email,
              oauth_redirect_uri, oauth_connection_id,
              requested_scopes_json, granted_scopes_json, missing_scopes_json, scope_grant_status,
              authorized_features_json, permissions_json,
              last_verified_at, last_synced_at, created_by, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 'oauth', 'connected', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).bind(
            acctId,
            consumedRow.organization_id,
            acct.name,
            acct.id,
            acct.type,
            connectionStatusMessage,
            encAccess.ciphertext,
            encAccess.iv,
            encRefresh?.ciphertext ?? null,
            encRefresh?.iv ?? null,
            keyVersion,
            tokenExpiresAt,
            scopeResolution.grantedScopeString,
            userInfo.email ?? null,
            consumedRow.redirect_uri,
            connectionId,
            JSON.stringify(scopeResolution.requestedScopes),
            JSON.stringify(grantedScopes),
            JSON.stringify(missingRequestedScopes),
            scopeResolution.scopeGrantStatus,
            JSON.stringify(featureEval.grantedFeatures),
            JSON.stringify(grantedScopes),
            syncTimestamp,
            syncTimestamp,
            consumedRow.user_id,
            syncTimestamp,
            syncTimestamp
          )
        );
      }
    }

    await c.env.DB.batch(batchStatements);

    await recordAuditLog(c.env, {
      organizationId: consumedRow.organization_id,
      actorUserId: consumedRow.user_id,
      action: 'cloudflare_integration.connected',
      resourceType: 'cloudflare_oauth_connection',
      resourceId: connectionId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: {
        authMethod: creds.authMethod,
        authorizedAccountIds,
        scopeGrantStatus: scopeResolution.scopeGrantStatus,
        provenance: scopeResolution.provenance,
        scopeConfirmedByProvider: scopeResolution.scopeConfirmedByProvider,
        needsUserAttention: scopeResolution.needsUserAttention,
        requestedScopes: scopeResolution.requestedScopes,
        grantedScopes,
        grantedFeatures: featureEval.grantedFeatures,
        scopeDiscrepancyDetected: hasScopeDiscrepancy,
        missingRequestedScopes,
        lostPreviouslyGrantedScopes,
        extraGrantedScopes: scopeResolution.extraGrantedScopes,
        rejectedProviderScopes: scopeResolution.rejectedProviderScopes,
      },
      knownSecrets: [tokenRes.access_token, tokenRes.refresh_token || '', codeVerifier].filter(Boolean),
    });

    return renderCallbackResult({
      success: true,
      message: connectionStatusMessage,
      status: 200,
      responseMode: consumedRow.response_mode || 'popup',
      connectionId,
      accountsConnected: authorizedAccountSummaries.length,
      clearTxStateId: consumedRow.id,
      scopeDiscrepancy: hasScopeDiscrepancy ? scopeDiscrepancy : undefined,
    });
  } catch (err) {
    const safeErr = redactSecrets(err instanceof Error ? err.message : 'Cloudflare OAuth code exchange failed');
    await recordAuditLog(c.env, {
      organizationId: consumedRow.organization_id,
      actorUserId: consumedRow.user_id,
      action: 'cloudflare_integration.oauth_failed',
      resourceType: 'cloudflare_oauth_connection',
      status: 'failure',
      ipAddress: getClientIp(c),
      details: { error: safeErr },
    });
    return renderCallbackResult({
      success: false,
      message: safeErr,
      status: 400,
      responseMode: consumedRow.response_mode || 'popup',
      clearTxStateId: consumedRow.id,
    });
  }
}

cloudflareIntegrationsRoutes.get('/api/integrations/cloudflare/callback', handleIntegrationCallback);
cloudflareIntegrationsRoutes.get('/api/integrations/cloudflare/callback/', handleIntegrationCallback);

cloudflareIntegrationsRoutes.get(
  '/api/integrations/cloudflare/accounts',
  authMiddleware(),
  requirePermission('accounts.read'),
  async (c) => {
    await ensureCloudflareIntegrationTables(c.env);
    const auth = c.get('auth');

    const connRows = await c.env.DB.prepare(
      `SELECT * FROM cloudflare_oauth_connections
       WHERE user_id = ? AND organization_id = ?
       ORDER BY created_at DESC`
    )
      .bind(auth.userId, auth.organizationId)
      .all<CloudflareOAuthConnectionRow>();

    const linkedMetaMap = await fetchLinkedAccountScopeMetaMap(
      c.env.DB,
      auth.organizationId,
      connRows.results
    );
    const connections = connRows.results.map((r) => sanitizeConnectionForClient(r, linkedMetaMap.get(r.id)));

    const allAuthorizedCfIds = Array.from(
      new Set(connections.flatMap((conn) => conn.authorizedAccounts.map((a) => a.id.toLowerCase())))
    );
    const acctRowByCfId = new Map<
      string,
      {
        id: string;
        cf_account_id: string;
        auth_type: string;
        connection_origin: string | null;
        oauth_connection_id: string | null;
        status: string;
        token_expires_at: string | null;
        scope_grant_status: string | null;
        granted_scopes_json: string | null;
        missing_scopes_json: string | null;
      }
    >();
    if (allAuthorizedCfIds.length > 0) {
      const cfPlaceholders = allAuthorizedCfIds.map(() => '?').join(', ');
      const acctRows = await c.env.DB.prepare(
        `SELECT id, cf_account_id, auth_type, connection_origin, oauth_connection_id, status, token_expires_at,
                scope_grant_status, granted_scopes_json, missing_scopes_json
         FROM cloudflare_accounts
         WHERE organization_id = ? AND LOWER(cf_account_id) IN (${cfPlaceholders})`
      )
        .bind(auth.organizationId, ...allAuthorizedCfIds)
        .all<{
          id: string;
          cf_account_id: string;
          auth_type: string;
          connection_origin: string | null;
          oauth_connection_id: string | null;
          status: string;
          token_expires_at: string | null;
          scope_grant_status: string | null;
          granted_scopes_json: string | null;
          missing_scopes_json: string | null;
        }>();
      for (const ar of acctRows.results) {
        acctRowByCfId.set(ar.cf_account_id.toLowerCase(), ar);
      }
    }

    const accounts = connections
      .filter((conn) => conn.status === 'connected' || conn.status === 'expired')
      .flatMap((conn) =>
        conn.authorizedAccounts.flatMap((acct) => {
          const acctRow = acctRowByCfId.get(acct.id.toLowerCase()) ?? null;
          // If this cf_account_id is owned by another connection, detached (NULL), or switched to API token / broker, do not emit it under this connection.
          if (
            acctRow &&
            (acctRow.oauth_connection_id !== conn.id ||
              acctRow.auth_type !== 'oauth' ||
              acctRow.connection_origin === 'broker')
          ) {
            return [];
          }
          const acctExpired = Boolean(
            acctRow &&
              (acctRow.status === 'expired' ||
                (acctRow.status === 'connected' &&
                  acctRow.token_expires_at &&
                  new Date(acctRow.token_expires_at).getTime() <= Date.now()))
          );
          const acctStatus = !acctRow
            ? 'error'
            : acctRow.status !== 'connected'
              ? acctRow.status
              : acctExpired
                ? 'expired'
                : conn.status;
          const acctHasActivePermissions =
            conn.hasActivePermissions &&
            Boolean(acctRow) &&
            acctStatus === 'connected' &&
            !acctExpired;
          const acctTokenHealth =
            acctStatus === 'disconnected'
              ? 'disconnected'
              : acctStatus === 'revoked'
                ? 'revoked'
                : acctStatus === 'expired' || acctExpired
                  ? 'expired'
                  : acctStatus === 'error' || !acctRow
                    ? 'error'
                    : conn.tokenHealth;

          return [
            {
              connectionId: conn.id,
              cfAccountId: acct.id,
              accountName: acct.name,
              accountType: acct.type,
              status: acctStatus,
              tokenHealth: acctTokenHealth,
              hasActivePermissions: acctHasActivePermissions,
              requestedScopes: conn.requestedScopes,
              grantedScopes: acctHasActivePermissions ? conn.grantedScopes : [],
              historicalGrantedScopes: acctHasActivePermissions
                ? []
                : conn.historicalGrantedScopes.length > 0
                  ? conn.historicalGrantedScopes
                  : safeJsonParseArray<string>(acctRow?.granted_scopes_json),
              missingRequestedScopes: conn.missingRequestedScopes,
              scopeGrantStatus: acctHasActivePermissions
                ? conn.scopeGrantStatus
                : conn.scopeGrantStatus === 'explicit_empty_unconfirmed' ||
                    conn.scopeGrantStatus === 'invalid_provider_scope'
                  ? conn.scopeGrantStatus
                  : 'unknown_unconfirmed',
              historicalScopeGrantStatus: acctHasActivePermissions
                ? null
                : (conn.historicalScopeGrantStatus ?? acctRow?.scope_grant_status ?? null),
              scopeResponseProvenance: acctHasActivePermissions
                ? conn.scopeResponseProvenance
                : conn.scopeGrantStatus === 'explicit_empty_unconfirmed' ||
                    conn.scopeGrantStatus === 'invalid_provider_scope'
                  ? conn.scopeResponseProvenance
                  : 'unknown',
              scopeConfirmedByProvider: acctHasActivePermissions ? conn.scopeConfirmedByProvider : false,
              needsUserAttention: acctHasActivePermissions ? conn.needsUserAttention : true,
              grantedFeatures: acctHasActivePermissions ? conn.grantedFeatures : [],
              historicalGrantedFeatures: acctHasActivePermissions ? [] : conn.historicalGrantedFeatures,
              missingFeatures: acctHasActivePermissions ? conn.missingFeatures : [],
              subjectEmail: conn.subjectEmail,
              connectedAt: conn.connectedAt,
              lastSyncedAt: conn.lastSyncedAt,
              tokenExpiresAt: acctRow?.token_expires_at ?? conn.tokenExpiresAt,
            },
          ];
        })
      );

    return c.json({
      connections,
      accounts,
    });
  }
);

cloudflareIntegrationsRoutes.post(
  '/api/integrations/cloudflare/accounts/verify-access',
  authMiddleware(),
  requirePermission('accounts.read'),
  async (c) => {
    await ensureCloudflareIntegrationTables(c.env);
    const auth = c.get('auth');
    const raw = await c.req.json().catch(() => null);
    const parsed = verifyAccountAccessSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json({ error: 'Invalid verification request', issues: parsed.error.flatten() }, 400);
    }

    const rows = parsed.data.connectionId
      ? await c.env.DB.prepare(
          `SELECT * FROM cloudflare_oauth_connections
           WHERE id = ? AND user_id = ? AND organization_id = ?`
        )
          .bind(parsed.data.connectionId, auth.userId, auth.organizationId)
          .all<CloudflareOAuthConnectionRow>()
      : await c.env.DB.prepare(
          `SELECT * FROM cloudflare_oauth_connections
           WHERE user_id = ? AND organization_id = ? AND status = 'connected'`
        )
          .bind(auth.userId, auth.organizationId)
          .all<CloudflareOAuthConnectionRow>();

    const matching = rows.results.find((conn) => {
      if (conn.status !== 'connected') return false;
      const authorizedIds = safeJsonParseArray<string>(conn.authorized_account_ids_json);
      return authorizedIds.includes(parsed.data.cfAccountId);
    });

    if (!matching) {
      return c.json(
        {
          authorized: false,
          error: 'Cloudflare account is not explicitly authorized in your active OAuth connections.',
        },
        403
      );
    }

    return c.json({
      authorized: true,
      connectionId: matching.id,
      cfAccountId: parsed.data.cfAccountId,
    });
  }
);

async function resolveOwnedConnection(
  c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>,
  connectionId?: string
): Promise<CloudflareOAuthConnectionRow | null> {
  const auth = c.get('auth');
  if (connectionId) {
    return c.env.DB.prepare(
      `SELECT * FROM cloudflare_oauth_connections WHERE id = ? AND user_id = ? AND organization_id = ?`
    )
      .bind(connectionId, auth.userId, auth.organizationId)
      .first<CloudflareOAuthConnectionRow>();
  }

  return c.env.DB.prepare(
    `SELECT * FROM cloudflare_oauth_connections
     WHERE user_id = ? AND organization_id = ? AND status IN ('connected', 'expired', 'error')
     ORDER BY created_at DESC LIMIT 1`
  )
    .bind(auth.userId, auth.organizationId)
    .first<CloudflareOAuthConnectionRow>();
}

cloudflareIntegrationsRoutes.post(
  '/api/integrations/cloudflare/refresh',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('accounts.write'),
  async (c) => {
    await ensureCloudflareIntegrationTables(c.env);
    const auth = c.get('auth');
    const raw = await c.req.json().catch(() => ({}));
    const parsed = connectionActionSchema.safeParse(raw ?? {});
    if (!parsed.success) {
      return c.json({ error: 'Invalid refresh request', issues: parsed.error.flatten() }, 400);
    }

    const conn = await resolveOwnedConnection(c, parsed.data.connectionId);
    if (!conn) {
      return c.json({ error: 'Cloudflare OAuth connection not found' }, 404);
    }

    if (conn.status === 'revoked' || conn.status === 'disconnected') {
      return c.json(
        { error: `Cannot refresh a ${conn.status} Cloudflare OAuth connection. Connect Cloudflare again.` },
        400
      );
    }

    if (!conn.encrypted_refresh_token || !conn.refresh_token_iv) {
      const nowIso = new Date().toISOString();
      await c.env.DB.prepare(
        `UPDATE cloudflare_oauth_connections
         SET status = 'expired', status_message = 'No refresh token stored. Reauthorization required.', updated_at = ?
         WHERE id = ? AND user_id = ? AND organization_id = ?`
      )
        .bind(nowIso, conn.id, auth.userId, auth.organizationId)
        .run();
      return c.json({ error: 'No refresh token available. Reauthorization required.' }, 401);
    }

    const creds = getOAuthClientCredentials(c.env);
    if (!creds.configured) {
      return c.json({ error: 'CLOUDFLARE_OAUTH_CLIENT_ID is not configured on this server.' }, 400);
    }

    const refreshToken = await decryptSecretWithEnv(conn.encrypted_refresh_token, conn.refresh_token_iv, c.env);
    const cf = new CloudflareApiClient({ fetchFn: c.env.fetchImpl });
    const nowIso = new Date().toISOString();

    let refreshed: Awaited<ReturnType<typeof cf.refreshOAuthToken>>;
    try {
      refreshed = await cf.refreshOAuthToken({
        clientId: creds.clientId,
        clientSecret: creds.clientSecret,
        refreshToken,
      });
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'OAuth refresh failed');
      const isAuthFailure =
        err instanceof CloudflareApiException && (err.status === 400 || err.status === 401 || err.status === 403);
      const nextStatus = isAuthFailure ? 'expired' : 'error';

      const failBatch: D1PreparedStatementLike[] = [
        c.env.DB.prepare(
          `UPDATE cloudflare_oauth_connections
           SET status = ?, status_message = ?, updated_at = ?
           WHERE id = ? AND user_id = ? AND organization_id = ? AND status NOT IN ('revoked', 'disconnected')`
        ).bind(nextStatus, msg, nowIso, conn.id, auth.userId, auth.organizationId),
      ];

      if (isAuthFailure) {
        failBatch.push(
          c.env.DB.prepare(
            `UPDATE cloudflare_accounts
             SET status = 'expired', status_message = ?, updated_at = ?
             WHERE oauth_connection_id = ? AND organization_id = ?
               AND auth_type = 'oauth' AND COALESCE(connection_origin, 'direct') != 'broker'
               AND status != 'disconnected'`
          ).bind(msg, nowIso, conn.id, auth.organizationId)
        );
      }

      await c.env.DB.batch(failBatch);

      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'cloudflare_integration.refresh_failed',
        resourceType: 'cloudflare_oauth_connection',
        resourceId: conn.id,
        status: 'failure',
        ipAddress: getClientIp(c),
        details: { error: msg, status: nextStatus },
      });

      return c.json(
        {
          success: false,
          error: msg,
          reauthRequired: isAuthFailure,
        },
        isAuthFailure ? 401 : 502
      );
    }

    const previousGrantedScopes = safeJsonParseArray<string>(conn.granted_scopes_json);
    const storedRequestedScopes = safeJsonParseArray<string>(conn.requested_scopes_json);
    const requestedScopes =
      storedRequestedScopes.length > 0 ? storedRequestedScopes : previousGrantedScopes;

    const scopeResolution = resolveCloudflareTokenScopeResponse({
      providerScope: refreshed.scope,
      requestedScopes,
      previousGrantedScopes,
      omittedFallbackScopes:
        previousGrantedScopes.length > 0 ? previousGrantedScopes : requestedScopes,
    });
    const scopeDiscrepancy = buildScopeDiscrepancySummary(scopeResolution);
    const refreshStatusMessage = formatCloudflareScopeStatusMessage(
      scopeResolution,
      safeJsonParseArray<AuthorizedAccountSummary>(conn.authorized_accounts_json).length || 1,
      { isRefresh: true }
    );

    if (scopeResolution.failClosed) {
      // Preserve previously stored encrypted credentials & expiry; never persist rejected replacement tokens.
      try {
        await c.env.DB.batch([
          c.env.DB.prepare(
            `UPDATE cloudflare_oauth_connections SET
              status = 'error',
              status_message = ?,
              requested_scopes_json = ?,
              granted_scopes_json = '[]',
              updated_at = ?
            WHERE id = ? AND user_id = ? AND organization_id = ? AND status NOT IN ('revoked', 'disconnected')`
          ).bind(
            refreshStatusMessage,
            JSON.stringify(scopeResolution.requestedScopes),
            nowIso,
            conn.id,
            auth.userId,
            auth.organizationId
          ),
          c.env.DB.prepare(
            `UPDATE cloudflare_accounts SET
              status = 'error',
              status_message = ?,
              oauth_scopes = '',
              requested_scopes_json = ?,
              granted_scopes_json = '[]',
              missing_scopes_json = ?,
              scope_grant_status = ?,
              authorized_features_json = '[]',
              permissions_json = '[]',
              updated_at = ?
            WHERE oauth_connection_id = ? AND organization_id = ?
              AND auth_type = 'oauth' AND COALESCE(connection_origin, 'direct') != 'broker'
              AND status != 'disconnected'`
          ).bind(
            refreshStatusMessage,
            JSON.stringify(scopeResolution.requestedScopes),
            JSON.stringify(scopeResolution.missingRequestedScopes),
            scopeResolution.scopeGrantStatus,
            nowIso,
            conn.id,
            auth.organizationId
          ),
        ]);
      } catch (dbErr) {
        const dbMsg = redactSecrets(
          dbErr instanceof Error ? dbErr.message : 'Failed to persist OAuth refresh scope state'
        );
        return c.json({ success: false, error: dbMsg }, 500);
      }

      const failedConn = await c.env.DB.prepare(
        `SELECT * FROM cloudflare_oauth_connections WHERE id = ? AND user_id = ? AND organization_id = ?`
      )
        .bind(conn.id, auth.userId, auth.organizationId)
        .first<CloudflareOAuthConnectionRow>();
      const failedMetaMap = failedConn
        ? await fetchLinkedAccountScopeMetaMap(c.env.DB, auth.organizationId, [failedConn])
        : new Map();

      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'cloudflare_integration.refresh_scope_failed',
        resourceType: 'cloudflare_oauth_connection',
        resourceId: conn.id,
        status: 'failure',
        ipAddress: getClientIp(c),
        details: {
          authMethod: creds.authMethod,
          scopeGrantStatus: scopeResolution.scopeGrantStatus,
          provenance: scopeResolution.provenance,
          scopeConfirmedByProvider: scopeResolution.scopeConfirmedByProvider,
          requestedScopes: scopeResolution.requestedScopes,
          effectiveGrantedScopes: scopeResolution.effectiveGrantedScopes,
          missingRequestedScopes: scopeResolution.missingRequestedScopes,
          rejectedProviderScopes: scopeResolution.rejectedProviderScopes,
        },
        knownSecrets: [refreshed.access_token, refreshed.refresh_token || '', refreshToken].filter(Boolean),
      });

      return c.json(
        {
          success: false,
          error: refreshStatusMessage,
          code: 'INVALID_REFRESH_SCOPE',
          reauthRequired: true,
          scopeDiscrepancy,
          connection: failedConn
            ? sanitizeConnectionForClient(failedConn, failedMetaMap.get(failedConn.id))
            : null,
        },
        422
      );
    }

    const encKey = getEncryptionKey(c.env);
    const keyVersion = c.env.ENCRYPTION_KEY_VERSION || 'v1';
    const encAccess = await encryptSecret(refreshed.access_token, encKey, keyVersion);
    const encRefresh = refreshed.refresh_token
      ? await encryptSecret(refreshed.refresh_token, encKey, keyVersion)
      : null;

    const tokenExpiresAt = refreshed.expires_in
      ? new Date(Date.now() + refreshed.expires_in * 1000).toISOString()
      : conn.token_expires_at;
    const grantedScopes = scopeResolution.effectiveGrantedScopes;
    const featureEval = evaluateGrantedFeatureAccess(grantedScopes);

    try {
      await c.env.DB.batch([
        c.env.DB.prepare(
          `UPDATE cloudflare_oauth_connections SET
            status = 'connected',
            status_message = ?,
            requested_scopes_json = ?,
            granted_scopes_json = ?,
            encrypted_access_token = ?,
            access_token_iv = ?,
            encrypted_refresh_token = COALESCE(?, encrypted_refresh_token),
            refresh_token_iv = COALESCE(?, refresh_token_iv),
            key_version = ?,
            token_expires_at = ?,
            last_refreshed_at = ?,
            last_synced_at = ?,
            updated_at = ?
          WHERE id = ? AND user_id = ? AND organization_id = ? AND status NOT IN ('revoked', 'disconnected')`
        ).bind(
          refreshStatusMessage,
          JSON.stringify(scopeResolution.requestedScopes),
          JSON.stringify(grantedScopes),
          encAccess.ciphertext,
          encAccess.iv,
          encRefresh?.ciphertext ?? null,
          encRefresh?.iv ?? null,
          keyVersion,
          tokenExpiresAt,
          nowIso,
          nowIso,
          nowIso,
          conn.id,
          auth.userId,
          auth.organizationId
        ),
        c.env.DB.prepare(
          `UPDATE cloudflare_accounts SET
            status = 'connected',
            status_message = ?,
            encrypted_access_token = ?,
            access_token_iv = ?,
            encrypted_refresh_token = COALESCE(?, encrypted_refresh_token),
            refresh_token_iv = COALESCE(?, refresh_token_iv),
            key_version = ?,
            token_expires_at = ?,
            oauth_scopes = ?,
            requested_scopes_json = ?,
            granted_scopes_json = ?,
            missing_scopes_json = ?,
            scope_grant_status = ?,
            authorized_features_json = ?,
            permissions_json = ?,
            last_verified_at = ?,
            updated_at = ?
          WHERE oauth_connection_id = ? AND organization_id = ?
            AND auth_type = 'oauth' AND COALESCE(connection_origin, 'direct') != 'broker'
            AND status != 'disconnected'`
        ).bind(
          refreshStatusMessage,
          encAccess.ciphertext,
          encAccess.iv,
          encRefresh?.ciphertext ?? null,
          encRefresh?.iv ?? null,
          keyVersion,
          tokenExpiresAt,
          scopeResolution.grantedScopeString,
          JSON.stringify(scopeResolution.requestedScopes),
          JSON.stringify(grantedScopes),
          JSON.stringify(scopeResolution.missingRequestedScopes),
          scopeResolution.scopeGrantStatus,
          JSON.stringify(featureEval.grantedFeatures),
          JSON.stringify(grantedScopes),
          nowIso,
          nowIso,
          conn.id,
          auth.organizationId
        ),
      ]);
    } catch (dbErr) {
      const dbMsg = redactSecrets(
        dbErr instanceof Error ? dbErr.message : 'Failed to persist refreshed OAuth credentials'
      );
      return c.json({ success: false, error: dbMsg }, 500);
    }

    const updated = await c.env.DB.prepare(
      `SELECT * FROM cloudflare_oauth_connections WHERE id = ? AND user_id = ? AND organization_id = ?`
    )
      .bind(conn.id, auth.userId, auth.organizationId)
      .first<CloudflareOAuthConnectionRow>();
    const updatedMetaMap = updated
      ? await fetchLinkedAccountScopeMetaMap(c.env.DB, auth.organizationId, [updated])
      : new Map();

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'cloudflare_integration.refreshed',
      resourceType: 'cloudflare_oauth_connection',
      resourceId: conn.id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: {
        authMethod: creds.authMethod,
        scopeGrantStatus: scopeResolution.scopeGrantStatus,
        provenance: scopeResolution.provenance,
        scopeConfirmedByProvider: scopeResolution.scopeConfirmedByProvider,
        needsUserAttention: scopeResolution.needsUserAttention,
        requestedScopes: scopeResolution.requestedScopes,
        grantedScopes,
        missingRequestedScopes: scopeResolution.missingRequestedScopes,
        lostPreviouslyGrantedScopes: scopeResolution.lostPreviouslyGrantedScopes,
        extraGrantedScopes: scopeResolution.extraGrantedScopes,
        rejectedProviderScopes: scopeResolution.rejectedProviderScopes,
      },
      knownSecrets: [refreshed.access_token, refreshed.refresh_token || '', refreshToken].filter(Boolean),
    });

    return c.json({
      success: true,
      scopeDiscrepancy: scopeResolution.needsUserAttention ? scopeDiscrepancy : null,
      connection: updated
        ? sanitizeConnectionForClient(updated, updatedMetaMap.get(updated.id))
        : null,
    });
  }
);

// Disconnect from ClareOS (local removal only; does NOT revoke upstream Cloudflare token or delete unrelated projects)
cloudflareIntegrationsRoutes.post(
  '/api/integrations/cloudflare/disconnect',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('accounts.write'),
  async (c) => {
    await ensureCloudflareIntegrationTables(c.env);
    const auth = c.get('auth');
    const raw = await c.req.json().catch(() => ({}));
    const parsed = connectionActionSchema.safeParse(raw ?? {});
    if (!parsed.success) {
      return c.json({ error: 'Invalid disconnect request', issues: parsed.error.flatten() }, 400);
    }

    const conn = await resolveOwnedConnection(c, parsed.data.connectionId);
    if (!conn) {
      return c.json({ error: 'Cloudflare OAuth connection not found' }, 404);
    }

    const nowIso = new Date().toISOString();

    await c.env.DB.batch([
      c.env.DB.prepare(
        `UPDATE cloudflare_oauth_connections SET
          status = 'disconnected',
          status_message = 'Disconnected locally from ClareOS. Existing Cloudflare authorization was not revoked.',
          encrypted_access_token = NULL,
          access_token_iv = NULL,
          encrypted_refresh_token = NULL,
          refresh_token_iv = NULL,
          token_expires_at = NULL,
          disconnected_at = ?,
          updated_at = ?
        WHERE id = ? AND user_id = ? AND organization_id = ?`
      ).bind(nowIso, nowIso, conn.id, auth.userId, auth.organizationId),
      c.env.DB.prepare(
        `UPDATE cloudflare_accounts SET
          status = 'disconnected',
          status_message = 'Disconnected locally from ClareOS',
          encrypted_access_token = NULL,
          access_token_iv = NULL,
          encrypted_refresh_token = NULL,
          refresh_token_iv = NULL,
          token_expires_at = NULL,
          authorized_features_json = '[]',
          granted_capabilities_json = '[]',
          permissions_json = '[]',
          updated_at = ?
        WHERE oauth_connection_id = ? AND organization_id = ?
          AND auth_type = 'oauth' AND COALESCE(connection_origin, 'direct') != 'broker'`
      ).bind(nowIso, conn.id, auth.organizationId),
    ]);

    const updated = await c.env.DB.prepare(
      `SELECT * FROM cloudflare_oauth_connections WHERE id = ? AND user_id = ? AND organization_id = ?`
    )
      .bind(conn.id, auth.userId, auth.organizationId)
      .first<CloudflareOAuthConnectionRow>();
    const updatedMetaMap = updated
      ? await fetchLinkedAccountScopeMetaMap(c.env.DB, auth.organizationId, [updated])
      : new Map();

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'cloudflare_integration.disconnected',
      resourceType: 'cloudflare_oauth_connection',
      resourceId: conn.id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { mode: 'local_disconnect' },
    });

    return c.json({
      success: true,
      mode: 'disconnected',
      connection: updated
        ? sanitizeConnectionForClient(updated, updatedMetaMap.get(updated.id))
        : null,
    });
  }
);

// Revoke Cloudflare Authorization (calls upstream https://dash.cloudflare.com/oauth2/revoke AND wipes local tokens)
cloudflareIntegrationsRoutes.post(
  '/api/integrations/cloudflare/revoke',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('accounts.write'),
  async (c) => {
    await ensureCloudflareIntegrationTables(c.env);
    const auth = c.get('auth');
    const raw = await c.req.json().catch(() => ({}));
    const parsed = connectionActionSchema.safeParse(raw ?? {});
    if (!parsed.success) {
      return c.json({ error: 'Invalid revoke request', issues: parsed.error.flatten() }, 400);
    }

    const conn = await resolveOwnedConnection(c, parsed.data.connectionId);
    if (!conn) {
      return c.json({ error: 'Cloudflare OAuth connection not found' }, 404);
    }

    const creds = getOAuthClientCredentials(c.env);
    const cf = new CloudflareApiClient({ fetchFn: c.env.fetchImpl });
    let upstreamRevoked = false;
    const upstreamWarnings: string[] = [];

    if (creds.configured) {
      if (conn.encrypted_refresh_token && conn.refresh_token_iv) {
        try {
          const refreshToken = await decryptSecretWithEnv(conn.encrypted_refresh_token, conn.refresh_token_iv, c.env);
          const res = await cf.revokeOAuthToken({
            clientId: creds.clientId,
            clientSecret: creds.clientSecret,
            token: refreshToken,
            tokenTypeHint: 'refresh_token',
          });
          if (res.ok) {
            upstreamRevoked = true;
          } else {
            upstreamWarnings.push(`Refresh token revocation returned HTTP ${res.status}`);
          }
        } catch (err) {
          upstreamWarnings.push(redactSecrets(err instanceof Error ? err.message : 'Refresh token revoke error'));
        }
      }

      if (conn.encrypted_access_token && conn.access_token_iv) {
        try {
          const accessToken = await decryptSecretWithEnv(conn.encrypted_access_token, conn.access_token_iv, c.env);
          const res = await cf.revokeOAuthToken({
            clientId: creds.clientId,
            clientSecret: creds.clientSecret,
            token: accessToken,
            tokenTypeHint: 'access_token',
          });
          if (res.ok) {
            upstreamRevoked = true;
          } else {
            upstreamWarnings.push(`Access token revocation returned HTTP ${res.status}`);
          }
        } catch (err) {
          upstreamWarnings.push(redactSecrets(err instanceof Error ? err.message : 'Access token revoke error'));
        }
      }
    }

    const nowIso = new Date().toISOString();
    const statusMessage = upstreamRevoked
      ? 'Cloudflare OAuth authorization revoked and local tokens wiped.'
      : 'Local OAuth tokens wiped; upstream token was already expired or unavailable.';

    await c.env.DB.batch([
      c.env.DB.prepare(
        `UPDATE cloudflare_oauth_connections SET
          status = 'revoked',
          status_message = ?,
          encrypted_access_token = NULL,
          access_token_iv = NULL,
          encrypted_refresh_token = NULL,
          refresh_token_iv = NULL,
          token_expires_at = NULL,
          revoked_at = ?,
          updated_at = ?
        WHERE id = ? AND user_id = ? AND organization_id = ?`
      ).bind(statusMessage, nowIso, nowIso, conn.id, auth.userId, auth.organizationId),
      c.env.DB.prepare(
        `UPDATE cloudflare_accounts SET
          status = 'disconnected',
          status_message = 'Cloudflare OAuth authorization revoked',
          encrypted_access_token = NULL,
          access_token_iv = NULL,
          encrypted_refresh_token = NULL,
          refresh_token_iv = NULL,
          token_expires_at = NULL,
          authorized_features_json = '[]',
          granted_capabilities_json = '[]',
          permissions_json = '[]',
          updated_at = ?
        WHERE oauth_connection_id = ? AND organization_id = ?
          AND auth_type = 'oauth' AND COALESCE(connection_origin, 'direct') != 'broker'`
      ).bind(nowIso, conn.id, auth.organizationId),
    ]);

    const updated = await c.env.DB.prepare(
      `SELECT * FROM cloudflare_oauth_connections WHERE id = ? AND user_id = ? AND organization_id = ?`
    )
      .bind(conn.id, auth.userId, auth.organizationId)
      .first<CloudflareOAuthConnectionRow>();
    const updatedMetaMap = updated
      ? await fetchLinkedAccountScopeMetaMap(c.env.DB, auth.organizationId, [updated])
      : new Map();

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'cloudflare_integration.revoked',
      resourceType: 'cloudflare_oauth_connection',
      resourceId: conn.id,
      status: 'success',
      ipAddress: getClientIp(c),
      details: {
        upstreamRevoked,
        upstreamWarnings,
      },
    });

    return c.json({
      success: true,
      mode: 'revoked',
      upstreamRevoked,
      upstreamWarnings,
      connection: updated
        ? sanitizeConnectionForClient(updated, updatedMetaMap.get(updated.id))
        : null,
    });
  }
);

cloudflareIntegrationsRoutes.get(
  '/api/integrations/cloudflare/permissions/registry',
  authMiddleware(),
  requirePermission('accounts.read'),
  async (c) => {
    await ensureCloudflareIntegrationTables(c.env);
    const auth = c.get('auth');
    const redirectUri = resolveIntegrationRedirectUri(c);
    const effective = await resolveEffectiveCloudflareOAuthScopes({
      env: c.env,
      organizationId: auth.organizationId,
      userId: auth.userId,
      redirectUri,
      fallbackStrategy: 'default_profile',
    });
    return c.json(
      buildPermissionRegistryPayload({
        config: effective.config,
        customProfiles: effective.customProfiles,
        resolved: effective.resolved,
      })
    );
  }
);

cloudflareIntegrationsRoutes.get(
  '/api/integrations/cloudflare/permissions/config',
  authMiddleware(),
  requirePermission('accounts.read'),
  async (c) => {
    await ensureCloudflareIntegrationTables(c.env);
    const auth = c.get('auth');
    const redirectUri = resolveIntegrationRedirectUri(c);
    const effective = await resolveEffectiveCloudflareOAuthScopes({
      env: c.env,
      organizationId: auth.organizationId,
      userId: auth.userId,
      redirectUri,
      fallbackStrategy: 'default_profile',
    });
    return c.json({
      source: effective.source,
      activeConfig: effective.config,
      resolution: effective.resolved,
    });
  }
);

cloudflareIntegrationsRoutes.put(
  '/api/integrations/cloudflare/permissions/config',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('accounts.write'),
  async (c) => {
    await ensureCloudflareIntegrationTables(c.env);
    const auth = c.get('auth');
    const raw = await c.req.json().catch(() => null);
    const parsed = permissionConfigBodySchema.safeParse(raw);
    if (!parsed.success) {
      return c.json({ error: 'Invalid Cloudflare OAuth permission configuration', issues: parsed.error.flatten() }, 400);
    }

    try {
      const saved = await saveActivePermissionConfig({
        db: c.env.DB,
        organizationId: auth.organizationId,
        userId: auth.userId,
        env: c.env,
        activeProfileIds: parsed.data.activeProfileIds,
        customProfileIds: parsed.data.customProfileIds,
        selectedGroups: parsed.data.selectedGroups,
        includedScopes: parsed.data.includedScopes,
        excludedScopes: parsed.data.excludedScopes,
        maxAuthorizeUrlLength: parsed.data.maxAuthorizeUrlLength,
      });

      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'cloudflare_integration.permissions_config_updated',
        resourceType: 'cloudflare_oauth_permission_config',
        resourceId: saved.config.id ?? undefined,
        status: 'success',
        ipAddress: getClientIp(c),
        details: {
          activeProfileIds: saved.config.activeProfileIds,
          customProfileIds: saved.config.customProfileIds,
          selectedGroups: saved.config.selectedGroups,
          scopeCount: saved.resolved.scopeCount,
          scopeBytes: saved.resolved.scopeBytes,
        },
      });

      return c.json({
        activeConfig: saved.config,
        resolution: saved.resolved,
      });
    } catch (err) {
      if (err instanceof CloudflareScopeAggregationError) {
        return c.json({ error: err.message, code: err.code, details: err.details }, 400);
      }
      return c.json(
        { error: err instanceof Error ? err.message : 'Failed to save permission configuration' },
        400
      );
    }
  }
);

cloudflareIntegrationsRoutes.post(
  '/api/integrations/cloudflare/permissions/preview',
  authMiddleware(),
  requirePermission('accounts.read'),
  async (c) => {
    await ensureCloudflareIntegrationTables(c.env);
    const auth = c.get('auth');
    const raw = await c.req.json().catch(() => null);
    const parsed = permissionPreviewSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json({ error: 'Invalid preview request', issues: parsed.error.flatten() }, 400);
    }

    try {
      const customProfiles = await listCustomPermissionProfiles(c.env.DB, auth.organizationId);
      const selectedCustom = buildSelectedCustomProfileInputs(
        customProfiles,
        parsed.data.customProfileIds
      );
      const resolved = aggregateCloudflareOAuthScopes({
        profileIds: parsed.data.activeProfileIds,
        customProfiles: selectedCustom,
        groupIds: parsed.data.selectedGroups,
        featureIds: parsed.data.featureIds,
        includedScopes: parsed.data.includedScopes,
        excludedScopes: parsed.data.excludedScopes,
        maxAuthorizeUrlLength: parsed.data.maxAuthorizeUrlLength,
        fallbackToDefaultProfile: parsed.data.fallbackToDefaultProfile ?? false,
        allowEmpty: parsed.data.allowEmpty ?? true,
        clientId: c.env.CLOUDFLARE_OAUTH_CLIENT_ID || process.env.CLOUDFLARE_OAUTH_CLIENT_ID,
        redirectUri: resolveIntegrationRedirectUri(c),
      });
      return c.json({ resolution: resolved });
    } catch (err) {
      if (err instanceof CloudflareScopeAggregationError) {
        return c.json({ error: err.message, code: err.code, details: err.details }, 400);
      }
      return c.json({ error: err instanceof Error ? err.message : 'Preview aggregation failed' }, 400);
    }
  }
);

cloudflareIntegrationsRoutes.post(
  '/api/integrations/cloudflare/permissions/profiles',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('accounts.write'),
  async (c) => {
    await ensureCloudflareIntegrationTables(c.env);
    const auth = c.get('auth');
    const raw = await c.req.json().catch(() => null);
    const parsed = customProfileCreateSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json({ error: 'Invalid custom profile payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const profile = await createCustomPermissionProfile({
        db: c.env.DB,
        organizationId: auth.organizationId,
        userId: auth.userId,
        name: parsed.data.name,
        description: parsed.data.description,
        baseProfileIds: parsed.data.baseProfileIds,
        selectedGroups: parsed.data.selectedGroups,
        includedScopes: parsed.data.includedScopes,
        excludedScopes: parsed.data.excludedScopes,
      });

      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'cloudflare_integration.permission_profile_created',
        resourceType: 'cloudflare_oauth_permission_profile',
        resourceId: profile.id,
        status: 'success',
        ipAddress: getClientIp(c),
        details: { name: profile.name, scopeCount: profile.resolvedScopeCount },
      });

      return c.json({ profile }, 201);
    } catch (err) {
      if (err instanceof CloudflareScopeAggregationError) {
        return c.json({ error: err.message, code: err.code, details: err.details }, 400);
      }
      return c.json(
        { error: err instanceof Error ? err.message : 'Failed to create permission profile' },
        400
      );
    }
  }
);

cloudflareIntegrationsRoutes.patch(
  '/api/integrations/cloudflare/permissions/profiles/:id',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('accounts.write'),
  async (c) => {
    await ensureCloudflareIntegrationTables(c.env);
    const auth = c.get('auth');
    const profileId = c.req.param('id');
    if (!profileId) {
      return c.json({ error: 'Custom permission profile ID is required' }, 400);
    }
    const raw = await c.req.json().catch(() => null);
    const parsed = customProfileUpdateSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json({ error: 'Invalid custom profile update payload', issues: parsed.error.flatten() }, 400);
    }

    try {
      const profile = await updateCustomPermissionProfile({
        db: c.env.DB,
        organizationId: auth.organizationId,
        profileId,
        name: parsed.data.name,
        description: parsed.data.description,
        baseProfileIds: parsed.data.baseProfileIds,
        selectedGroups: parsed.data.selectedGroups,
        includedScopes: parsed.data.includedScopes,
        excludedScopes: parsed.data.excludedScopes,
      });
      if (!profile) {
        return c.json({ error: 'Custom permission profile not found' }, 404);
      }

      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'cloudflare_integration.permission_profile_updated',
        resourceType: 'cloudflare_oauth_permission_profile',
        resourceId: profile.id,
        status: 'success',
        ipAddress: getClientIp(c),
        details: { name: profile.name, scopeCount: profile.resolvedScopeCount },
      });

      return c.json({ profile });
    } catch (err) {
      if (err instanceof CloudflareScopeAggregationError) {
        return c.json({ error: err.message, code: err.code, details: err.details }, 400);
      }
      return c.json(
        { error: err instanceof Error ? err.message : 'Failed to update permission profile' },
        400
      );
    }
  }
);

cloudflareIntegrationsRoutes.delete(
  '/api/integrations/cloudflare/permissions/profiles/:id',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('accounts.write'),
  async (c) => {
    await ensureCloudflareIntegrationTables(c.env);
    const auth = c.get('auth');
    const profileId = c.req.param('id');
    if (!profileId) {
      return c.json({ error: 'Custom permission profile ID is required' }, 400);
    }

    const existing = await c.env.DB.prepare(
      `SELECT id, name FROM cloudflare_oauth_permission_profiles WHERE id = ? AND organization_id = ?`
    )
      .bind(profileId, auth.organizationId)
      .first<{ id: string; name: string }>();
    if (!existing) {
      return c.json({ error: 'Custom permission profile not found' }, 404);
    }

    await c.env.DB.prepare(
      `DELETE FROM cloudflare_oauth_permission_profiles WHERE id = ? AND organization_id = ?`
    )
      .bind(profileId, auth.organizationId)
      .run();

    const affectedConfigs = await c.env.DB.prepare(
      `SELECT id, custom_profile_ids_json FROM cloudflare_oauth_permission_configs WHERE organization_id = ?`
    )
      .bind(auth.organizationId)
      .all<{ id: string; custom_profile_ids_json: string }>();

    const scrubTimestamp = new Date().toISOString();
    for (const cfgRow of affectedConfigs.results) {
      const currentIds = safeJsonParseArray<string>(cfgRow.custom_profile_ids_json);
      if (currentIds.includes(profileId)) {
        const filteredIds = currentIds.filter((id) => id !== profileId);
        await c.env.DB.prepare(
          `UPDATE cloudflare_oauth_permission_configs
           SET custom_profile_ids_json = ?, updated_by = ?, updated_at = ?
           WHERE id = ? AND organization_id = ?`
        )
          .bind(JSON.stringify(filteredIds), auth.userId, scrubTimestamp, cfgRow.id, auth.organizationId)
          .run();
      }
    }

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'cloudflare_integration.permission_profile_deleted',
      resourceType: 'cloudflare_oauth_permission_profile',
      resourceId: profileId,
      status: 'success',
      ipAddress: getClientIp(c),
      details: { name: existing.name },
    });

    return c.json({ success: true });
  }
);

export { cloudflareIntegrationsRoutes };
