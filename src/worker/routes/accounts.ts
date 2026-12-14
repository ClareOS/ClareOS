import { Hono, type Context } from 'hono';
import { getCookie } from 'hono/cookie';
import { z } from 'zod';
import {
  CLOUDFLARE_OAUTH_AUTH_URL,
  CloudflareApiClient,
  CloudflareApiException,
} from '../cloudflare-api';
import {
  encryptSecret,
  generatePkcePair,
  generateSecureToken,
  generateUuid,
  redactKnownSecrets,
  redactSecrets,
  sha256Hex,
} from '../crypto';
import {
  SESSION_COOKIE_NAME,
  authMiddleware,
  checkRateLimit,
  decryptSecretWithEnv,
  getClientIp,
  getEncryptionKey,
  isProductionRuntime,
  recordAuditLog,
  requirePermission,
  requireVerifiedEmail,
  resolveSessionAuthContext,
} from '../security';
import { setNoncedHtmlSecurityHeaders } from '../security-headers';
import {
  getAllowedHosts,
  isHostAllowed,
  resolveCanonicalAppBaseUrl,
  resolveOAuthAppDestination,
} from '../trusted-proxy';
import {
  CloudflareScopeAggregationError,
  buildScopeDiscrepancySummary,
  evaluateGrantedFeatureAccess,
  formatCloudflareScopeStatusMessage,
  parseScopeString,
  partitionExistingCloudflareScopes,
  probeAccountPermissions,
  resolveCloudflareTokenScopeResponse,
  type CloudflareScopeDiscrepancySummary,
  type CloudflareTokenScopeResponseResolution,
} from '../../integrations/cloudflare';
import {
  ACCOUNTS_CONNECT_DEFAULT_EXTRA_SCOPES,
  resolveEffectiveCloudflareOAuthScopes,
} from '../services/cloudflare-oauth-permissions';
import {
  createBrokerClient,
  resolveInstallationCredentials,
  toBrokerCredentials,
} from '../services/broker-installation';
import {
  resolveAccountToken,
  sanitizeAccountForClient,
  sanitizeAccountsForClient,
  sanitizeSingleAccountForClient,
  type CloudflareAccountRow,
} from '../services/credentials';
import { syncAccountInventory } from '../services/inventory';
import {
  hasPermission,
  type AppVariables,
  type D1DatabaseLike,
  type D1PreparedStatementLike,
  type WorkerEnv,
} from '../types';

const accountRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

const connectTokenSchema = z.object({
  accountName: z.string().min(1).max(120).optional(),
  cfAccountId: z.string().regex(/^[a-f0-9]{32}$/i, 'Cloudflare Account ID must be a 32-character hex ID'),
  apiToken: z.string().min(20).max(512),
  alias: z.string().max(80).nullable().optional(),
  labels: z.array(z.string().min(1).max(40)).max(15).optional(),
  accountGroup: z.string().max(60).nullable().optional(),
  isDefault: z.boolean().optional(),
});

const bulkImportSchema = z.object({
  accounts: z
    .array(
      z.object({
        accountName: z.string().min(1).max(120).optional(),
        cfAccountId: z.string().regex(/^[a-f0-9]{32}$/i, 'Cloudflare Account ID must be 32-char hex'),
        apiToken: z.string().min(20).max(512),
        alias: z.string().max(80).optional(),
        labels: z.array(z.string().min(1).max(40)).max(15).optional(),
        accountGroup: z.string().max(60).optional(),
      })
    )
    .min(1)
    .max(50),
  syncInventory: z.boolean().optional().default(true),
});

const oauthStartSchema = z.object({
  redirectUri: z.string().url().optional(),
  selectAccounts: z.boolean().optional(),
  targetAccountId: z.string().uuid().optional(),
  profiles: z.array(z.string()).optional(),
  customProfileIds: z.array(z.string()).optional(),
  groups: z.array(z.string()).optional(),
  scopes: z.array(z.string()).optional(),
  excludedScopes: z.array(z.string()).optional(),
});

const oauthConfirmSchema = z.object({
  pendingToken: z.string().min(16).max(256),
  selectedCfAccountIds: z.array(z.string().regex(/^[a-f0-9]{32}$/i)).min(1).max(50),
  targetAccountId: z.string().uuid().optional(),
});

const patchAccountSchema = z.object({
  cfAccountId: z.string().regex(/^[a-f0-9]{32}$/i).optional(),
  accountName: z.string().min(1).max(120).optional(),
  apiToken: z.string().min(20).max(512).optional(),
  alias: z.string().max(80).nullable().optional(),
  labels: z.array(z.string().min(1).max(40)).max(15).optional(),
  accountGroup: z.string().max(60).nullable().optional(),
  isDefault: z.boolean().optional(),
});

const quickConnectSchema = z.object({
  cfAccountId: z.string().regex(/^[a-f0-9]{32}$/i).optional(),
  apiToken: z.string().min(20).max(512).optional(),
  mode: z.enum(['auto', 'refresh', 'oauth']).optional().default('auto'),
  redirectUri: z.string().url().optional(),
});

async function createOAuthAuthorizationFlow(
  c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>,
  auth: { organizationId: string; userId: string },
  explicitRedirectUri?: string,
  options?: {
    selectAccounts?: boolean;
    targetAccountId?: string;
    profiles?: string[];
    customProfileIds?: string[];
    groups?: string[];
    scopes?: string[];
    excludedScopes?: string[];
  }
): Promise<
  | { configured: false; redirectUri: string; scopes: string }
  | {
      configured: true;
      url: string;
      redirectUri: string;
      scopes: string;
      scopeCount: number;
      scopeBytes: number;
    }
> {
  const clientId = c.env.CLOUDFLARE_OAUTH_CLIENT_ID || process.env.CLOUDFLARE_OAUTH_CLIENT_ID;
  const redirectUri = getOAuthRedirectUri(c, explicitRedirectUri);
  const hasAdditiveSelections = Boolean(
    (options?.profiles && options.profiles.length > 0) ||
      (options?.customProfileIds && options.customProfileIds.length > 0) ||
      (options?.groups && options.groups.length > 0) ||
      (options?.scopes && options.scopes.length > 0)
  );
  const hasExcludedSelections = Boolean(options?.excludedScopes && options.excludedScopes.length > 0);
  let existingGrantedScopes: string[] | undefined;
  let resolutionMode: 'auto' | 'additional_scopes' = 'auto';
  if (options?.targetAccountId && hasAdditiveSelections && !hasExcludedSelections) {
    const existingAcct = await c.env.DB.prepare(
      `SELECT granted_scopes_json, oauth_scopes FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
    )
      .bind(options.targetAccountId, auth.organizationId)
      .first<{ granted_scopes_json: string | null; oauth_scopes: string | null }>();
    if (existingAcct) {
      resolutionMode = 'additional_scopes';
      existingGrantedScopes = parseStoredScopesList(existingAcct.granted_scopes_json, existingAcct.oauth_scopes);
    }
  }

  const effective = await resolveEffectiveCloudflareOAuthScopes({
    env: c.env,
    organizationId: auth.organizationId,
    userId: auth.userId,
    mode: resolutionMode,
    existingGrantedScopes,
    redirectUri,
    fallbackStrategy: 'accounts_connect_default',
    override: {
      profileIds: options?.profiles,
      customProfileIds: options?.customProfileIds,
      groupIds: options?.groups,
      includedScopes: options?.scopes,
      excludedScopes: options?.excludedScopes,
    },
  });
  const scopes = effective.resolved.scopeString;

  if (!clientId) {
    return { configured: false, redirectUri, scopes };
  }

  const state = generateSecureToken(24);
  const stateHash = sha256Hex(state);
  const pkce = await generatePkcePair();
  const encKey = getEncryptionKey(c.env);
  const encVerifier = await encryptSecret(pkce.codeVerifier, encKey, c.env.ENCRYPTION_KEY_VERSION || 'v1');
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 10 * 60 * 1000).toISOString();

  const urlParams = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: scopes,
    state,
    code_challenge: pkce.codeChallenge,
    code_challenge_method: 'S256',
  });
  const url = `${CLOUDFLARE_OAUTH_AUTH_URL}?${urlParams.toString()}`;
  if (url.length > effective.resolved.maxAuthorizeUrlLength) {
    throw new CloudflareScopeAggregationError(
      'OAUTH_SCOPE_LIMIT_EXCEEDED',
      `Generated Cloudflare authorize URL (${url.length} chars) exceeds maximum allowed limit (${effective.resolved.maxAuthorizeUrlLength} chars). Split selected scopes into smaller profiles or groups.`,
      {
        estimatedAuthorizeUrlLength: url.length,
        maxAuthorizeUrlLength: effective.resolved.maxAuthorizeUrlLength,
      }
    );
  }

  await c.env.DB.prepare(
    `INSERT INTO oauth_states (
      id, organization_id, user_id, state_hash, code_verifier_encrypted,
      code_verifier_iv, redirect_uri, scopes, flow_source, select_accounts,
      target_connection_id, expires_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'accounts', ?, ?, ?, ?)`
  )
    .bind(
      generateUuid(),
      auth.organizationId,
      auth.userId,
      stateHash,
      encVerifier.ciphertext,
      encVerifier.iv,
      redirectUri,
      scopes,
      options?.selectAccounts ? 1 : 0,
      options?.targetAccountId ?? null,
      expiresAt,
      now.toISOString()
    )
    .run();

  return {
    configured: true,
    url,
    redirectUri,
    scopes,
    scopeCount: effective.resolved.scopeCount,
    scopeBytes: effective.resolved.scopeBytes,
  };
}

function getOAuthRedirectUri(
  c: { env: WorkerEnv; req: { url: string; raw?: Request; header: (name: string) => string | undefined } },
  explicit?: string
): string {
  const canonicalBase = resolveCanonicalAppBaseUrl(c, { requireInProduction: true });
  const envRedirect = (c.env.CLOUDFLARE_OAUTH_REDIRECT_URI || process.env.CLOUDFLARE_OAUTH_REDIRECT_URI || '').trim();

  if (explicit) {
    const parsedExplicit = new URL(explicit);
    const expectedOrigin = new URL(canonicalBase).origin;
    const envRedirectOrigin = envRedirect ? new URL(envRedirect).origin : null;
    const validPath =
      parsedExplicit.pathname === '/api/accounts/oauth/callback' ||
      parsedExplicit.pathname === '/api/accounts/oauth/callback/' ||
      parsedExplicit.pathname === '/api/integrations/cloudflare/callback' ||
      parsedExplicit.pathname === '/api/integrations/cloudflare/callback/';
    if (!validPath) {
      throw new Error('Untrusted OAuth redirectUri');
    }
    const prod = isProductionRuntime(c.env);
    const explicitlyAllowedHost =
      getAllowedHosts(c.env).length > 0 &&
      parsedExplicit.protocol === 'https:' &&
      isHostAllowed(parsedExplicit.host, c.env);
    if (prod) {
      if (parsedExplicit.origin !== expectedOrigin && parsedExplicit.origin !== envRedirectOrigin && !explicitlyAllowedHost) {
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
  if (envRedirect) {
    const parsedEnv = new URL(envRedirect);
    if (isProductionRuntime(c.env) && parsedEnv.protocol !== 'https:') {
      throw new Error('CLOUDFLARE_OAUTH_REDIRECT_URI must use HTTPS in production');
    }
    return parsedEnv.toString();
  }
  return `${canonicalBase}/api/accounts/oauth/callback`;
}

accountRoutes.get('/api/accounts', authMiddleware(), requirePermission('accounts.read'), async (c) => {
  const auth = c.get('auth');
  const search = (c.req.query('search') || '').trim();
  const status = (c.req.query('status') || '').trim();
  const authType = (c.req.query('authType') || '').trim();
  const accountGroup = (c.req.query('accountGroup') || '').trim();
  const sortBy = c.req.query('sortBy') || 'created_at';
  const sortOrder = c.req.query('sortOrder') === 'asc' ? 'ASC' : 'DESC';
  const page = Math.max(1, Number(c.req.query('page') || 1));
  const pageSize = Math.min(100, Math.max(1, Number(c.req.query('pageSize') || 25)));
  const offset = (page - 1) * pageSize;

  const allowedSortCols: Record<string, string> = {
    account_name: 'account_name',
    cf_account_id: 'cf_account_id',
    status: 'status',
    worker_count: 'worker_count',
    last_synced_at: 'last_synced_at',
    created_at: 'created_at',
    account_group: 'account_group',
  };
  const orderCol = allowedSortCols[sortBy] || 'created_at';

  const whereClauses = ['organization_id = ?'];
  const params: unknown[] = [auth.organizationId];

  if (search) {
    whereClauses.push('(account_name LIKE ? OR cf_account_id LIKE ? OR alias LIKE ? OR account_group LIKE ?)');
    params.push(`%${search}%`, `%${search}%`, `%${search}%`, `%${search}%`);
  }
  if (status) {
    whereClauses.push('status = ?');
    params.push(status);
  }
  if (authType) {
    whereClauses.push('auth_type = ?');
    params.push(authType);
  }
  if (accountGroup) {
    whereClauses.push('account_group = ?');
    params.push(accountGroup);
  }

  const whereSql = whereClauses.join(' AND ');

  const totalRow = await c.env.DB.prepare(
    `SELECT COUNT(*) AS total FROM cloudflare_accounts WHERE ${whereSql}`
  )
    .bind(...params)
    .first<{ total: number }>();

  const rows = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_accounts
     WHERE ${whereSql}
     ORDER BY is_default DESC, ${orderCol} ${sortOrder}
     LIMIT ? OFFSET ?`
  )
    .bind(...params, pageSize, offset)
    .all<CloudflareAccountRow>();

  const sanitizedAccounts = await sanitizeAccountsForClient(c.env.DB, auth.organizationId, rows.results);

  return c.json({
    accounts: sanitizedAccounts,
    pagination: {
      page,
      pageSize,
      total: totalRow?.total ?? 0,
      totalPages: Math.max(1, Math.ceil((totalRow?.total ?? 0) / pageSize)),
    },
  });
});

accountRoutes.get('/api/accounts/health', authMiddleware(), requirePermission('accounts.read'), async (c) => {
  const auth = c.get('auth');
  const rows = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE organization_id = ? ORDER BY is_default DESC, account_name ASC`
  )
    .bind(auth.organizationId)
    .all<CloudflareAccountRow>();

  const sanitized = await sanitizeAccountsForClient(c.env.DB, auth.organizationId, rows.results);
  const nowMs = Date.now();
  const staleThresholdMs = 24 * 60 * 60 * 1000;

  const summary = {
    total: sanitized.length,
    connected: sanitized.filter((a) => a.status === 'connected').length,
    error: sanitized.filter((a) => a.status === 'error' || a.status === 'disconnected').length,
    expired: sanitized.filter((a) => a.tokenHealth === 'expired' || a.status === 'expired').length,
    expiringSoon: sanitized.filter((a) => a.tokenHealth === 'expiring_soon').length,
    staleSync: sanitized.filter((a) => !a.lastSyncedAt || nowMs - new Date(a.lastSyncedAt).getTime() > staleThresholdMs).length,
    defaultAccountId: sanitized.find((a) => a.isDefault)?.id ?? sanitized[0]?.id ?? null,
    groups: Array.from(new Set(sanitized.map((a) => a.accountGroup).filter(Boolean))) as string[],
  };

  return c.json({ summary, accounts: sanitized });
});

accountRoutes.post('/api/accounts/token', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('accounts.write'), async (c) => {
  const auth = c.get('auth');
  const ip = getClientIp(c);
  const rl = await checkRateLimit(c.env, `acct_connect:${auth.organizationId}`, 20, 60);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Rate limit exceeded for account connections' }, 429);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = connectTokenSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid Cloudflare account details', issues: parsed.error.flatten() }, 400);
  }

  const cfAccountId = parsed.data.cfAccountId.toLowerCase();
  const cf = new CloudflareApiClient({ fetchFn: c.env.fetchImpl });

  let verification;
  try {
    verification = await cf.verifyTokenAndAccount(parsed.data.apiToken, cfAccountId);
  } catch (err) {
    const message = redactSecrets(err instanceof Error ? err.message : 'Token verification failed');
    const status = err instanceof CloudflareApiException && err.status >= 400 && err.status < 500 ? err.status : 400;
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'account.connect_token',
      resourceType: 'cloudflare_account',
      resourceId: cfAccountId,
      status: 'failure',
      ipAddress: ip,
      details: { reason: message },
    });
    return c.json({ error: message }, status as 400 | 401 | 403);
  }

  const encKey = getEncryptionKey(c.env);
  const keyVersion = c.env.ENCRYPTION_KEY_VERSION || 'v1';
  const encrypted = await encryptSecret(parsed.data.apiToken, encKey, keyVersion);
  const now = new Date().toISOString();
  const accountName = parsed.data.accountName?.trim() || verification.account.name || cfAccountId;

  const existing = await c.env.DB.prepare(
    `SELECT id FROM cloudflare_accounts WHERE organization_id = ? AND LOWER(cf_account_id) = LOWER(?)`
  )
    .bind(auth.organizationId, cfAccountId)
    .first<{ id: string }>();

  if (parsed.data.isDefault) {
    await c.env.DB.prepare(`UPDATE cloudflare_accounts SET is_default = 0 WHERE organization_id = ?`)
      .bind(auth.organizationId)
      .run();
  }

  const aliasVal = parsed.data.alias !== undefined ? (parsed.data.alias?.trim() || null) : undefined;
  const labelsVal = parsed.data.labels !== undefined ? JSON.stringify(parsed.data.labels) : undefined;
  const groupVal = parsed.data.accountGroup !== undefined ? (parsed.data.accountGroup?.trim() || null) : undefined;

  let accountId: string;
  if (existing) {
    accountId = existing.id;
    await c.env.DB.prepare(
      `UPDATE cloudflare_accounts SET
        account_name = ?,
        cf_account_type = ?,
        auth_type = 'api_token',
        connection_origin = 'api_token',
        broker_installation_id = NULL,
        oauth_connection_id = NULL,
        cloudflare_sub = NULL,
        status = 'connected',
        status_message = 'Verified via Cloudflare API',
        encrypted_api_token = ?,
        api_token_iv = ?,
        encrypted_access_token = NULL,
        access_token_iv = NULL,
        encrypted_refresh_token = NULL,
        refresh_token_iv = NULL,
        token_expires_at = NULL,
        oauth_scopes = NULL,
        oauth_subject_email = NULL,
        oauth_redirect_uri = NULL,
        requested_scopes_json = NULL,
        granted_scopes_json = NULL,
        missing_scopes_json = NULL,
        requested_capabilities_json = NULL,
        granted_capabilities_json = NULL,
        scope_grant_status = NULL,
        authorized_features_json = '[]',
        upstream_revocation_status = NULL,
        upstream_revoked_at = NULL,
        upstream_revocation_error = NULL,
        key_version = ?,
        permissions_json = ?,
        alias = COALESCE(?, alias),
        labels_json = COALESCE(?, labels_json),
        account_group = COALESCE(?, account_group),
        is_default = CASE WHEN ? = 1 THEN 1 ELSE is_default END,
        last_verified_at = ?,
        updated_at = ?
      WHERE id = ? AND organization_id = ?`
    )
      .bind(
        accountName,
        verification.account.type ?? null,
        encrypted.ciphertext,
        encrypted.iv,
        encrypted.keyVersion,
        JSON.stringify(verification.permissions),
        aliasVal ?? null,
        labelsVal ?? null,
        groupVal ?? null,
        parsed.data.isDefault ? 1 : 0,
        now,
        now,
        accountId,
        auth.organizationId
      )
      .run();
  } else {
    accountId = generateUuid();
    await c.env.DB.prepare(
      `INSERT INTO cloudflare_accounts (
        id, organization_id, account_name, cf_account_id, cf_account_type,
        auth_type, connection_origin, status, status_message, encrypted_api_token, api_token_iv,
        key_version, permissions_json, alias, labels_json, account_group, is_default,
        last_verified_at, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'api_token', 'api_token', 'connected', 'Verified via Cloudflare API', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        accountId,
        auth.organizationId,
        accountName,
        cfAccountId,
        verification.account.type ?? null,
        encrypted.ciphertext,
        encrypted.iv,
        encrypted.keyVersion,
        JSON.stringify(verification.permissions),
        aliasVal ?? null,
        labelsVal ?? '[]',
        groupVal ?? null,
        parsed.data.isDefault ? 1 : 0,
        now,
        auth.userId,
        now,
        now
      )
      .run();
  }

  const row = await c.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
    .bind(accountId)
    .first<CloudflareAccountRow>();

  // Run initial inventory sync
  if (row) {
    await syncAccountInventory(c.env, row);
  }

  const updatedRow = await c.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
    .bind(accountId)
    .first<CloudflareAccountRow>();

  await recordAuditLog(c.env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'account.connect_token',
    resourceType: 'cloudflare_account',
    resourceId: accountId,
    status: 'success',
    ipAddress: ip,
    details: { cfAccountId, permissions: verification.permissions },
  });

  return c.json({ account: updatedRow ? await sanitizeSingleAccountForClient(c.env.DB, updatedRow) : null }, 201);
});

accountRoutes.post('/api/accounts/bulk-import', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('accounts.write'), async (c) => {
  const auth = c.get('auth');
  const ip = getClientIp(c);
  const rl = await checkRateLimit(c.env, `acct_bulk:${auth.organizationId}`, 10, 60);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Rate limit exceeded for bulk account imports' }, 429);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = bulkImportSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid bulk import payload', issues: parsed.error.flatten() }, 400);
  }

  const cf = new CloudflareApiClient({ fetchFn: c.env.fetchImpl });
  const encKey = getEncryptionKey(c.env);
  const keyVersion = c.env.ENCRYPTION_KEY_VERSION || 'v1';

  const results: Array<{
    cfAccountId: string;
    accountName?: string;
    accountId?: string;
    success: boolean;
    error?: string;
  }> = [];

  for (const item of parsed.data.accounts) {
    const cfAccountId = item.cfAccountId.toLowerCase();
    try {
      const verification = await cf.verifyTokenAndAccount(item.apiToken, cfAccountId);
      const encrypted = await encryptSecret(item.apiToken, encKey, keyVersion);
      const now = new Date().toISOString();
      const accountName = item.accountName?.trim() || verification.account.name || cfAccountId;
      const existing = await c.env.DB.prepare(
        `SELECT id FROM cloudflare_accounts WHERE organization_id = ? AND LOWER(cf_account_id) = LOWER(?)`
      )
        .bind(auth.organizationId, cfAccountId)
        .first<{ id: string }>();

      const acctId = existing?.id || generateUuid();
      if (existing) {
        await c.env.DB.prepare(
          `UPDATE cloudflare_accounts SET
            account_name = ?, cf_account_type = ?, auth_type = 'api_token',
            connection_origin = 'api_token', broker_installation_id = NULL, oauth_connection_id = NULL, cloudflare_sub = NULL,
            status = 'connected', status_message = 'Verified via bulk import',
            encrypted_api_token = ?, api_token_iv = ?,
            encrypted_access_token = NULL, access_token_iv = NULL,
            encrypted_refresh_token = NULL, refresh_token_iv = NULL, token_expires_at = NULL,
            oauth_scopes = NULL, oauth_subject_email = NULL, oauth_redirect_uri = NULL,
            requested_scopes_json = NULL, granted_scopes_json = NULL, missing_scopes_json = NULL,
            requested_capabilities_json = NULL, granted_capabilities_json = NULL, scope_grant_status = NULL,
            authorized_features_json = '[]',
            upstream_revocation_status = NULL, upstream_revoked_at = NULL, upstream_revocation_error = NULL,
            key_version = ?, permissions_json = ?,
            alias = COALESCE(?, alias), labels_json = COALESCE(?, labels_json), account_group = COALESCE(?, account_group),
            last_verified_at = ?, updated_at = ?
          WHERE id = ? AND organization_id = ?`
        )
          .bind(
            accountName,
            verification.account.type ?? null,
            encrypted.ciphertext,
            encrypted.iv,
            encrypted.keyVersion,
            JSON.stringify(verification.permissions),
            item.alias?.trim() || null,
            item.labels ? JSON.stringify(item.labels) : null,
            item.accountGroup?.trim() || null,
            now,
            now,
            acctId,
            auth.organizationId
          )
          .run();
      } else {
        await c.env.DB.prepare(
          `INSERT INTO cloudflare_accounts (
            id, organization_id, account_name, cf_account_id, cf_account_type,
            auth_type, connection_origin, status, status_message, encrypted_api_token, api_token_iv,
            key_version, permissions_json, alias, labels_json, account_group,
            last_verified_at, created_by, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, 'api_token', 'api_token', 'connected', 'Verified via bulk import', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
          .bind(
            acctId,
            auth.organizationId,
            accountName,
            cfAccountId,
            verification.account.type ?? null,
            encrypted.ciphertext,
            encrypted.iv,
            encrypted.keyVersion,
            JSON.stringify(verification.permissions),
            item.alias?.trim() || null,
            JSON.stringify(item.labels || []),
            item.accountGroup?.trim() || null,
            now,
            auth.userId,
            now,
            now
          )
          .run();
      }

      if (parsed.data.syncInventory) {
        const row = await c.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
          .bind(acctId)
          .first<CloudflareAccountRow>();
        if (row) {
          await syncAccountInventory(c.env, row).catch(() => undefined);
        }
      }

      results.push({ cfAccountId, accountId: acctId, accountName, success: true });
    } catch (err) {
      results.push({
        cfAccountId,
        accountName: item.accountName,
        success: false,
        error: redactSecrets(err instanceof Error ? err.message : 'Verification failed'),
      });
    }
  }

  await recordAuditLog(c.env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'account.bulk_import',
    resourceType: 'cloudflare_account',
    status: results.every((r) => r.success) ? 'success' : 'failure',
    ipAddress: ip,
    details: { total: results.length, succeeded: results.filter((r) => r.success).length },
  });

  return c.json({ results }, 201);
});

accountRoutes.get('/api/accounts/oauth/config', authMiddleware(), requirePermission('accounts.read'), async (c) => {
  const auth = c.get('auth');
  const clientId = c.env.CLOUDFLARE_OAUTH_CLIENT_ID || process.env.CLOUDFLARE_OAUTH_CLIENT_ID;
  const clientSecret = c.env.CLOUDFLARE_OAUTH_CLIENT_SECRET || process.env.CLOUDFLARE_OAUTH_CLIENT_SECRET;
  const redirectUri = getOAuthRedirectUri(c);
  const effective = await resolveEffectiveCloudflareOAuthScopes({
    env: c.env,
    organizationId: auth.organizationId,
    userId: auth.userId,
    redirectUri,
    fallbackStrategy: 'accounts_connect_default',
  });

  return c.json({
    configured: Boolean(clientId),
    authMethod: clientSecret ? 'pkce_confidential' : 'pkce_public',
    redirectUri,
    scopes: effective.resolved.scopeString,
    scopeList: effective.resolved.scopes,
    scopeCount: effective.resolved.scopeCount,
    scopeBytes: effective.resolved.scopeBytes,
    activeProfileIds: effective.config.activeProfileIds,
    defaultProfileId: effective.config.defaultProfileId,
    defaultFeatures: effective.resolved.featureIds,
    isDefault: effective.config.isDefault,
    source: effective.source,
    resolutionMode: effective.mode,
    fallbackStrategy: 'accounts_connect_default',
    legacyDefaultExtraScopes: effective.config.isDefault
      ? [...ACCOUNTS_CONNECT_DEFAULT_EXTRA_SCOPES]
      : [],
  });
});

accountRoutes.post('/api/accounts/oauth/start', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('accounts.write'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => ({}));
  const parsed = oauthStartSchema.safeParse(body);

  let targetAccountId: string | undefined;
  if (parsed.success && parsed.data.targetAccountId) {
    const existingTarget = await c.env.DB.prepare(
      `SELECT id FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
    )
      .bind(parsed.data.targetAccountId, auth.organizationId)
      .first<{ id: string }>();
    if (!existingTarget) {
      return c.json({ error: 'Target Cloudflare account not found' }, 404);
    }
    targetAccountId = existingTarget.id;
  }

  let flow;
  try {
    flow = await createOAuthAuthorizationFlow(
      c,
      auth,
      parsed.success ? parsed.data.redirectUri : undefined,
      {
        selectAccounts: parsed.success ? parsed.data.selectAccounts : undefined,
        targetAccountId,
        profiles: parsed.success ? parsed.data.profiles : undefined,
        customProfileIds: parsed.success ? parsed.data.customProfileIds : undefined,
        groups: parsed.success ? parsed.data.groups : undefined,
        scopes: parsed.success ? parsed.data.scopes : undefined,
        excludedScopes: parsed.success ? parsed.data.excludedScopes : undefined,
      }
    );
  } catch (err) {
    if (err instanceof CloudflareScopeAggregationError) {
      return c.json({ error: err.message, code: err.code, details: err.details }, 400);
    }
    return c.json({ error: err instanceof Error ? err.message : 'Invalid OAuth redirectUri' }, 400);
  }

  if (!flow.configured) {
    return c.json(
      {
        error:
          'Cloudflare OAuth is not configured on this server. Set CLOUDFLARE_OAUTH_CLIENT_ID after registering a PKCE OAuth client in your Cloudflare Dashboard.',
        configured: false,
        redirectUri: flow.redirectUri,
      },
      400
    );
  }

  return c.json({
    url: flow.url,
    redirectUri: flow.redirectUri,
    scopes: flow.scopes,
    scopeCount: flow.scopeCount,
    scopeBytes: flow.scopeBytes,
  });
});

interface PendingAccountsScopeMetadata {
  requestedScopes: string[];
  scopeGrantStatus: string;
  provenance: string;
  scopeConfirmedByProvider: boolean;
  needsUserAttention: boolean;
  missingRequestedScopes: string[];
  extraGrantedScopes: string[];
  rejectedProviderScopes: string[];
}

function parsePendingAccountsPayload(raw: string | null | undefined): {
  accounts: Array<{ id: string; name?: string | null; type?: string | null }>;
  scopeMetadata: PendingAccountsScopeMetadata | null;
} {
  if (!raw) return { accounts: [], scopeMetadata: null };
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed)) {
      return {
        accounts: parsed as Array<{ id: string; name?: string | null; type?: string | null }>,
        scopeMetadata: null,
      };
    }
    if (parsed && typeof parsed === 'object') {
      const obj = parsed as {
        accounts?: unknown;
        scopeMetadata?: PendingAccountsScopeMetadata;
      };
      return {
        accounts: Array.isArray(obj.accounts)
          ? (obj.accounts as Array<{ id: string; name?: string | null; type?: string | null }>)
          : [],
        scopeMetadata: obj.scopeMetadata ?? null,
      };
    }
  } catch {
    return { accounts: [], scopeMetadata: null };
  }
  return { accounts: [], scopeMetadata: null };
}

function parseStoredScopesList(jsonRaw?: string | null, spaceRaw?: string | null): string[] {
  if (jsonRaw) {
    try {
      const parsed = JSON.parse(jsonRaw);
      if (Array.isArray(parsed)) {
        return parsed.filter((x): x is string => typeof x === 'string' && x.trim().length > 0);
      }
    } catch {
      // fall through
    }
  }
  return parseScopeString(spaceRaw);
}

interface OAuthPendingGuard {
  pendingId: string;
  organizationId: string;
  userId: string;
  nowIso: string;
}

interface EvaluatedOAuthAccountScope {
  acctId: string;
  cfAccountId: string;
  acct: { id: string; name?: string | null; type?: string | null };
  existingRow: CloudflareAccountRow | null;
  downgradeBlocked: boolean;
  isAdditiveUpgrade: boolean;
  scopeResolution: CloudflareTokenScopeResponseResolution;
}

interface PreparedOAuthAccountMutation {
  acctId: string;
  cfAccountId: string;
  hasWorkersRead: boolean;
  downgradeBlocked: boolean;
  scopeResolution: CloudflareTokenScopeResponseResolution;
  buildStatement: (
    db: D1DatabaseLike,
    nowIso: string,
    pendingGuard?: OAuthPendingGuard
  ) => D1PreparedStatementLike;
}

async function evaluateOAuthCloudflareAccountScope(params: {
  env: WorkerEnv;
  organizationId: string;
  acct: { id: string; name?: string | null; type?: string | null };
  providerScope: unknown;
  requestedScopes: string[];
  targetAccountRowId?: string;
}): Promise<EvaluatedOAuthAccountScope> {
  const cfAccountId = params.acct.id.toLowerCase();

  let existingRow: CloudflareAccountRow | null = null;
  if (params.targetAccountRowId) {
    existingRow = await params.env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
    )
      .bind(params.targetAccountRowId, params.organizationId)
      .first<CloudflareAccountRow>();
  }
  if (!existingRow) {
    existingRow = await params.env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE organization_id = ? AND LOWER(cf_account_id) = LOWER(?)`
    )
      .bind(params.organizationId, cfAccountId)
      .first<CloudflareAccountRow>();
  }

  const previousGrantedScopes = existingRow
    ? parseStoredScopesList(existingRow.granted_scopes_json, existingRow.oauth_scopes)
    : [];
  const previousCanonical = partitionExistingCloudflareScopes(previousGrantedScopes).validCanonicalScopes;
  const requestedCanonical = partitionExistingCloudflareScopes(params.requestedScopes).validCanonicalScopes;
  const requestedSet = new Set(requestedCanonical.length > 0 ? requestedCanonical : params.requestedScopes);
  const isAdditiveUpgrade = Boolean(
    existingRow &&
      existingRow.status === 'connected' &&
      previousCanonical.length > 0 &&
      previousCanonical.every((s) => requestedSet.has(s))
  );

  const scopeResolution = resolveCloudflareTokenScopeResponse({
    providerScope: params.providerScope,
    requestedScopes: params.requestedScopes,
    previousGrantedScopes: isAdditiveUpgrade ? previousGrantedScopes : [],
    omittedFallbackScopes: isAdditiveUpgrade ? previousGrantedScopes : undefined,
  });

  const downgradeBlocked = Boolean(
    existingRow &&
      existingRow.status === 'connected' &&
      (scopeResolution.failClosed ||
        (isAdditiveUpgrade && scopeResolution.lostPreviouslyGrantedScopes.length > 0))
  );

  return {
    acctId: existingRow?.id ?? generateUuid(),
    cfAccountId,
    acct: params.acct,
    existingRow,
    downgradeBlocked,
    isAdditiveUpgrade,
    scopeResolution,
  };
}

async function prepareOAuthCloudflareAccountMutation(params: {
  env: WorkerEnv;
  organizationId: string;
  userId: string;
  evaluated: EvaluatedOAuthAccountScope;
  accessToken: string;
  encAccess: { ciphertext: string; iv: string; keyVersion: string };
  encRefresh: { ciphertext: string; iv: string } | null;
  expiresAt: string | null;
  redirectUri: string | null;
  subjectEmail: string | null;
}): Promise<PreparedOAuthAccountMutation> {
  const { acctId, cfAccountId, acct, existingRow, downgradeBlocked, scopeResolution } = params.evaluated;

  if (downgradeBlocked) {
    return {
      acctId,
      cfAccountId,
      hasWorkersRead: true,
      downgradeBlocked: true,
      scopeResolution,
      buildStatement: () => {
        throw new Error('Attempted to build DB statement for a downgrade-blocked OAuth account');
      },
    };
  }

  // Fail closed when provider returned explicit empty scope or zero canonical scopes
  // and there is no active working connection to protect.
  if (scopeResolution.failClosed) {
    const errorMessage = formatCloudflareScopeStatusMessage(scopeResolution, 1);
    return {
      acctId,
      cfAccountId,
      hasWorkersRead: false,
      downgradeBlocked: false,
      scopeResolution,
      buildStatement: (db, now, pendingGuard) => {
        const pendingWhereClause = pendingGuard
          ? ` AND EXISTS (
              SELECT 1 FROM cloudflare_oauth_pending
              WHERE id = ? AND organization_id = ? AND user_id = ? AND consumed_at IS NULL AND expires_at > ?
            )`
          : '';
        const pendingBind = pendingGuard
          ? [pendingGuard.pendingId, pendingGuard.organizationId, pendingGuard.userId, pendingGuard.nowIso]
          : [];

        if (existingRow) {
          return db
            .prepare(
              `UPDATE cloudflare_accounts SET
                account_name = ?,
                cf_account_type = ?,
                auth_type = 'oauth',
                connection_origin = 'direct',
                broker_installation_id = NULL,
                oauth_connection_id = NULL,
                cloudflare_sub = NULL,
                encrypted_api_token = NULL,
                api_token_iv = NULL,
                status = 'error',
                status_message = ?,
                encrypted_access_token = NULL,
                access_token_iv = NULL,
                encrypted_refresh_token = NULL,
                refresh_token_iv = NULL,
                token_expires_at = NULL,
                oauth_scopes = '',
                oauth_redirect_uri = ?,
                requested_scopes_json = ?,
                granted_scopes_json = '[]',
                missing_scopes_json = ?,
                scope_grant_status = ?,
                authorized_features_json = '[]',
                granted_capabilities_json = '[]',
                permissions_json = '[]',
                oauth_subject_email = ?,
                upstream_revocation_status = NULL,
                upstream_revoked_at = NULL,
                upstream_revocation_error = NULL,
                updated_at = ?
              WHERE id = ? AND organization_id = ?${pendingWhereClause}`
            )
            .bind(
              acct.name || acct.id,
              acct.type ?? null,
              errorMessage,
              params.redirectUri,
              JSON.stringify(scopeResolution.requestedScopes),
              JSON.stringify(scopeResolution.missingRequestedScopes),
              scopeResolution.scopeGrantStatus,
              params.subjectEmail,
              now,
              acctId,
              params.organizationId,
              ...pendingBind
            );
        }

        if (pendingGuard) {
          return db
            .prepare(
              `INSERT INTO cloudflare_accounts (
                id, organization_id, account_name, cf_account_id, cf_account_type,
                auth_type, connection_origin, status, status_message,
                encrypted_access_token, access_token_iv,
                encrypted_refresh_token, refresh_token_iv,
                key_version, token_expires_at, oauth_scopes, oauth_redirect_uri,
                requested_scopes_json, granted_scopes_json, missing_scopes_json, scope_grant_status,
                authorized_features_json, oauth_subject_email, permissions_json,
                created_by, created_at, updated_at
              )
              SELECT ?, ?, ?, ?, ?, 'oauth', 'direct', 'error', ?, NULL, NULL, NULL, NULL, ?, NULL, '', ?, ?, '[]', ?, ?, '[]', ?, '[]', ?, ?, ?
              WHERE EXISTS (
                SELECT 1 FROM cloudflare_oauth_pending
                WHERE id = ? AND organization_id = ? AND user_id = ? AND consumed_at IS NULL AND expires_at > ?
              )`
            )
            .bind(
              acctId,
              params.organizationId,
              acct.name || acct.id,
              cfAccountId,
              acct.type ?? null,
              errorMessage,
              params.encAccess.keyVersion,
              params.redirectUri,
              JSON.stringify(scopeResolution.requestedScopes),
              JSON.stringify(scopeResolution.missingRequestedScopes),
              scopeResolution.scopeGrantStatus,
              params.subjectEmail,
              params.userId,
              now,
              now,
              ...pendingBind
            );
        }

        return db
          .prepare(
            `INSERT INTO cloudflare_accounts (
              id, organization_id, account_name, cf_account_id, cf_account_type,
              auth_type, connection_origin, status, status_message,
              encrypted_access_token, access_token_iv,
              encrypted_refresh_token, refresh_token_iv,
              key_version, token_expires_at, oauth_scopes, oauth_redirect_uri,
              requested_scopes_json, granted_scopes_json, missing_scopes_json, scope_grant_status,
              authorized_features_json, oauth_subject_email, permissions_json,
              created_by, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 'oauth', 'direct', 'error', ?, NULL, NULL, NULL, NULL, ?, NULL, '', ?, ?, '[]', ?, ?, '[]', ?, '[]', ?, ?, ?)`
          )
          .bind(
            acctId,
            params.organizationId,
            acct.name || acct.id,
            cfAccountId,
            acct.type ?? null,
            errorMessage,
            params.encAccess.keyVersion,
            params.redirectUri,
            JSON.stringify(scopeResolution.requestedScopes),
            JSON.stringify(scopeResolution.missingRequestedScopes),
            scopeResolution.scopeGrantStatus,
            params.subjectEmail,
            params.userId,
            now,
            now
          );
      },
    };
  }

  const cf = new CloudflareApiClient({ fetchFn: params.env.fetchImpl });
  const grantedScopesList = scopeResolution.effectiveGrantedScopes;
  const featureEval = evaluateGrantedFeatureAccess(grantedScopesList);

  let hasWorkersRead = false;
  try {
    await cf.listWorkerScripts(params.accessToken, acct.id);
    hasWorkersRead = true;
  } catch {
    hasWorkersRead = false;
  }

  const probe = await probeAccountPermissions(
    params.env,
    params.accessToken,
    acct.id,
    grantedScopesList
  ).catch(() => null);

  if (probe?.capabilities?.workers?.state === 'granted') {
    hasWorkersRead = true;
  }

  const status = hasWorkersRead ? 'connected' : 'error';
  const statusMessage = hasWorkersRead
    ? formatCloudflareScopeStatusMessage(scopeResolution, 1)
    : 'Account visible in OAuth grant, but Workers Scripts access was not granted for this account.';

  return {
    acctId,
    cfAccountId,
    hasWorkersRead,
    downgradeBlocked: false,
    scopeResolution,
    buildStatement: (db, now, pendingGuard) => {
      const pendingWhereClause = pendingGuard
        ? ` AND EXISTS (
            SELECT 1 FROM cloudflare_oauth_pending
            WHERE id = ? AND organization_id = ? AND user_id = ? AND consumed_at IS NULL AND expires_at > ?
          )`
        : '';
      const pendingBind = pendingGuard
        ? [pendingGuard.pendingId, pendingGuard.organizationId, pendingGuard.userId, pendingGuard.nowIso]
        : [];

      if (existingRow) {
        return db
          .prepare(
            `UPDATE cloudflare_accounts SET
              account_name = ?,
              cf_account_type = ?,
              auth_type = 'oauth',
              connection_origin = 'direct',
              broker_installation_id = NULL,
              oauth_connection_id = NULL,
              cloudflare_sub = NULL,
              encrypted_api_token = NULL,
              api_token_iv = NULL,
              status = ?,
              status_message = ?,
              encrypted_access_token = ?,
              access_token_iv = ?,
              encrypted_refresh_token = COALESCE(?, encrypted_refresh_token),
              refresh_token_iv = COALESCE(?, refresh_token_iv),
              key_version = ?,
              token_expires_at = ?,
              oauth_scopes = ?,
              oauth_redirect_uri = ?,
              requested_scopes_json = ?,
              granted_scopes_json = ?,
              missing_scopes_json = ?,
              scope_grant_status = ?,
              authorized_features_json = ?,
              permissions_json = ?,
              permission_probe_json = ?,
              last_permission_check_at = ?,
              oauth_subject_email = ?,
              upstream_revocation_status = NULL,
              upstream_revoked_at = NULL,
              upstream_revocation_error = NULL,
              last_verified_at = ?,
              updated_at = ?
            WHERE id = ? AND organization_id = ?${pendingWhereClause}`
          )
          .bind(
            acct.name || acct.id,
            acct.type ?? null,
            status,
            statusMessage,
            params.encAccess.ciphertext,
            params.encAccess.iv,
            params.encRefresh?.ciphertext ?? null,
            params.encRefresh?.iv ?? null,
            params.encAccess.keyVersion,
            params.expiresAt,
            scopeResolution.grantedScopeString,
            params.redirectUri,
            JSON.stringify(scopeResolution.requestedScopes),
            JSON.stringify(grantedScopesList),
            JSON.stringify(scopeResolution.missingRequestedScopes),
            scopeResolution.scopeGrantStatus,
            JSON.stringify(featureEval.grantedFeatures),
            JSON.stringify(grantedScopesList),
            probe ? JSON.stringify(probe) : null,
            probe ? now : null,
            params.subjectEmail,
            now,
            now,
            acctId,
            params.organizationId,
            ...pendingBind
          );
      }

      if (pendingGuard) {
        return db
          .prepare(
            `INSERT INTO cloudflare_accounts (
              id, organization_id, account_name, cf_account_id, cf_account_type,
              auth_type, connection_origin, status, status_message,
              encrypted_access_token, access_token_iv,
              encrypted_refresh_token, refresh_token_iv,
              key_version, token_expires_at, oauth_scopes, oauth_redirect_uri,
              requested_scopes_json, granted_scopes_json, missing_scopes_json, scope_grant_status,
              authorized_features_json, permission_probe_json, last_permission_check_at,
              oauth_subject_email, permissions_json, last_verified_at, created_by, created_at, updated_at
            )
            SELECT ?, ?, ?, ?, ?, 'oauth', 'direct', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
            WHERE EXISTS (
              SELECT 1 FROM cloudflare_oauth_pending
              WHERE id = ? AND organization_id = ? AND user_id = ? AND consumed_at IS NULL AND expires_at > ?
            )`
          )
          .bind(
            acctId,
            params.organizationId,
            acct.name || acct.id,
            cfAccountId,
            acct.type ?? null,
            status,
            statusMessage,
            params.encAccess.ciphertext,
            params.encAccess.iv,
            params.encRefresh?.ciphertext ?? null,
            params.encRefresh?.iv ?? null,
            params.encAccess.keyVersion,
            params.expiresAt,
            scopeResolution.grantedScopeString,
            params.redirectUri,
            JSON.stringify(scopeResolution.requestedScopes),
            JSON.stringify(grantedScopesList),
            JSON.stringify(scopeResolution.missingRequestedScopes),
            scopeResolution.scopeGrantStatus,
            JSON.stringify(featureEval.grantedFeatures),
            probe ? JSON.stringify(probe) : null,
            probe ? now : null,
            params.subjectEmail,
            JSON.stringify(grantedScopesList),
            now,
            params.userId,
            now,
            now,
            ...pendingBind
          );
      }

      return db
        .prepare(
          `INSERT INTO cloudflare_accounts (
            id, organization_id, account_name, cf_account_id, cf_account_type,
            auth_type, connection_origin, status, status_message,
            encrypted_access_token, access_token_iv,
            encrypted_refresh_token, refresh_token_iv,
            key_version, token_expires_at, oauth_scopes, oauth_redirect_uri,
            requested_scopes_json, granted_scopes_json, missing_scopes_json, scope_grant_status,
            authorized_features_json, permission_probe_json, last_permission_check_at,
            oauth_subject_email, permissions_json, last_verified_at, created_by, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, 'oauth', 'direct', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .bind(
          acctId,
          params.organizationId,
          acct.name || acct.id,
          cfAccountId,
          acct.type ?? null,
          status,
          statusMessage,
          params.encAccess.ciphertext,
          params.encAccess.iv,
          params.encRefresh?.ciphertext ?? null,
          params.encRefresh?.iv ?? null,
          params.encAccess.keyVersion,
          params.expiresAt,
          scopeResolution.grantedScopeString,
          params.redirectUri,
          JSON.stringify(scopeResolution.requestedScopes),
          JSON.stringify(grantedScopesList),
          JSON.stringify(scopeResolution.missingRequestedScopes),
          scopeResolution.scopeGrantStatus,
          JSON.stringify(featureEval.grantedFeatures),
          probe ? JSON.stringify(probe) : null,
          probe ? now : null,
          params.subjectEmail,
          JSON.stringify(grantedScopesList),
          now,
          params.userId,
          now,
          now
        );
    },
  };
}

async function handleOAuthCallback(c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>) {
  const code = c.req.query('code');
  const state = c.req.query('state');
  const errorParam = c.req.query('error');
  const errorDesc = c.req.query('error_description');

  const escapeText = (val: string) =>
    val.replace(/[<>&"']/g, (ch) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&#39;' }[ch] || ch));

  const renderPopupPayload = (
    payloadObj: Record<string, unknown>,
    title: string,
    heading: string,
    message: string,
    status: 200 | 400 | 401 | 403 | 409 | 500 = 200
  ) => {
    const safeMsg = escapeText(message);
    const safeTitle = escapeText(title);
    const safeHeading = escapeText(heading);
    const payload = JSON.stringify(payloadObj)
      .replace(/</g, '\\u003c')
      .replace(/>/g, '\\u003e')
      .replace(/&/g, '\\u0026');

    const destination = resolveOAuthAppDestination(c);
    const targetOriginJson = JSON.stringify(destination.appOrigin)
      .replace(/</g, '\\u003c')
      .replace(/>/g, '\\u003e')
      .replace(/&/g, '\\u0026');
    const fallbackUrl = destination.buildAppUrl('/?tab=accounts');
    const safeFallbackUrlJson = JSON.stringify(fallbackUrl)
      .replace(/</g, '\\u003c')
      .replace(/>/g, '\\u003e')
      .replace(/&/g, '\\u0026');
    const safeFallbackUrlAttr = escapeText(fallbackUrl);

    const nonce = generateSecureToken(16);
    setNoncedHtmlSecurityHeaders(c, nonce);
    c.status(status);
    return c.html(`<!doctype html>
<html>
  <head>
    <title>${safeTitle}</title>
    <style nonce="${nonce}">body{font-family:system-ui,sans-serif;padding:32px;background:#0f172a;color:#f8fafc}h2{margin-top:0}a{color:#fb923c}</style>
  </head>
  <body>
    <h2>${safeHeading}</h2>
    <p>${safeMsg}</p>
    <p><a href="${safeFallbackUrlAttr}">Return to ClareOS</a></p>
    <script nonce="${nonce}">
      (function () {
        var targetOrigin = ${targetOriginJson} || window.location.origin;
        if (window.opener) {
          try {
            window.opener.postMessage(${payload}, targetOrigin);
          } catch (e) {}
          setTimeout(function () { window.close(); }, 700);
        } else {
          window.location.replace(${safeFallbackUrlJson});
        }
      })();
    </script>
  </body>
</html>`);
  };

  const renderPopupResult = (
    success: boolean,
    message: string,
    count = 0,
    status: 200 | 400 | 401 | 403 | 409 | 500 = success ? 200 : 400,
    extraPayload?: {
      downgradeBlocked?: boolean;
      scopeDiscrepancy?: CloudflareScopeDiscrepancySummary | null;
    }
  ) => {
    const safeMsg = escapeText(message);
    return renderPopupPayload(
      {
        type: success ? 'OAUTH_AUTH_SUCCESS' : 'OAUTH_AUTH_ERROR',
        message: safeMsg,
        accountsConnected: count,
        ...(extraPayload?.downgradeBlocked ? { downgradeBlocked: true } : {}),
        ...(extraPayload?.scopeDiscrepancy ? { scopeDiscrepancy: extraPayload.scopeDiscrepancy } : {}),
      },
      'Cloudflare OAuth',
      success ? 'Cloudflare Connected' : 'Authorization Failed',
      message,
      status
    );
  };

  if (errorParam) {
    return renderPopupResult(false, errorDesc || errorParam, 0, 400);
  }

  if (!code || !state) {
    return renderPopupResult(false, 'Missing OAuth code or state parameter.', 0, 400);
  }

  const rawSessionToken = getCookie(c, SESSION_COOKIE_NAME);
  if (!rawSessionToken) {
    return renderPopupResult(
      false,
      'Active ClareOS session is required to complete Cloudflare account OAuth.',
      0,
      401
    );
  }

  const sessionResolution = await resolveSessionAuthContext(c, rawSessionToken, { touchIdle: false });
  if (!sessionResolution.ok) {
    return renderPopupResult(
      false,
      sessionResolution.reason === 'delegation_denied'
        ? 'Delegated client organization access is no longer active or authorized.'
        : sessionResolution.reason === 'mfa_required'
          ? 'Multi-factor verification is required for your active ClareOS session.'
          : 'Your ClareOS session is invalid or expired. Sign in again before connecting Cloudflare.',
      0,
      sessionResolution.status
    );
  }

  const sessionAuth = sessionResolution.auth;
  if (!hasPermission(sessionAuth, 'accounts.write')) {
    await recordAuditLog(c.env, {
      organizationId: sessionAuth.organizationId,
      actorUserId: sessionAuth.userId,
      action: 'account.connect_oauth',
      resourceType: 'cloudflare_account',
      status: 'denied',
      ipAddress: getClientIp(c),
      details: { reason: 'missing_accounts_write_permission' },
    });
    return renderPopupResult(
      false,
      'Your active workspace role lacks permission to connect Cloudflare accounts.',
      0,
      403
    );
  }

  const stateHash = sha256Hex(state);

  // Inspect candidate state before mutating so unowned/cross-session callers cannot burn another user's state
  const candidateState = await c.env.DB.prepare(
    `SELECT id, organization_id, user_id, flow_source, expires_at, consumed_at
     FROM oauth_states
     WHERE state_hash = ?`
  )
    .bind(stateHash)
    .first<{
      id: string;
      organization_id: string;
      user_id: string;
      flow_source: string;
      expires_at: string;
      consumed_at: string | null;
    }>();

  if (
    !candidateState ||
    candidateState.flow_source !== 'accounts' ||
    candidateState.consumed_at !== null ||
    new Date(candidateState.expires_at).getTime() <= Date.now()
  ) {
    await recordAuditLog(c.env, {
      organizationId: sessionAuth.organizationId,
      actorUserId: sessionAuth.userId,
      action: 'account.connect_oauth',
      resourceType: 'cloudflare_account',
      status: 'denied',
      ipAddress: getClientIp(c),
      details: { reason: 'invalid_expired_consumed_or_cross_flow_state' },
    });
    return renderPopupResult(false, 'OAuth state is invalid, expired, or already used.', 0, 400);
  }

  if (
    candidateState.user_id !== sessionAuth.userId ||
    candidateState.organization_id !== sessionAuth.organizationId
  ) {
    await recordAuditLog(c.env, {
      organizationId: sessionAuth.organizationId,
      actorUserId: sessionAuth.userId,
      action: 'account.connect_oauth',
      resourceType: 'cloudflare_account',
      status: 'denied',
      ipAddress: getClientIp(c),
      details: { reason: 'session_user_or_organization_mismatch' },
    });
    return renderPopupResult(
      false,
      'OAuth callback session or organization mismatch. Restart the connection from your active ClareOS workspace.',
      0,
      403
    );
  }

  // Atomic single-use state consumption bound to flow_source, user_id, and effective organization_id
  const nowIso = new Date().toISOString();
  const oauthState = await c.env.DB.prepare(
    `UPDATE oauth_states
     SET consumed_at = ?
     WHERE id = ?
       AND flow_source = 'accounts'
       AND user_id = ?
       AND organization_id = ?
       AND consumed_at IS NULL
       AND expires_at > ?
     RETURNING *`
  )
    .bind(nowIso, candidateState.id, sessionAuth.userId, sessionAuth.organizationId, nowIso)
    .first<{
      id: string;
      organization_id: string;
      user_id: string;
      code_verifier_encrypted: string;
      code_verifier_iv: string;
      redirect_uri: string;
      scopes: string;
      select_accounts?: number;
      target_connection_id?: string | null;
      expires_at: string;
      consumed_at: string | null;
    }>();

  if (!oauthState) {
    return renderPopupResult(false, 'OAuth state is invalid, expired, or already consumed.', 0, 400);
  }

  // Immediately scrub encrypted PKCE verifier and IV in finally so even decryption/config errors
  // cannot leave consumed verifier ciphertext or IV stored in oauth_states.
  let codeVerifier = '';
  let decryptFailed = false;
  let decryptErrorSafe: string | null = null;
  let scrubErrorSafe: string | null = null;
  const knownStateSecrets = [
    oauthState.code_verifier_encrypted,
    oauthState.code_verifier_iv,
    code,
    state,
  ].filter(Boolean);

  try {
    codeVerifier = await decryptSecretWithEnv(
      oauthState.code_verifier_encrypted,
      oauthState.code_verifier_iv,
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
        .bind(oauthState.id)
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
      organizationId: oauthState.organization_id,
      actorUserId: oauthState.user_id,
      action: 'account.connect_oauth',
      resourceType: 'cloudflare_account',
      status: 'failure',
      ipAddress: getClientIp(c),
      details: {
        reason: reasonCode,
        error: combinedSafeError,
      },
      knownSecrets: cleanupAuditSecrets,
    });
    return renderPopupResult(
      false,
      'OAuth verification could not be completed safely. Please restart the Cloudflare connection flow.',
      0,
      500
    );
  }

  const clientId = c.env.CLOUDFLARE_OAUTH_CLIENT_ID || process.env.CLOUDFLARE_OAUTH_CLIENT_ID;
  const clientSecret = c.env.CLOUDFLARE_OAUTH_CLIENT_SECRET || process.env.CLOUDFLARE_OAUTH_CLIENT_SECRET || undefined;
  if (!clientId) {
    return renderPopupResult(false, 'OAuth client ID is missing on the server.', 0, 400);
  }

  const encKey = getEncryptionKey(c.env);
  const cf = new CloudflareApiClient({ fetchFn: c.env.fetchImpl });

  try {
    const tokenRes = await cf.exchangeOAuthCode({
      clientId,
      clientSecret,
      code,
      redirectUri: oauthState.redirect_uri,
      codeVerifier,
    });

    const userInfo = await cf.getOAuthUserInfo(tokenRes.access_token).catch(() => ({} as { email?: string }));
    const { accounts } = await cf.listAccounts(tokenRes.access_token);

    if (accounts.length === 0) {
      return renderPopupResult(
        false,
        'OAuth succeeded, but no Cloudflare accounts were authorized by this grant. Ensure your user granted account access.'
      );
    }

    const requestedScopes = parseScopeString(oauthState.scopes);

    let targetAccountRow: CloudflareAccountRow | null = null;
    let accountsToProcess = accounts;
    if (oauthState.target_connection_id) {
      targetAccountRow = await c.env.DB.prepare(
        `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
      )
        .bind(oauthState.target_connection_id, oauthState.organization_id)
        .first<CloudflareAccountRow>();

      if (!targetAccountRow) {
        return renderPopupResult(false, 'Target ClareOS account could not be found.');
      }

      const matchedTarget = accounts.find(
        (a) => a.id.toLowerCase() === targetAccountRow!.cf_account_id.toLowerCase()
      );
      if (!matchedTarget) {
        return renderPopupResult(
          false,
          'Cloudflare account mismatch: authorized grant does not cover the selected ClareOS account.'
        );
      }
      accountsToProcess = [matchedTarget];
    }

    const dedupedAccountsToProcess = Array.from(
      new Map(accountsToProcess.map((a) => [a.id.toLowerCase(), a])).values()
    );

    const targetPreviousScopes = targetAccountRow
      ? parseStoredScopesList(targetAccountRow.granted_scopes_json, targetAccountRow.oauth_scopes)
      : [];
    const targetPreviousCanonical =
      partitionExistingCloudflareScopes(targetPreviousScopes).validCanonicalScopes;
    const requestedCanonical = partitionExistingCloudflareScopes(requestedScopes).validCanonicalScopes;
    const requestedScopeSet = new Set(
      requestedCanonical.length > 0 ? requestedCanonical : requestedScopes
    );
    const targetIsAdditiveUpgrade = Boolean(
      targetAccountRow &&
        targetAccountRow.status === 'connected' &&
        targetPreviousCanonical.length > 0 &&
        targetPreviousCanonical.every((s) => requestedScopeSet.has(s))
    );

    const baseResolution = resolveCloudflareTokenScopeResponse({
      providerScope: tokenRes.scope,
      requestedScopes,
      previousGrantedScopes: targetIsAdditiveUpgrade ? targetPreviousScopes : [],
      omittedFallbackScopes: targetIsAdditiveUpgrade ? targetPreviousScopes : undefined,
    });
    const baseDiscrepancy = buildScopeDiscrepancySummary(baseResolution);

    // If selectAccounts is enabled, reject fail-closed grants or protected downgrade before parking pending tokens.
    if (oauthState.select_accounts === 1) {
      const targetDowngradeBlocked = Boolean(
        targetAccountRow &&
          targetAccountRow.status === 'connected' &&
          (baseResolution.failClosed ||
            (targetIsAdditiveUpgrade && baseResolution.lostPreviouslyGrantedScopes.length > 0))
      );

      if (targetDowngradeBlocked && targetAccountRow) {
        await recordAuditLog(c.env, {
          organizationId: oauthState.organization_id,
          actorUserId: oauthState.user_id,
          action: 'account.oauth_upgrade_downgrade_blocked',
          resourceType: 'cloudflare_account',
          resourceId: targetAccountRow.id,
          status: 'failure',
          ipAddress: getClientIp(c),
          details: {
            scopeGrantStatus: baseResolution.scopeGrantStatus,
            provenance: baseResolution.provenance,
            downgradeBlocked: true,
            requestedScopes: baseResolution.requestedScopes,
            effectiveGrantedScopes: baseResolution.effectiveGrantedScopes,
            missingRequestedScopes: baseResolution.missingRequestedScopes,
            lostPreviouslyGrantedScopes: baseResolution.lostPreviouslyGrantedScopes,
            rejectedProviderScopes: baseResolution.rejectedProviderScopes,
          },
          knownSecrets: [tokenRes.access_token, tokenRes.refresh_token || '', codeVerifier].filter(Boolean),
        });
        return renderPopupResult(
          false,
          baseResolution.failClosed
            ? formatCloudflareScopeStatusMessage(baseResolution, accounts.length)
            : `Cloudflare omitted ${baseResolution.lostPreviouslyGrantedScopes.length} previously granted scope(s). Preserved your existing working account authorization without downgrading permissions.`,
          0,
          409,
          { downgradeBlocked: true, scopeDiscrepancy: baseDiscrepancy }
        );
      }

      if (baseResolution.failClosed) {
        await recordAuditLog(c.env, {
          organizationId: oauthState.organization_id,
          actorUserId: oauthState.user_id,
          action: 'account.oauth_scope_rejected',
          resourceType: 'cloudflare_account',
          status: 'failure',
          ipAddress: getClientIp(c),
          details: {
            scopeGrantStatus: baseResolution.scopeGrantStatus,
            provenance: baseResolution.provenance,
            requestedScopes: baseResolution.requestedScopes,
            missingRequestedScopes: baseResolution.missingRequestedScopes,
            rejectedProviderScopes: baseResolution.rejectedProviderScopes,
          },
          knownSecrets: [tokenRes.access_token, tokenRes.refresh_token || '', codeVerifier].filter(Boolean),
        });
        return renderPopupResult(
          false,
          formatCloudflareScopeStatusMessage(baseResolution, accounts.length),
          0,
          400,
          { scopeDiscrepancy: baseDiscrepancy }
        );
      }

      const keyVersion = c.env.ENCRYPTION_KEY_VERSION || 'v1';
      const encAccess = await encryptSecret(tokenRes.access_token, encKey, keyVersion);
      const encRefresh = tokenRes.refresh_token
        ? await encryptSecret(tokenRes.refresh_token, encKey, keyVersion)
        : null;
      const expiresAt = tokenRes.expires_in
        ? new Date(Date.now() + tokenRes.expires_in * 1000).toISOString()
        : null;

      const pendingToken = generateSecureToken(24);
      const pendingExpiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();
      const pendingNowIso = new Date().toISOString();
      const authorizedSummaries = accounts.map((a) => ({
        id: a.id,
        name: a.name || a.id,
        type: a.type ?? null,
      }));
      const pendingPayload: {
        accounts: Array<{ id: string; name: string; type: string | null }>;
        scopeMetadata: PendingAccountsScopeMetadata;
      } = {
        accounts: authorizedSummaries,
        scopeMetadata: {
          requestedScopes: baseResolution.requestedScopes,
          scopeGrantStatus: baseResolution.scopeGrantStatus,
          provenance: baseResolution.provenance,
          scopeConfirmedByProvider: baseResolution.scopeConfirmedByProvider,
          needsUserAttention: baseResolution.needsUserAttention,
          missingRequestedScopes: baseResolution.missingRequestedScopes,
          extraGrantedScopes: baseResolution.extraGrantedScopes,
          rejectedProviderScopes: baseResolution.rejectedProviderScopes,
        },
      };

      await c.env.DB.prepare(
        `INSERT INTO cloudflare_oauth_pending (
          id, organization_id, user_id, token_hash,
          encrypted_access_token, access_token_iv,
          encrypted_refresh_token, refresh_token_iv,
          key_version, token_expires_at, scopes, oauth_redirect_uri,
          subject_email, accounts_json, expires_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
        .bind(
          generateUuid(),
          oauthState.organization_id,
          oauthState.user_id,
          sha256Hex(pendingToken),
          encAccess.ciphertext,
          encAccess.iv,
          encRefresh?.ciphertext ?? null,
          encRefresh?.iv ?? null,
          keyVersion,
          expiresAt,
          baseResolution.grantedScopeString,
          oauthState.redirect_uri,
          userInfo.email ?? null,
          JSON.stringify(pendingPayload),
          pendingExpiresAt,
          pendingNowIso
        )
        .run();

      return renderPopupPayload(
        {
          type: 'OAUTH_SELECT_ACCOUNTS',
          provider: 'cloudflare',
          pendingToken,
          accounts: authorizedSummaries,
          scopes: baseResolution.grantedScopeString,
          subjectEmail: userInfo.email ?? null,
          scopeDiscrepancy: baseResolution.needsUserAttention ? baseDiscrepancy : null,
        },
        'Select Cloudflare Accounts',
        'Select Cloudflare Accounts',
        `Authorized ${accounts.length} Cloudflare account(s). Return to ClareOS to confirm which account(s) to connect.`
      );
    }

    // selectAccounts=0: evaluate downgrade eligibility across EVERY account BEFORE mutating any account.
    const evaluations = await Promise.all(
      dedupedAccountsToProcess.map((acct) =>
        evaluateOAuthCloudflareAccountScope({
          env: c.env,
          organizationId: oauthState.organization_id,
          acct,
          providerScope: tokenRes.scope,
          requestedScopes,
          targetAccountRowId: targetAccountRow?.id,
        })
      )
    );

    const blockedEvaluations = evaluations.filter((e) => e.downgradeBlocked);
    if (blockedEvaluations.length > 0) {
      const blockedRes = blockedEvaluations[0].scopeResolution;
      const blockedDiscrepancy = buildScopeDiscrepancySummary(blockedRes);

      await recordAuditLog(c.env, {
        organizationId: oauthState.organization_id,
        actorUserId: oauthState.user_id,
        action: 'account.oauth_upgrade_downgrade_blocked',
        resourceType: 'cloudflare_account',
        resourceId: blockedEvaluations[0].acctId,
        status: 'failure',
        ipAddress: getClientIp(c),
        details: {
          blockedAccountIds: blockedEvaluations.map((e) => e.acctId),
          totalAccountsInGrant: evaluations.length,
          scopeGrantStatus: blockedRes.scopeGrantStatus,
          provenance: blockedRes.provenance,
          downgradeBlocked: true,
          requestedScopes: blockedRes.requestedScopes,
          effectiveGrantedScopes: blockedRes.effectiveGrantedScopes,
          missingRequestedScopes: blockedRes.missingRequestedScopes,
          lostPreviouslyGrantedScopes: blockedRes.lostPreviouslyGrantedScopes,
          extraGrantedScopes: blockedRes.extraGrantedScopes,
          rejectedProviderScopes: blockedRes.rejectedProviderScopes,
        },
        knownSecrets: [tokenRes.access_token, tokenRes.refresh_token || '', codeVerifier].filter(Boolean),
      });

      return renderPopupResult(
        false,
        blockedRes.failClosed
          ? formatCloudflareScopeStatusMessage(blockedRes, dedupedAccountsToProcess.length)
          : `Cloudflare omitted ${blockedRes.lostPreviouslyGrantedScopes.length} previously granted scope(s) for ${blockedEvaluations.length} connected account(s). Preserved existing working account authorizations without downgrading permissions.`,
        0,
        409,
        { downgradeBlocked: true, scopeDiscrepancy: blockedDiscrepancy }
      );
    }

    const keyVersion = c.env.ENCRYPTION_KEY_VERSION || 'v1';
    const encAccess = await encryptSecret(tokenRes.access_token, encKey, keyVersion);
    const encRefresh = tokenRes.refresh_token
      ? await encryptSecret(tokenRes.refresh_token, encKey, keyVersion)
      : null;
    const expiresAt = tokenRes.expires_in
      ? new Date(Date.now() + tokenRes.expires_in * 1000).toISOString()
      : null;

    const preparedMutations: PreparedOAuthAccountMutation[] = [];
    for (const evaluated of evaluations) {
      preparedMutations.push(
        await prepareOAuthCloudflareAccountMutation({
          env: c.env,
          organizationId: oauthState.organization_id,
          userId: oauthState.user_id,
          evaluated,
          accessToken: tokenRes.access_token,
          encAccess: { ...encAccess, keyVersion },
          encRefresh,
          expiresAt,
          redirectUri: oauthState.redirect_uri,
          subjectEmail: userInfo.email ?? null,
        })
      );
    }

    const batchTimestamp = new Date().toISOString();
    const batchStatements = preparedMutations.map((m) => m.buildStatement(c.env.DB, batchTimestamp));

    try {
      await c.env.DB.batch(batchStatements);
    } catch (dbErr) {
      const safeDbErr = redactSecrets(
        redactKnownSecrets(
          dbErr instanceof Error ? dbErr.message : 'Database error persisting Cloudflare accounts.',
          [tokenRes.access_token, tokenRes.refresh_token || '', codeVerifier].filter(Boolean)
        )
      );
      await recordAuditLog(c.env, {
        organizationId: oauthState.organization_id,
        actorUserId: oauthState.user_id,
        action: 'account.connect_oauth',
        resourceType: 'cloudflare_account',
        status: 'failure',
        ipAddress: getClientIp(c),
        details: {
          reason: 'oauth_account_batch_persistence_failed',
          error: safeDbErr,
        },
        knownSecrets: [tokenRes.access_token, tokenRes.refresh_token || '', codeVerifier].filter(Boolean),
      }).catch(() => undefined);

      return renderPopupResult(
        false,
        'Failed to save authorized Cloudflare accounts due to a database error. No partial account changes were committed.',
        0,
        500
      );
    }

    const lastResolution =
      preparedMutations.find((m) => m.scopeResolution.failClosed)?.scopeResolution ??
      preparedMutations.find((m) => m.scopeResolution.needsUserAttention)?.scopeResolution ??
      preparedMutations[preparedMutations.length - 1]?.scopeResolution ??
      baseResolution;
    const finalDiscrepancy = buildScopeDiscrepancySummary(lastResolution);
    const processedAccountIds = preparedMutations.map((m) => m.acctId);
    const connectedCount = preparedMutations.filter((m) => !m.scopeResolution.failClosed && m.hasWorkersRead).length;

    if (preparedMutations.some((m) => m.scopeResolution.failClosed)) {
      await recordAuditLog(c.env, {
        organizationId: oauthState.organization_id,
        actorUserId: oauthState.user_id,
        action: 'account.oauth_scope_rejected',
        resourceType: 'cloudflare_account',
        resourceId: processedAccountIds[0],
        status: 'failure',
        ipAddress: getClientIp(c),
        details: {
          scopeGrantStatus: lastResolution.scopeGrantStatus,
          provenance: lastResolution.provenance,
          requestedScopes: lastResolution.requestedScopes,
          effectiveGrantedScopes: lastResolution.effectiveGrantedScopes,
          missingRequestedScopes: lastResolution.missingRequestedScopes,
          rejectedProviderScopes: lastResolution.rejectedProviderScopes,
        },
        knownSecrets: [tokenRes.access_token, tokenRes.refresh_token || '', codeVerifier].filter(Boolean),
      });

      return renderPopupResult(
        false,
        formatCloudflareScopeStatusMessage(lastResolution, dedupedAccountsToProcess.length),
        0,
        400,
        { scopeDiscrepancy: finalDiscrepancy }
      );
    }

    await recordAuditLog(c.env, {
      organizationId: oauthState.organization_id,
      actorUserId: oauthState.user_id,
      action: 'account.connect_oauth',
      resourceType: 'cloudflare_account',
      resourceId: processedAccountIds[0],
      status: 'success',
      ipAddress: getClientIp(c),
      details: {
        accountsCount: dedupedAccountsToProcess.length,
        connectedCount,
        scopeGrantStatus: lastResolution.scopeGrantStatus,
        provenance: lastResolution.provenance,
        scopeConfirmedByProvider: lastResolution.scopeConfirmedByProvider,
        needsUserAttention: lastResolution.needsUserAttention,
        requestedScopes: lastResolution.requestedScopes,
        grantedScopes: lastResolution.effectiveGrantedScopes,
        missingRequestedScopes: lastResolution.missingRequestedScopes,
        lostPreviouslyGrantedScopes: lastResolution.lostPreviouslyGrantedScopes,
        extraGrantedScopes: lastResolution.extraGrantedScopes,
        rejectedProviderScopes: lastResolution.rejectedProviderScopes,
      },
      knownSecrets: [tokenRes.access_token, tokenRes.refresh_token || '', codeVerifier].filter(Boolean),
    });

    return renderPopupResult(
      true,
      lastResolution.needsUserAttention
        ? formatCloudflareScopeStatusMessage(lastResolution, dedupedAccountsToProcess.length)
        : `Authorized ${connectedCount} of ${dedupedAccountsToProcess.length} Cloudflare account(s). You may close this window.`,
      connectedCount,
      200,
      {
        scopeDiscrepancy: lastResolution.needsUserAttention ? finalDiscrepancy : null,
      }
    );
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : 'OAuth exchange failed');
    return renderPopupResult(false, msg);
  }
}

accountRoutes.get('/api/accounts/oauth/callback', handleOAuthCallback);
accountRoutes.get('/api/accounts/oauth/callback/', handleOAuthCallback);

accountRoutes.get('/api/accounts/oauth/pending/:token', authMiddleware(), requirePermission('accounts.read'), async (c) => {
  const auth = c.get('auth');
  const token = c.req.param('token') || '';
  if (!token) {
    return c.json({ error: 'Pending OAuth token is required' }, 400);
  }

  const row = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_oauth_pending WHERE token_hash = ? AND organization_id = ? AND user_id = ?`
  )
    .bind(sha256Hex(token), auth.organizationId, auth.userId)
    .first<{
      id: string;
      accounts_json: string;
      subject_email: string | null;
      scopes: string;
      expires_at: string;
      consumed_at: string | null;
    }>();

  if (!row || row.consumed_at || new Date(row.expires_at).getTime() <= Date.now()) {
    return c.json({ error: 'Pending Cloudflare OAuth selection is invalid or expired' }, 404);
  }

  const parsedPending = parsePendingAccountsPayload(row.accounts_json);
  const scopeMeta = parsedPending.scopeMetadata;

  const grantedScopes = parseScopeString(row.scopes);
  const requestedScopes = scopeMeta?.requestedScopes ?? grantedScopes;
  const scopeGrantStatus = scopeMeta?.scopeGrantStatus ?? 'provider_confirmed_full';
  const scopeResponseProvenance = scopeMeta?.provenance ?? 'provider_explicit';
  const scopeConfirmedByProvider = scopeMeta?.scopeConfirmedByProvider ?? true;
  const needsUserAttention = scopeMeta?.needsUserAttention ?? false;
  const missingRequestedScopes = scopeMeta?.missingRequestedScopes ?? [];
  const extraGrantedScopes = scopeMeta?.extraGrantedScopes ?? [];
  const rejectedProviderScopes = scopeMeta?.rejectedProviderScopes ?? [];

  return c.json({
    pendingToken: token,
    accounts: parsedPending.accounts,
    subjectEmail: row.subject_email,
    scopes: row.scopes,
    requestedScopes,
    grantedScopes,
    scopeGrantStatus,
    scopeResponseProvenance,
    scopeConfirmedByProvider,
    needsUserAttention,
    missingRequestedScopes,
    extraGrantedScopes,
    rejectedProviderScopes,
    scopeDiscrepancy: needsUserAttention
      ? {
          scopeGrantStatus,
          provenance: scopeResponseProvenance,
          scopeConfirmedByProvider,
          needsUserAttention,
          requestedScopes,
          grantedScopes,
          missingRequestedScopes,
          lostPreviouslyGrantedScopes: [],
          extraGrantedScopes,
          rejectedProviderScopes,
        }
      : null,
    expiresAt: row.expires_at,
  });
});

accountRoutes.post('/api/accounts/oauth/confirm', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('accounts.write'), async (c) => {
  const auth = c.get('auth');
  const body = await c.req.json().catch(() => null);
  const parsed = oauthConfirmSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid OAuth account selection payload', issues: parsed.error.flatten() }, 400);
  }

  const tokenHash = sha256Hex(parsed.data.pendingToken);
  const nowIso = new Date().toISOString();
  const pendingPreview = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_oauth_pending
     WHERE token_hash = ? AND organization_id = ? AND user_id = ? AND consumed_at IS NULL AND expires_at > ?`
  )
    .bind(tokenHash, auth.organizationId, auth.userId, nowIso)
    .first<{
      id: string;
      organization_id: string;
      user_id: string;
      encrypted_access_token: string;
      access_token_iv: string;
      encrypted_refresh_token: string | null;
      refresh_token_iv: string | null;
      key_version: string;
      token_expires_at: string | null;
      scopes: string;
      oauth_redirect_uri: string | null;
      subject_email: string | null;
      accounts_json: string;
      expires_at: string;
      consumed_at: string | null;
    }>();

  if (!pendingPreview) {
    return c.json({ error: 'Pending Cloudflare OAuth selection is invalid, expired, or already used' }, 404);
  }

  const parsedPending = parsePendingAccountsPayload(pendingPreview.accounts_json);
  const authorizedAccounts = parsedPending.accounts;
  const scopeMeta = parsedPending.scopeMetadata;

  const wantedIds = new Set(parsed.data.selectedCfAccountIds.map((x) => x.toLowerCase()));
  const chosenAccounts = Array.from(
    new Map(
      authorizedAccounts
        .filter((a) => wantedIds.has(a.id.toLowerCase()))
        .map((a) => [a.id.toLowerCase(), a])
    ).values()
  );
  if (chosenAccounts.length === 0) {
    return c.json({ error: 'None of the selected Cloudflare accounts were authorized by this OAuth grant' }, 400);
  }

  let targetRow: CloudflareAccountRow | null = null;
  if (parsed.data.targetAccountId) {
    targetRow = await c.env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
    )
      .bind(parsed.data.targetAccountId, auth.organizationId)
      .first<CloudflareAccountRow>();

    if (!targetRow) {
      return c.json({ error: 'Target Cloudflare account not found' }, 404);
    }

    if (
      chosenAccounts.length !== 1 ||
      chosenAccounts[0].id.toLowerCase() !== targetRow.cf_account_id.toLowerCase()
    ) {
      return c.json(
        {
          error: 'Cloudflare account mismatch: selected account does not match the target ClareOS account.',
          code: 'CLOUDFLARE_ACCOUNT_MISMATCH',
        },
        409
      );
    }
  }

  const providerScopeForConfirm =
    scopeMeta?.provenance === 'omitted_inferred' ? undefined : pendingPreview.scopes;
  const requestedScopesForConfirm =
    scopeMeta?.requestedScopes && scopeMeta.requestedScopes.length > 0
      ? scopeMeta.requestedScopes
      : parseScopeString(pendingPreview.scopes);

  // Evaluate downgrade eligibility across all chosen accounts BEFORE consuming or scrubbing pending tokens.
  const evaluations = await Promise.all(
    chosenAccounts.map((acct) =>
      evaluateOAuthCloudflareAccountScope({
        env: c.env,
        organizationId: auth.organizationId,
        acct,
        providerScope: providerScopeForConfirm,
        requestedScopes: requestedScopesForConfirm,
        targetAccountRowId: targetRow?.id,
      })
    )
  );

  const blockedEvaluations = evaluations.filter((e) => e.downgradeBlocked);
  if (blockedEvaluations.length > 0) {
    const blockedRes = blockedEvaluations[0].scopeResolution;
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'account.oauth_upgrade_downgrade_blocked',
      resourceType: 'cloudflare_account',
      resourceId: targetRow?.id ?? blockedEvaluations[0].acctId,
      status: 'failure',
      ipAddress: getClientIp(c),
      details: {
        blockedAccountIds: blockedEvaluations.map((e) => e.acctId),
        scopeGrantStatus: blockedRes.scopeGrantStatus,
        provenance: blockedRes.provenance,
        downgradeBlocked: true,
        requestedScopes: blockedRes.requestedScopes,
        missingRequestedScopes: blockedRes.missingRequestedScopes,
        lostPreviouslyGrantedScopes: blockedRes.lostPreviouslyGrantedScopes,
      },
    });
    return c.json(
      {
        error: 'Cloudflare OAuth upgrade omitted previously granted scopes; existing working authorization was preserved.',
        code: 'OAUTH_DOWNGRADE_BLOCKED',
        downgradeBlocked: true,
        scopeDiscrepancy: buildScopeDiscrepancySummary(blockedRes),
      },
      409
    );
  }

  let accessToken = '';
  try {
    accessToken = await decryptSecretWithEnv(
      pendingPreview.encrypted_access_token,
      pendingPreview.access_token_iv,
      c.env
    );
  } catch (decryptErr) {
    const safeErr = redactSecrets(
      redactKnownSecrets(
        decryptErr instanceof Error ? decryptErr.message : 'Failed to decrypt pending OAuth token',
        [pendingPreview.encrypted_access_token, pendingPreview.access_token_iv].filter(Boolean)
      )
    );
    return c.json({ error: safeErr, code: 'PENDING_OAUTH_DECRYPT_FAILED' }, 500);
  }

  const encAccess = {
    ciphertext: pendingPreview.encrypted_access_token,
    iv: pendingPreview.access_token_iv,
    keyVersion: pendingPreview.key_version || (c.env.ENCRYPTION_KEY_VERSION || 'v1'),
  };
  const encRefresh =
    pendingPreview.encrypted_refresh_token && pendingPreview.refresh_token_iv
      ? { ciphertext: pendingPreview.encrypted_refresh_token, iv: pendingPreview.refresh_token_iv }
      : null;

  const preparedMutations: PreparedOAuthAccountMutation[] = [];
  for (const evaluated of evaluations) {
    preparedMutations.push(
      await prepareOAuthCloudflareAccountMutation({
        env: c.env,
        organizationId: auth.organizationId,
        userId: auth.userId,
        evaluated,
        accessToken,
        encAccess,
        encRefresh,
        expiresAt: pendingPreview.token_expires_at,
        redirectUri: pendingPreview.oauth_redirect_uri,
        subjectEmail: pendingPreview.subject_email,
      })
    );
  }

  const pendingGuard: OAuthPendingGuard = {
    pendingId: pendingPreview.id,
    organizationId: auth.organizationId,
    userId: auth.userId,
    nowIso,
  };
  const batchNowIso = new Date().toISOString();
  const batchStatements: D1PreparedStatementLike[] = [
    ...preparedMutations.map((m) => m.buildStatement(c.env.DB, batchNowIso, pendingGuard)),
    c.env.DB.prepare(
      `UPDATE cloudflare_oauth_pending
       SET consumed_at = ?, encrypted_access_token = '[CONSUMED]', encrypted_refresh_token = NULL
       WHERE id = ? AND organization_id = ? AND user_id = ? AND consumed_at IS NULL AND expires_at > ?`
    ).bind(batchNowIso, pendingPreview.id, auth.organizationId, auth.userId, nowIso),
  ];

  let batchResults: Array<{ meta?: { changes?: number } }> = [];
  try {
    batchResults = (await c.env.DB.batch(batchStatements)) as Array<{ meta?: { changes?: number } }>;
  } catch (dbErr) {
    const safeDbErr = redactSecrets(
      redactKnownSecrets(
        dbErr instanceof Error ? dbErr.message : 'Database error confirming Cloudflare accounts',
        [accessToken, pendingPreview.encrypted_access_token].filter(Boolean)
      )
    );
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'account.connect_oauth_confirm',
      resourceType: 'cloudflare_account',
      status: 'failure',
      ipAddress: getClientIp(c),
      details: {
        reason: 'oauth_confirm_batch_persistence_failed',
        error: safeDbErr,
      },
      knownSecrets: [accessToken].filter(Boolean),
    }).catch(() => undefined);

    return c.json(
      {
        error: 'Failed to persist confirmed Cloudflare accounts due to a database error. Your pending authorization was preserved so you can retry.',
        code: 'OAUTH_CONFIRM_PERSISTENCE_FAILED',
      },
      500
    );
  }

  const consumeChanges = batchResults?.[batchStatements.length - 1]?.meta?.changes ?? 0;
  if (consumeChanges !== 1) {
    return c.json({ error: 'Pending Cloudflare OAuth selection was already consumed or expired' }, 404);
  }

  const accountIds = preparedMutations.map((m) => m.acctId);
  const placeholders = accountIds.map(() => '?').join(', ');
  const fetchedRowsRes = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE organization_id = ? AND id IN (${placeholders})`
  )
    .bind(auth.organizationId, ...accountIds)
    .all<CloudflareAccountRow>();

  const rowsById = new Map(fetchedRowsRes.results.map((r) => [r.id, r]));
  const upsertedRows = accountIds
    .map((id) => rowsById.get(id))
    .filter((r): r is CloudflareAccountRow => Boolean(r));

  const lastScopeResolution =
    preparedMutations.find((m) => m.scopeResolution.failClosed)?.scopeResolution ??
    preparedMutations.find((m) => m.scopeResolution.needsUserAttention)?.scopeResolution ??
    preparedMutations[preparedMutations.length - 1]?.scopeResolution ??
    null;

  if (preparedMutations.some((m) => m.scopeResolution.failClosed) && lastScopeResolution) {
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'account.oauth_scope_rejected',
      resourceType: 'cloudflare_account',
      resourceId: accountIds[0],
      status: 'failure',
      ipAddress: getClientIp(c),
      details: {
        scopeGrantStatus: lastScopeResolution.scopeGrantStatus,
        provenance: lastScopeResolution.provenance,
        requestedScopes: lastScopeResolution.requestedScopes,
        missingRequestedScopes: lastScopeResolution.missingRequestedScopes,
        rejectedProviderScopes: lastScopeResolution.rejectedProviderScopes,
      },
      knownSecrets: [accessToken].filter(Boolean),
    });

    return c.json(
      {
        error: formatCloudflareScopeStatusMessage(lastScopeResolution, chosenAccounts.length),
        code: 'OAUTH_SCOPE_REJECTED',
        scopeDiscrepancy: buildScopeDiscrepancySummary(lastScopeResolution),
      },
      400
    );
  }

  await recordAuditLog(c.env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'account.connect_oauth_confirm',
    resourceType: 'cloudflare_account',
    status: 'success',
    ipAddress: getClientIp(c),
    details: {
      connectedCount: upsertedRows.length,
      cfAccountIds: chosenAccounts.map((a) => a.id),
      scopeGrantStatus: lastScopeResolution?.scopeGrantStatus ?? null,
      provenance: lastScopeResolution?.provenance ?? null,
      missingRequestedScopes: lastScopeResolution?.missingRequestedScopes ?? [],
    },
    knownSecrets: [accessToken].filter(Boolean),
  });

  const sanitizedUpserted = await sanitizeAccountsForClient(c.env.DB, auth.organizationId, upsertedRows);

  return c.json(
    {
      connectedCount: upsertedRows.length,
      scopeDiscrepancy: lastScopeResolution?.needsUserAttention
        ? buildScopeDiscrepancySummary(lastScopeResolution)
        : null,
      accounts: upsertedRows.map((r, idx) => ({
        ...sanitizedUpserted[idx],
        cf_account_id: r.cf_account_id,
        permission_probe_json: r.permission_probe_json ?? null,
      })),
    },
    201
  );
});

accountRoutes.get('/api/accounts/:id', authMiddleware(), requirePermission('accounts.read'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id');
  const row = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(id, auth.organizationId)
    .first<CloudflareAccountRow>();

  if (!row) {
    return c.json({ error: 'Cloudflare account not found' }, 404);
  }
  return c.json({ account: await sanitizeSingleAccountForClient(c.env.DB, row) });
});

accountRoutes.post('/api/accounts/:id/test', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('accounts.write'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id');
  const row = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(id, auth.organizationId)
    .first<CloudflareAccountRow>();

  if (!row) {
    return c.json({ error: 'Cloudflare account not found' }, 404);
  }

  const cf = new CloudflareApiClient({ fetchFn: c.env.fetchImpl });
  const now = new Date().toISOString();

  try {
    const token = await resolveAccountToken(c.env, row);
    const verification = await cf.verifyTokenAndAccount(token, row.cf_account_id);
    await c.env.DB.prepare(
      `UPDATE cloudflare_accounts SET
        status = 'connected',
        status_message = 'Connection verified',
        permissions_json = ?,
        last_verified_at = ?,
        updated_at = ?
      WHERE id = ?`
    )
      .bind(JSON.stringify(verification.permissions), now, now, row.id)
      .run();

    const updated = await c.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
      .bind(row.id)
      .first<CloudflareAccountRow>();

    return c.json({
      success: true,
      permissions: verification.permissions,
      account: updated ? await sanitizeSingleAccountForClient(c.env.DB, updated) : null,
    });
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : 'Verification failed');
    await c.env.DB.prepare(
      `UPDATE cloudflare_accounts SET status = 'error', status_message = ?, updated_at = ? WHERE id = ?`
    )
      .bind(msg, now, row.id)
      .run();

    return c.json({ success: false, error: msg }, 400);
  }
});

accountRoutes.post('/api/accounts/:id/quick-connect', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('accounts.write'), async (c) => {
  const auth = c.get('auth');
  const ip = getClientIp(c);
  const rl = await checkRateLimit(c.env, `acct_quick_connect:${auth.organizationId}:${auth.userId}`, 20, 60);
  if (rl.unavailable) {
    return c.json({ error: 'Rate limiting service is temporarily unavailable' }, 503);
  }
  if (!rl.allowed) {
    return c.json({ error: 'Rate limit exceeded for quick connect' }, 429);
  }

  const id = c.req.param('id');
  const row = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(id, auth.organizationId)
    .first<CloudflareAccountRow>();

  if (!row) {
    return c.json({ error: 'Cloudflare account not found' }, 404);
  }

  const rawBody = await c.req.json().catch(() => ({}));
  const parsed = quickConnectSchema.safeParse(rawBody ?? {});
  if (!parsed.success) {
    return c.json({ error: 'Invalid quick connect request', issues: parsed.error.flatten() }, 400);
  }

  const { cfAccountId, apiToken, mode, redirectUri: explicitRedirectUri } = parsed.data;
  if (cfAccountId && cfAccountId.toLowerCase() !== row.cf_account_id.toLowerCase()) {
    return c.json(
      {
        error: 'Cloudflare account mismatch: cfAccountId does not match this ClareOS account.',
        code: 'CLOUDFLARE_ACCOUNT_MISMATCH',
      },
      409
    );
  }

  const clientId = c.env.CLOUDFLARE_OAUTH_CLIENT_ID || process.env.CLOUDFLARE_OAUTH_CLIENT_ID;
  const clientSecret = c.env.CLOUDFLARE_OAUTH_CLIENT_SECRET || process.env.CLOUDFLARE_OAUTH_CLIENT_SECRET || undefined;
  const oauthConfigured = Boolean(clientId);
  const cf = new CloudflareApiClient({ fetchFn: c.env.fetchImpl });
  const now = new Date().toISOString();

  // Explicit OAuth re-authentication request for any account
  if (mode === 'oauth' && !apiToken) {
    let flow;
    try {
      flow = await createOAuthAuthorizationFlow(c, auth, explicitRedirectUri, {
        targetAccountId: row.id,
      });
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'Invalid OAuth redirectUri' }, 400);
    }
    if (!flow.configured) {
      return c.json(
        {
          error: 'Cloudflare OAuth is not configured on this server. Provide an API token to reconnect this account.',
          oauthConfigured: false,
        },
        400
      );
    }
    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'account.quick_connect_oauth_start',
      resourceType: 'cloudflare_account',
      resourceId: row.id,
      status: 'success',
      ipAddress: ip,
      details: { cfAccountId: row.cf_account_id },
    });
    return c.json({
      mode: 'reauth_oauth',
      success: true,
      oauthConfigured: true,
      url: flow.url,
      redirectUri: flow.redirectUri,
      scopes: flow.scopes,
      message: 'Authorize in the Cloudflare OAuth window to refresh access for this account.',
      account: await sanitizeSingleAccountForClient(c.env.DB, row),
    });
  }

  // Re-authenticate with a replacement API token
  if (apiToken) {
    try {
      const verification = await cf.verifyTokenAndAccount(apiToken, row.cf_account_id);
      const enc = await encryptSecret(
        apiToken,
        getEncryptionKey(c.env),
        c.env.ENCRYPTION_KEY_VERSION || 'v1'
      );
      await c.env.DB.prepare(
        `UPDATE cloudflare_accounts SET
          auth_type = 'api_token',
          connection_origin = 'api_token',
          broker_installation_id = NULL,
          oauth_connection_id = NULL,
          cloudflare_sub = NULL,
          status = 'connected',
          status_message = 'Re-authenticated via Quick Connect',
          encrypted_api_token = ?,
          api_token_iv = ?,
          encrypted_access_token = NULL,
          access_token_iv = NULL,
          encrypted_refresh_token = NULL,
          refresh_token_iv = NULL,
          token_expires_at = NULL,
          oauth_scopes = NULL,
          oauth_subject_email = NULL,
          oauth_redirect_uri = NULL,
          requested_scopes_json = NULL,
          granted_scopes_json = NULL,
          missing_scopes_json = NULL,
          requested_capabilities_json = NULL,
          granted_capabilities_json = NULL,
          scope_grant_status = NULL,
          authorized_features_json = '[]',
          upstream_revocation_status = NULL,
          upstream_revoked_at = NULL,
          upstream_revocation_error = NULL,
          key_version = ?,
          permissions_json = ?,
          last_verified_at = ?,
          updated_at = ?
        WHERE id = ? AND organization_id = ?`
      )
        .bind(
          enc.ciphertext,
          enc.iv,
          enc.keyVersion,
          JSON.stringify(verification.permissions),
          now,
          now,
          row.id,
          auth.organizationId
        )
        .run();

      const updated = await c.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
        .bind(row.id)
        .first<CloudflareAccountRow>();

      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'account.quick_connect_token',
        resourceType: 'cloudflare_account',
        resourceId: row.id,
        status: 'success',
        ipAddress: ip,
        details: { cfAccountId: row.cf_account_id, permissions: verification.permissions },
      });

      return c.json({
        mode: 'reauthenticated',
        success: true,
        oauthConfigured,
        permissions: verification.permissions,
        message: 'API token verified and rotated via Quick Connect.',
        account: updated ? await sanitizeSingleAccountForClient(c.env.DB, updated) : null,
      });
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Token verification failed');
      const status = err instanceof CloudflareApiException && err.status >= 400 && err.status < 500 ? err.status : 400;
      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'account.quick_connect_token',
        resourceType: 'cloudflare_account',
        resourceId: row.id,
        status: 'failure',
        ipAddress: ip,
        details: { cfAccountId: row.cf_account_id, reason: msg },
      });
      return c.json({ success: false, error: msg, oauthConfigured }, status as 400 | 401 | 403);
    }
  }

  // OAuth account (direct/integration): attempt silent refresh token exchange first, then fall back to PKCE re-authorization URL
  if (row.auth_type === 'oauth' && row.connection_origin !== 'broker') {
    const activeIntegrationConnId = row.oauth_connection_id ?? null;
    let verifiedIntegrationConnId: string | null = null;
    let linkedConnectionStatus: string | null = null;
    if (activeIntegrationConnId) {
      const linkedConn = await c.env.DB.prepare(
        `SELECT status FROM cloudflare_oauth_connections WHERE id = ? AND organization_id = ?`
      )
        .bind(activeIntegrationConnId, auth.organizationId)
        .first<{ status: string }>();
      linkedConnectionStatus = linkedConn?.status ?? null;
      if (linkedConn) {
        verifiedIntegrationConnId = activeIntegrationConnId;
      }
    }

    const isRevokedOrDisconnected =
      row.status === 'disconnected' ||
      linkedConnectionStatus === 'disconnected' ||
      linkedConnectionStatus === 'revoked';

    if (mode === 'refresh' && isRevokedOrDisconnected) {
      return c.json(
        {
          success: false,
          error: `Cannot refresh a ${linkedConnectionStatus === 'revoked' ? 'revoked' : 'disconnected'} Cloudflare OAuth connection. Re-authorize with Cloudflare.`,
        },
        400
      );
    }

    if (
      !isRevokedOrDisconnected &&
      (!activeIntegrationConnId || verifiedIntegrationConnId) &&
      oauthConfigured &&
      clientId &&
      row.encrypted_refresh_token &&
      row.refresh_token_iv
    ) {
      let refreshToken = '';
      let refreshed: Awaited<ReturnType<typeof cf.refreshOAuthToken>> | null = null;
      let upstreamRefreshFailed = false;

      try {
        refreshToken = await decryptSecretWithEnv(row.encrypted_refresh_token, row.refresh_token_iv, c.env);
        refreshed = await cf.refreshOAuthToken({ clientId, clientSecret, refreshToken });
      } catch (err) {
        upstreamRefreshFailed = true;
        const msg = redactSecrets(err instanceof Error ? err.message : 'OAuth refresh failed');
        const errBatch: D1PreparedStatementLike[] = [
          c.env.DB.prepare(
            `UPDATE cloudflare_accounts
             SET status = CASE WHEN status = 'error' THEN 'error' ELSE 'expired' END,
                 status_message = ?,
                 updated_at = ?
             WHERE id = ? AND organization_id = ? AND status != 'disconnected'`
          ).bind(msg, now, row.id, auth.organizationId),
        ];
        if (verifiedIntegrationConnId) {
          errBatch.push(
            c.env.DB.prepare(
              `UPDATE cloudflare_oauth_connections
               SET status = CASE WHEN status = 'error' THEN 'error' ELSE 'expired' END,
                   status_message = ?,
                   updated_at = ?
               WHERE id = ? AND organization_id = ? AND status NOT IN ('revoked', 'disconnected')`
            ).bind(msg, now, verifiedIntegrationConnId, auth.organizationId)
          );
        }
        await c.env.DB.batch(errBatch).catch(() => undefined);
      }

      if (!upstreamRefreshFailed && refreshed) {
        const previousGrantedScopes = parseStoredScopesList(row.granted_scopes_json, row.oauth_scopes);
        const storedRequestedScopes = parseStoredScopesList(row.requested_scopes_json, null);
        const requestedScopes =
          storedRequestedScopes.length > 0 ? storedRequestedScopes : previousGrantedScopes;
        const scopeResolution = resolveCloudflareTokenScopeResponse({
          providerScope: refreshed.scope,
          requestedScopes,
          previousGrantedScopes,
          omittedFallbackScopes:
            previousGrantedScopes.length > 0 ? previousGrantedScopes : requestedScopes,
        });

        if (scopeResolution.failClosed) {
          const errorMessage = formatCloudflareScopeStatusMessage(scopeResolution, 1, {
            isRefresh: true,
          });
          // Preserve previously stored encrypted credentials & expiry; never persist rejected replacement tokens.
          const failBatch: D1PreparedStatementLike[] = [
            verifiedIntegrationConnId
              ? c.env.DB.prepare(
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
                  errorMessage,
                  JSON.stringify(scopeResolution.requestedScopes),
                  JSON.stringify(scopeResolution.missingRequestedScopes),
                  scopeResolution.scopeGrantStatus,
                  now,
                  verifiedIntegrationConnId,
                  auth.organizationId
                )
              : c.env.DB.prepare(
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
                  WHERE id = ? AND organization_id = ? AND status != 'disconnected'`
                ).bind(
                  errorMessage,
                  JSON.stringify(scopeResolution.requestedScopes),
                  JSON.stringify(scopeResolution.missingRequestedScopes),
                  scopeResolution.scopeGrantStatus,
                  now,
                  row.id,
                  auth.organizationId
                ),
          ];
          if (verifiedIntegrationConnId) {
            failBatch.push(
              c.env.DB.prepare(
                `UPDATE cloudflare_oauth_connections SET
                  status = 'error',
                  status_message = ?,
                  requested_scopes_json = ?,
                  granted_scopes_json = '[]',
                  updated_at = ?
                WHERE id = ? AND organization_id = ? AND status NOT IN ('revoked', 'disconnected')`
              ).bind(
                errorMessage,
                JSON.stringify(scopeResolution.requestedScopes),
                now,
                verifiedIntegrationConnId,
                auth.organizationId
              )
            );
          }

          try {
            await c.env.DB.batch(failBatch);
          } catch (dbErr) {
            const dbMsg = redactSecrets(
              dbErr instanceof Error ? dbErr.message : 'Failed to persist OAuth refresh scope state'
            );
            return c.json({ success: false, error: dbMsg }, 500);
          }

          const failedAccount = await c.env.DB.prepare(
            `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
          )
            .bind(row.id, auth.organizationId)
            .first<CloudflareAccountRow>();

          await recordAuditLog(c.env, {
            organizationId: auth.organizationId,
            actorUserId: auth.userId,
            action: 'account.quick_connect_refresh_scope_failed',
            resourceType: 'cloudflare_account',
            resourceId: row.id,
            status: 'failure',
            ipAddress: ip,
            details: {
              cfAccountId: row.cf_account_id,
              oauthConnectionId: row.oauth_connection_id ?? null,
              scopeGrantStatus: scopeResolution.scopeGrantStatus,
              provenance: scopeResolution.provenance,
              scopeConfirmedByProvider: scopeResolution.scopeConfirmedByProvider,
              requestedScopes: scopeResolution.requestedScopes,
              missingRequestedScopes: scopeResolution.missingRequestedScopes,
              rejectedProviderScopes: scopeResolution.rejectedProviderScopes,
            },
            knownSecrets: [refreshed.access_token, refreshed.refresh_token || '', refreshToken].filter(Boolean),
          });

          return c.json(
            {
              success: false,
              error: errorMessage,
              code: 'INVALID_REFRESH_SCOPE',
              reauthRequired: true,
              scopeDiscrepancy: buildScopeDiscrepancySummary(scopeResolution),
              message:
                'Cloudflare returned an unconfirmed or invalid permission scope on refresh. Re-authorize your Cloudflare connection to restore access.',
              account: failedAccount ? await sanitizeSingleAccountForClient(c.env.DB, failedAccount) : null,
            },
            422
          );
        }

        let probeFailed = false;
        try {
          await cf.listWorkerScripts(refreshed.access_token, row.cf_account_id);
        } catch (err) {
          probeFailed = true;
          const msg = redactSecrets(err instanceof Error ? err.message : 'OAuth refresh failed');
          await c.env.DB.prepare(
            `UPDATE cloudflare_accounts
             SET status = CASE WHEN status = 'error' THEN 'error' ELSE 'expired' END,
                 status_message = ?,
                 updated_at = ?
             WHERE id = ? AND organization_id = ? AND status != 'disconnected'`
          )
            .bind(msg, now, row.id, auth.organizationId)
            .run()
            .catch(() => undefined);
        }

        if (!probeFailed) {
          const encKey = getEncryptionKey(c.env);
          const keyVersion = c.env.ENCRYPTION_KEY_VERSION || 'v1';
          const encAccess = await encryptSecret(refreshed.access_token, encKey, keyVersion);
          const encRefresh = refreshed.refresh_token
            ? await encryptSecret(refreshed.refresh_token, encKey, keyVersion)
            : null;
          const newExpiresAt = refreshed.expires_in
            ? new Date(Date.now() + refreshed.expires_in * 1000).toISOString()
            : row.token_expires_at;
          const featureEval = evaluateGrantedFeatureAccess(scopeResolution.effectiveGrantedScopes);
          const refreshStatusMessage = formatCloudflareScopeStatusMessage(scopeResolution, 1, {
            isRefresh: true,
          });

          const successBatch: D1PreparedStatementLike[] = [
            verifiedIntegrationConnId
              ? c.env.DB.prepare(
                  `UPDATE cloudflare_accounts SET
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
                    status = 'connected',
                    status_message = ?,
                    last_verified_at = ?,
                    updated_at = ?
                  WHERE oauth_connection_id = ? AND organization_id = ?
                    AND auth_type = 'oauth' AND COALESCE(connection_origin, 'direct') != 'broker'
                    AND status != 'disconnected'`
                ).bind(
                  encAccess.ciphertext,
                  encAccess.iv,
                  encRefresh?.ciphertext ?? null,
                  encRefresh?.iv ?? null,
                  keyVersion,
                  newExpiresAt,
                  scopeResolution.grantedScopeString,
                  JSON.stringify(scopeResolution.requestedScopes),
                  JSON.stringify(scopeResolution.effectiveGrantedScopes),
                  JSON.stringify(scopeResolution.missingRequestedScopes),
                  scopeResolution.scopeGrantStatus,
                  JSON.stringify(featureEval.grantedFeatures),
                  JSON.stringify(scopeResolution.effectiveGrantedScopes),
                  refreshStatusMessage,
                  now,
                  now,
                  verifiedIntegrationConnId,
                  auth.organizationId
                )
              : c.env.DB.prepare(
                  `UPDATE cloudflare_accounts SET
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
                    status = 'connected',
                    status_message = ?,
                    last_verified_at = ?,
                    updated_at = ?
                  WHERE id = ? AND organization_id = ? AND status != 'disconnected'`
                ).bind(
                  encAccess.ciphertext,
                  encAccess.iv,
                  encRefresh?.ciphertext ?? null,
                  encRefresh?.iv ?? null,
                  keyVersion,
                  newExpiresAt,
                  scopeResolution.grantedScopeString,
                  JSON.stringify(scopeResolution.requestedScopes),
                  JSON.stringify(scopeResolution.effectiveGrantedScopes),
                  JSON.stringify(scopeResolution.missingRequestedScopes),
                  scopeResolution.scopeGrantStatus,
                  JSON.stringify(featureEval.grantedFeatures),
                  JSON.stringify(scopeResolution.effectiveGrantedScopes),
                  refreshStatusMessage,
                  now,
                  now,
                  row.id,
                  auth.organizationId
                ),
          ];

          if (verifiedIntegrationConnId) {
            successBatch.push(
              c.env.DB.prepare(
                `UPDATE cloudflare_oauth_connections SET
                  encrypted_access_token = ?,
                  access_token_iv = ?,
                  encrypted_refresh_token = COALESCE(?, encrypted_refresh_token),
                  refresh_token_iv = COALESCE(?, refresh_token_iv),
                  key_version = ?,
                  token_expires_at = ?,
                  requested_scopes_json = ?,
                  granted_scopes_json = ?,
                  status = 'connected',
                  status_message = ?,
                  last_refreshed_at = ?,
                  updated_at = ?
                WHERE id = ? AND organization_id = ? AND status NOT IN ('revoked', 'disconnected')`
              ).bind(
                encAccess.ciphertext,
                encAccess.iv,
                encRefresh?.ciphertext ?? null,
                encRefresh?.iv ?? null,
                keyVersion,
                newExpiresAt,
                JSON.stringify(scopeResolution.requestedScopes),
                JSON.stringify(scopeResolution.effectiveGrantedScopes),
                refreshStatusMessage,
                now,
                now,
                verifiedIntegrationConnId,
                auth.organizationId
              )
            );
          }

          try {
            await c.env.DB.batch(successBatch);
          } catch (dbErr) {
            const dbMsg = redactSecrets(
              dbErr instanceof Error ? dbErr.message : 'Failed to persist refreshed OAuth credentials'
            );
            return c.json({ success: false, error: dbMsg }, 500);
          }

          const updated = await c.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
            .bind(row.id)
            .first<CloudflareAccountRow>();

          await recordAuditLog(c.env, {
            organizationId: auth.organizationId,
            actorUserId: auth.userId,
            action: 'account.quick_connect_refresh',
            resourceType: 'cloudflare_account',
            resourceId: row.id,
            status: 'success',
            ipAddress: ip,
            details: {
              cfAccountId: row.cf_account_id,
              scopeGrantStatus: scopeResolution.scopeGrantStatus,
              provenance: scopeResolution.provenance,
              scopeConfirmedByProvider: scopeResolution.scopeConfirmedByProvider,
              missingRequestedScopes: scopeResolution.missingRequestedScopes,
            },
            knownSecrets: [refreshed.access_token, refreshed.refresh_token || '', refreshToken].filter(Boolean),
          });

          return c.json({
            mode: 'refreshed',
            success: true,
            oauthConfigured: true,
            message: refreshStatusMessage,
            scopeDiscrepancy: scopeResolution.needsUserAttention
              ? buildScopeDiscrepancySummary(scopeResolution)
              : null,
            account: updated ? await sanitizeSingleAccountForClient(c.env.DB, updated) : null,
          });
        }
      }
    }

    if (oauthConfigured) {
      let flow;
      try {
        flow = await createOAuthAuthorizationFlow(c, auth, explicitRedirectUri, {
          targetAccountId: row.id,
        });
      } catch (err) {
        return c.json({ error: err instanceof Error ? err.message : 'Invalid OAuth redirectUri' }, 400);
      }
      if (flow.configured) {
        const updated = await c.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
          .bind(row.id)
          .first<CloudflareAccountRow>();
        return c.json({
          mode: 'reauth_oauth',
          success: false,
          oauthConfigured: true,
          url: flow.url,
          redirectUri: flow.redirectUri,
          scopes: flow.scopes,
          message: 'OAuth refresh unavailable or expired. Re-authorize with Cloudflare.',
          account: updated
            ? await sanitizeSingleAccountForClient(c.env.DB, updated)
            : await sanitizeSingleAccountForClient(c.env.DB, row),
        });
      }
    }

    const updated = await c.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
      .bind(row.id)
      .first<CloudflareAccountRow>();
    return c.json({
      mode: 'reauth_required',
      success: false,
      oauthConfigured: false,
      message: 'Cloudflare OAuth client credentials are not configured on the server. Paste a scoped API token to reconnect this account.',
      account: updated
        ? await sanitizeSingleAccountForClient(c.env.DB, updated)
        : await sanitizeSingleAccountForClient(c.env.DB, row),
    });
  }

  // API token account without replacement token supplied: verify current token
  try {
    const token = await resolveAccountToken(c.env, row);
    const verification = await cf.verifyTokenAndAccount(token, row.cf_account_id);
    await c.env.DB.prepare(
      `UPDATE cloudflare_accounts SET
        status = 'connected',
        status_message = 'Credentials verified via Quick Connect',
        permissions_json = ?,
        last_verified_at = ?,
        updated_at = ?
      WHERE id = ? AND organization_id = ?`
    )
      .bind(JSON.stringify(verification.permissions), now, now, row.id, auth.organizationId)
      .run();

    const updated = await c.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
      .bind(row.id)
      .first<CloudflareAccountRow>();

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'account.quick_connect_verify',
      resourceType: 'cloudflare_account',
      resourceId: row.id,
      status: 'success',
      ipAddress: ip,
      details: { cfAccountId: row.cf_account_id, permissions: verification.permissions },
    });

    return c.json({
      mode: 'verified',
      success: true,
      oauthConfigured,
      permissions: verification.permissions,
      message: 'Existing API token verified successfully.',
      account: updated ? await sanitizeSingleAccountForClient(c.env.DB, updated) : null,
    });
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : 'Verification failed');
    await c.env.DB.prepare(
      `UPDATE cloudflare_accounts SET status = 'error', status_message = ?, updated_at = ? WHERE id = ? AND organization_id = ?`
    )
      .bind(msg, now, row.id, auth.organizationId)
      .run();

    const updated = await c.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
      .bind(row.id)
      .first<CloudflareAccountRow>();

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'account.quick_connect_verify',
      resourceType: 'cloudflare_account',
      resourceId: row.id,
      status: 'failure',
      ipAddress: ip,
      details: { cfAccountId: row.cf_account_id, reason: msg },
    });

    return c.json({
      mode: 'reauth_required',
      success: false,
      error: msg,
      oauthConfigured,
      message: 'Stored API token failed verification. Provide a replacement API token or switch to Cloudflare OAuth.',
      account: updated
        ? await sanitizeSingleAccountForClient(c.env.DB, updated)
        : await sanitizeSingleAccountForClient(c.env.DB, row),
    });
  }
});

accountRoutes.post('/api/accounts/:id/sync', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('accounts.write'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id');
  const row = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(id, auth.organizationId)
    .first<CloudflareAccountRow>();

  if (!row) {
    return c.json({ error: 'Cloudflare account not found' }, 404);
  }

  const result = await syncAccountInventory(c.env, row);
  await recordAuditLog(c.env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'account.sync',
    resourceType: 'cloudflare_account',
    resourceId: row.id,
    status: result.success ? 'success' : 'failure',
    ipAddress: getClientIp(c),
    details: { scriptsCount: result.scriptsCount, error: result.error },
  });

  return c.json({ result }, result.success ? 200 : 502);
});

accountRoutes.patch('/api/accounts/:id', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('accounts.write'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id');
  const row = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(id, auth.organizationId)
    .first<CloudflareAccountRow>();

  if (!row) {
    return c.json({ error: 'Cloudflare account not found' }, 404);
  }

  const body = await c.req.json().catch(() => null);
  const parsed = patchAccountSchema.safeParse(body);
  if (!parsed.success) {
    return c.json({ error: 'Invalid update payload', issues: parsed.error.flatten() }, 400);
  }

  if (parsed.data.cfAccountId && parsed.data.cfAccountId.toLowerCase() !== row.cf_account_id.toLowerCase()) {
    return c.json(
      {
        error: 'Cloudflare account mismatch: cfAccountId cannot be changed to a different Cloudflare account.',
        code: 'CLOUDFLARE_ACCOUNT_MISMATCH',
      },
      409
    );
  }

  const now = new Date().toISOString();

  let verifiedTokenEnc: {
    ciphertext: string;
    iv: string;
    keyVersion: string;
    permissions: string[];
  } | null = null;
  if (parsed.data.apiToken) {
    const cf = new CloudflareApiClient({ fetchFn: c.env.fetchImpl });
    let verification;
    try {
      verification = await cf.verifyTokenAndAccount(parsed.data.apiToken, row.cf_account_id);
    } catch (err) {
      const message = redactSecrets(err instanceof Error ? err.message : 'Token verification failed');
      const status =
        err instanceof CloudflareApiException && err.status >= 400 && err.status < 500
          ? err.status
          : 400;
      return c.json({ error: message }, status as 400 | 401 | 403 | 409);
    }
    const enc = await encryptSecret(
      parsed.data.apiToken,
      getEncryptionKey(c.env),
      c.env.ENCRYPTION_KEY_VERSION || 'v1'
    );
    verifiedTokenEnc = {
      ciphertext: enc.ciphertext,
      iv: enc.iv,
      keyVersion: enc.keyVersion,
      permissions: verification.permissions,
    };
  }

  if (parsed.data.isDefault === true) {
    await c.env.DB.prepare(`UPDATE cloudflare_accounts SET is_default = 0 WHERE organization_id = ?`)
      .bind(auth.organizationId)
      .run();
  }

  if (verifiedTokenEnc) {
    await c.env.DB.prepare(
      `UPDATE cloudflare_accounts SET
        account_name = COALESCE(?, account_name),
        auth_type = 'api_token',
        connection_origin = 'api_token',
        broker_installation_id = NULL,
        oauth_connection_id = NULL,
        cloudflare_sub = NULL,
        status = 'connected',
        status_message = 'API token rotated and verified',
        encrypted_api_token = ?,
        api_token_iv = ?,
        encrypted_access_token = NULL,
        access_token_iv = NULL,
        encrypted_refresh_token = NULL,
        refresh_token_iv = NULL,
        token_expires_at = NULL,
        oauth_scopes = NULL,
        oauth_subject_email = NULL,
        oauth_redirect_uri = NULL,
        requested_scopes_json = NULL,
        granted_scopes_json = NULL,
        missing_scopes_json = NULL,
        requested_capabilities_json = NULL,
        granted_capabilities_json = NULL,
        scope_grant_status = NULL,
        authorized_features_json = '[]',
        upstream_revocation_status = NULL,
        upstream_revoked_at = NULL,
        upstream_revocation_error = NULL,
        key_version = ?,
        permissions_json = ?,
        last_verified_at = ?,
        updated_at = ?
      WHERE id = ? AND organization_id = ?`
    )
      .bind(
        parsed.data.accountName?.trim() ?? null,
        verifiedTokenEnc.ciphertext,
        verifiedTokenEnc.iv,
        verifiedTokenEnc.keyVersion,
        JSON.stringify(verifiedTokenEnc.permissions),
        now,
        now,
        row.id,
        auth.organizationId
      )
      .run();
  }

  const updates: string[] = ['updated_at = ?'];
  const vals: unknown[] = [now];
  if (parsed.data.accountName !== undefined && !parsed.data.apiToken) {
    updates.push('account_name = ?');
    vals.push(parsed.data.accountName.trim());
  }
  if (parsed.data.alias !== undefined) {
    updates.push('alias = ?');
    vals.push(parsed.data.alias?.trim() || null);
  }
  if (parsed.data.labels !== undefined) {
    updates.push('labels_json = ?');
    vals.push(JSON.stringify(parsed.data.labels));
  }
  if (parsed.data.accountGroup !== undefined) {
    updates.push('account_group = ?');
    vals.push(parsed.data.accountGroup?.trim() || null);
  }
  if (parsed.data.isDefault !== undefined) {
    updates.push('is_default = ?');
    vals.push(parsed.data.isDefault ? 1 : 0);
  }

  if (updates.length > 1) {
    await c.env.DB.prepare(
      `UPDATE cloudflare_accounts SET ${updates.join(', ')} WHERE id = ? AND organization_id = ?`
    )
      .bind(...vals, row.id, auth.organizationId)
      .run();
  }

  const updated = await c.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
    .bind(row.id)
    .first<CloudflareAccountRow>();

  return c.json({ account: updated ? await sanitizeSingleAccountForClient(c.env.DB, updated) : null });
});

accountRoutes.post('/api/accounts/:id/permissions/recheck', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('accounts.write'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id');
  const row = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(id, auth.organizationId)
    .first<CloudflareAccountRow>();

  if (!row) {
    return c.json({ error: 'Cloudflare account not found' }, 404);
  }

  const now = new Date().toISOString();
  let token: string;
  try {
    token = await resolveAccountToken(c.env, row);
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : 'Token unavailable');
    await c.env.DB.prepare(
      `UPDATE cloudflare_accounts SET status = 'expired', status_message = ?, updated_at = ? WHERE id = ? AND organization_id = ?`
    )
      .bind(msg, now, row.id, auth.organizationId)
      .run();
    return c.json({ error: msg }, 401);
  }

  let grantedScopes: string[] = [];
  if (row.granted_scopes_json) {
    try {
      const parsed = JSON.parse(row.granted_scopes_json);
      if (Array.isArray(parsed)) {
        grantedScopes = parsed.filter((s): s is string => typeof s === 'string');
      }
    } catch {
      grantedScopes = [];
    }
  } else if (row.oauth_scopes) {
    grantedScopes = row.oauth_scopes.split(/\s+/).filter(Boolean);
  }

  const probe = await probeAccountPermissions(c.env, token, row.cf_account_id, grantedScopes);
  const has401 = Object.values(probe.capabilities).some((cap) => cap.httpStatus === 401);

  if (has401) {
    await c.env.DB.prepare(
      `UPDATE cloudflare_accounts SET
        status = 'expired',
        status_message = 'Cloudflare token expired or revoked',
        permission_probe_json = ?,
        last_permission_check_at = ?,
        updated_at = ?
      WHERE id = ? AND organization_id = ?`
    )
      .bind(JSON.stringify(probe), now, now, row.id, auth.organizationId)
      .run();
    return c.json(
      {
        error: 'Cloudflare token expired or revoked',
        permissionProbe: probe,
      },
      401
    );
  }

  await c.env.DB.prepare(
    `UPDATE cloudflare_accounts SET
      permission_probe_json = ?,
      last_permission_check_at = ?,
      updated_at = ?
    WHERE id = ? AND organization_id = ?`
  )
    .bind(JSON.stringify(probe), now, now, row.id, auth.organizationId)
    .run();

  const updated = await c.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
    .bind(row.id)
    .first<CloudflareAccountRow>();

  return c.json({
    permissionProbe: probe,
    account: updated ? await sanitizeSingleAccountForClient(c.env.DB, updated) : null,
  });
});

accountRoutes.post('/api/accounts/:id/disconnect', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('accounts.write'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id');
  const row = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(id, auth.organizationId)
    .first<CloudflareAccountRow>();

  if (!row) {
    return c.json({ error: 'Cloudflare account not found' }, 404);
  }

  await c.req.json().catch(() => ({}));
  const now = new Date().toISOString();
  let upstreamStatus = 'not_applicable';
  let upstreamConfirmed = false;
  let upstreamRevokedAt: string | null = null;
  let upstreamError: string | null = null;

  const isDirectIntegrationOAuth =
    row.auth_type === 'oauth' &&
    row.connection_origin !== 'broker' &&
    Boolean(row.oauth_connection_id);

  let activeSiblingCount = 0;
  if (isDirectIntegrationOAuth && row.oauth_connection_id) {
    const sibRow = await c.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM cloudflare_accounts
       WHERE organization_id = ? AND oauth_connection_id = ? AND id != ?
         AND auth_type = 'oauth' AND COALESCE(connection_origin, 'direct') != 'broker'
         AND status != 'disconnected'`
    )
      .bind(auth.organizationId, row.oauth_connection_id, row.id)
      .first<{ cnt: number }>();
    activeSiblingCount = Number(sibRow?.cnt ?? 0);
  }

  if (row.connection_origin === 'broker') {
    let tokenToRevoke: string | null = null;
    let tokenTypeHint: 'refresh_token' | 'access_token' = 'refresh_token';
    if (row.encrypted_refresh_token && row.refresh_token_iv) {
      tokenToRevoke = await decryptSecretWithEnv(row.encrypted_refresh_token, row.refresh_token_iv, c.env).catch(() => null);
      tokenTypeHint = 'refresh_token';
    }
    if (!tokenToRevoke && row.encrypted_access_token && row.access_token_iv) {
      tokenToRevoke = await decryptSecretWithEnv(row.encrypted_access_token, row.access_token_iv, c.env).catch(() => null);
      tokenTypeHint = 'access_token';
    }

    if (tokenToRevoke) {
      try {
        const creds = await resolveInstallationCredentials(c.env, {
          requireVerified: true,
          expectedInstallationId: row.broker_installation_id || undefined,
        });
        const brokerClient = createBrokerClient(c.env);
        const rev = await brokerClient.revokeCloudflareToken(toBrokerCredentials(creds), {
          token: tokenToRevoke,
          tokenTypeHint,
          installationId: creds.installationId,
          connectionId: row.id,
          cloudflareAccountId: row.cf_account_id,
        });
        upstreamStatus = rev.upstreamStatus || (rev.upstreamConfirmed ? 'upstream_confirmed' : 'upstream_failed');
        upstreamConfirmed = Boolean(rev.upstreamConfirmed || upstreamStatus === 'upstream_confirmed');
        upstreamRevokedAt = rev.revokedAt || now;
      } catch (err) {
        upstreamStatus = 'upstream_failed';
        upstreamError = redactSecrets(err instanceof Error ? err.message : 'Broker upstream revocation failed');
      }
    }
  } else if (row.auth_type === 'oauth') {
    if (activeSiblingCount > 0) {
      upstreamStatus = 'skipped_shared_connection';
    } else {
      const clientId = c.env.CLOUDFLARE_OAUTH_CLIENT_ID || process.env.CLOUDFLARE_OAUTH_CLIENT_ID;
      const clientSecret = c.env.CLOUDFLARE_OAUTH_CLIENT_SECRET || process.env.CLOUDFLARE_OAUTH_CLIENT_SECRET || undefined;
      if (clientId) {
        let tokenToRevoke: string | null = null;
        if (row.encrypted_access_token && row.access_token_iv) {
          tokenToRevoke = await decryptSecretWithEnv(row.encrypted_access_token, row.access_token_iv, c.env).catch(() => null);
        } else if (row.encrypted_refresh_token && row.refresh_token_iv) {
          tokenToRevoke = await decryptSecretWithEnv(row.encrypted_refresh_token, row.refresh_token_iv, c.env).catch(() => null);
        }
        if (tokenToRevoke) {
          try {
            const cf = new CloudflareApiClient({ fetchFn: c.env.fetchImpl });
            await cf.revokeOAuthToken({ clientId, clientSecret, token: tokenToRevoke });
            upstreamStatus = 'upstream_confirmed';
            upstreamConfirmed = true;
            upstreamRevokedAt = now;
          } catch (err) {
            upstreamStatus = 'upstream_failed';
            upstreamError = redactSecrets(err instanceof Error ? err.message : 'OAuth revocation failed');
          }
        }
      }
    }
  }

  const disconnectBatch: D1PreparedStatementLike[] = [
    c.env.DB.prepare(
      `UPDATE cloudflare_accounts SET
        status = 'disconnected',
        status_message = 'Disconnected by user',
        oauth_connection_id = CASE WHEN auth_type = 'oauth' AND COALESCE(connection_origin, 'direct') != 'broker' THEN oauth_connection_id ELSE NULL END,
        encrypted_api_token = NULL,
        api_token_iv = NULL,
        encrypted_access_token = NULL,
        access_token_iv = NULL,
        encrypted_refresh_token = NULL,
        refresh_token_iv = NULL,
        token_expires_at = NULL,
        authorized_features_json = '[]',
        granted_capabilities_json = '[]',
        permissions_json = '[]',
        upstream_revocation_status = ?,
        upstream_revoked_at = ?,
        upstream_revocation_error = ?,
        updated_at = ?
      WHERE id = ? AND organization_id = ?`
    ).bind(upstreamStatus, upstreamRevokedAt, upstreamError, now, row.id, auth.organizationId),
  ];

  if (isDirectIntegrationOAuth && row.oauth_connection_id && activeSiblingCount === 0) {
    disconnectBatch.push(
      c.env.DB.prepare(
        `UPDATE cloudflare_oauth_connections SET
          status = 'disconnected',
          status_message = 'Disconnected by user',
          encrypted_access_token = NULL,
          access_token_iv = NULL,
          encrypted_refresh_token = NULL,
          refresh_token_iv = NULL,
          token_expires_at = NULL,
          revoked_at = COALESCE(revoked_at, ?),
          disconnected_at = COALESCE(disconnected_at, ?),
          updated_at = ?
        WHERE id = ? AND organization_id = ?`
      ).bind(upstreamRevokedAt, now, now, row.oauth_connection_id, auth.organizationId)
    );
  }

  await c.env.DB.batch(disconnectBatch);

  const updated = await c.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
    .bind(row.id)
    .first<CloudflareAccountRow>();

  await recordAuditLog(c.env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'account.soft_disconnected',
    resourceType: 'cloudflare_account',
    resourceId: row.id,
    status: 'success',
    ipAddress: getClientIp(c),
    details: { cfAccountId: row.cf_account_id, upstreamStatus, upstreamConfirmed, activeSiblingCount },
  });

  return c.json({
    account: updated ? await sanitizeSingleAccountForClient(c.env.DB, updated) : null,
    revocation: {
      upstreamStatus,
      upstreamConfirmed,
      revokedAt: upstreamRevokedAt,
      error: upstreamError,
    },
  });
});

accountRoutes.delete('/api/accounts/:id', authMiddleware(), requireVerifiedEmail('sensitive'), requirePermission('accounts.delete'), async (c) => {
  const auth = c.get('auth');
  const id = c.req.param('id');
  const row = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(id, auth.organizationId)
    .first<CloudflareAccountRow>();

  if (!row) {
    return c.json({ error: 'Cloudflare account not found' }, 404);
  }

  // Attempt OAuth token revocation if OAuth-connected and client ID exists
  if (row.auth_type === 'oauth' && row.encrypted_access_token && row.access_token_iv) {
    const clientId = c.env.CLOUDFLARE_OAUTH_CLIENT_ID || process.env.CLOUDFLARE_OAUTH_CLIENT_ID;
    const clientSecret = c.env.CLOUDFLARE_OAUTH_CLIENT_SECRET || process.env.CLOUDFLARE_OAUTH_CLIENT_SECRET || undefined;
    if (clientId) {
      try {
        const token = await decryptSecretWithEnv(row.encrypted_access_token, row.access_token_iv, c.env);
        const cf = new CloudflareApiClient({ fetchFn: c.env.fetchImpl });
        await cf.revokeOAuthToken({ clientId, clientSecret, token });
      } catch {
        // Non-fatal if remote token already expired
      }
    }
  }

  await c.env.DB.prepare(`DELETE FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`)
    .bind(id, auth.organizationId)
    .run();

  await recordAuditLog(c.env, {
    organizationId: auth.organizationId,
    actorUserId: auth.userId,
    action: 'account.disconnected',
    resourceType: 'cloudflare_account',
    resourceId: id,
    status: 'success',
    ipAddress: getClientIp(c),
    details: { cfAccountId: row.cf_account_id, authType: row.auth_type },
  });

  return c.json({ success: true });
});

export { accountRoutes };
