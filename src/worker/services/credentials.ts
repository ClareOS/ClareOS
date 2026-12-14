import {
  deriveScopeGrantMetadata,
  evaluateGrantedFeatureAccess,
  formatCloudflareScopeStatusMessage,
  parseScopeString,
  resolveCloudflareTokenScopeResponse,
} from '../../integrations/cloudflare/oauth';
import { CloudflareApiClient } from '../cloudflare-api';
import { encryptSecret, redactSecrets } from '../crypto';
import { decryptSecretWithEnv, getEncryptionKey, recordAuditLog } from '../security';
import type { D1PreparedStatementLike, WorkerEnv } from '../types';
import {
  BrokerInstallationError,
  createBrokerClient,
  resolveInstallationCredentials,
  toBrokerCredentials,
} from './broker-installation';

export interface CloudflareAccountRow {
  id: string;
  organization_id: string;
  account_name: string;
  cf_account_id: string;
  cf_account_type: string | null;
  auth_type: 'api_token' | 'oauth';
  connection_origin?: string | null;
  broker_installation_id?: string | null;
  cloudflare_sub?: string | null;
  status: string;
  status_message: string | null;
  encrypted_api_token: string | null;
  api_token_iv: string | null;
  encrypted_access_token: string | null;
  access_token_iv: string | null;
  encrypted_refresh_token: string | null;
  refresh_token_iv: string | null;
  key_version: string;
  token_expires_at: string | null;
  oauth_scopes: string | null;
  oauth_subject_email: string | null;
  oauth_connection_id?: string | null;
  authorized_features_json?: string | null;
  requested_scopes_json?: string | null;
  granted_scopes_json?: string | null;
  missing_scopes_json?: string | null;
  requested_capabilities_json?: string | null;
  granted_capabilities_json?: string | null;
  scope_grant_status?: string | null;
  upstream_revocation_status?: string | null;
  upstream_revoked_at?: string | null;
  upstream_revocation_error?: string | null;
  permissions_json: string | null;
  permission_probe_json?: string | null;
  last_permission_check_at?: string | null;
  last_verified_at: string | null;
  last_synced_at: string | null;
  sync_status: string | null;
  sync_error: string | null;
  worker_count: number;
  workers_dev_subdomain?: string | null;
  alias?: string | null;
  labels_json?: string | null;
  account_group?: string | null;
  is_default?: number;
  created_by?: string | null;
  created_at: string;
  updated_at: string;
}

const inFlightTokenRefreshes = new Map<string, Promise<string>>();

function parseStoredScopesList(jsonStr?: string | null, spaceStr?: string | null): string[] {
  if (jsonStr) {
    try {
      const parsed = JSON.parse(jsonStr);
      if (Array.isArray(parsed)) {
        return Array.from(
          new Set(
            parsed.filter((s): s is string => typeof s === 'string' && s.trim().length > 0).map((s) => s.trim())
          )
        );
      }
    } catch {
      // fall through to space-delimited parse
    }
  }
  return parseScopeString(spaceStr);
}

async function verifyBrokerAccountInstallationActive(
  env: WorkerEnv,
  account: CloudflareAccountRow
) {
  if (account.connection_origin !== 'broker') {
    return null;
  }
  if (!account.broker_installation_id) {
    throw new BrokerInstallationError(
      'Broker installation reference is missing or revoked for this account.',
      403,
      'BROKER_INSTALLATION_INACTIVE'
    );
  }
  const resolved = await resolveInstallationCredentials(env, {
    requireVerified: true,
    expectedInstallationId: account.broker_installation_id,
  });
  if (resolved.organizationId && resolved.organizationId !== account.organization_id) {
    throw new BrokerInstallationError(
      'Broker installation is owned by another organization.',
      403,
      'BROKER_OWNERSHIP_FORBIDDEN'
    );
  }
  return resolved;
}

async function performOAuthTokenRefresh(
  env: WorkerEnv,
  account: CloudflareAccountRow
): Promise<string> {
  const encKey = getEncryptionKey(env);

  if (!account.encrypted_refresh_token || !account.refresh_token_iv) {
    await env.DB.prepare(
      `UPDATE cloudflare_accounts SET status = 'expired', status_message = ?, updated_at = ? WHERE id = ?`
    )
      .bind('OAuth token expired and no refresh token is available. Reauthorization required.', new Date().toISOString(), account.id)
      .run();
    throw new Error('OAuth access token expired. Reauthorization required.');
  }

  const refreshToken = await decryptSecretWithEnv(account.encrypted_refresh_token, account.refresh_token_iv, env);

  let nextAccessToken = '';
  let nextRefreshToken: string | null = null;
  let newExpiresAt = account.token_expires_at;
  let grantedScopesJson: string | null = null;

  if (account.connection_origin === 'broker') {
    const brokerCreds = await verifyBrokerAccountInstallationActive(env, account);
    if (!brokerCreds) {
      throw new Error('Broker installation has been revoked.');
    }

    const brokerClient = createBrokerClient(env);
    let refreshed;
    try {
      refreshed = await brokerClient.refreshCloudflareToken(toBrokerCredentials(brokerCreds), {
        refreshToken,
      });
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'OAuth refresh failed');
      const nowIso = new Date().toISOString();
      await env.DB.prepare(
        `UPDATE cloudflare_accounts SET status = 'expired', status_message = ?, updated_at = ?
         WHERE id = ? AND status NOT IN ('disconnected', 'error')`
      )
        .bind(msg, nowIso, account.id)
        .run();
      throw new Error(`OAuth token refresh failed: ${msg}`);
    }

    // Re-check installation and account status AFTER upstream HTTP returns and BEFORE saving tokens
    await verifyBrokerAccountInstallationActive(env, account);
    const latestAcct = await env.DB.prepare(
      `SELECT status FROM cloudflare_accounts WHERE id = ?`
    )
      .bind(account.id)
      .first<{ status: string }>();
    if (!latestAcct || latestAcct.status === 'disconnected' || latestAcct.status === 'error') {
      throw new Error('Broker installation was revoked during token refresh; credential update aborted.');
    }

    nextAccessToken = refreshed.accessToken;
    nextRefreshToken = refreshed.refreshToken ?? null;
    newExpiresAt = refreshed.tokenExpiresAt ?? account.token_expires_at;
    grantedScopesJson = refreshed.grantedScopes ? JSON.stringify(refreshed.grantedScopes) : null;

    const keyVersion = env.ENCRYPTION_KEY_VERSION || 'v1';
    const encAccess = await encryptSecret(nextAccessToken, encKey, keyVersion);
    const encRefresh = nextRefreshToken
      ? await encryptSecret(nextRefreshToken, encKey, keyVersion)
      : null;
    const nowIso = new Date().toISOString();

    await env.DB.prepare(
      `UPDATE cloudflare_accounts SET
        encrypted_access_token = ?,
        access_token_iv = ?,
        encrypted_refresh_token = COALESCE(?, encrypted_refresh_token),
        refresh_token_iv = COALESCE(?, refresh_token_iv),
        token_expires_at = ?,
        granted_scopes_json = COALESCE(?, granted_scopes_json),
        status = 'connected',
        status_message = 'OAuth token refreshed',
        updated_at = ?
      WHERE id = ? AND status != 'disconnected'`
    )
      .bind(
        encAccess.ciphertext,
        encAccess.iv,
        encRefresh?.ciphertext ?? null,
        encRefresh?.iv ?? null,
        newExpiresAt,
        grantedScopesJson,
        nowIso,
        account.id
      )
      .run();

    if (account.oauth_connection_id) {
      await env.DB.prepare(
        `UPDATE cloudflare_oauth_connections SET
          encrypted_access_token = ?,
          access_token_iv = ?,
          encrypted_refresh_token = COALESCE(?, encrypted_refresh_token),
          refresh_token_iv = COALESCE(?, refresh_token_iv),
          token_expires_at = ?,
          status = 'connected',
          status_message = 'OAuth token refreshed',
          last_refreshed_at = ?,
          updated_at = ?
        WHERE id = ? AND organization_id = ?`
      )
        .bind(
          encAccess.ciphertext,
          encAccess.iv,
          encRefresh?.ciphertext ?? null,
          encRefresh?.iv ?? null,
          newExpiresAt,
          nowIso,
          nowIso,
          account.oauth_connection_id,
          account.organization_id
        )
        .run()
        .catch(() => undefined);
    }

    return nextAccessToken;
  }

  const clientId = env.CLOUDFLARE_OAUTH_CLIENT_ID || process.env.CLOUDFLARE_OAUTH_CLIENT_ID;
  const clientSecret = env.CLOUDFLARE_OAUTH_CLIENT_SECRET || process.env.CLOUDFLARE_OAUTH_CLIENT_SECRET || undefined;
  if (!clientId) {
    throw new Error('OAuth client ID is not configured on server to refresh token.');
  }

  const cf = new CloudflareApiClient({ fetchFn: env.fetchImpl });
  let refreshed;
  try {
    refreshed = await cf.refreshOAuthToken({ clientId, clientSecret, refreshToken });
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : 'OAuth refresh failed');
    const nowIso = new Date().toISOString();
    const errStmts: D1PreparedStatementLike[] = [
      env.DB.prepare(
        `UPDATE cloudflare_accounts SET status = 'expired', status_message = ?, updated_at = ? WHERE id = ? AND organization_id = ?`
      ).bind(msg, nowIso, account.id, account.organization_id),
    ];
    if (account.oauth_connection_id) {
      errStmts.push(
        env.DB.prepare(
          `UPDATE cloudflare_oauth_connections SET status = 'expired', status_message = ?, updated_at = ? WHERE id = ? AND organization_id = ?`
        ).bind(msg, nowIso, account.oauth_connection_id, account.organization_id)
      );
    }
    await env.DB.batch(errStmts).catch(() => undefined);
    throw new Error(`OAuth token refresh failed: ${msg}`);
  }

  const previousGrantedScopes = parseStoredScopesList(account.granted_scopes_json, account.oauth_scopes);
  const storedRequestedScopes = parseStoredScopesList(account.requested_scopes_json, null);
  const requestedScopes =
    storedRequestedScopes.length > 0 ? storedRequestedScopes : previousGrantedScopes;

  const scopeResolution = resolveCloudflareTokenScopeResponse({
    providerScope: refreshed.scope,
    requestedScopes,
    previousGrantedScopes,
    omittedFallbackScopes:
      previousGrantedScopes.length > 0 ? previousGrantedScopes : requestedScopes,
  });

  const nowIso = new Date().toISOString();

  if (scopeResolution.failClosed) {
    const errorMessage = formatCloudflareScopeStatusMessage(scopeResolution, 1, { isRefresh: true });
    const failStmts: D1PreparedStatementLike[] = [
      account.oauth_connection_id
        ? env.DB.prepare(
            `UPDATE cloudflare_accounts SET
              status = 'error',
              status_message = ?,
              encrypted_access_token = NULL,
              access_token_iv = NULL,
              encrypted_refresh_token = NULL,
              refresh_token_iv = NULL,
              token_expires_at = NULL,
              oauth_scopes = '',
              requested_scopes_json = ?,
              granted_scopes_json = '[]',
              missing_scopes_json = ?,
              scope_grant_status = ?,
              authorized_features_json = '[]',
              permissions_json = '[]',
              updated_at = ?
            WHERE oauth_connection_id = ? AND organization_id = ? AND status != 'disconnected'`
          ).bind(
            errorMessage,
            JSON.stringify(scopeResolution.requestedScopes),
            JSON.stringify(scopeResolution.missingRequestedScopes),
            scopeResolution.scopeGrantStatus,
            nowIso,
            account.oauth_connection_id,
            account.organization_id
          )
        : env.DB.prepare(
            `UPDATE cloudflare_accounts SET
              status = 'error',
              status_message = ?,
              encrypted_access_token = NULL,
              access_token_iv = NULL,
              encrypted_refresh_token = NULL,
              refresh_token_iv = NULL,
              token_expires_at = NULL,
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
            nowIso,
            account.id,
            account.organization_id
          ),
    ];

    if (account.oauth_connection_id) {
      failStmts.push(
        env.DB.prepare(
          `UPDATE cloudflare_oauth_connections SET
            status = 'error',
            status_message = ?,
            requested_scopes_json = ?,
            granted_scopes_json = '[]',
            encrypted_access_token = NULL,
            access_token_iv = NULL,
            encrypted_refresh_token = NULL,
            refresh_token_iv = NULL,
            token_expires_at = NULL,
            updated_at = ?
          WHERE id = ? AND organization_id = ?`
        ).bind(
          errorMessage,
          JSON.stringify(scopeResolution.requestedScopes),
          nowIso,
          account.oauth_connection_id,
          account.organization_id
        )
      );
    }

    await env.DB.batch(failStmts);

    await recordAuditLog(env, {
      organizationId: account.organization_id,
      actorUserId: account.created_by ?? undefined,
      action: 'cloudflare_integration.refresh_scope_failed',
      resourceType: account.oauth_connection_id ? 'cloudflare_oauth_connection' : 'cloudflare_account',
      resourceId: account.oauth_connection_id || account.id,
      status: 'failure',
      details: {
        accountId: account.id,
        cfAccountId: account.cf_account_id,
        scopeGrantStatus: scopeResolution.scopeGrantStatus,
        provenance: scopeResolution.provenance,
        rejectedProviderScopes: scopeResolution.rejectedProviderScopes,
      },
      knownSecrets: [refreshed.access_token, refreshed.refresh_token || '', refreshToken].filter(Boolean),
    });

    throw new Error(errorMessage);
  }

  nextAccessToken = refreshed.access_token;
  nextRefreshToken = refreshed.refresh_token ?? null;
  newExpiresAt = refreshed.expires_in
    ? new Date(Date.now() + refreshed.expires_in * 1000).toISOString()
    : account.token_expires_at;

  const keyVersion = env.ENCRYPTION_KEY_VERSION || 'v1';
  const encAccess = await encryptSecret(nextAccessToken, encKey, keyVersion);
  const encRefresh = nextRefreshToken
    ? await encryptSecret(nextRefreshToken, encKey, keyVersion)
    : null;
  const featureEval = evaluateGrantedFeatureAccess(scopeResolution.effectiveGrantedScopes);
  const refreshStatusMessage = formatCloudflareScopeStatusMessage(scopeResolution, 1, {
    isRefresh: true,
  });

  const successStmts: D1PreparedStatementLike[] = [
    account.oauth_connection_id
      ? env.DB.prepare(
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
            updated_at = ?
          WHERE oauth_connection_id = ? AND organization_id = ? AND status != 'disconnected'`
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
          nowIso,
          account.oauth_connection_id,
          account.organization_id
        )
      : env.DB.prepare(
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
          nowIso,
          account.id,
          account.organization_id
        ),
  ];

  if (account.oauth_connection_id) {
    successStmts.push(
      env.DB.prepare(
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
        nowIso,
        nowIso,
        account.oauth_connection_id,
        account.organization_id
      )
    );
  }

  await env.DB.batch(successStmts);

  await recordAuditLog(env, {
    organizationId: account.organization_id,
    actorUserId: account.created_by ?? undefined,
    action: 'cloudflare_integration.refreshed',
    resourceType: account.oauth_connection_id ? 'cloudflare_oauth_connection' : 'cloudflare_account',
    resourceId: account.oauth_connection_id || account.id,
    status: 'success',
    details: {
      accountId: account.id,
      cfAccountId: account.cf_account_id,
      scopeGrantStatus: scopeResolution.scopeGrantStatus,
      provenance: scopeResolution.provenance,
      scopeConfirmedByProvider: scopeResolution.scopeConfirmedByProvider,
      grantedScopeCount: scopeResolution.effectiveGrantedScopes.length,
      missingRequestedScopes: scopeResolution.missingRequestedScopes,
      extraGrantedScopes: scopeResolution.extraGrantedScopes,
      rejectedProviderScopes: scopeResolution.rejectedProviderScopes,
    },
    knownSecrets: [nextAccessToken, nextRefreshToken || '', refreshToken].filter(Boolean),
  });

  return nextAccessToken;
}

/**
 * Resolves a valid Cloudflare Bearer token on the backend only.
 * Never returns credentials to browser clients.
 * Refreshes OAuth access tokens automatically when within 2 minutes of expiry.
 */
export async function resolveAccountToken(
  env: WorkerEnv,
  account: CloudflareAccountRow
): Promise<string> {
  getEncryptionKey(env);

  if (account.auth_type === 'api_token') {
    if (!account.encrypted_api_token || !account.api_token_iv) {
      throw new Error('Encrypted API token is missing for this account');
    }
    return decryptSecretWithEnv(account.encrypted_api_token, account.api_token_iv, env);
  }

  // OAuth token path
  if (account.status === 'disconnected') {
    throw new Error('OAuth account has been disconnected. Reauthorization required.');
  }
  if (
    account.status === 'error' &&
    (account.scope_grant_status === 'explicit_empty_unconfirmed' ||
      account.scope_grant_status === 'invalid_provider_scope' ||
      !account.encrypted_access_token ||
      !account.access_token_iv)
  ) {
    throw new Error(
      account.status_message || 'OAuth account scopes are unconfirmed or invalid. Reauthorization required.'
    );
  }

  if (account.connection_origin === 'broker') {
    await verifyBrokerAccountInstallationActive(env, account);
  }

  if (account.oauth_connection_id) {
    const conn = await env.DB.prepare(
      `SELECT status FROM cloudflare_oauth_connections WHERE id = ? AND organization_id = ?`
    )
      .bind(account.oauth_connection_id, account.organization_id)
      .first<{ status: string }>()
      .catch(() => null);
    if (conn && (conn.status === 'revoked' || conn.status === 'disconnected' || conn.status === 'error')) {
      throw new Error(`Cloudflare OAuth connection is ${conn.status}. Reauthorization required.`);
    }
  }

  if (!account.encrypted_access_token || !account.access_token_iv) {
    throw new Error('OAuth access token is missing for this account');
  }

  const expiresSoon =
    account.token_expires_at &&
    new Date(account.token_expires_at).getTime() - Date.now() < 2 * 60 * 1000;

  if (!expiresSoon) {
    return decryptSecretWithEnv(account.encrypted_access_token, account.access_token_iv, env);
  }

  const existingFlight = inFlightTokenRefreshes.get(account.id);
  if (existingFlight) {
    return existingFlight;
  }

  const refreshPromise = performOAuthTokenRefresh(env, account).finally(() => {
    if (inFlightTokenRefreshes.get(account.id) === refreshPromise) {
      inFlightTokenRefreshes.delete(account.id);
    }
  });
  inFlightTokenRefreshes.set(account.id, refreshPromise);
  return refreshPromise;
}

/**
 * Strips any encrypted credential columns before returning account records to the browser.
 */
export function sanitizeAccountForClient(row: CloudflareAccountRow) {
  let labels: string[] = [];
  try {
    labels = row.labels_json ? (JSON.parse(row.labels_json) as string[]) : [];
    if (!Array.isArray(labels)) labels = [];
  } catch {
    labels = [];
  }

  let permissions: string[] = [];
  try {
    permissions = row.permissions_json ? (JSON.parse(row.permissions_json) as string[]) : [];
    if (!Array.isArray(permissions)) permissions = [];
  } catch {
    permissions = [];
  }

  let tokenHealth: 'healthy' | 'expiring_soon' | 'expired' | 'error' | 'unknown' = 'unknown';
  if (row.status === 'expired') {
    tokenHealth = 'expired';
  } else if (row.status === 'error' || row.status === 'disconnected') {
    tokenHealth = 'error';
  } else if (row.status === 'connected') {
    if (row.token_expires_at) {
      const msLeft = new Date(row.token_expires_at).getTime() - Date.now();
      if (msLeft <= 0) tokenHealth = 'expired';
      else if (msLeft < 24 * 60 * 60 * 1000) tokenHealth = 'expiring_soon';
      else tokenHealth = 'healthy';
    } else {
      tokenHealth = 'healthy';
    }
  }

  const parseStringArray = (raw?: string | null): string[] => {
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string') : [];
    } catch {
      return [];
    }
  };

  let permissionProbe: unknown = null;
  if (row.permission_probe_json) {
    try {
      permissionProbe = JSON.parse(row.permission_probe_json);
    } catch {
      permissionProbe = null;
    }
  }

  const requestedScopes = parseStringArray(row.requested_scopes_json);
  const hasExplicitGrantedJson =
    typeof row.granted_scopes_json === 'string' && row.granted_scopes_json.trim().length > 0;
  const parsedGrantedScopes = parseStringArray(row.granted_scopes_json);
  const grantedScopes = hasExplicitGrantedJson
    ? parsedGrantedScopes
    : row.auth_type === 'oauth'
      ? parseScopeString(row.oauth_scopes)
      : [];
  const missingScopes = parseStringArray(row.missing_scopes_json);
  const isDirectOAuth = row.auth_type === 'oauth' && row.connection_origin !== 'broker';
  const scopeMeta = isDirectOAuth
    ? deriveScopeGrantMetadata({
        storedScopeGrantStatus: row.scope_grant_status,
        status: row.status,
        statusMessage: row.status_message,
        requestedScopes: requestedScopes.length > 0 ? requestedScopes : grantedScopes,
        grantedScopes,
        missingScopes,
      })
    : null;

  return {
    id: row.id,
    organizationId: row.organization_id,
    accountName: row.account_name,
    alias: row.alias ?? null,
    labels,
    accountGroup: row.account_group ?? null,
    isDefault: Boolean(row.is_default),
    cfAccountId: row.cf_account_id,
    cfAccountType: row.cf_account_type,
    authType: row.auth_type,
    connectionOrigin: row.connection_origin ?? (row.auth_type === 'api_token' ? 'api_token' : 'direct'),
    brokerInstallationId: row.broker_installation_id ?? null,
    cloudflareSub: row.cloudflare_sub ?? null,
    status: row.status,
    statusMessage: row.status_message,
    tokenHealth,
    keyVersion: row.key_version,
    tokenExpiresAt: row.token_expires_at,
    oauthScopes: row.oauth_scopes,
    oauthSubjectEmail: row.oauth_subject_email,
    requestedScopes,
    grantedScopes,
    missingScopes: scopeMeta ? scopeMeta.missingRequestedScopes : missingScopes,
    missingRequestedScopes: scopeMeta ? scopeMeta.missingRequestedScopes : missingScopes,
    requestedCapabilities: parseStringArray(row.requested_capabilities_json),
    grantedCapabilities: parseStringArray(row.granted_capabilities_json),
    scopeGrantStatus: scopeMeta ? scopeMeta.scopeGrantStatus : (row.scope_grant_status ?? null),
    scopeResponseProvenance: scopeMeta ? scopeMeta.scopeResponseProvenance : undefined,
    scopeConfirmedByProvider: scopeMeta ? scopeMeta.scopeConfirmedByProvider : undefined,
    needsUserAttention: scopeMeta ? scopeMeta.needsUserAttention : false,
    upstreamRevocationStatus: row.upstream_revocation_status ?? null,
    upstreamRevokedAt: row.upstream_revoked_at ?? null,
    upstreamRevocationError: row.upstream_revocation_error ?? null,
    permissionProbe,
    lastPermissionCheckAt: row.last_permission_check_at ?? null,
    permissions,
    lastVerifiedAt: row.last_verified_at,
    lastSyncedAt: row.last_synced_at,
    syncStatus: row.sync_status,
    syncError: row.sync_error,
    workerCount: row.worker_count,
    workersDevSubdomain: row.workers_dev_subdomain ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}
