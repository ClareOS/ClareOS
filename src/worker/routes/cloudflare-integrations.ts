import { Hono, type Context } from 'hono';
import { getCookie } from 'hono/cookie';
import { z } from 'zod';
import {
  CLOUDFLARE_OAUTH_FEATURES,
  CLOUDFLARE_OAUTH_OPENID_CONFIG_URL,
  evaluateGrantedFeatureAccess,
  parseScopeString,
  resolveCloudflareFeatureScopes,
} from '../../integrations/cloudflare/oauth';
import {
  CLOUDFLARE_OAUTH_AUTH_URL,
  CLOUDFLARE_OAUTH_REVOKE_URL,
  CLOUDFLARE_OAUTH_TOKEN_URL,
  CLOUDFLARE_OAUTH_USERINFO_URL,
  CloudflareApiClient,
  CloudflareApiException,
} from '../cloudflare-api';
import { sha256Hex, redactSecrets, generateUuid, generateSecureToken, generatePkcePair, encryptSecret } from '../crypto';
import { ensureD1SchemaBootstrapped } from '../d1-bootstrap';
import {
  authMiddleware,
  checkRateLimit,
  decryptSecretWithEnv,
  getClientIp,
  getEncryptionKey,
  isProductionRuntime,
  recordAuditLog,
  requirePermission,
  requireVerifiedEmail,
} from '../security';
import { setNoncedHtmlSecurityHeaders } from '../security-headers';
import { getAllowedHosts, isHostAllowed, resolveCanonicalAppBaseUrl } from '../trusted-proxy';
import type { AppVariables, WorkerEnv } from '../types';

const cloudflareIntegrationsRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

export const CLOUDFLARE_INTEGRATIONS_CALLBACK_PATH = '/api/integrations/cloudflare/callback';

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

function sanitizeConnectionForClient(row: CloudflareOAuthConnectionRow) {
  const requestedScopes = safeJsonParseArray<string>(row.requested_scopes_json);
  const grantedScopes = safeJsonParseArray<string>(row.granted_scopes_json);
  const requestedFeatures = safeJsonParseArray<string>(row.requested_features_json);
  const authorizedAccountIds = safeJsonParseArray<string>(row.authorized_account_ids_json);
  const authorizedAccounts = safeJsonParseArray<AuthorizedAccountSummary>(row.authorized_accounts_json);
  const featureEval = evaluateGrantedFeatureAccess(grantedScopes);

  return {
    id: row.id,
    organizationId: row.organization_id,
    userId: row.user_id,
    provider: row.provider,
    authMethod: row.auth_method,
    status: row.status,
    statusMessage: row.status_message,
    tokenHealth: computeTokenHealth(row.status, row.token_expires_at),
    subjectId: row.subject_id,
    subjectEmail: row.subject_email,
    subjectName: row.subject_name,
    requestedScopes,
    grantedScopes,
    requestedFeatures,
    grantedFeatures: featureEval.grantedFeatures,
    missingFeatures: featureEval.missingFeatures,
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
  scopes: z.array(z.string()).optional(),
  redirectUri: z.string().url().optional(),
  mode: z.enum(['json', 'redirect']).optional(),
  responseMode: z.enum(['popup', 'redirect']).optional(),
  connectionId: z.string().uuid().optional(),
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
  const defaultScopeResolution = resolveCloudflareFeatureScopes({
    configuredDefaultScopes: c.env.CLOUDFLARE_OAUTH_SCOPES || process.env.CLOUDFLARE_OAUTH_SCOPES,
  });

  const rows = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_oauth_connections
     WHERE user_id = ? AND organization_id = ?
     ORDER BY created_at DESC`
  )
    .bind(auth.userId, auth.organizationId)
    .all<CloudflareOAuthConnectionRow>();

  const connections = rows.results.map(sanitizeConnectionForClient);
  const activeConnections = connections.filter((conn) => conn.status === 'connected' || conn.status === 'expired');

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
    defaultFeatures: defaultScopeResolution.featureIds,
    defaultScopes: defaultScopeResolution.scopes,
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
      return c.json({ error: 'Invalid OAuth connect request', issues: parsed.error.flatten() }, 400);
    }
    input = parsed.data;
  } else {
    const featuresQuery = (c.req.query('features') || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const scopesQuery = (c.req.query('scopes') || '')
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const modeParam = c.req.query('mode');
    const responseModeParam = c.req.query('responseMode');
    const redirectUriParam = c.req.query('redirectUri');
    const connectionIdParam = c.req.query('connectionId');

    input = {
      features: featuresQuery.length > 0 ? featuresQuery : undefined,
      scopes: scopesQuery.length > 0 ? scopesQuery : undefined,
      redirectUri: redirectUriParam || undefined,
      mode: modeParam === 'json' || modeParam === 'redirect' ? modeParam : undefined,
      responseMode: responseModeParam === 'popup' || responseModeParam === 'redirect' ? responseModeParam : undefined,
      connectionId: connectionIdParam || undefined,
    };
  }

  let redirectUri: string;
  try {
    redirectUri = resolveIntegrationRedirectUri(c, input.redirectUri);
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : 'Invalid OAuth redirectUri' }, 400);
  }

  if (input.connectionId) {
    const owned = await c.env.DB.prepare(
      `SELECT id FROM cloudflare_oauth_connections WHERE id = ? AND user_id = ? AND organization_id = ?`
    )
      .bind(input.connectionId, auth.userId, auth.organizationId)
      .first<{ id: string }>();
    if (!owned) {
      return c.json({ error: 'Cloudflare OAuth connection not found' }, 404);
    }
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

  const scopeResolution = resolveCloudflareFeatureScopes({
    featureIds: input.features,
    extraScopes: input.scopes,
    configuredDefaultScopes: c.env.CLOUDFLARE_OAUTH_SCOPES || process.env.CLOUDFLARE_OAUTH_SCOPES,
  });

  const state = generateSecureToken(32);
  const stateHash = sha256Hex(state);
  const pkce = await generatePkcePair();
  const encKey = getEncryptionKey(c.env);
  const encVerifier = await encryptSecret(pkce.codeVerifier, encKey, c.env.ENCRYPTION_KEY_VERSION || 'v1');
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 10 * 60 * 1000).toISOString();
  const responseMode = input.responseMode || (input.mode === 'redirect' ? 'redirect' : 'popup');

  await c.env.DB.prepare(
    `INSERT INTO oauth_states (
      id, organization_id, user_id, state_hash, code_verifier_encrypted,
      code_verifier_iv, redirect_uri, scopes, expires_at, created_at,
      flow_source, requested_features_json, select_accounts, response_mode, target_connection_id
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'integrations', ?, 0, ?, ?)`
  )
    .bind(
      generateUuid(),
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
      features: scopeResolution.featureIds,
      scopes: scopeResolution.scopes,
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
      features: scopeResolution.featureIds,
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

async function resolveOptionalSessionIdentity(
  c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>
): Promise<{ userId: string; organizationId: string } | null> {
  const rawToken = getCookie(c, 'wm_session');
  if (!rawToken) return null;
  const tokenHash = sha256Hex(rawToken);
  const nowIso = new Date().toISOString();
  const sessionRow = await c.env.DB.prepare(
    `SELECT user_id, organization_id
     FROM sessions
     WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?`
  )
    .bind(tokenHash, nowIso)
    .first<{ user_id: string; organization_id: string }>();
  if (!sessionRow) return null;
  return { userId: sessionRow.user_id, organizationId: sessionRow.organization_id };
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
  }) => {
    const safeMsg = escapeHtml(options.message);
    const payload = safeJsonForInlineScript({
      type: 'CLOUDFLARE_OAUTH_RESULT',
      oauthEvent: options.success ? 'OAUTH_AUTH_SUCCESS' : 'OAUTH_AUTH_ERROR',
      success: options.success,
      message: options.message,
      connectionId: options.connectionId ?? null,
      accountsConnected: options.accountsConnected ?? 0,
    });
    const legacyPayload = safeJsonForInlineScript({
      type: options.success ? 'OAUTH_AUTH_SUCCESS' : 'OAUTH_AUTH_ERROR',
      message: options.message,
      connectionId: options.connectionId ?? null,
      accountsConnected: options.accountsConnected ?? 0,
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
    c.status((options.status ?? (options.success ? 200 : 400)) as 200 | 400 | 403);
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

  // If browser sent an active ClareOS session cookie, verify it matches the state owner before consuming state
  const activeSession = await resolveOptionalSessionIdentity(c);
  if (
    activeSession &&
    (activeSession.userId !== existingState.user_id || activeSession.organizationId !== existingState.organization_id)
  ) {
    return renderCallbackResult({
      success: false,
      message: 'OAuth callback session mismatch. Please restart the connection flow from your active ClareOS session.',
      status: 403,
      responseMode: existingState.response_mode || 'popup',
    });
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

  // Immediately scrub encrypted verifier after reading so it cannot be decrypted again
  const codeVerifier = await decryptSecretWithEnv(
    consumedRow.code_verifier_encrypted,
    consumedRow.code_verifier_iv,
    c.env
  );
  await c.env.DB.prepare(`UPDATE oauth_states SET code_verifier_encrypted = '[CONSUMED]' WHERE id = ?`)
    .bind(consumedRow.id)
    .run();

  const creds = getOAuthClientCredentials(c.env);
  if (!creds.configured) {
    return renderCallbackResult({
      success: false,
      message: 'Cloudflare OAuth client ID is not configured on the server.',
      status: 400,
      responseMode: consumedRow.response_mode || 'popup',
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

    const requestedScopes = parseScopeString(consumedRow.scopes);
    const grantedScopes = parseScopeString(tokenRes.scope || consumedRow.scopes);
    const featureEval = evaluateGrantedFeatureAccess(grantedScopes);
    const requestedFeatures = safeJsonParseArray<string>(consumedRow.requested_features_json);

    const authorizedAccountSummaries: AuthorizedAccountSummary[] = accounts.map((acct) => ({
      id: acct.id,
      name: acct.name || acct.id,
      type: acct.type ?? null,
    }));
    const authorizedAccountIds = authorizedAccountSummaries.map((a) => a.id);

    // Determine connection ID: update target connection (if upgrading scopes) or same subject connection, or create new
    let connectionId: string | null = null;
    if (consumedRow.target_connection_id) {
      const targetRow = await c.env.DB.prepare(
        `SELECT id FROM cloudflare_oauth_connections WHERE id = ? AND user_id = ? AND organization_id = ?`
      )
        .bind(consumedRow.target_connection_id, consumedRow.user_id, consumedRow.organization_id)
        .first<{ id: string }>();
      if (targetRow) {
        connectionId = targetRow.id;
      }
    }

    if (!connectionId && userInfo.sub) {
      const existingBySubject = await c.env.DB.prepare(
        `SELECT id FROM cloudflare_oauth_connections
         WHERE user_id = ? AND organization_id = ? AND subject_id = ?
         ORDER BY created_at DESC LIMIT 1`
      )
        .bind(consumedRow.user_id, consumedRow.organization_id, userInfo.sub)
        .first<{ id: string }>();
      if (existingBySubject) {
        connectionId = existingBySubject.id;
      }
    }

    const syncTimestamp = new Date().toISOString();
    if (connectionId) {
      await c.env.DB.prepare(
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
      )
        .bind(
          creds.authMethod,
          `Connected ${authorizedAccountSummaries.length} Cloudflare account(s) via OAuth 2.0 PKCE`,
          userInfo.sub ?? null,
          userInfo.email ?? null,
          userInfo.name ?? null,
          JSON.stringify(requestedScopes),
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
        .run();
    } else {
      connectionId = generateUuid();
      await c.env.DB.prepare(
        `INSERT INTO cloudflare_oauth_connections (
          id, organization_id, user_id, provider, auth_method, status, status_message,
          subject_id, subject_email, subject_name,
          requested_scopes_json, granted_scopes_json, requested_features_json,
          authorized_account_ids_json, authorized_accounts_json,
          encrypted_access_token, access_token_iv, encrypted_refresh_token, refresh_token_iv,
          key_version, token_expires_at, redirect_uri,
          connected_at, last_synced_at, created_at, updated_at
        ) VALUES (?, ?, ?, 'cloudflare', ?, 'connected', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
        .bind(
          connectionId,
          consumedRow.organization_id,
          consumedRow.user_id,
          creds.authMethod,
          `Connected ${authorizedAccountSummaries.length} Cloudflare account(s) via OAuth 2.0 PKCE`,
          userInfo.sub ?? null,
          userInfo.email ?? null,
          userInfo.name ?? null,
          JSON.stringify(requestedScopes),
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
        .run();
    }

    // Reconcile cloudflare_accounts linked to this connection: disconnect any previously linked account no longer consented
    const previouslyLinked = await c.env.DB.prepare(
      `SELECT id, cf_account_id FROM cloudflare_accounts WHERE organization_id = ? AND oauth_connection_id = ?`
    )
      .bind(consumedRow.organization_id, connectionId)
      .all<{ id: string; cf_account_id: string }>();

    const grantedIdSet = new Set(authorizedAccountIds);
    for (const prev of previouslyLinked.results) {
      if (!grantedIdSet.has(prev.cf_account_id)) {
        await c.env.DB.prepare(
          `UPDATE cloudflare_accounts SET
            status = 'disconnected',
            status_message = 'Cloudflare account removed from OAuth consent grant',
            encrypted_access_token = NULL,
            access_token_iv = NULL,
            encrypted_refresh_token = NULL,
            refresh_token_iv = NULL,
            updated_at = ?
          WHERE id = ? AND organization_id = ?`
        )
          .bind(syncTimestamp, prev.id, consumedRow.organization_id)
          .run();
      }
    }

    // Upsert ONLY explicitly authorized Cloudflare accounts
    for (const acct of authorizedAccountSummaries) {
      const existingAcct = await c.env.DB.prepare(
        `SELECT id FROM cloudflare_accounts WHERE organization_id = ? AND cf_account_id = ?`
      )
        .bind(consumedRow.organization_id, acct.id)
        .first<{ id: string }>();

      const acctId = existingAcct?.id || generateUuid();
      if (existingAcct) {
        await c.env.DB.prepare(
          `UPDATE cloudflare_accounts SET
            account_name = ?,
            cf_account_type = ?,
            auth_type = 'oauth',
            status = 'connected',
            status_message = 'Connected via Cloudflare OAuth 2.0 (PKCE)',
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
            granted_scopes_json = ?,
            authorized_features_json = ?,
            permissions_json = ?,
            last_verified_at = ?,
            last_synced_at = ?,
            updated_at = ?
          WHERE id = ? AND organization_id = ?`
        )
          .bind(
            acct.name,
            acct.type,
            encAccess.ciphertext,
            encAccess.iv,
            encRefresh?.ciphertext ?? null,
            encRefresh?.iv ?? null,
            keyVersion,
            tokenExpiresAt,
            grantedScopes.join(' '),
            userInfo.email ?? null,
            consumedRow.redirect_uri,
            connectionId,
            JSON.stringify(grantedScopes),
            JSON.stringify(featureEval.grantedFeatures),
            JSON.stringify(grantedScopes),
            syncTimestamp,
            syncTimestamp,
            syncTimestamp,
            acctId,
            consumedRow.organization_id
          )
          .run();
      } else {
        await c.env.DB.prepare(
          `INSERT INTO cloudflare_accounts (
            id, organization_id, account_name, cf_account_id, cf_account_type,
            auth_type, status, status_message,
            encrypted_access_token, access_token_iv,
            encrypted_refresh_token, refresh_token_iv,
            key_version, token_expires_at, oauth_scopes, oauth_subject_email,
            oauth_redirect_uri, oauth_connection_id, granted_scopes_json, authorized_features_json,
            permissions_json, last_verified_at, last_synced_at, created_by, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, 'oauth', 'connected', 'Connected via Cloudflare OAuth 2.0 (PKCE)', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
          .bind(
            acctId,
            consumedRow.organization_id,
            acct.name,
            acct.id,
            acct.type,
            encAccess.ciphertext,
            encAccess.iv,
            encRefresh?.ciphertext ?? null,
            encRefresh?.iv ?? null,
            keyVersion,
            tokenExpiresAt,
            grantedScopes.join(' '),
            userInfo.email ?? null,
            consumedRow.redirect_uri,
            connectionId,
            JSON.stringify(grantedScopes),
            JSON.stringify(featureEval.grantedFeatures),
            JSON.stringify(grantedScopes),
            syncTimestamp,
            syncTimestamp,
            consumedRow.user_id,
            syncTimestamp,
            syncTimestamp
          )
          .run();
      }
    }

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
        grantedScopes,
        grantedFeatures: featureEval.grantedFeatures,
      },
    });

    return renderCallbackResult({
      success: true,
      message: `Connected ${authorizedAccountSummaries.length} explicitly authorized Cloudflare account(s).`,
      status: 200,
      responseMode: consumedRow.response_mode || 'popup',
      connectionId,
      accountsConnected: authorizedAccountSummaries.length,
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

    const connections = connRows.results.map(sanitizeConnectionForClient);
    const accounts = connections
      .filter((conn) => conn.status === 'connected' || conn.status === 'expired')
      .flatMap((conn) =>
        conn.authorizedAccounts.map((acct) => ({
          connectionId: conn.id,
          cfAccountId: acct.id,
          accountName: acct.name,
          accountType: acct.type,
          status: conn.status,
          tokenHealth: conn.tokenHealth,
          grantedScopes: conn.grantedScopes,
          grantedFeatures: conn.grantedFeatures,
          missingFeatures: conn.missingFeatures,
          subjectEmail: conn.subjectEmail,
          connectedAt: conn.connectedAt,
          lastSyncedAt: conn.lastSyncedAt,
          tokenExpiresAt: conn.tokenExpiresAt,
        }))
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

    try {
      const refreshed = await cf.refreshOAuthToken({
        clientId: creds.clientId,
        clientSecret: creds.clientSecret,
        refreshToken,
      });

      const encKey = getEncryptionKey(c.env);
      const keyVersion = c.env.ENCRYPTION_KEY_VERSION || 'v1';
      const encAccess = await encryptSecret(refreshed.access_token, encKey, keyVersion);
      const encRefresh = refreshed.refresh_token
        ? await encryptSecret(refreshed.refresh_token, encKey, keyVersion)
        : null;

      const tokenExpiresAt = refreshed.expires_in
        ? new Date(Date.now() + refreshed.expires_in * 1000).toISOString()
        : conn.token_expires_at;
      const grantedScopes = refreshed.scope
        ? parseScopeString(refreshed.scope)
        : safeJsonParseArray<string>(conn.granted_scopes_json);
      const featureEval = evaluateGrantedFeatureAccess(grantedScopes);

      await c.env.DB.prepare(
        `UPDATE cloudflare_oauth_connections SET
          status = 'connected',
          status_message = 'OAuth access token refreshed',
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
        WHERE id = ? AND user_id = ? AND organization_id = ?`
      )
        .bind(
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
        )
        .run();

      await c.env.DB.prepare(
        `UPDATE cloudflare_accounts SET
          status = 'connected',
          status_message = 'OAuth token refreshed',
          encrypted_access_token = ?,
          access_token_iv = ?,
          encrypted_refresh_token = COALESCE(?, encrypted_refresh_token),
          refresh_token_iv = COALESCE(?, refresh_token_iv),
          key_version = ?,
          token_expires_at = ?,
          oauth_scopes = ?,
          granted_scopes_json = ?,
          authorized_features_json = ?,
          last_verified_at = ?,
          updated_at = ?
        WHERE oauth_connection_id = ? AND organization_id = ?`
      )
        .bind(
          encAccess.ciphertext,
          encAccess.iv,
          encRefresh?.ciphertext ?? null,
          encRefresh?.iv ?? null,
          keyVersion,
          tokenExpiresAt,
          grantedScopes.join(' '),
          JSON.stringify(grantedScopes),
          JSON.stringify(featureEval.grantedFeatures),
          nowIso,
          nowIso,
          conn.id,
          auth.organizationId
        )
        .run();

      const updated = await c.env.DB.prepare(
        `SELECT * FROM cloudflare_oauth_connections WHERE id = ? AND user_id = ? AND organization_id = ?`
      )
        .bind(conn.id, auth.userId, auth.organizationId)
        .first<CloudflareOAuthConnectionRow>();

      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'cloudflare_integration.refreshed',
        resourceType: 'cloudflare_oauth_connection',
        resourceId: conn.id,
        status: 'success',
        ipAddress: getClientIp(c),
        details: { authMethod: creds.authMethod },
      });

      return c.json({
        success: true,
        connection: updated ? sanitizeConnectionForClient(updated) : null,
      });
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'OAuth refresh failed');
      const isAuthFailure =
        err instanceof CloudflareApiException && (err.status === 400 || err.status === 401 || err.status === 403);
      const nextStatus = isAuthFailure ? 'expired' : 'error';

      await c.env.DB.prepare(
        `UPDATE cloudflare_oauth_connections
         SET status = ?, status_message = ?, updated_at = ?
         WHERE id = ? AND user_id = ? AND organization_id = ?`
      )
        .bind(nextStatus, msg, nowIso, conn.id, auth.userId, auth.organizationId)
        .run();

      if (isAuthFailure) {
        await c.env.DB.prepare(
          `UPDATE cloudflare_accounts
           SET status = 'expired', status_message = ?, updated_at = ?
           WHERE oauth_connection_id = ? AND organization_id = ?`
        )
          .bind(msg, nowIso, conn.id, auth.organizationId)
          .run();
      }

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

    await c.env.DB.prepare(
      `UPDATE cloudflare_oauth_connections SET
        status = 'disconnected',
        status_message = 'Disconnected locally from ClareOS. Existing Cloudflare authorization was not revoked.',
        encrypted_access_token = NULL,
        access_token_iv = NULL,
        encrypted_refresh_token = NULL,
        refresh_token_iv = NULL,
        disconnected_at = ?,
        updated_at = ?
      WHERE id = ? AND user_id = ? AND organization_id = ?`
    )
      .bind(nowIso, nowIso, conn.id, auth.userId, auth.organizationId)
      .run();

    await c.env.DB.prepare(
      `UPDATE cloudflare_accounts SET
        status = 'disconnected',
        status_message = 'Disconnected locally from ClareOS',
        encrypted_access_token = NULL,
        access_token_iv = NULL,
        encrypted_refresh_token = NULL,
        refresh_token_iv = NULL,
        updated_at = ?
      WHERE oauth_connection_id = ? AND organization_id = ?`
    )
      .bind(nowIso, conn.id, auth.organizationId)
      .run();

    const updated = await c.env.DB.prepare(
      `SELECT * FROM cloudflare_oauth_connections WHERE id = ? AND user_id = ? AND organization_id = ?`
    )
      .bind(conn.id, auth.userId, auth.organizationId)
      .first<CloudflareOAuthConnectionRow>();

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
      connection: updated ? sanitizeConnectionForClient(updated) : null,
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

    await c.env.DB.prepare(
      `UPDATE cloudflare_oauth_connections SET
        status = 'revoked',
        status_message = ?,
        encrypted_access_token = NULL,
        access_token_iv = NULL,
        encrypted_refresh_token = NULL,
        refresh_token_iv = NULL,
        revoked_at = ?,
        updated_at = ?
      WHERE id = ? AND user_id = ? AND organization_id = ?`
    )
      .bind(statusMessage, nowIso, nowIso, conn.id, auth.userId, auth.organizationId)
      .run();

    await c.env.DB.prepare(
      `UPDATE cloudflare_accounts SET
        status = 'disconnected',
        status_message = 'Cloudflare OAuth authorization revoked',
        encrypted_access_token = NULL,
        access_token_iv = NULL,
        encrypted_refresh_token = NULL,
        refresh_token_iv = NULL,
        updated_at = ?
      WHERE oauth_connection_id = ? AND organization_id = ?`
    )
      .bind(nowIso, conn.id, auth.organizationId)
      .run();

    const updated = await c.env.DB.prepare(
      `SELECT * FROM cloudflare_oauth_connections WHERE id = ? AND user_id = ? AND organization_id = ?`
    )
      .bind(conn.id, auth.userId, auth.organizationId)
      .first<CloudflareOAuthConnectionRow>();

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
      connection: updated ? sanitizeConnectionForClient(updated) : null,
    });
  }
);

export { cloudflareIntegrationsRoutes };
