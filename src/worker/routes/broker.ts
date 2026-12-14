import { Hono, type Context } from 'hono';
import { getCookie } from 'hono/cookie';
import { z } from 'zod';
import {
  BrokerClientError,
  type BrokerRedeemedPayload,
} from '../../integrations/clareos-auth/broker-client';
import { resolveRequestedBrokerScopes } from '../../integrations/clareos-auth/scopes';
import { probeAccountPermissions } from '../../integrations/cloudflare/permissions';
import { CloudflareApiClient } from '../cloudflare-api';
import {
  constantTimeEqual,
  encryptSecret,
  generatePkcePair,
  generateSecureToken,
  generateUuid,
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
  requireRole,
  requireVerifiedEmail,
} from '../security';
import { setNoncedHtmlSecurityHeaders } from '../security-headers';
import {
  BROKER_CALLBACK_PATH,
  BROKER_WELL_KNOWN_PATH,
  BrokerInstallationError,
  acquireBrokerRotationLock,
  assertOriginAvailableForRegistration,
  createBrokerClient,
  deactivateBrokerInstallation,
  getBrokerIntegrationStatus,
  getWellKnownVerificationDocument,
  isBrokerIntegrationEnabled,
  markInstallationVerified,
  recoverBrokerInstallationSecret,
  releaseBrokerRotationLock,
  resolveInstallationCredentials,
  resolveInstallationUrls,
  saveRegisteredInstallation,
  toBrokerCredentials,
  updateRotatedInstallationSecret,
} from '../services/broker-installation';
import { sanitizeAccountForClient, type CloudflareAccountRow } from '../services/credentials';
import type { AppVariables, WorkerEnv } from '../types';

const brokerRoutes = new Hono<{ Bindings: WorkerEnv; Variables: AppVariables }>();

const BROKER_BINDING_COOKIE_NAME = 'clareos_broker_bind';

const registerInstallationSchema = z
  .object({
    label: z.string().trim().min(1).max(120).optional(),
  })
  .optional();

const verifyDomainSchema = z
  .object({
    method: z.enum(['http_well_known', 'dns_txt']).default('http_well_known'),
  })
  .optional();

const recoverSecretSchema = z
  .object({
    mode: z.enum(['restore_previous', 'set_secret']).default('restore_previous'),
    secret: z.string().trim().min(16).max(512).optional(),
  })
  .strict()
  .refine((v) => v.mode !== 'set_secret' || Boolean(v.secret && v.secret.length >= 16), {
    message: 'Secret must be at least 16 characters when mode is set_secret',
  });

const deactivateInstallationSchema = z
  .object({
    reason: z.string().trim().max(300).optional(),
    confirm: z.literal(true).optional().default(true),
  })
  .optional();

const brokerOAuthStartSchema = z
  .object({
    purpose: z
      .enum(['login', 'connect_account', 'reconnect', 'upgrade_scopes'])
      .optional()
      .default('connect_account'),
    accountId: z.string().uuid().optional(),
    preset: z.enum(['minimal', 'workers_core', 'full_workspace']).optional(),
    scopes: z.array(z.string().trim().min(1).max(128)).max(60).optional(),
    confirmHighRisk: z.boolean().optional(),
    selectAccounts: z.boolean().optional().default(true),
    redirectAfter: z.string().trim().max(256).optional(),
  })
  .superRefine((val, ctx) => {
    if ((val.purpose === 'reconnect' || val.purpose === 'upgrade_scopes') && !val.accountId) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['accountId'],
        message: 'accountId is required when reconnecting or upgrading scopes for an existing Cloudflare account.',
      });
    }
  });

const brokerOAuthConfirmSchema = z.object({
  pendingToken: z.string().min(16).max(256),
  selectedCfAccountIds: z.array(z.string().min(8).max(64)).min(1).max(50),
  targetAccountId: z.string().uuid().optional(),
});

function buildBrowserBindingCookie(value: string, isProd: boolean, maxAgeSeconds: number): string {
  const parts = [
    `${BROKER_BINDING_COOKIE_NAME}=${value}`,
    `Path=${BROKER_CALLBACK_PATH}`,
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (isProd) {
    parts.push('Secure');
  }
  return parts.join('; ');
}

function escapeHtml(text: string): string {
  return text.replace(
    /[<>&"']/g,
    (ch) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&#39;' }[ch] || ch)
  );
}

function renderBrokerPopupHtml(
  c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>,
  title: string,
  description: string,
  payload: Record<string, unknown>,
  clearCookie = true
): Response {
  const nonce = generateSecureToken(16);
  const safeTitle = escapeHtml(title);
  const safeDesc = escapeHtml(description);
  const jsonPayload = JSON.stringify(payload)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026');
  setNoncedHtmlSecurityHeaders(c, nonce);
  c.header('Cache-Control', 'no-store');
  if (clearCookie) {
    c.header(
      'Set-Cookie',
      buildBrowserBindingCookie('', isProductionRuntime(c.env), 0)
    );
  }
  return c.html(`<!doctype html>
<html lang="en">
  <head><meta charset="utf-8"><title>${safeTitle}</title></head>
  <body style="font-family:system-ui,-apple-system,sans-serif;background:#0e0906;color:#f5f5f4;padding:32px;text-align:center;">
    <h2 style="margin-bottom:8px;">${safeTitle}</h2>
    <p style="color:#d6d3d1;font-size:14px;">${safeDesc}</p>
    <script nonce="${nonce}">
      try {
        if (window.opener) {
          window.opener.postMessage(${jsonPayload}, window.location.origin);
        }
      } catch (e) {}
      setTimeout(function () { window.close(); }, 1000);
    </script>
  </body>
</html>`);
}

async function resolveSessionFromCookie(
  c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>
): Promise<{
  userId: string;
  organizationId: string;
  mfaEnabled: boolean;
  mfaVerified: boolean;
} | null> {
  const rawToken = getCookie(c, SESSION_COOKIE_NAME);
  if (!rawToken) return null;
  const tokenHash = sha256Hex(rawToken);
  const row = await c.env.DB.prepare(
    `SELECT
      s.user_id,
      s.organization_id,
      s.expires_at,
      s.idle_expires_at,
      s.mfa_verified,
      s.revoked_at,
      u.mfa_enabled
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     JOIN organization_members m ON m.organization_id = s.organization_id AND m.user_id = s.user_id
     WHERE s.token_hash = ?`
  )
    .bind(tokenHash)
    .first<{
      user_id: string;
      organization_id: string;
      expires_at: string;
      idle_expires_at: string | null;
      mfa_verified: number;
      revoked_at: string | null;
      mfa_enabled: number;
    }>();

  if (!row || row.revoked_at) return null;
  const nowMs = Date.now();
  if (new Date(row.expires_at).getTime() <= nowMs) return null;
  if (row.idle_expires_at && new Date(row.idle_expires_at).getTime() <= nowMs) return null;
  if (row.mfa_enabled === 1 && row.mfa_verified === 0) return null;

  return {
    userId: row.user_id,
    organizationId: row.organization_id,
    mfaEnabled: row.mfa_enabled === 1,
    mfaVerified: row.mfa_verified !== 0,
  };
}

async function upsertBrokerCloudflareAccount(params: {
  env: WorkerEnv;
  organizationId: string;
  userId: string;
  installationId: string;
  redeemed: BrokerRedeemedPayload;
  encAccess: { ciphertext: string; iv: string; keyVersion: string };
  encRefresh: { ciphertext: string; iv: string } | null;
  account: { id: string; name: string };
  targetAccountId?: string | null;
}): Promise<{ accountId: string; hasWorkersRead: boolean }> {
  const cf = new CloudflareApiClient({ fetchFn: params.env.fetchImpl });
  const now = new Date().toISOString();

  let hasWorkersRead = false;
  try {
    await cf.listWorkerScripts(params.redeemed.accessToken, params.account.id);
    hasWorkersRead = true;
  } catch {
    hasWorkersRead = false;
  }

  const probeReport = await probeAccountPermissions(
    params.env,
    params.redeemed.accessToken,
    params.account.id,
    params.redeemed.grantedScopes
  ).catch(() => null);

  const grantedCapabilities = probeReport
    ? Object.values(probeReport.capabilities)
        .filter((cap) => cap.state === 'granted')
        .map((cap) => cap.service)
    : [];

  const status = hasWorkersRead ? 'connected' : 'error';
  const statusMessage = hasWorkersRead
    ? 'Connected via ClareOS Auth Central Broker'
    : 'Account authorized via Central Broker, but Workers Scripts access was not granted for this account.';

  let existingId: string | null = null;
  if (params.targetAccountId) {
    const targetRow = await params.env.DB.prepare(
      `SELECT id, cf_account_id FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
    )
      .bind(params.targetAccountId, params.organizationId)
      .first<{ id: string; cf_account_id: string }>();
    if (!targetRow) {
      throw new Error('Target Cloudflare account not found in this organization.');
    }
    if (targetRow.cf_account_id.toLowerCase() !== params.account.id.toLowerCase()) {
      throw new Error(
        `Cloudflare account mismatch: authorized account ${params.account.id} does not match existing account ${targetRow.cf_account_id}.`
      );
    }
    existingId = targetRow.id;
  }
  if (!existingId) {
    const byCfId = await params.env.DB.prepare(
      `SELECT id FROM cloudflare_accounts WHERE organization_id = ? AND LOWER(cf_account_id) = LOWER(?)`
    )
      .bind(params.organizationId, params.account.id)
      .first<{ id: string }>();
    existingId = byCfId?.id ?? null;
  }

  const acctId = existingId || generateUuid();
  const scopeString = params.redeemed.grantedScopes.join(' ');
  const callbackUrl = BROKER_CALLBACK_PATH;

  if (existingId) {
    const updateRes = await params.env.DB.prepare(
      `UPDATE cloudflare_accounts SET
        account_name = ?,
        auth_type = 'oauth',
        connection_origin = 'broker',
        broker_installation_id = ?,
        oauth_connection_id = NULL,
        cloudflare_sub = ?,
        status = ?,
        status_message = ?,
        encrypted_api_token = NULL,
        api_token_iv = NULL,
        encrypted_access_token = ?,
        access_token_iv = ?,
        encrypted_refresh_token = ?,
        refresh_token_iv = ?,
        key_version = ?,
        token_expires_at = ?,
        oauth_scopes = ?,
        oauth_subject_email = ?,
        oauth_redirect_uri = ?,
        granted_scopes_json = ?,
        requested_scopes_json = ?,
        missing_scopes_json = ?,
        requested_capabilities_json = ?,
        granted_capabilities_json = ?,
        scope_grant_status = ?,
        authorized_features_json = '[]',
        upstream_revocation_status = NULL,
        upstream_revoked_at = NULL,
        upstream_revocation_error = NULL,
        permission_probe_json = ?,
        last_permission_check_at = ?,
        permissions_json = ?,
        last_verified_at = ?,
        updated_at = ?
      WHERE id = ? AND organization_id = ? AND LOWER(cf_account_id) = LOWER(?)`
    )
      .bind(
        params.account.name || params.account.id,
        params.installationId,
        params.redeemed.cloudflareSub,
        status,
        statusMessage,
        params.encAccess.ciphertext,
        params.encAccess.iv,
        params.encRefresh?.ciphertext ?? null,
        params.encRefresh?.iv ?? null,
        params.encAccess.keyVersion,
        params.redeemed.tokenExpiresAt,
        scopeString,
        params.redeemed.email,
        callbackUrl,
        JSON.stringify(params.redeemed.grantedScopes),
        JSON.stringify(params.redeemed.requestedScopes),
        JSON.stringify(params.redeemed.missingScopes),
        JSON.stringify(params.redeemed.requestedCapabilities || []),
        JSON.stringify(grantedCapabilities),
        params.redeemed.scopeGrantStatus,
        probeReport ? JSON.stringify(probeReport) : null,
        probeReport?.checkedAt ?? null,
        JSON.stringify(params.redeemed.grantedScopes),
        now,
        now,
        acctId,
        params.organizationId,
        params.account.id
      )
      .run();
    if (Number(updateRes.meta?.changes ?? 0) === 0) {
      throw new Error('Cloudflare account mismatch while updating credentials.');
    }
  } else {
    await params.env.DB.prepare(
      `INSERT INTO cloudflare_accounts (
        id, organization_id, account_name, cf_account_id, cf_account_type,
        auth_type, connection_origin, broker_installation_id, cloudflare_sub,
        status, status_message,
        encrypted_access_token, access_token_iv,
        encrypted_refresh_token, refresh_token_iv,
        key_version, token_expires_at, oauth_scopes, oauth_subject_email, oauth_redirect_uri,
        granted_scopes_json, requested_scopes_json, missing_scopes_json,
        requested_capabilities_json, granted_capabilities_json, scope_grant_status,
        permission_probe_json, last_permission_check_at, permissions_json,
        last_verified_at, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, NULL, 'oauth', 'broker', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        acctId,
        params.organizationId,
        params.account.name || params.account.id,
        params.account.id,
        params.installationId,
        params.redeemed.cloudflareSub,
        status,
        statusMessage,
        params.encAccess.ciphertext,
        params.encAccess.iv,
        params.encRefresh?.ciphertext ?? null,
        params.encRefresh?.iv ?? null,
        params.encAccess.keyVersion,
        params.redeemed.tokenExpiresAt,
        scopeString,
        params.redeemed.email,
        callbackUrl,
        JSON.stringify(params.redeemed.grantedScopes),
        JSON.stringify(params.redeemed.requestedScopes),
        JSON.stringify(params.redeemed.missingScopes),
        JSON.stringify(params.redeemed.requestedCapabilities || []),
        JSON.stringify(grantedCapabilities),
        params.redeemed.scopeGrantStatus,
        probeReport ? JSON.stringify(probeReport) : null,
        probeReport?.checkedAt ?? null,
        JSON.stringify(params.redeemed.grantedScopes),
        now,
        params.userId,
        now,
        now
      )
      .run();
  }

  return { accountId: acctId, hasWorkersRead };
}

// ---------------------------------------------------------------------------
// 1. Public domain verification proof-of-control endpoint
// ---------------------------------------------------------------------------

brokerRoutes.get(BROKER_WELL_KNOWN_PATH, async (c) => {
  c.header('Cache-Control', 'no-store');
  let fallbackDomain = 'localhost';
  let fallbackOrigin: string | undefined;
  try {
    const urls = resolveInstallationUrls(c);
    fallbackDomain = urls.domain;
    fallbackOrigin = urls.origin;
  } catch {
    try {
      const parsed = new URL(c.req.url);
      fallbackDomain = parsed.hostname.toLowerCase();
      fallbackOrigin = parsed.origin;
    } catch {
      fallbackDomain = 'localhost';
    }
  }

  try {
    const doc = await getWellKnownVerificationDocument(c.env, fallbackDomain, fallbackOrigin);
    if (!doc) {
      return c.json({ error: 'No active domain verification challenge found' }, 404);
    }
    return c.json({
      service: doc.service,
      installationId: doc.installationId,
      domain: doc.domain,
      challengeToken: doc.challengeToken,
    });
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : 'Unable to check domain verification challenge');
    const code = err instanceof BrokerInstallationError ? err.status : 500;
    return c.json(
      { error: msg, ...(err instanceof BrokerInstallationError ? { code: err.code } : {}) },
      (code >= 400 && code < 600 ? code : 503) as 400 | 403 | 404 | 500 | 503
    );
  }
});

// ---------------------------------------------------------------------------
// 2. Installation status & admin lifecycle endpoints (RBAC + verified email)
// ---------------------------------------------------------------------------

brokerRoutes.get(
  '/api/integrations/broker/status',
  authMiddleware(),
  requirePermission('accounts.read'),
  async (c) => {
    try {
      const auth = c.get('auth');
      const urls = resolveInstallationUrls(c);
      const status = await getBrokerIntegrationStatus(c.env, urls, auth.organizationId);
      return c.json({ broker: status });
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Unable to resolve installation URLs');
      const code = err instanceof BrokerInstallationError ? err.status : 400;
      return c.json(
        { error: msg, ...(err instanceof BrokerInstallationError ? { code: err.code } : {}) },
        (code >= 400 && code < 600 ? code : 400) as 400 | 403 | 404 | 500 | 503
      );
    }
  }
);

brokerRoutes.post(
  '/api/integrations/broker/register',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requireRole('org_admin'),
  requirePermission('security.manage'),
  async (c) => {
    const auth = c.get('auth');
    const ip = getClientIp(c);
    const rl = await checkRateLimit(c.env, `broker_reg:${auth.organizationId}`, 10, 300);
    if (rl.unavailable) {
      return c.json({ error: 'Rate limiting service is temporarily unavailable' }, 503);
    }
    if (!rl.allowed) {
      return c.json({ error: 'Rate limit exceeded for broker installation registration' }, 429);
    }

    const rawBody = await c.req.json().catch(() => ({}));
    const parsed = registerInstallationSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: 'Invalid registration request', issues: parsed.error.flatten() }, 400);
    }

    let urls;
    try {
      urls = resolveInstallationUrls(c);
    } catch (err) {
      return c.json({ error: redactSecrets(err instanceof Error ? err.message : 'Invalid installation origin') }, 400);
    }

    try {
      await assertOriginAvailableForRegistration(c.env, urls.origin, auth.organizationId);

      const client = createBrokerClient(c.env, c.get('requestId'));
      const registration = await client.registerInstallation({
        origin: urls.origin,
        callbackUrl: urls.callbackUrl,
        label: parsed.data?.label || c.get('auth').organizationName,
      });

      await saveRegisteredInstallation(c.env, {
        installationId: registration.installationId,
        installationSecret: registration.installationSecret,
        origin: registration.origin,
        callbackUrl: registration.callbackUrl,
        brokerBaseUrl: (await getBrokerIntegrationStatus(c.env, urls, auth.organizationId)).brokerBaseUrl,
        domain: registration.domain,
        label: parsed.data?.label || auth.organizationName,
        verificationToken: registration.verificationChallenge.token,
        challengeExpiresAt: registration.verificationChallenge.expiresAt,
        updatedBy: auth.userId,
        organizationId: auth.organizationId,
      });

      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'broker.installation.registered',
        resourceType: 'broker_installation',
        resourceId: registration.installationId,
        status: 'success',
        ipAddress: ip,
        details: {
          installationId: registration.installationId,
          origin: registration.origin,
          callbackUrl: registration.callbackUrl,
          domain: registration.domain,
        },
      });

      const status = await getBrokerIntegrationStatus(c.env, urls, auth.organizationId);
      return c.json({
        broker: status,
        challenge: {
          expiresAt: registration.verificationChallenge.expiresAt,
          wellKnownUrl: registration.verificationChallenge.httpWellKnown.url,
          dnsTxt: registration.verificationChallenge.dnsTxt,
        },
      }, 201);
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Broker installation registration failed');
      const code =
        err instanceof BrokerInstallationError
          ? err.status
          : err instanceof BrokerClientError
            ? err.status
            : 502;
      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'broker.installation.registered',
        resourceType: 'broker_installation',
        status: 'failure',
        ipAddress: ip,
        details: { reason: msg },
      });
      return c.json(
        { error: msg, ...(err instanceof BrokerInstallationError ? { code: err.code } : {}) },
        (code >= 400 && code < 600 ? code : 502) as 400 | 403 | 409 | 500 | 502 | 503 | 504
      );
    }
  }
);

brokerRoutes.post(
  '/api/integrations/broker/verify-domain',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requireRole('org_admin'),
  requirePermission('security.manage'),
  async (c) => {
    const auth = c.get('auth');
    const ip = getClientIp(c);
    const rl = await checkRateLimit(c.env, `broker_verify:${auth.organizationId}`, 15, 300);
    if (rl.unavailable) {
      return c.json({ error: 'Rate limiting service is temporarily unavailable' }, 503);
    }
    if (!rl.allowed) {
      return c.json({ error: 'Rate limit exceeded for domain verification' }, 429);
    }

    const rawBody = await c.req.json().catch(() => ({}));
    const parsed = verifyDomainSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: 'Invalid domain verification request', issues: parsed.error.flatten() }, 400);
    }
    const method = parsed.data?.method ?? 'http_well_known';

    try {
      const urls = resolveInstallationUrls(c);
      const creds = await resolveInstallationCredentials(c.env, {
        requireVerified: false,
        expectedOrigin: urls.origin,
        expectedOrganizationId: auth.organizationId,
        preferPending: true,
      });
      const client = createBrokerClient(c.env, c.get('requestId'));
      const verified = await client.verifyInstallationDomain(toBrokerCredentials(creds), { method });

      await markInstallationVerified(c.env, {
        installationId: verified.installationId,
        organizationId: auth.organizationId,
        method: verified.method,
        verifiedAt: verified.verifiedAt,
        updatedBy: auth.userId,
      });

      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'broker.installation.verified',
        resourceType: 'broker_installation',
        resourceId: verified.installationId,
        status: 'success',
        ipAddress: ip,
        details: { method: verified.method, domain: verified.domain },
      });

      const status = await getBrokerIntegrationStatus(c.env, urls, auth.organizationId);
      return c.json({ broker: status, verified });
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Domain verification failed');
      const code =
        err instanceof BrokerInstallationError
          ? err.status
          : err instanceof BrokerClientError
            ? err.status
            : 400;
      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'broker.installation.verified',
        resourceType: 'broker_installation',
        status: 'failure',
        ipAddress: ip,
        details: { method, reason: msg },
      });
      return c.json(
        { error: msg, ...(err instanceof BrokerInstallationError ? { code: err.code } : {}) },
        (code >= 400 && code < 600 ? code : 502) as 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504
      );
    }
  }
);

brokerRoutes.post(
  '/api/integrations/broker/rotate-secret',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requireRole('org_admin'),
  requirePermission('security.manage'),
  async (c) => {
    const auth = c.get('auth');
    const ip = getClientIp(c);
    const rl = await checkRateLimit(c.env, `broker_rotate:${auth.organizationId}`, 10, 300);
    if (rl.unavailable) {
      return c.json({ error: 'Rate limiting service is temporarily unavailable' }, 503);
    }
    if (!rl.allowed) {
      return c.json({ error: 'Rate limit exceeded for secret rotation' }, 429);
    }

    let lockId: string | null = null;
    let lockedInstallationId: string | null = null;

    try {
      const urls = resolveInstallationUrls(c);
      const creds = await resolveInstallationCredentials(c.env, {
        requireVerified: false,
        expectedOrigin: urls.origin,
        expectedOrganizationId: auth.organizationId,
      });

      if (creds.source === 'database') {
        lockId = generateUuid();
        const acquired = await acquireBrokerRotationLock(c.env, {
          installationId: creds.installationId,
          organizationId: auth.organizationId,
          lockId,
          ttlSeconds: 30,
        });
        if (!acquired) {
          return c.json(
            {
              error:
                'Installation secret rotation is already in progress. Retry shortly or use secret recovery if a previous rotation failed.',
            },
            409
          );
        }
        lockedInstallationId = creds.installationId;
      }

      const client = createBrokerClient(c.env, c.get('requestId'));
      const rotated = await client.rotateInstallationSecret(toBrokerCredentials(creds));

      await updateRotatedInstallationSecret(c.env, {
        installationId: rotated.installationId,
        organizationId: auth.organizationId,
        newSecret: rotated.installationSecret,
        rotatedAt: rotated.rotatedAt,
        updatedBy: auth.userId,
        lockId: lockId ?? undefined,
      });

      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'broker.installation.secret_rotated',
        resourceType: 'broker_installation',
        resourceId: rotated.installationId,
        status: 'success',
        ipAddress: ip,
        details: { rotatedAt: rotated.rotatedAt },
      });

      const status = await getBrokerIntegrationStatus(c.env, urls, auth.organizationId);
      return c.json({ broker: status, rotatedAt: rotated.rotatedAt });
    } catch (err) {
      const isPreMutationClientErr =
        err instanceof BrokerInstallationError ||
        (err instanceof BrokerClientError && err.status >= 400 && err.status < 500);
      const recoveryRequired = Boolean(lockedInstallationId && !isPreMutationClientErr);
      if (lockedInstallationId && lockId) {
        await releaseBrokerRotationLock(c.env, {
          installationId: lockedInstallationId,
          organizationId: auth.organizationId,
          lockId,
          nextState: isPreMutationClientErr ? 'idle' : 'recovery_required',
        }).catch(() => {});
      }

      const msg = redactSecrets(err instanceof Error ? err.message : 'Installation secret rotation failed');
      const code =
        err instanceof BrokerInstallationError
          ? err.status
          : err instanceof BrokerClientError
            ? err.status
            : 502;
      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'broker.installation.secret_rotated',
        resourceType: 'broker_installation',
        resourceId: lockedInstallationId ?? undefined,
        status: 'failure',
        ipAddress: ip,
        details: { reason: msg, recoveryRequired },
      });
      return c.json(
        {
          error: msg,
          recoveryRequired,
          ...(err instanceof BrokerInstallationError ? { code: err.code } : {}),
        },
        (code >= 400 && code < 600 ? code : 502) as 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504
      );
    }
  }
);

brokerRoutes.post(
  '/api/integrations/broker/recover-secret',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requireRole('org_admin'),
  requirePermission('security.manage'),
  async (c) => {
    const auth = c.get('auth');
    const ip = getClientIp(c);
    const rl = await checkRateLimit(c.env, `broker_recover:${auth.organizationId}`, 10, 300);
    if (rl.unavailable) {
      return c.json({ error: 'Rate limiting service is temporarily unavailable' }, 503);
    }
    if (!rl.allowed) {
      return c.json({ error: 'Rate limit exceeded for secret recovery' }, 429);
    }

    const rawBody = await c.req.json().catch(() => null);
    const parsed = recoverSecretSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: 'Invalid secret recovery request', issues: parsed.error.flatten() }, 400);
    }

    try {
      const urls = resolveInstallationUrls(c);
      const recovered = await recoverBrokerInstallationSecret(c.env, {
        expectedOrigin: urls.origin,
        organizationId: auth.organizationId,
        mode: parsed.data.mode,
        secret: parsed.data.secret,
        updatedBy: auth.userId,
      });

      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'broker.installation.secret_recovered',
        resourceType: 'broker_installation',
        resourceId: recovered.installationId,
        status: 'success',
        ipAddress: ip,
        details: { mode: recovered.mode },
      });

      const status = await getBrokerIntegrationStatus(c.env, urls, auth.organizationId);
      return c.json({ broker: status, mode: recovered.mode });
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Installation secret recovery failed');
      const code = err instanceof BrokerInstallationError ? err.status : 400;
      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'broker.installation.secret_recovered',
        resourceType: 'broker_installation',
        status: 'failure',
        ipAddress: ip,
        details: { reason: msg },
      });
      return c.json(
        { error: msg, ...(err instanceof BrokerInstallationError ? { code: err.code } : {}) },
        (code >= 400 && code < 600 ? code : 400) as 400 | 403 | 404 | 409 | 503
      );
    }
  }
);

brokerRoutes.post(
  '/api/integrations/broker/deactivate',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requireRole('org_admin'),
  requirePermission('security.manage'),
  async (c) => {
    const auth = c.get('auth');
    const ip = getClientIp(c);
    const rl = await checkRateLimit(c.env, `broker_deactivate:${auth.organizationId}`, 10, 300);
    if (rl.unavailable) {
      return c.json({ error: 'Rate limiting service is temporarily unavailable' }, 503);
    }
    if (!rl.allowed) {
      return c.json({ error: 'Rate limit exceeded for installation deactivation' }, 429);
    }

    const rawBody = await c.req.json().catch(() => ({}));
    const parsed = deactivateInstallationSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: 'Invalid deactivation request', issues: parsed.error.flatten() }, 400);
    }

    try {
      const urls = resolveInstallationUrls(c);
      const result = await deactivateBrokerInstallation(c.env, {
        expectedOrigin: urls.origin,
        organizationId: auth.organizationId,
        userId: auth.userId,
        reason: parsed.data?.reason,
      });

      if (result.deactivatedIds.length === 0) {
        return c.json({ error: 'No active broker installation found to deactivate' }, 404);
      }

      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'broker.installation.deactivated',
        resourceType: 'broker_installation',
        resourceId: result.deactivatedIds[0],
        status: 'success',
        ipAddress: ip,
        details: {
          deactivatedIds: result.deactivatedIds,
          affectedAccounts: result.affectedAccounts,
          reason: parsed.data?.reason || 'Deactivated by organization administrator',
        },
      });

      const status = await getBrokerIntegrationStatus(c.env, urls, auth.organizationId);
      return c.json({
        broker: status,
        deactivatedIds: result.deactivatedIds,
        affectedAccounts: result.affectedAccounts,
      });
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Installation deactivation failed');
      const code = err instanceof BrokerInstallationError ? err.status : 400;
      return c.json(
        { error: msg, ...(err instanceof BrokerInstallationError ? { code: err.code } : {}) },
        (code >= 400 && code < 600 ? code : 400) as 400 | 403 | 404 | 503
      );
    }
  }
);

// ---------------------------------------------------------------------------
// 3. Org-scoped Cloudflare OAuth via Central Broker
// ---------------------------------------------------------------------------

export async function initiateBrokerOAuthFlow(
  c: Context<{ Bindings: WorkerEnv; Variables: AppVariables }>,
  auth: { organizationId: string; userId: string },
  options: {
    purpose: 'connect_account' | 'reconnect' | 'upgrade_scopes';
    targetAccountId?: string | null;
    preset?: 'minimal' | 'workers_core' | 'full_workspace';
    scopes?: string[];
    confirmHighRisk?: boolean;
    selectAccounts?: boolean;
    redirectAfter?: string;
  }
): Promise<{
  authorizeUrl: string;
  expiresAt: string;
  scopes: string[];
  purpose: 'connect_account' | 'reconnect' | 'upgrade_scopes';
  callbackUrl: string;
  transactionId: string;
}> {
  const urls = resolveInstallationUrls(c);
  const creds = await resolveInstallationCredentials(c.env, {
    requireVerified: true,
    expectedOrigin: urls.origin,
  });
  const scopeSelection = resolveRequestedBrokerScopes({
    scopes: options.scopes,
    preset: options.preset,
  });

  const installationState = generateSecureToken(32);
  const nonce = generateSecureToken(24);
  const pkce = await generatePkcePair();
  const browserBindSecret = generateSecureToken(24);

  const client = createBrokerClient(c.env, c.get('requestId'));
  const initRes = await client.initCloudflareOAuth(toBrokerCredentials(creds), {
    callbackUrl: urls.callbackUrl,
    installationState,
    nonce,
    codeChallenge: pkce.codeChallenge,
    codeChallengeMethod: 'S256',
    purpose: options.purpose,
    authorizationMode: options.purpose,
    requestedScopes: scopeSelection.scopes,
    confirmHighRisk: options.confirmHighRisk ?? scopeSelection.confirmHighRisk,
  });

  const authUrlParsed = new URL(initRes.authorizeUrl);
  if (authUrlParsed.protocol !== 'https:' && isProductionRuntime(c.env)) {
    throw new BrokerClientError({
      message: 'Broker returned non-HTTPS authorizeUrl',
      status: 502,
      code: 'INSECURE_AUTHORIZE_URL',
    });
  }

  const encKey = getEncryptionKey(c.env);
  const keyVersion = c.env.ENCRYPTION_KEY_VERSION || 'v1';
  const [encNonce, encVerifier] = await Promise.all([
    encryptSecret(nonce, encKey, keyVersion),
    encryptSecret(pkce.codeVerifier, encKey, keyVersion),
  ]);

  const nowIso = new Date().toISOString();
  const expiresAt = initRes.expiresAt || new Date(Date.now() + 10 * 60 * 1000).toISOString();
  const targetAccountId = options.targetAccountId ?? null;
  const selectAccountsFlag = options.selectAccounts !== false && !targetAccountId ? 1 : 0;

  await c.env.DB.prepare(
    `INSERT INTO broker_oauth_states (
      id, organization_id, user_id, installation_id, state_hash,
      nonce_encrypted, nonce_iv, code_verifier_encrypted, code_verifier_iv,
      key_version, browser_binding_hash, callback_url, purpose, authorization_mode,
      target_account_id, requested_scopes_json, requested_capabilities_json,
      confirm_high_risk, select_accounts, redirect_after, expires_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      generateUuid(),
      auth.organizationId,
      auth.userId,
      creds.installationId,
      sha256Hex(installationState),
      encNonce.ciphertext,
      encNonce.iv,
      encVerifier.ciphertext,
      encVerifier.iv,
      keyVersion,
      sha256Hex(browserBindSecret),
      urls.callbackUrl,
      options.purpose,
      options.purpose,
      targetAccountId,
      JSON.stringify(initRes.scopes),
      JSON.stringify([]),
      (options.confirmHighRisk ?? scopeSelection.confirmHighRisk) ? 1 : 0,
      selectAccountsFlag,
      options.redirectAfter ?? null,
      expiresAt,
      nowIso
    )
    .run();

  c.header(
    'Set-Cookie',
    buildBrowserBindingCookie(browserBindSecret, isProductionRuntime(c.env), 600)
  );
  c.header('Cache-Control', 'no-store');

  return {
    authorizeUrl: initRes.authorizeUrl,
    expiresAt,
    scopes: initRes.scopes,
    purpose: options.purpose,
    callbackUrl: urls.callbackUrl,
    transactionId: initRes.transactionId,
  };
}

brokerRoutes.post(
  '/api/accounts/broker/oauth/start',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('accounts.write'),
  async (c) => {
    const auth = c.get('auth');
    const ip = getClientIp(c);
    const rl = await checkRateLimit(c.env, `broker_oauth_start:${auth.organizationId}:${auth.userId}`, 20, 60);
    if (rl.unavailable) {
      return c.json({ error: 'Rate limiting service is temporarily unavailable' }, 503);
    }
    if (!rl.allowed) {
      return c.json({ error: 'Rate limit exceeded for broker OAuth initiation' }, 429);
    }

    const rawBody = await c.req.json().catch(() => ({}));
    const parsed = brokerOAuthStartSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: 'Invalid broker OAuth initiation request', issues: parsed.error.flatten() }, 400);
    }

    if (parsed.data.purpose === 'login') {
      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'account.broker_oauth_start',
        resourceType: 'cloudflare_account',
        status: 'denied',
        ipAddress: ip,
        details: { reason: 'identity_separation_policy_rejected_login_purpose' },
      });
      return c.json(
        {
          error: 'Cloudflare OAuth login is prohibited by identity separation policy; connect Cloudflare only for an authenticated ClareOS account.',
          code: 'IDENTITY_SEPARATION_FORBIDDEN',
        },
        403
      );
    }

    if (!isBrokerIntegrationEnabled(c.env)) {
      return c.json(
        {
          error: 'Central broker integration is disabled (CLAREOS_BROKER_ENABLED=false).',
          code: 'BROKER_DISABLED',
        },
        503
      );
    }

    const purpose = parsed.data.purpose;
    let targetAccountId: string | null = null;
    if (parsed.data.accountId) {
      const targetRow = await c.env.DB.prepare(
        `SELECT id FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
      )
        .bind(parsed.data.accountId, auth.organizationId)
        .first<{ id: string }>();
      if (!targetRow) {
        return c.json({ error: 'Target Cloudflare account not found in your organization' }, 404);
      }
      targetAccountId = targetRow.id;
    }

    try {
      const started = await initiateBrokerOAuthFlow(c, auth, {
        purpose,
        targetAccountId,
        preset: parsed.data.preset,
        scopes: parsed.data.scopes,
        confirmHighRisk: parsed.data.confirmHighRisk,
        selectAccounts: parsed.data.selectAccounts,
        redirectAfter: parsed.data.redirectAfter,
      });

      await recordAuditLog(c.env, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'account.broker_oauth_start',
        resourceType: 'cloudflare_account',
        resourceId: targetAccountId ?? undefined,
        status: 'success',
        ipAddress: ip,
        details: {
          purpose,
          scopesCount: started.scopes.length,
          transactionId: started.transactionId,
        },
      });

      return c.json({
        authorizeUrl: started.authorizeUrl,
        expiresAt: started.expiresAt,
        scopes: started.scopes,
        purpose: started.purpose,
        callbackUrl: started.callbackUrl,
      });
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : 'Unable to start broker OAuth flow');
      const code =
        err instanceof BrokerInstallationError
          ? err.status
          : err instanceof BrokerClientError
            ? err.status
            : 400;
      return c.json(
        { error: msg, ...(err instanceof BrokerInstallationError ? { code: err.code } : {}) },
        (code >= 400 && code < 600 ? code : 502) as 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504
      );
    }
  }
);

// ---------------------------------------------------------------------------
// 4. Exact Broker Callback Endpoint (`/api/v1/installation/cloudflare/callback`)
// ---------------------------------------------------------------------------

brokerRoutes.get(BROKER_CALLBACK_PATH, async (c) => {
  if (!isBrokerIntegrationEnabled(c.env)) {
    return renderBrokerPopupHtml(
      c,
      'Central Broker Disabled',
      'Central broker integration is disabled on this installation.',
      { type: 'OAUTH_AUTH_ERROR', message: 'Central broker integration is disabled.' }
    );
  }

  const code = c.req.query('code');
  const state = c.req.query('state');
  const errorParam = c.req.query('error');
  const errorDesc = c.req.query('error_description');

  if (!state) {
    return renderBrokerPopupHtml(
      c,
      'Authorization Failed',
      'Missing OAuth state parameter on broker callback.',
      { type: 'OAUTH_AUTH_ERROR', message: 'Missing OAuth state parameter.' }
    );
  }

  const session = await resolveSessionFromCookie(c);
  if (!session) {
    return renderBrokerPopupHtml(
      c,
      'Authentication Required',
      'Your ClareOS session is missing or expired. Sign in to ClareOS before connecting Cloudflare.',
      { type: 'OAUTH_AUTH_ERROR', message: 'Active ClareOS session is required to complete Cloudflare connection.' }
    );
  }

  const browserBindSecret = getCookie(c, BROKER_BINDING_COOKIE_NAME);
  if (!browserBindSecret) {
    return renderBrokerPopupHtml(
      c,
      'Browser Binding Missing',
      'Browser verification cookie was missing or expired. Start the Cloudflare connection from ClareOS again.',
      { type: 'OAUTH_AUTH_ERROR', message: 'Browser CSRF binding cookie is missing or expired.' }
    );
  }

  const nowIso = new Date().toISOString();
  const stateHash = sha256Hex(state);

  // Lookup candidate state first WITHOUT consuming or scrubbing it, so unauthenticated/wrong-session
  // attackers cannot burn a legitimate user's in-flight OAuth transaction.
  const candidate = await c.env.DB.prepare(
    `SELECT * FROM broker_oauth_states WHERE state_hash = ?`
  )
    .bind(stateHash)
    .first<{
      id: string;
      organization_id: string;
      user_id: string;
      installation_id: string;
      nonce_encrypted: string;
      nonce_iv: string;
      code_verifier_encrypted: string;
      code_verifier_iv: string;
      browser_binding_hash: string;
      callback_url: string;
      purpose: 'connect_account' | 'reconnect' | 'upgrade_scopes';
      authorization_mode: 'connect_account' | 'reconnect' | 'upgrade_scopes';
      target_account_id: string | null;
      select_accounts: number;
      consumed_at: string | null;
      expires_at: string;
    }>();

  if (
    !candidate ||
    candidate.consumed_at !== null ||
    new Date(candidate.expires_at).getTime() <= Date.now()
  ) {
    await recordAuditLog(c.env, {
      organizationId: session.organizationId,
      actorUserId: session.userId,
      action: 'account.broker_oauth_callback',
      resourceType: 'cloudflare_account',
      status: 'denied',
      ipAddress: getClientIp(c),
      details: { reason: 'invalid_expired_or_replayed_state' },
    });
    return renderBrokerPopupHtml(
      c,
      'Authorization Expired',
      'OAuth state is invalid, expired, or has already been used.',
      { type: 'OAUTH_AUTH_ERROR', message: 'OAuth state is invalid, expired, or already used.' }
    );
  }

  const expectedBindHash = new TextEncoder().encode(candidate.browser_binding_hash);
  const actualBindHash = new TextEncoder().encode(sha256Hex(browserBindSecret));
  const bindingValid =
    expectedBindHash.length === actualBindHash.length &&
    constantTimeEqual(expectedBindHash, actualBindHash);

  if (
    candidate.user_id !== session.userId ||
    candidate.organization_id !== session.organizationId ||
    !bindingValid
  ) {
    await recordAuditLog(c.env, {
      organizationId: session.organizationId,
      actorUserId: session.userId,
      action: 'account.broker_oauth_callback',
      resourceType: 'cloudflare_account',
      status: 'denied',
      ipAddress: getClientIp(c),
      details: { reason: 'session_or_browser_binding_mismatch' },
    });
    return renderBrokerPopupHtml(
      c,
      'Session Mismatch',
      'This Cloudflare callback does not match your active ClareOS session or browser binding.',
      { type: 'OAUTH_AUTH_ERROR', message: 'Session or browser binding verification failed.' },
      false
    );
  }

  const stateRow = await c.env.DB.prepare(
    `UPDATE broker_oauth_states
     SET consumed_at = ?
     WHERE id = ? AND user_id = ? AND organization_id = ? AND consumed_at IS NULL AND expires_at > ?
     RETURNING *`
  )
    .bind(nowIso, candidate.id, session.userId, session.organizationId, nowIso)
    .first<{
      id: string;
      organization_id: string;
      user_id: string;
      installation_id: string;
      nonce_encrypted: string;
      nonce_iv: string;
      code_verifier_encrypted: string;
      code_verifier_iv: string;
      browser_binding_hash: string;
      callback_url: string;
      purpose: 'connect_account' | 'reconnect' | 'upgrade_scopes';
      authorization_mode: 'connect_account' | 'reconnect' | 'upgrade_scopes';
      target_account_id: string | null;
      select_accounts: number;
    }>();

  if (!stateRow) {
    await recordAuditLog(c.env, {
      organizationId: session.organizationId,
      actorUserId: session.userId,
      action: 'account.broker_oauth_callback',
      resourceType: 'cloudflare_account',
      status: 'denied',
      ipAddress: getClientIp(c),
      details: { reason: 'invalid_expired_or_replayed_state' },
    });
    return renderBrokerPopupHtml(
      c,
      'Authorization Expired',
      'OAuth state is invalid, expired, or has already been used.',
      { type: 'OAUTH_AUTH_ERROR', message: 'OAuth state is invalid, expired, or already used.' }
    );
  }

  const [nonce, codeVerifier] = await Promise.all([
    decryptSecretWithEnv(stateRow.nonce_encrypted, stateRow.nonce_iv, c.env),
    decryptSecretWithEnv(stateRow.code_verifier_encrypted, stateRow.code_verifier_iv, c.env),
  ]);

  // Scrub single-use secrets from consumed state row immediately
  await c.env.DB.prepare(
    `UPDATE broker_oauth_states SET nonce_encrypted = '[CONSUMED]', code_verifier_encrypted = '[CONSUMED]' WHERE id = ?`
  )
    .bind(stateRow.id)
    .run();

  if (errorParam) {
    const safeErr = redactSecrets(errorDesc || errorParam);
    await recordAuditLog(c.env, {
      organizationId: stateRow.organization_id,
      actorUserId: stateRow.user_id,
      action: 'account.broker_oauth_callback',
      resourceType: 'cloudflare_account',
      status: 'failure',
      ipAddress: getClientIp(c),
      details: { reason: safeErr },
    });
    return renderBrokerPopupHtml(c, 'Authorization Denied', safeErr, {
      type: 'OAUTH_AUTH_ERROR',
      message: safeErr,
    });
  }

  if (!code) {
    return renderBrokerPopupHtml(
      c,
      'Authorization Failed',
      'Missing handoff code in broker callback.',
      { type: 'OAUTH_AUTH_ERROR', message: 'Missing handoff code in broker callback.' }
    );
  }

  try {
    let expectedCallbackOrigin: string | undefined;
    try {
      expectedCallbackOrigin = new URL(stateRow.callback_url).origin;
    } catch {
      expectedCallbackOrigin = undefined;
    }
    let requestOrigin: string | undefined;
    try {
      requestOrigin = resolveInstallationUrls(c).origin;
    } catch {
      requestOrigin = undefined;
    }
    if (expectedCallbackOrigin && requestOrigin && expectedCallbackOrigin !== requestOrigin) {
      throw new Error('Broker callback origin mismatch.');
    }

    const creds = await resolveInstallationCredentials(c.env, {
      requireVerified: true,
      expectedInstallationId: stateRow.installation_id,
      expectedOrigin: expectedCallbackOrigin ?? requestOrigin,
    });
    const client = createBrokerClient(c.env, c.get('requestId'));
    const redeemed = await client.redeemBrokerHandoff(toBrokerCredentials(creds), {
      handoffCode: code,
      installationState: state,
      nonce,
      codeVerifier,
    });

    if (redeemed.installationId !== creds.installationId) {
      throw new Error('Broker handoff installationId mismatch');
    }

    const encKey = getEncryptionKey(c.env);
    const keyVersion = c.env.ENCRYPTION_KEY_VERSION || 'v1';
    const [encAccess, encRefresh] = await Promise.all([
      encryptSecret(redeemed.accessToken, encKey, keyVersion),
      redeemed.refreshToken ? encryptSecret(redeemed.refreshToken, encKey, keyVersion) : Promise.resolve(null),
    ]);

    if (stateRow.target_account_id) {
      const targetRow = await c.env.DB.prepare(
        `SELECT id, cf_account_id, account_name FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
      )
        .bind(stateRow.target_account_id, stateRow.organization_id)
        .first<{ id: string; cf_account_id: string; account_name: string }>();

      if (!targetRow) {
        throw new Error('Target Cloudflare account no longer exists in this organization');
      }

      const matched = redeemed.accounts.find(
        (a) => a.id.toLowerCase() === targetRow.cf_account_id.toLowerCase()
      );
      if (!matched) {
        throw new Error(
          `Cloudflare account mismatch: authorized Cloudflare grant did not include target account ${targetRow.cf_account_id}.`
        );
      }

      const upserted = await upsertBrokerCloudflareAccount({
        env: c.env,
        organizationId: stateRow.organization_id,
        userId: stateRow.user_id,
        installationId: creds.installationId,
        redeemed,
        encAccess: { ...encAccess, keyVersion },
        encRefresh,
        account: matched,
        targetAccountId: targetRow.id,
      });

      await recordAuditLog(c.env, {
        organizationId: stateRow.organization_id,
        actorUserId: stateRow.user_id,
        action: 'account.broker_oauth_reconnected',
        resourceType: 'cloudflare_account',
        resourceId: upserted.accountId,
        status: 'success',
        ipAddress: getClientIp(c),
        details: {
          purpose: stateRow.purpose,
          scopeGrantStatus: redeemed.scopeGrantStatus,
          missingScopesCount: redeemed.missingScopes.length,
        },
      });

      return renderBrokerPopupHtml(
        c,
        'Cloudflare Reconnected',
        `Updated credentials for "${targetRow.account_name}" (${redeemed.scopeGrantStatus} scope grant).`,
        {
          type: 'OAUTH_AUTH_SUCCESS',
          provider: 'broker',
          message: `Updated credentials for "${targetRow.account_name}".`,
          accountsConnected: upserted.hasWorkersRead ? 1 : 0,
        }
      );
    }

    if (redeemed.accounts.length === 0) {
      return renderBrokerPopupHtml(
        c,
        'No Accounts Authorized',
        'OAuth succeeded, but no Cloudflare accounts were returned by this grant.',
        {
          type: 'OAUTH_AUTH_ERROR',
          message: 'OAuth succeeded, but no Cloudflare accounts were returned by this grant.',
        }
      );
    }

    if (stateRow.select_accounts === 1) {
      const pendingToken = generateSecureToken(24);
      const pendingExpires = new Date(Date.now() + 10 * 60 * 1000).toISOString();
      await c.env.DB.prepare(
        `INSERT INTO broker_oauth_pending (
          id, organization_id, user_id, installation_id, token_hash,
          purpose, authorization_mode, target_account_id, cloudflare_sub, email, name,
          two_factor_enabled, requested_scopes_json, requested_capabilities_json,
          granted_scopes_json, missing_scopes_json, scope_grant_status,
          encrypted_access_token, access_token_iv, encrypted_refresh_token, refresh_token_iv,
          key_version, token_expires_at, accounts_json, expires_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
        .bind(
          generateUuid(),
          stateRow.organization_id,
          stateRow.user_id,
          creds.installationId,
          sha256Hex(pendingToken),
          stateRow.purpose,
          stateRow.authorization_mode,
          redeemed.cloudflareSub,
          redeemed.email,
          redeemed.name,
          redeemed.twoFactorEnabled ? 1 : 0,
          JSON.stringify(redeemed.requestedScopes),
          JSON.stringify(redeemed.requestedCapabilities || []),
          JSON.stringify(redeemed.grantedScopes),
          JSON.stringify(redeemed.missingScopes),
          redeemed.scopeGrantStatus,
          encAccess.ciphertext,
          encAccess.iv,
          encRefresh?.ciphertext ?? null,
          encRefresh?.iv ?? null,
          keyVersion,
          redeemed.tokenExpiresAt,
          JSON.stringify(redeemed.accounts),
          pendingExpires,
          new Date().toISOString()
        )
        .run();

      return renderBrokerPopupHtml(
        c,
        'Select Cloudflare Accounts',
        `Found ${redeemed.accounts.length} authorized account(s). Choose which account(s) to bind in ClareOS.`,
        {
          type: 'OAUTH_SELECT_ACCOUNTS',
          provider: 'broker',
          pendingToken,
          accounts: redeemed.accounts,
          scopes: redeemed.grantedScopes.join(' '),
          missingScopes: redeemed.missingScopes,
          scopeGrantStatus: redeemed.scopeGrantStatus,
          subjectEmail: redeemed.email,
        }
      );
    }

    let connectedCount = 0;
    for (const acct of redeemed.accounts) {
      const res = await upsertBrokerCloudflareAccount({
        env: c.env,
        organizationId: stateRow.organization_id,
        userId: stateRow.user_id,
        installationId: creds.installationId,
        redeemed,
        encAccess: { ...encAccess, keyVersion },
        encRefresh,
        account: acct,
      });
      if (res.hasWorkersRead) connectedCount++;
    }

    await recordAuditLog(c.env, {
      organizationId: stateRow.organization_id,
      actorUserId: stateRow.user_id,
      action: 'account.broker_oauth_connected',
      resourceType: 'cloudflare_account',
      status: 'success',
      ipAddress: getClientIp(c),
      details: {
        accountsCount: redeemed.accounts.length,
        connectedCount,
        scopeGrantStatus: redeemed.scopeGrantStatus,
      },
    });

    return renderBrokerPopupHtml(
      c,
      'Cloudflare Connected',
      `Authorized ${connectedCount} of ${redeemed.accounts.length} Cloudflare account(s) via ClareOS Auth.`,
      {
        type: 'OAUTH_AUTH_SUCCESS',
        provider: 'broker',
        message: `Authorized ${connectedCount} of ${redeemed.accounts.length} Cloudflare account(s) via ClareOS Auth.`,
        accountsConnected: connectedCount,
      }
    );
  } catch (err) {
    const safeMsg = redactSecrets(err instanceof Error ? err.message : 'Broker OAuth handoff failed');
    await recordAuditLog(c.env, {
      organizationId: stateRow.organization_id,
      actorUserId: stateRow.user_id,
      action: 'account.broker_oauth_callback',
      resourceType: 'cloudflare_account',
      status: 'failure',
      ipAddress: getClientIp(c),
      details: { reason: safeMsg },
    });
    return renderBrokerPopupHtml(c, 'Authorization Failed', safeMsg, {
      type: 'OAUTH_AUTH_ERROR',
      message: safeMsg,
    });
  }
});

// ---------------------------------------------------------------------------
// 5. Pending multi-account selector endpoints
// ---------------------------------------------------------------------------

brokerRoutes.get(
  '/api/accounts/broker/oauth/pending/:token',
  authMiddleware(),
  requirePermission('accounts.write'),
  async (c) => {
    const auth = c.get('auth');
    const token = c.req.param('token') || '';
    if (!token) {
      return c.json({ error: 'Pending token is required' }, 400);
    }

    const nowIso = new Date().toISOString();
    const row = await c.env.DB.prepare(
      `SELECT granted_scopes_json, missing_scopes_json, scope_grant_status, email, accounts_json, expires_at
       FROM broker_oauth_pending
       WHERE token_hash = ? AND organization_id = ? AND user_id = ? AND consumed_at IS NULL AND expires_at > ?`
    )
      .bind(sha256Hex(token), auth.organizationId, auth.userId, nowIso)
      .first<{
        granted_scopes_json: string;
        missing_scopes_json: string;
        scope_grant_status: string;
        email: string | null;
        accounts_json: string;
        expires_at: string;
      }>();

    if (!row) {
      return c.json({ error: 'Pending broker OAuth selection not found or expired' }, 404);
    }

    const parseArr = (raw: string) => {
      try {
        return JSON.parse(raw) as unknown[];
      } catch {
        return [];
      }
    };

    return c.json({
      pendingToken: token,
      provider: 'broker',
      subjectEmail: row.email,
      grantedScopes: parseArr(row.granted_scopes_json),
      missingScopes: parseArr(row.missing_scopes_json),
      scopeGrantStatus: row.scope_grant_status,
      expiresAt: row.expires_at,
      accounts: parseArr(row.accounts_json),
    });
  }
);

brokerRoutes.post(
  '/api/accounts/broker/oauth/confirm',
  authMiddleware(),
  requireVerifiedEmail('sensitive'),
  requirePermission('accounts.write'),
  async (c) => {
    const auth = c.get('auth');
    const body = await c.req.json().catch(() => null);
    const parsed = brokerOAuthConfirmSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'Invalid broker OAuth selection payload', issues: parsed.error.flatten() }, 400);
    }

    const nowIso = new Date().toISOString();
    const tokenHash = sha256Hex(parsed.data.pendingToken);
    type PendingBrokerRow = {
      id: string;
      installation_id: string;
      purpose: 'connect_account' | 'reconnect' | 'upgrade_scopes';
      authorization_mode: 'connect_account' | 'reconnect' | 'upgrade_scopes';
      target_account_id: string | null;
      cloudflare_sub: string;
      email: string | null;
      name: string | null;
      two_factor_enabled: number;
      requested_scopes_json: string;
      requested_capabilities_json: string;
      granted_scopes_json: string;
      missing_scopes_json: string;
      scope_grant_status: 'full' | 'partial' | 'unknown_omitted';
      encrypted_access_token: string;
      access_token_iv: string;
      encrypted_refresh_token: string | null;
      refresh_token_iv: string | null;
      key_version: string;
      token_expires_at: string | null;
      accounts_json: string;
    };

    const candidatePending = await c.env.DB.prepare(
      `SELECT * FROM broker_oauth_pending
       WHERE token_hash = ? AND organization_id = ? AND user_id = ? AND consumed_at IS NULL AND expires_at > ?`
    )
      .bind(tokenHash, auth.organizationId, auth.userId, nowIso)
      .first<PendingBrokerRow>();

    if (!candidatePending) {
      return c.json({ error: 'Pending broker OAuth selection expired or already confirmed' }, 404);
    }

    let expectedOrigin: string | undefined;
    try {
      expectedOrigin = resolveInstallationUrls(c).origin;
    } catch {
      expectedOrigin = undefined;
    }

    // Ensure the installation that issued this pending token is still active & matches deployment origin
    try {
      await resolveInstallationCredentials(c.env, {
        requireVerified: true,
        expectedInstallationId: candidatePending.installation_id,
        expectedOrigin,
      });
    } catch (instErr) {
      const status = instErr instanceof BrokerInstallationError ? instErr.status : 403;
      return c.json(
        {
          error: redactSecrets(
            instErr instanceof Error ? instErr.message : 'Broker installation is no longer active'
          ),
          ...(instErr instanceof BrokerInstallationError ? { code: instErr.code } : {}),
        },
        (status >= 400 && status < 600 ? status : 403) as 400 | 403 | 404 | 409 | 500 | 503
      );
    }

    let authorizedAccounts: Array<{ id: string; name: string }> = [];
    try {
      authorizedAccounts = JSON.parse(candidatePending.accounts_json) as Array<{ id: string; name: string }>;
    } catch {
      authorizedAccounts = [];
    }

    const selectedSet = new Set(parsed.data.selectedCfAccountIds.map((s) => s.toLowerCase()));
    const chosenAccounts = authorizedAccounts.filter((a) => selectedSet.has(a.id.toLowerCase()));
    if (chosenAccounts.length === 0) {
      return c.json({ error: 'None of the selected accounts were included in the broker authorization' }, 400);
    }

    const effectiveTargetAccountId =
      candidatePending.target_account_id || parsed.data.targetAccountId || null;
    if (effectiveTargetAccountId) {
      const targetRow = await c.env.DB.prepare(
        `SELECT id, cf_account_id FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
      )
        .bind(effectiveTargetAccountId, auth.organizationId)
        .first<{ id: string; cf_account_id: string }>();
      if (!targetRow) {
        return c.json({ error: 'Target Cloudflare account not found in your organization' }, 404);
      }
      if (
        chosenAccounts.length !== 1 ||
        chosenAccounts[0].id.toLowerCase() !== targetRow.cf_account_id.toLowerCase()
      ) {
        return c.json(
          {
            error: `Cloudflare account mismatch: selected account does not match existing account ${targetRow.cf_account_id}.`,
            code: 'CLOUDFLARE_ACCOUNT_MISMATCH',
          },
          409
        );
      }
    }

    const pending = await c.env.DB.prepare(
      `UPDATE broker_oauth_pending
       SET consumed_at = ?
       WHERE id = ? AND organization_id = ? AND user_id = ? AND consumed_at IS NULL AND expires_at > ?
       RETURNING *`
    )
      .bind(nowIso, candidatePending.id, auth.organizationId, auth.userId, nowIso)
      .first<PendingBrokerRow>();

    if (!pending) {
      return c.json({ error: 'Pending broker OAuth selection expired or already confirmed' }, 404);
    }

    // Decrypt tokens then immediately scrub pending row
    const accessToken = await decryptSecretWithEnv(
      pending.encrypted_access_token,
      pending.access_token_iv,
      c.env
    );
    await c.env.DB.prepare(
      `UPDATE broker_oauth_pending SET encrypted_access_token = '[CONSUMED]', encrypted_refresh_token = NULL WHERE id = ?`
    )
      .bind(pending.id)
      .run();

    const parseArr = (raw: string): string[] => {
      try {
        const res = JSON.parse(raw);
        return Array.isArray(res) ? res.filter((x): x is string => typeof x === 'string') : [];
      } catch {
        return [];
      }
    };

    const redeemedLike: BrokerRedeemedPayload = {
      installationId: pending.installation_id,
      purpose: pending.purpose,
      authorizationMode: pending.authorization_mode,
      cloudflareSub: pending.cloudflare_sub,
      email: pending.email || 'cloudflare-user@unknown',
      name: pending.name || pending.email || 'Cloudflare User',
      twoFactorEnabled: pending.two_factor_enabled === 1,
      requestedScopes: parseArr(pending.requested_scopes_json),
      requestedCapabilities: parseArr(pending.requested_capabilities_json),
      grantedScopes: parseArr(pending.granted_scopes_json),
      missingScopes: parseArr(pending.missing_scopes_json),
      scopeGrantStatus: pending.scope_grant_status,
      accessToken,
      refreshToken: null,
      tokenExpiresAt: pending.token_expires_at,
      accounts: authorizedAccounts,
    };

    const connectedAccounts: Array<ReturnType<typeof sanitizeAccountForClient>> = [];
    let connectedCount = 0;

    for (const acct of chosenAccounts) {
      const upserted = await upsertBrokerCloudflareAccount({
        env: c.env,
        organizationId: auth.organizationId,
        userId: auth.userId,
        installationId: pending.installation_id,
        redeemed: redeemedLike,
        encAccess: {
          ciphertext: pending.encrypted_access_token,
          iv: pending.access_token_iv,
          keyVersion: pending.key_version,
        },
        encRefresh:
          pending.encrypted_refresh_token && pending.refresh_token_iv
            ? {
                ciphertext: pending.encrypted_refresh_token,
                iv: pending.refresh_token_iv,
              }
            : null,
        account: acct,
        targetAccountId: effectiveTargetAccountId,
      });
      const row = await c.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
        .bind(upserted.accountId)
        .first<CloudflareAccountRow>();
      if (row) {
        connectedAccounts.push(sanitizeAccountForClient(row));
      }
      if (upserted.hasWorkersRead) connectedCount++;
    }

    await recordAuditLog(c.env, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'account.broker_oauth_confirm',
      resourceType: 'cloudflare_account',
      status: 'success',
      ipAddress: getClientIp(c),
      details: { selectedCount: chosenAccounts.length, connectedCount },
    });

    return c.json({ accounts: connectedAccounts, connectedCount }, 201);
  }
);

export { brokerRoutes };
