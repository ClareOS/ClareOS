import { afterEach, describe, expect, it } from 'vitest';
import {
  BROKER_PATHS,
  ClareOsBrokerClient,
  buildCanonicalBrokerRequestString,
  normalizeBrokerBaseUrl,
  signClareOsBrokerRequest,
} from '../src/integrations/clareos-auth/broker-client';
import {
  BROKER_SCOPE_PRESETS,
  CLAREOS_WORKSPACE_BROKER_SCOPES,
  DEFAULT_BROKER_MINIMAL_SCOPES,
  isCanonicalBrokerScope,
  resolveRequestedBrokerScopes,
} from '../src/integrations/clareos-auth/scopes';
import {
  CLOUDFLARE_SCOPE_SET,
  CloudflareScopeAggregationError,
} from '../src/integrations/cloudflare/oauth';
import { LocalD1Database } from '../src/runtime/d1-sqlite';
import { generateUuid, redactSecrets, sha256Hex, toBase64Url } from '../src/worker/crypto';
import { ensureD1SchemaBootstrapped } from '../src/worker/d1-bootstrap';
import { resolveAccountToken } from '../src/worker/services/credentials';
import { createTestEnv, registerTestUser } from './test-harness';

async function verifySignatureIndependently(params: {
  installationId: string;
  installationSecret: string;
  method: string;
  pathname: string;
  timestamp: string;
  nonce: string;
  bodyText: string;
  signature: string;
}): Promise<boolean> {
  const enc = new TextEncoder();
  const secretHash = sha256Hex(params.installationSecret.trim());
  const canonical = [
    params.method.toUpperCase(),
    params.pathname,
    params.installationId.trim(),
    params.timestamp.trim(),
    params.nonce.trim(),
    sha256Hex(params.bodyText),
  ].join('\n');

  const baseKey = await crypto.subtle.importKey('raw', enc.encode(secretHash), { name: 'HKDF' }, false, ['deriveKey']);
  const signingKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: enc.encode('clareos-auth-hkdf-v1'),
      info: enc.encode('clareos-auth/v1/broker-signed-request-v1'),
    },
    baseKey,
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    false,
    ['sign']
  );
  const sigBytes = await crypto.subtle.sign('HMAC', signingKey, enc.encode(canonical));
  const expected = toBase64Url(new Uint8Array(sigBytes));
  return expected === params.signature;
}

function extractCookieValue(setCookieHeader: string | null, name: string): string {
  if (!setCookieHeader) return '';
  const regex = new RegExp(`${name}=([^;]+)`);
  const match = setCookieHeader.match(regex);
  return match ? decodeURIComponent(match[1]) : '';
}

describe('ClareOS Central Broker Integration', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('produces HKDF-SHA256 signatures matching ClareOS/auth hash.ts verbatim', async () => {
    const bodyText = JSON.stringify({ method: 'http_well_known' });
    const signed = await signClareOsBrokerRequest({
      installationId: 'inst_123456',
      installationSecret: 'clsec_super_secret_value_0123456789',
      method: 'post',
      pathname: '/api/v1/broker/installations/inst_123456/verify-domain',
      bodyText,
      timestamp: '1760000000',
      nonce: 'nonce_abc123',
    });

    const canonical = await buildCanonicalBrokerRequestString({
      method: 'post',
      pathname: '/api/v1/broker/installations/inst_123456/verify-domain',
      installationId: 'inst_123456',
      timestamp: '1760000000',
      nonce: 'nonce_abc123',
      bodyText,
    });
    expect(canonical).toBe(
      [
        'POST',
        '/api/v1/broker/installations/inst_123456/verify-domain',
        'inst_123456',
        '1760000000',
        'nonce_abc123',
        sha256Hex(bodyText),
      ].join('\n')
    );

    const verified = await verifySignatureIndependently({
      installationId: 'inst_123456',
      installationSecret: 'clsec_super_secret_value_0123456789',
      method: 'POST',
      pathname: '/api/v1/broker/installations/inst_123456/verify-domain',
      timestamp: signed.timestamp,
      nonce: signed.nonce,
      bodyText,
      signature: signed.signature,
    });
    expect(verified).toBe(true);
    expect(signed.headers['X-ClareOS-Installation-Id']).toBe('inst_123456');
    expect(signed.headers['X-ClareOS-Installation-Secret']).toBe('clsec_super_secret_value_0123456789');
    expect(signed.headers['X-ClareOS-Signature']).toBe(signed.signature);
  });

  it('handles public well-known verification, admin RBAC, encrypted storage, and secret rotation', async () => {
    const issuedSecret1 = 'clsec_initial_secret_abcdef0123456789';
    const issuedSecret2 = 'clsec_rotated_secret_zyxwvu9876543210';
    const challengeToken = 'verify_tok_0123456789abcdef';
    const seenAuthHeaders: Array<{ path: string; secret: string | null; sigValid: boolean }> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const parsedUrl = new URL(url);
      const bodyText = typeof init?.body === 'string' ? init.body : '';
      const headers = new Headers(init?.headers);

      if (parsedUrl.pathname === BROKER_PATHS.registerInstallation) {
        return new Response(
          JSON.stringify({
            installationId: 'inst_clareos_001',
            installationSecret: issuedSecret1,
            domain: 'test.worker-manager.local',
            origin: 'https://test.worker-manager.local',
            callbackUrl: 'https://test.worker-manager.local/api/v1/installation/cloudflare/callback',
            status: 'pending_verification',
            verificationChallenge: {
              token: challengeToken,
              expiresAt: new Date(Date.now() + 3600_000).toISOString(),
              dnsTxt: {
                recordName: '_clareos-auth-challenge.test.worker-manager.local',
                recordValue: challengeToken,
              },
              httpWellKnown: {
                url: 'https://test.worker-manager.local/.well-known/clareos-auth-verification',
                expectedPayload: {
                  service: 'clareos-auth',
                  installationId: 'inst_clareos_001',
                  domain: 'test.worker-manager.local',
                  challengeToken,
                },
              },
            },
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsedUrl.pathname === BROKER_PATHS.verifyDomain('inst_clareos_001')) {
        const sigValid = await verifySignatureIndependently({
          installationId: headers.get('X-ClareOS-Installation-Id') || '',
          installationSecret: issuedSecret1,
          method: 'POST',
          pathname: parsedUrl.pathname,
          timestamp: headers.get('X-ClareOS-Timestamp') || '',
          nonce: headers.get('X-ClareOS-Nonce') || '',
          bodyText,
          signature: headers.get('X-ClareOS-Signature') || '',
        });
        seenAuthHeaders.push({
          path: parsedUrl.pathname,
          secret: headers.get('X-ClareOS-Installation-Secret'),
          sigValid,
        });
        return new Response(
          JSON.stringify({
            verified: true,
            installationId: 'inst_clareos_001',
            domain: 'test.worker-manager.local',
            origin: 'https://test.worker-manager.local',
            status: 'verified',
            method: 'http_well_known',
            verifiedAt: new Date().toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsedUrl.pathname === BROKER_PATHS.rotateSecret('inst_clareos_001')) {
        const sigValid = await verifySignatureIndependently({
          installationId: headers.get('X-ClareOS-Installation-Id') || '',
          installationSecret: issuedSecret1,
          method: 'POST',
          pathname: parsedUrl.pathname,
          timestamp: headers.get('X-ClareOS-Timestamp') || '',
          nonce: headers.get('X-ClareOS-Nonce') || '',
          bodyText,
          signature: headers.get('X-ClareOS-Signature') || '',
        });
        seenAuthHeaders.push({
          path: parsedUrl.pathname,
          secret: headers.get('X-ClareOS-Installation-Secret'),
          sigValid,
        });
        return new Response(
          JSON.stringify({
            installationId: 'inst_clareos_001',
            installationSecret: issuedSecret2,
            rotatedAt: new Date().toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsedUrl.pathname === BROKER_PATHS.oauthCloudflareInit) {
        const sigValid = await verifySignatureIndependently({
          installationId: headers.get('X-ClareOS-Installation-Id') || '',
          installationSecret: issuedSecret2,
          method: 'POST',
          pathname: parsedUrl.pathname,
          timestamp: headers.get('X-ClareOS-Timestamp') || '',
          nonce: headers.get('X-ClareOS-Nonce') || '',
          bodyText,
          signature: headers.get('X-ClareOS-Signature') || '',
        });
        seenAuthHeaders.push({
          path: parsedUrl.pathname,
          secret: headers.get('X-ClareOS-Installation-Secret'),
          sigValid,
        });
        return new Response(
          JSON.stringify({
            transactionId: 'tx_after_rotate',
            authorizeUrl: 'https://dash.cloudflare.com/oauth2/auth?client_id=broker&state=xyz',
            expiresAt: new Date(Date.now() + 600_000).toISOString(),
            scopes: ['account:read', 'workers:write'],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      return new Response(JSON.stringify({ error: 'Unexpected fetch URL ' + url }), { status: 404 });
    };

    const ctx = createTestEnv(mockFetch);
    ctx.env.CLAREOS_BROKER_BASE_URL = 'https://auth.clareos.workers.dev';
    ctx.env.CLAREOS_BROKER_ENABLED = 'true';
    cleanups.push(ctx.cleanup);

    // 1. Before registration, well-known returns 404 JSON
    const wkBefore = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/.well-known/clareos-auth-verification'),
      ctx.env
    );
    expect(wkBefore.status).toBe(404);
    expect(wkBefore.headers.get('cache-control')).toBe('no-store');

    // 2. Unauthenticated status request rejected
    const unauthStatus = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/status'),
      ctx.env
    );
    expect(unauthStatus.status).toBe(401);

    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'broker-admin@example.com' });

    // 3. Non-admin member denied from registering installation
    const devUserId = generateUuid();
    await ctx.env.DB.prepare(
      `INSERT INTO users (id, email, full_name, password_hash, email_verified, created_at, updated_at)
       VALUES (?, 'dev-member@example.com', 'Dev Member', 'hash', 1, ?, ?)`
    )
      .bind(devUserId, new Date().toISOString(), new Date().toISOString())
      .run();
    await ctx.env.DB.prepare(
      `INSERT INTO organization_members (id, organization_id, user_id, role, created_at, updated_at)
       VALUES (?, ?, ?, 'developer', ?, ?)`
    )
      .bind(generateUuid(), admin.user.organizationId, devUserId, new Date().toISOString(), new Date().toISOString())
      .run();
    const devToken = 'dev-session-token-123456';
    await ctx.env.DB.prepare(
      `INSERT INTO sessions (id, user_id, organization_id, token_hash, csrf_token, auth_method, mfa_verified, expires_at, created_at)
       VALUES (?, ?, ?, ?, 'dev-csrf', 'password', 1, ?, ?)`
    )
      .bind(
        generateUuid(),
        devUserId,
        admin.user.organizationId,
        sha256Hex(devToken),
        new Date(Date.now() + 3600_000).toISOString(),
        new Date().toISOString()
      )
      .run();

    const devRegister = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/register', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${devToken}`,
          'X-CSRF-Token': 'dev-csrf',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(devRegister.status).toBe(403);

    // 4. Admin registers installation
    const regRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/register', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ label: 'Primary Production' }),
      }),
      ctx.env
    );
    expect(regRes.status).toBe(201);
    const regRaw = await regRes.text();
    expect(regRaw).not.toContain(issuedSecret1);
    const regJson = JSON.parse(regRaw) as {
      broker: { installationId: string; status: string; verified: boolean };
    };
    expect(regJson.broker.installationId).toBe('inst_clareos_001');
    expect(regJson.broker.status).toBe('pending_verification');

    // Secret & challenge token stored encrypted in D1
    const dbRow = await ctx.env.DB.prepare(
      `SELECT installation_secret_encrypted, verification_token_encrypted FROM broker_installations WHERE installation_id = 'inst_clareos_001'`
    ).first<{ installation_secret_encrypted: string; verification_token_encrypted: string }>();
    expect(dbRow?.installation_secret_encrypted).toBeTruthy();
    expect(dbRow?.installation_secret_encrypted).not.toContain(issuedSecret1);
    expect(dbRow?.verification_token_encrypted).not.toContain(challengeToken);

    // 5. Well-known proof endpoint serves exact expected payload
    const wkRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/.well-known/clareos-auth-verification'),
      ctx.env
    );
    expect(wkRes.status).toBe(200);
    expect(wkRes.headers.get('cache-control')).toBe('no-store');
    expect(await wkRes.json()).toEqual({
      service: 'clareos-auth',
      installationId: 'inst_clareos_001',
      domain: 'test.worker-manager.local',
      challengeToken,
    });

    // 6. Verify domain
    const verifyRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/verify-domain', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ method: 'http_well_known' }),
      }),
      ctx.env
    );
    expect(verifyRes.status).toBe(200);
    const verifyJson = (await verifyRes.json()) as { broker: { verified: boolean; ready: boolean } };
    expect(verifyJson.broker.verified).toBe(true);
    expect(verifyJson.broker.ready).toBe(true);

    // 7. Rotate secret -> subsequent OAuth init signs with rotated secret
    const rotateRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/rotate-secret', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(rotateRes.status).toBe(200);

    const startRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/broker/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ purpose: 'connect_account', preset: 'workers_core' }),
      }),
      ctx.env
    );
    expect(startRes.status).toBe(200);

    expect(seenAuthHeaders.every((entry) => entry.sigValid)).toBe(true);
    expect(seenAuthHeaders.find((e) => e.path === BROKER_PATHS.oauthCloudflareInit)?.secret).toBe(issuedSecret2);

    // 8. Expired challenge returns 404 from well-known endpoint
    await ctx.env.DB.prepare(
      `UPDATE broker_installations SET challenge_expires_at = ? WHERE installation_id = 'inst_clareos_001'`
    )
      .bind(new Date(Date.now() - 60_000).toISOString())
      .run();
    const wkExpired = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/.well-known/clareos-auth-verification'),
      ctx.env
    );
    expect(wkExpired.status).toBe(404);
  });

  it('enforces identity separation, CLAREOS_BROKER_ENABLED gate, callback session/binding/replay checks, partial scope confirm, refresh, and upstream revoke', async () => {
    const acct1 = '1'.repeat(32);
    const acct2 = '2'.repeat(32);
    let capturedInstallationState = '';
    let capturedNonce = '';
    let capturedCodeChallenge = '';
    let handoffMismatchedInstall = false;
    let simulateRefreshRevoked = false;
    let revokeCount = 0;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const parsedUrl = new URL(url);
      const body = init?.body ? JSON.parse(String(init.body)) : {};

      if (parsedUrl.pathname === BROKER_PATHS.oauthCloudflareInit) {
        capturedInstallationState = body.installationState;
        capturedNonce = body.nonce;
        capturedCodeChallenge = body.codeChallenge;
        return new Response(
          JSON.stringify({
            transactionId: 'tx_broker_1',
            authorizeUrl: 'https://dash.cloudflare.com/oauth2/auth?broker=1',
            expiresAt: new Date(Date.now() + 600_000).toISOString(),
            scopes: body.requestedScopes,
            authorizationMode: body.authorizationMode,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsedUrl.pathname === BROKER_PATHS.oauthHandoffRedeem) {
        expect(body.installationState).toBe(capturedInstallationState);
        expect(body.nonce).toBe(capturedNonce);
        expect(body.codeVerifier).toBeTruthy();
        return new Response(
          JSON.stringify({
            installationId: handoffMismatchedInstall ? 'inst_other' : 'inst_live_01',
            purpose: 'connect_account',
            authorizationMode: 'connect_account',
            cloudflareSub: 'cf-sub-999',
            email: 'cf-owner@example.com',
            name: 'CF Owner',
            twoFactorEnabled: true,
            requestedScopes: ['account:read', 'workers:write', 'dns.write'],
            requestedCapabilities: ['workers', 'dns'],
            grantedScopes: ['account:read', 'workers:write'],
            missingScopes: ['dns.write'],
            scopeGrantStatus: 'partial',
            accessToken: 'cfat_broker_access_111',
            refreshToken: 'cfrt_broker_refresh_111',
            tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
            accounts: [
              { id: acct1, name: 'Primary Edge' },
              { id: acct2, name: 'Secondary Edge' },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsedUrl.pathname === BROKER_PATHS.oauthCloudflareRefresh) {
        if (simulateRefreshRevoked) {
          return new Response(
            JSON.stringify({
              error: { code: 'OAUTH_REVOKED', message: 'Refresh token revoked upstream' },
            }),
            { status: 401, headers: { 'Content-Type': 'application/json' } }
          );
        }
        return new Response(
          JSON.stringify({
            accessToken: 'cfat_broker_access_rotated_222',
            refreshToken: 'cfrt_broker_refresh_rotated_222',
            tokenExpiresAt: new Date(Date.now() + 7200_000).toISOString(),
            grantedScopes: ['account:read', 'workers:write', 'dns.write'],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsedUrl.pathname === BROKER_PATHS.oauthCloudflareRevoke) {
        revokeCount++;
        return new Response(
          JSON.stringify({
            upstreamStatus: 'upstream_confirmed',
            upstreamConfirmed: true,
            upstreamHttpStatus: 200,
            errorCode: null,
            message: 'Cloudflare token revoked upstream',
            retryable: false,
            revokedAt: new Date().toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      // Cloudflare API probes after redeem/confirm
      if (url.includes('/client/v4/accounts/')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      return new Response(JSON.stringify({ error: 'Not mocked: ' + url }), { status: 404 });
    };

    const ctx = createTestEnv(mockFetch);
    ctx.env.CLAREOS_BROKER_BASE_URL = 'https://auth.clareos.workers.dev';
    ctx.env.CLAREOS_ALLOW_ENV_INSTALLATION_FALLBACK = 'true';
    ctx.env.CLAREOS_INSTALLATION_ID = 'inst_live_01';
    ctx.env.CLAREOS_INSTALLATION_SECRET = 'clsec_live_secret_0123456789abcdef';
    ctx.env.CLAREOS_BROKER_ENABLED = 'false';
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'org-owner@example.com' });
    const otherAdmin = await registerTestUser(ctx.app, ctx.env, { email: 'other-user@example.com' });

    // 1. purpose='login' rejected even when disabled (403 identity separation)
    const loginAttempt = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/broker/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ purpose: 'login' }),
      }),
      ctx.env
    );
    expect(loginAttempt.status).toBe(403);
    expect((await loginAttempt.json()) as { code: string }).toMatchObject({ code: 'IDENTITY_SEPARATION_FORBIDDEN' });

    // 2. Disabled broker fails closed with 503
    const disabledStart = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/broker/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ purpose: 'connect_account' }),
      }),
      ctx.env
    );
    expect(disabledStart.status).toBe(503);

    // Enable broker
    ctx.env.CLAREOS_BROKER_ENABLED = 'true';

    // 3. Cross-org target accountId fails with 404
    const foreignAcctId = generateUuid();
    await ctx.env.DB.prepare(
      `INSERT INTO cloudflare_accounts (
        id, organization_id, account_name, cf_account_id, auth_type, status,
        encrypted_api_token, api_token_iv, key_version, created_at, updated_at
      ) VALUES (?, ?, 'Foreign', ?, 'api_token', 'connected', 'enc', 'iv', 'v1', ?, ?)`
    )
      .bind(
        foreignAcctId,
        otherAdmin.user.organizationId,
        '9'.repeat(32),
        new Date().toISOString(),
        new Date().toISOString()
      )
      .run();

    const crossOrgStart = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/broker/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ purpose: 'reconnect', accountId: foreignAcctId }),
      }),
      ctx.env
    );
    expect(crossOrgStart.status).toBe(404);

    // 4. Start connect_account flow -> sets HttpOnly SameSite=Lax browser binding cookie
    const startRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/broker/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ purpose: 'connect_account', preset: 'workers_core', selectAccounts: true }),
      }),
      ctx.env
    );
    expect(startRes.status).toBe(200);
    expect(capturedCodeChallenge.length).toBeGreaterThan(20);
    const setCookie = startRes.headers.get('set-cookie') || '';
    expect(setCookie).toContain('HttpOnly');
    expect(setCookie).toContain('SameSite=Lax');
    expect(setCookie).toContain('Path=/api/v1/installation/cloudflare/callback');
    const bindCookie = extractCookieValue(setCookie, 'clareos_broker_bind');
    expect(bindCookie).toBeTruthy();

    // 5. Callback without wm_session fails and NEVER mints a session cookie
    const noSessionCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/v1/installation/cloudflare/callback?code=hc_1&state=${encodeURIComponent(capturedInstallationState)}`,
        { headers: { Cookie: `clareos_broker_bind=${bindCookie}` } }
      ),
      ctx.env
    );
    expect(noSessionCb.status).toBe(200);
    expect(noSessionCb.headers.get('set-cookie') || '').not.toContain('wm_session=');
    expect(await noSessionCb.text()).toContain('OAUTH_AUTH_ERROR');

    // 6. Callback with wrong browser binding cookie fails without consuming state
    const badBindCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/v1/installation/cloudflare/callback?code=hc_1&state=${encodeURIComponent(capturedInstallationState)}`,
        { headers: { Cookie: `wm_session=${admin.sessionToken}` } }
      ),
      ctx.env
    );
    expect(await badBindCb.text()).toContain('Browser verification cookie was missing');

    // 7. Callback by a different user consumes state and fails session mismatch
    const wrongUserCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/v1/installation/cloudflare/callback?code=hc_1&state=${encodeURIComponent(capturedInstallationState)}`,
        { headers: { Cookie: `wm_session=${otherAdmin.sessionToken}; clareos_broker_bind=${bindCookie}` } }
      ),
      ctx.env
    );
    expect(await wrongUserCb.text()).toContain('Session Mismatch');

    // 8. Start fresh flow and test installationId mismatch rejection
    const start2 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/broker/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ purpose: 'connect_account', preset: 'workers_core', selectAccounts: true }),
      }),
      ctx.env
    );
    const bind2 = extractCookieValue(start2.headers.get('set-cookie'), 'clareos_broker_bind');
    handoffMismatchedInstall = true;
    const mismatchCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/v1/installation/cloudflare/callback?code=hc_2&state=${encodeURIComponent(capturedInstallationState)}`,
        { headers: { Cookie: `wm_session=${admin.sessionToken}; clareos_broker_bind=${bind2}` } }
      ),
      ctx.env
    );
    expect(await mismatchCb.text()).toContain('installationId mismatch');
    handoffMismatchedInstall = false;

    // 9. Happy-path flow -> pending selection -> confirm -> state replay rejected -> token refresh -> revoke
    const start3 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/broker/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ purpose: 'connect_account', preset: 'workers_core', selectAccounts: true }),
      }),
      ctx.env
    );
    const bind3 = extractCookieValue(start3.headers.get('set-cookie'), 'clareos_broker_bind');
    const validState = capturedInstallationState;

    const okCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/v1/installation/cloudflare/callback?code=hc_valid&state=${encodeURIComponent(validState)}`,
        { headers: { Cookie: `wm_session=${admin.sessionToken}; clareos_broker_bind=${bind3}` } }
      ),
      ctx.env
    );
    expect(okCb.status).toBe(200);
    const csp = okCb.headers.get('content-security-policy') || '';
    expect(csp).toContain("script-src 'self' 'nonce-");
    const cbHtml = await okCb.text();
    expect(cbHtml).toContain('OAUTH_SELECT_ACCOUNTS');
    expect(cbHtml).toContain('"provider":"broker"');
    const pendingMatch = cbHtml.match(/"pendingToken":"([^"]+)"/);
    const pendingToken = pendingMatch![1];

    // State replay fails closed and state secrets scrubbed
    const replayCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/v1/installation/cloudflare/callback?code=hc_valid&state=${encodeURIComponent(validState)}`,
        { headers: { Cookie: `wm_session=${admin.sessionToken}; clareos_broker_bind=${bind3}` } }
      ),
      ctx.env
    );
    expect(await replayCb.text()).toContain('Authorization Expired');
    const scrubbedState = await ctx.env.DB.prepare(
      `SELECT nonce_encrypted, code_verifier_encrypted FROM broker_oauth_states WHERE state_hash = ?`
    )
      .bind(sha256Hex(validState))
      .first<{ nonce_encrypted: string; code_verifier_encrypted: string }>();
    expect(scrubbedState?.nonce_encrypted).toBe('[CONSUMED]');
    expect(scrubbedState?.code_verifier_encrypted).toBe('[CONSUMED]');

    // Confirm selected account 1
    const confirmRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/broker/oauth/confirm', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ pendingToken, selectedCfAccountIds: [acct1] }),
      }),
      ctx.env
    );
    expect(confirmRes.status).toBe(201);
    const confirmJson = (await confirmRes.json()) as {
      connectedCount: number;
      accounts: Array<{
        id: string;
        connectionOrigin: string;
        scopeGrantStatus: string;
        missingScopes: string[];
        cloudflareSub: string;
      }>;
    };
    expect(confirmJson.connectedCount).toBe(1);
    const createdAcctId = confirmJson.accounts[0].id;
    expect(confirmJson.accounts[0].connectionOrigin).toBe('broker');
    expect(confirmJson.accounts[0].scopeGrantStatus).toBe('partial');
    expect(confirmJson.accounts[0].missingScopes).toEqual(['dns.write']);
    expect(confirmJson.accounts[0].cloudflareSub).toBe('cf-sub-999');

    // Pending token scrubbed & cannot be replayed
    const pendingReplay = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/broker/oauth/confirm', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ pendingToken, selectedCfAccountIds: [acct2] }),
      }),
      ctx.env
    );
    expect(pendingReplay.status).toBe(404);

    // 10. resolveAccountToken refreshes near-expiry broker account
    await ctx.env.DB.prepare(`UPDATE cloudflare_accounts SET token_expires_at = ? WHERE id = ?`)
      .bind(new Date(Date.now() + 30_000).toISOString(), createdAcctId)
      .run();
    const acctRowNearExp = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
      .bind(createdAcctId)
      .first<any>();
    const refreshedAccess = await resolveAccountToken(ctx.env, acctRowNearExp);
    expect(refreshedAccess).toBe('cfat_broker_access_rotated_222');

    // 11. OAUTH_REVOKED during refresh transitions account to expired
    simulateRefreshRevoked = true;
    await ctx.env.DB.prepare(`UPDATE cloudflare_accounts SET token_expires_at = ? WHERE id = ?`)
      .bind(new Date(Date.now() + 10_000).toISOString(), createdAcctId)
      .run();
    const acctRowRevoked = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
      .bind(createdAcctId)
      .first<any>();
    await expect(resolveAccountToken(ctx.env, acctRowRevoked)).rejects.toThrow(/refresh failed/i);
    const afterRevoked = await ctx.env.DB.prepare(`SELECT status FROM cloudflare_accounts WHERE id = ?`)
      .bind(createdAcctId)
      .first<{ status: string }>();
    expect(afterRevoked?.status).toBe('expired');

    // 12. Disconnect revokes upstream via Central Broker & clears local encrypted tokens
    const disconnectRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${createdAcctId}/disconnect`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ confirm: true }),
      }),
      ctx.env
    );
    expect(disconnectRes.status).toBe(200);
    const disconnectJson = (await disconnectRes.json()) as {
      account: { status: string; upstreamRevocationStatus: string };
      revocation: { upstreamConfirmed: boolean };
    };
    expect(revokeCount).toBe(1);
    expect(disconnectJson.account.status).toBe('disconnected');
    expect(disconnectJson.account.upstreamRevocationStatus).toBe('upstream_confirmed');
    expect(disconnectJson.revocation.upstreamConfirmed).toBe(true);
  });

  it('redacts broker secrets, rejects unsafe transport/redirects/timeouts, and bootstraps migration 0014 on blank D1', async () => {
    const sample =
      'X-ClareOS-Installation-Secret: clsec_abc1234567890 secret={"installationSecret":"clsec_xyz","handoffCode":"hc_secret_999","codeVerifier":"cv_secret_888"}';
    const redacted = redactSecrets(sample);
    expect(redacted).not.toContain('clsec_abc1234567890');
    expect(redacted).not.toContain('clsec_xyz');
    expect(redacted).not.toContain('hc_secret_999');
    expect(redacted).not.toContain('cv_secret_888');

    expect(() =>
      normalizeBrokerBaseUrl('http://auth.clareos.workers.dev', { allowLocalHttp: true, isProduction: true })
    ).toThrow(/HTTPS/i);

    const redirectClient = new ClareOsBrokerClient({
      baseUrl: 'https://auth.clareos.workers.dev',
      fetchFn: async () => new Response(null, { status: 302, headers: { Location: 'https://evil.example' } }),
    });
    await expect(
      redirectClient.registerInstallation({
        origin: 'https://test.worker-manager.local',
        callbackUrl: 'https://test.worker-manager.local/api/v1/installation/cloudflare/callback',
      })
    ).rejects.toThrow(/redirect/i);

    const badJsonClient = new ClareOsBrokerClient({
      baseUrl: 'https://auth.clareos.workers.dev',
      fetchFn: async () => new Response('not-json', { status: 200 }),
    });
    await expect(
      badJsonClient.registerInstallation({
        origin: 'https://test.worker-manager.local',
        callbackUrl: 'https://test.worker-manager.local/api/v1/installation/cloudflare/callback',
      })
    ).rejects.toThrow(/malformed JSON/i);

    const freshDb = new LocalD1Database(':memory:');
    await ensureD1SchemaBootstrapped(freshDb);
    await ensureD1SchemaBootstrapped(freshDb);
    const tables = await freshDb
      .prepare(`SELECT name FROM sqlite_master WHERE type = 'table'`)
      .all<{ name: string }>();
    const names = new Set(tables.results.map((t) => t.name));
    expect(names.has('broker_installations')).toBe(true);
    expect(names.has('broker_oauth_states')).toBe(true);
    expect(names.has('broker_oauth_pending')).toBe(true);
    const mig = await freshDb
      .prepare(`SELECT name FROM _wm_migrations WHERE name = '0014_central_broker_integration.sql'`)
      .first<{ name: string }>();
    expect(mig?.name).toBe('0014_central_broker_integration.sql');
  });

  it('F-03: aligns all ClareOS Broker OAuth scopes and presets strictly with the canonical Cloudflare catalog', async () => {
    const legacyColonAndOidc = [
      'offline_access',
      'openid',
      'profile',
      'email',
      'offline',
      'account:read',
      'workers:read',
      'workers:write',
      'zone:read',
      'dns_records:read',
      'dns_records:edit',
    ];

    const allDefinedScopeLists = [
      DEFAULT_BROKER_MINIMAL_SCOPES,
      CLAREOS_WORKSPACE_BROKER_SCOPES,
      ...BROKER_SCOPE_PRESETS.map((p) => p.scopes),
    ];

    for (const list of allDefinedScopeLists) {
      expect(list.length).toBeGreaterThan(0);
      for (const bad of legacyColonAndOidc) {
        expect(list).not.toContain(bad);
      }
      for (const scope of list) {
        expect(CLOUDFLARE_SCOPE_SET.has(scope)).toBe(true);
        expect(isCanonicalBrokerScope(scope)).toBe(true);
      }
    }

    const minimalResolved = resolveRequestedBrokerScopes({ preset: 'minimal' });
    expect(minimalResolved.confirmHighRisk).toBe(false);
    expect(minimalResolved.scopes).toEqual([
      'account-settings.read',
      'memberships.read',
      'user-details.read',
    ]);

    const workersCoreResolved = resolveRequestedBrokerScopes({ preset: 'workers_core' });
    expect(workersCoreResolved.confirmHighRisk).toBe(true);
    expect(workersCoreResolved.scopes).toContain('workers-scripts.metadata_read');
    expect(workersCoreResolved.scopes).toContain('workers-scripts.edit');

    const readOnlyCustom = resolveRequestedBrokerScopes({ scopes: ['zone.read', 'dns.read'] });
    expect(readOnlyCustom.confirmHighRisk).toBe(false);
    expect(readOnlyCustom.scopes).toEqual(['dns.read', 'zone.read']);

    const writeCustom = resolveRequestedBrokerScopes({ scopes: ['zone.read', 'dns.write'] });
    expect(writeCustom.confirmHighRisk).toBe(true);

    for (const rejectedScope of ['offline_access', 'account:read', 'workers:write', 'dns_records:edit']) {
      expect(() => resolveRequestedBrokerScopes({ scopes: [rejectedScope] })).toThrowError(
        CloudflareScopeAggregationError
      );
    }

    const ctx = createTestEnv(async () => new Response('{}', { status: 200 }));
    cleanups.push(ctx.cleanup);
    ctx.env.CLAREOS_BROKER_BASE_URL = 'https://auth.clareos.workers.dev';
    ctx.env.CLAREOS_ALLOW_ENV_INSTALLATION_FALLBACK = 'true';
    ctx.env.CLAREOS_INSTALLATION_ID = 'inst_scope_test';
    ctx.env.CLAREOS_INSTALLATION_SECRET = 'clsec_scope_secret_0123456789abcdef';
    ctx.env.CLAREOS_BROKER_ENABLED = 'true';

    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'broker-scopes@example.com' });
    const badStart = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/broker/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ purpose: 'connect_account', scopes: ['account:read', 'offline_access'] }),
      }),
      ctx.env
    );
    expect(badStart.status).toBe(400);
  });
});
