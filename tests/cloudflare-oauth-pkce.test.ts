import crypto from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import { decryptSecret, sha256Hex } from '../src/worker/crypto';
import { createTestEnv, extractSessionCookie, registerTestUser } from './test-harness';

function computeS256Challenge(verifier: string): string {
  return crypto
    .createHash('sha256')
    .update(verifier)
    .digest('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

async function addOrgMember(
  ctx: ReturnType<typeof createTestEnv>,
  organizationId: string,
  email: string,
  role: 'viewer' | 'operator' | 'developer' | 'org_admin'
) {
  const reg = await registerTestUser(ctx.app, ctx.env, {
    email,
    organizationName: `TempOrg-${Math.random().toString(36).slice(2, 7)}`,
  });
  await ctx.env.DB.prepare(
    `INSERT INTO organization_members (id, organization_id, user_id, role, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  )
    .bind(
      crypto.randomUUID(),
      organizationId,
      reg.user.id,
      role,
      new Date().toISOString(),
      new Date().toISOString()
    )
    .run();

  const switchRes = await ctx.app.fetch(
    new Request('https://test.worker-manager.local/api/auth/switch-organization', {
      method: 'POST',
      headers: {
        Cookie: `wm_session=${reg.sessionToken}`,
        'X-CSRF-Token': reg.csrfToken,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ organizationId }),
    }),
    ctx.env
  );
  expect(switchRes.status).toBe(200);
  const switched = (await switchRes.json()) as { csrfToken: string };
  const rotatedSessionToken = extractSessionCookie(switchRes) || reg.sessionToken;
  return {
    userId: reg.user.id,
    email: reg.user.email,
    sessionToken: rotatedSessionToken,
    csrfToken: switched.csrfToken,
  };
}

describe('Cloudflare OAuth 2.0 + PKCE Account Integration', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('works as a public PKCE (none) client without CLOUDFLARE_OAUTH_CLIENT_SECRET, verifies S256 verifier, and encrypts tokens at rest', async () => {
    let capturedTokenParams: URLSearchParams | null = null;
    const acctOne = '1'.repeat(32);
    const accessTokenPlain = 'cfat_pkce_access_token_secret_998877';
    const refreshTokenPlain = 'cfrt_pkce_refresh_token_secret_665544';

    const ctx = createTestEnv(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://dash.cloudflare.com/oauth2/token') {
        capturedTokenParams = new URLSearchParams(String(init?.body || ''));
        return new Response(
          JSON.stringify({
            access_token: accessTokenPlain,
            refresh_token: refreshTokenPlain,
            expires_in: 3600,
            scope: 'openid profile email offline_access account:read workers-platform.read',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url === 'https://dash.cloudflare.com/oauth2/userinfo') {
        return new Response(
          JSON.stringify({ sub: 'cf-user-sub-1', email: 'cf-owner@example.com', name: 'CF Owner' }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/client/v4/accounts')) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: [{ id: acctOne, name: 'Authorized Edge One', type: 'standard' }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response(JSON.stringify({ success: true, result: [] }), { status: 200 });
    });
    cleanups.push(ctx.cleanup);

    // Public PKCE client: NO client secret configured
    delete ctx.env.CLOUDFLARE_OAUTH_CLIENT_SECRET;
    ctx.env.CLOUDFLARE_OAUTH_REDIRECT_URI = 'https://clareos.example.com/api/integrations/cloudflare/callback';

    const userA = await registerTestUser(ctx.app, ctx.env, { email: 'pkce-user@example.com' });

    const statusRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
        headers: { Cookie: `wm_session=${userA.sessionToken}` },
      }),
      ctx.env
    );
    expect(statusRes.status).toBe(200);
    const statusJson = (await statusRes.json()) as {
      configured: boolean;
      tokenEndpointAuthMethod: string;
      redirectUri: string;
      endpoints: { openidConfiguration: string; authorization: string; token: string; revoke: string; userinfo: string };
    };
    expect(statusJson.configured).toBe(true);
    expect(statusJson.tokenEndpointAuthMethod).toBe('none');
    expect(statusJson.redirectUri).toBe('https://clareos.example.com/api/integrations/cloudflare/callback');
    expect(statusJson.endpoints.openidConfiguration).toBe('https://dash.cloudflare.com/.well-known/openid-configuration');

    // Direct 302 redirect connect mode
    const redirectConnectRes = await ctx.app.fetch(
      new Request(
        'https://test.worker-manager.local/api/integrations/cloudflare/connect?features=account_identity,workers_read',
        {
          headers: { Cookie: `wm_session=${userA.sessionToken}` },
        }
      ),
      ctx.env
    );
    expect(redirectConnectRes.status).toBe(302);
    const location = redirectConnectRes.headers.get('location')!;
    const authUrl = new URL(location);
    expect(authUrl.origin + authUrl.pathname).toBe('https://dash.cloudflare.com/oauth2/auth');
    expect(authUrl.searchParams.get('response_type')).toBe('code');
    expect(authUrl.searchParams.get('client_id')).toBe('cf-test-client-id');
    expect(authUrl.searchParams.get('redirect_uri')).toBe('https://clareos.example.com/api/integrations/cloudflare/callback');
    expect(authUrl.searchParams.get('code_challenge_method')).toBe('S256');
    const state = authUrl.searchParams.get('state')!;
    const codeChallenge = authUrl.searchParams.get('code_challenge')!;
    expect(state.length).toBeGreaterThanOrEqual(32);
    expect(codeChallenge.length).toBeGreaterThanOrEqual(32);

    // Execute callback (also supports trailing slash)
    const cbRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback/?code=cf_auth_code_1&state=${encodeURIComponent(state)}`
      ),
      ctx.env
    );
    expect(cbRes.status).toBe(200);
    const cbHtml = await cbRes.text();
    expect(cbHtml).toContain('CLOUDFLARE_OAUTH_RESULT');
    expect(cbHtml).toContain('Cloudflare Account Connected');

    // Public PKCE assertion: client_secret MUST NOT be sent when not configured, and S256 verifier MUST match challenge
    expect(capturedTokenParams).not.toBeNull();
    expect(capturedTokenParams!.get('client_secret')).toBeNull();
    expect(capturedTokenParams!.get('grant_type')).toBe('authorization_code');
    expect(capturedTokenParams!.get('client_id')).toBe('cf-test-client-id');
    const sentVerifier = capturedTokenParams!.get('code_verifier')!;
    expect(computeS256Challenge(sentVerifier)).toBe(codeChallenge);

    // Verify encrypted at rest in D1 & zero plaintext leakage in API responses
    const rawDbRow = await ctx.env.DB.prepare(
      `SELECT encrypted_access_token, access_token_iv, encrypted_refresh_token, refresh_token_iv, key_version
       FROM cloudflare_oauth_connections WHERE user_id = ?`
    )
      .bind(userA.user.id)
      .first<{
        encrypted_access_token: string;
        access_token_iv: string;
        encrypted_refresh_token: string;
        refresh_token_iv: string;
        key_version: string;
      }>();
    expect(rawDbRow).not.toBeNull();
    expect(rawDbRow!.encrypted_access_token).not.toContain(accessTokenPlain);
    expect(rawDbRow!.encrypted_refresh_token).not.toContain(refreshTokenPlain);

    const decryptedAccess = await decryptSecret(
      rawDbRow!.encrypted_access_token,
      rawDbRow!.access_token_iv,
      ctx.env.ENCRYPTION_KEY!
    );
    expect(decryptedAccess).toBe(accessTokenPlain);

    const accountsRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/accounts', {
        headers: { Cookie: `wm_session=${userA.sessionToken}` },
      }),
      ctx.env
    );
    expect(accountsRes.status).toBe(200);
    const accountsText = await accountsRes.text();
    expect(accountsText).not.toContain(accessTokenPlain);
    expect(accountsText).not.toContain(refreshTokenPlain);
    expect(accountsText).not.toContain(rawDbRow!.encrypted_access_token);
  });

  it('rejects expired state, state replay, invalid callback inputs, XSS error params, and untrusted redirectUri', async () => {
    const ctx = createTestEnv(async () => new Response(JSON.stringify({ success: true, result: [] }), { status: 200 }));
    cleanups.push(ctx.cleanup);
    delete ctx.env.CLOUDFLARE_OAUTH_CLIENT_SECRET;

    const reg = await registerTestUser(ctx.app, ctx.env, { email: 'state-security@example.com' });

    // Untrusted redirectUri
    const badRedirectRes = await ctx.app.fetch(
      new Request(
        'https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&redirectUri=https://evil.example/api/integrations/cloudflare/callback',
        { headers: { Cookie: `wm_session=${reg.sessionToken}` } }
      ),
      ctx.env
    );
    expect(badRedirectRes.status).toBe(400);

    // Error param XSS escaping
    const xssCb = await ctx.app.fetch(
      new Request(
        'https://test.worker-manager.local/api/integrations/cloudflare/callback?error=access_denied&error_description=' +
          encodeURIComponent('<script>alert(1)</script>')
      ),
      ctx.env
    );
    expect(xssCb.status).toBe(400);
    const xssHtml = await xssCb.text();
    expect(xssHtml).not.toContain('<script>alert(1)</script>');
    expect(xssHtml).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');

    // Missing params
    const missingCb = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/callback'),
      ctx.env
    );
    expect(missingCb.status).toBe(400);

    // Start valid flow then expire its state in DB
    const connectRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
        headers: { Cookie: `wm_session=${reg.sessionToken}` },
      }),
      ctx.env
    );
    const { url } = (await connectRes.json()) as { url: string };
    const state = new URL(url).searchParams.get('state')!;
    await ctx.env.DB.prepare(`UPDATE oauth_states SET expires_at = '2000-01-01T00:00:00.000Z' WHERE state_hash = ?`)
      .bind(sha256Hex(state))
      .run();

    const expiredCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c1&state=${encodeURIComponent(state)}`
      ),
      ctx.env
    );
    expect(expiredCb.status).toBe(400);
    expect(await expiredCb.text()).toContain('invalid, expired');

    // Replay check: valid flow consumed once, second callback fails
    ctx.env.fetchImpl = async (input) => {
      const u = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (u === 'https://dash.cloudflare.com/oauth2/token') {
        return new Response(JSON.stringify({ access_token: 'tok-once', expires_in: 3600 }), { status: 200 });
      }
      if (u === 'https://dash.cloudflare.com/oauth2/userinfo') {
        return new Response(JSON.stringify({ sub: 'sub-once', email: 'once@example.com' }), { status: 200 });
      }
      if (u.includes('/client/v4/accounts')) {
        return new Response(JSON.stringify({ success: true, result: [{ id: 'c'.repeat(32), name: 'Once Acct' }] }), {
          status: 200,
        });
      }
      return new Response('{}', { status: 200 });
    };

    const connectRes2 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
        headers: { Cookie: `wm_session=${reg.sessionToken}` },
      }),
      ctx.env
    );
    const state2 = new URL(((await connectRes2.json()) as { url: string }).url).searchParams.get('state')!;

    const firstUse = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c2&state=${encodeURIComponent(state2)}`
      ),
      ctx.env
    );
    expect(firstUse.status).toBe(200);

    const replayUse = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c2&state=${encodeURIComponent(state2)}`
      ),
      ctx.env
    );
    expect(replayUse.status).toBe(400);
  });

  it('enforces explicit account consent: stores nothing on zero accounts, connects multiple authorized accounts, and rejects unauthorized cfAccountId', async () => {
    const acctA = 'a'.repeat(32);
    const acctB = 'b'.repeat(32);
    const unauthorizedAcct = 'f'.repeat(32);
    let returnZeroAccounts = true;

    const ctx = createTestEnv(async (input) => {
      const u = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (u === 'https://dash.cloudflare.com/oauth2/token') {
        return new Response(JSON.stringify({ access_token: 'tok-multi', refresh_token: 'ref-multi', expires_in: 3600 }), {
          status: 200,
        });
      }
      if (u === 'https://dash.cloudflare.com/oauth2/userinfo') {
        return new Response(JSON.stringify({ sub: 'sub-multi', email: 'multi@example.com' }), { status: 200 });
      }
      if (u.includes('/client/v4/accounts')) {
        return new Response(
          JSON.stringify({
            success: true,
            result: returnZeroAccounts
              ? []
              : [
                  { id: acctA, name: 'Consent Account A', type: 'standard' },
                  { id: acctB, name: 'Consent Account B', type: 'enterprise' },
                ],
          }),
          { status: 200 }
        );
      }
      return new Response('{}', { status: 200 });
    });
    cleanups.push(ctx.cleanup);
    delete ctx.env.CLOUDFLARE_OAUTH_CLIENT_SECRET;

    const reg = await registerTestUser(ctx.app, ctx.env, { email: 'consent@example.com' });

    // 1. Zero accounts authorized -> fails and stores nothing
    const startZero = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
        headers: { Cookie: `wm_session=${reg.sessionToken}` },
      }),
      ctx.env
    );
    const zeroState = new URL(((await startZero.json()) as { url: string }).url).searchParams.get('state')!;
    const zeroCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=czero&state=${encodeURIComponent(zeroState)}`
      ),
      ctx.env
    );
    expect(zeroCb.status).toBe(400);
    expect(await zeroCb.text()).toContain('No Cloudflare accounts were authorized');

    const connCountAfterZero = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM cloudflare_oauth_connections WHERE user_id = ?`
    )
      .bind(reg.user.id)
      .first<{ cnt: number }>();
    expect(connCountAfterZero?.cnt).toBe(0);

    // 2. Multiple authorized accounts -> connects both explicitly authorized accounts
    returnZeroAccounts = false;
    const startMulti = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
        headers: { Cookie: `wm_session=${reg.sessionToken}` },
      }),
      ctx.env
    );
    const multiState = new URL(((await startMulti.json()) as { url: string }).url).searchParams.get('state')!;
    const multiCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=cmulti&state=${encodeURIComponent(multiState)}`
      ),
      ctx.env
    );
    expect(multiCb.status).toBe(200);

    const accountsRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/accounts', {
        headers: { Cookie: `wm_session=${reg.sessionToken}` },
      }),
      ctx.env
    );
    const accountsJson = (await accountsRes.json()) as {
      accounts: Array<{ cfAccountId: string; accountName: string }>;
    };
    expect(accountsJson.accounts.map((a) => a.cfAccountId)).toEqual([acctA, acctB]);

    // 3. Reject arbitrary frontend-supplied unauthorized account ID
    const verifyAuthorized = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/accounts/verify-access', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ cfAccountId: acctA }),
      }),
      ctx.env
    );
    expect(verifyAuthorized.status).toBe(200);

    const verifyUnauthorized = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/accounts/verify-access', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ cfAccountId: unauthorizedAcct }),
      }),
      ctx.env
    );
    expect(verifyUnauthorized.status).toBe(403);
  });

  it('enforces strict user and organization isolation on OAuth connections and prevents cross-user tampering', async () => {
    const acctA = 'd'.repeat(32);
    const ctx = createTestEnv(async (input) => {
      const u = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (u === 'https://dash.cloudflare.com/oauth2/token') {
        return new Response(
          JSON.stringify({ access_token: 'tok-iso', refresh_token: 'ref-iso', expires_in: 3600 }),
          { status: 200 }
        );
      }
      if (u === 'https://dash.cloudflare.com/oauth2/userinfo') {
        return new Response(JSON.stringify({ sub: 'sub-iso', email: 'iso@example.com' }), { status: 200 });
      }
      if (u.includes('/client/v4/accounts')) {
        return new Response(JSON.stringify({ success: true, result: [{ id: acctA, name: 'Iso Account' }] }), {
          status: 200,
        });
      }
      return new Response('{}', { status: 200 });
    });
    cleanups.push(ctx.cleanup);
    delete ctx.env.CLOUDFLARE_OAUTH_CLIENT_SECRET;

    const userA = await registerTestUser(ctx.app, ctx.env, { email: 'user-a@example.com', organizationName: 'Org Alpha' });
    const userB_SameOrg = await addOrgMember(ctx, userA.user.organizationId, 'user-b@example.com', 'org_admin');
    const userC_OtherOrg = await registerTestUser(ctx.app, ctx.env, {
      email: 'user-c@example.com',
      organizationName: 'Org Beta',
    });

    // User A connects Cloudflare
    const startRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
        headers: { Cookie: `wm_session=${userA.sessionToken}` },
      }),
      ctx.env
    );
    const state = new URL(((await startRes.json()) as { url: string }).url).searchParams.get('state')!;
    await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=ciso&state=${encodeURIComponent(state)}`
      ),
      ctx.env
    );

    const listA = (await (
      await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/accounts', {
          headers: { Cookie: `wm_session=${userA.sessionToken}` },
        }),
        ctx.env
      )
    ).json()) as { connections: Array<{ id: string }>; accounts: unknown[] };
    expect(listA.connections).toHaveLength(1);
    const connId = listA.connections[0].id;

    // User B (same org!) and User C (different org!) see ZERO connections for User A even with ?userId= param tampering
    for (const other of [
      { cookie: userB_SameOrg.sessionToken, csrf: userB_SameOrg.csrfToken },
      { cookie: userC_OtherOrg.sessionToken, csrf: userC_OtherOrg.csrfToken },
    ]) {
      const listOther = (await (
        await ctx.app.fetch(
          new Request(
            `https://test.worker-manager.local/api/integrations/cloudflare/accounts?userId=${encodeURIComponent(userA.user.id)}`,
            { headers: { Cookie: `wm_session=${other.cookie}` } }
          ),
          ctx.env
        )
      ).json()) as { connections: unknown[]; accounts: unknown[] };
      expect(listOther.connections).toHaveLength(0);
      expect(listOther.accounts).toHaveLength(0);

      for (const action of ['refresh', 'disconnect', 'revoke']) {
        const res = await ctx.app.fetch(
          new Request(`https://test.worker-manager.local/api/integrations/cloudflare/${action}`, {
            method: 'POST',
            headers: {
              Cookie: `wm_session=${other.cookie}`,
              'X-CSRF-Token': other.csrf,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify({ connectionId: connId }),
          }),
          ctx.env
        );
        expect(res.status).toBe(404);
      }
    }
  });

  it('supports least-privilege scope selection, tracks missing feature scopes, handles refresh + invalid_grant expiration, local disconnect, and upstream revoke', async () => {
    let revokeCalls = 0;
    let refreshMode: 'rotate' | 'invalid_grant' = 'rotate';
    let revokeUpstreamStatus = 200;

    const ctx = createTestEnv(async (input) => {
      const u = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (u === 'https://dash.cloudflare.com/oauth2/token') {
        const bodyParams = new URLSearchParams(
          typeof input === 'object' && 'body' in input ? '' : ''
        );
        void bodyParams;
        if (refreshMode === 'invalid_grant' && u.includes('token')) {
          // Differentiate initial exchange vs refresh via counter below
        }
        return new Response(
          JSON.stringify({
            access_token: 'cfat_v1',
            refresh_token: 'cfrt_v1',
            expires_in: 3600,
            scope: 'openid profile email offline_access account:read',
          }),
          { status: 200 }
        );
      }
      if (u === 'https://dash.cloudflare.com/oauth2/userinfo') {
        return new Response(JSON.stringify({ sub: 'sub-life', email: 'life@example.com' }), { status: 200 });
      }
      if (u.includes('/client/v4/accounts')) {
        return new Response(JSON.stringify({ success: true, result: [{ id: 'e'.repeat(32), name: 'Lifecycle Edge' }] }), {
          status: 200,
        });
      }
      if (u === 'https://dash.cloudflare.com/oauth2/revoke') {
        revokeCalls++;
        return new Response('', { status: revokeUpstreamStatus });
      }
      return new Response('{}', { status: 200 });
    });

    // Replace fetchImpl with stateful token grant handler
    let tokenCalls = 0;
    ctx.env.fetchImpl = async (input, init) => {
      const u = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (u === 'https://dash.cloudflare.com/oauth2/token') {
        tokenCalls++;
        const params = new URLSearchParams(String(init?.body || ''));
        if (params.get('grant_type') === 'refresh_token') {
          if (refreshMode === 'invalid_grant') {
            return new Response(JSON.stringify({ error: 'invalid_grant', error_description: 'Token revoked' }), {
              status: 400,
            });
          }
          return new Response(
            JSON.stringify({
              access_token: `cfat_rotated_${tokenCalls}`,
              refresh_token: `cfrt_rotated_${tokenCalls}`,
              expires_in: 7200,
              scope: 'openid profile email offline_access account:read',
            }),
            { status: 200 }
          );
        }
        return new Response(
          JSON.stringify({
            access_token: 'cfat_initial_1',
            refresh_token: 'cfrt_initial_1',
            expires_in: 3600,
            scope: 'openid profile email offline_access account:read',
          }),
          { status: 200 }
        );
      }
      if (u === 'https://dash.cloudflare.com/oauth2/userinfo') {
        return new Response(JSON.stringify({ sub: 'sub-life', email: 'life@example.com' }), { status: 200 });
      }
      if (u.includes('/client/v4/accounts')) {
        return new Response(JSON.stringify({ success: true, result: [{ id: 'e'.repeat(32), name: 'Lifecycle Edge' }] }), {
          status: 200,
        });
      }
      if (u === 'https://dash.cloudflare.com/oauth2/revoke') {
        revokeCalls++;
        return new Response('', { status: revokeUpstreamStatus });
      }
      return new Response('{}', { status: 200 });
    };
    cleanups.push(ctx.cleanup);
    delete ctx.env.CLOUDFLARE_OAUTH_CLIENT_SECRET;

    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'life@example.com' });
    const viewer = await addOrgMember(ctx, owner.user.organizationId, 'viewer@example.com', 'viewer');

    // Create an unrelated ClareOS project to prove disconnect preserves unrelated resources
    const projectRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ name: 'Preserved Project', slug: 'preserved-project' }),
      }),
      ctx.env
    );
    expect(projectRes.status).toBe(201);

    // RBAC: viewer blocked from connect
    const viewerConnect = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
        headers: { Cookie: `wm_session=${viewer.sessionToken}` },
      }),
      ctx.env
    );
    expect(viewerConnect.status).toBe(403);

    // Least-privilege baseline request (only account_identity)
    const connectRes = await ctx.app.fetch(
      new Request(
        'https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&features=account_identity',
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    const connectJson = (await connectRes.json()) as { url: string; scopes: string };
    expect(connectJson.scopes).toBe('account-settings.read memberships.read user-details.read');
    const state = new URL(connectJson.url).searchParams.get('state')!;

    await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=clife&state=${encodeURIComponent(state)}`
      ),
      ctx.env
    );

    const statusJson = (await (
      await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        ctx.env
      )
    ).json()) as {
      activeConnection: {
        id: string;
        grantedFeatures: string[];
        missingFeatures: Array<{ id: string }>;
      };
    };
    const connId = statusJson.activeConnection.id;
    expect(statusJson.activeConnection.grantedFeatures).toEqual(['account_identity']);
    expect(statusJson.activeConnection.missingFeatures.map((m) => m.id)).toContain('dns_edit');

    // Refresh succeeds and rotates tokens
    const refreshOk = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/refresh', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ connectionId: connId }),
      }),
      ctx.env
    );
    expect(refreshOk.status).toBe(200);

    // Invalid grant on refresh marks connection expired
    refreshMode = 'invalid_grant';
    const refreshFail = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/refresh', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ connectionId: connId }),
      }),
      ctx.env
    );
    expect(refreshFail.status).toBe(401);
    const expiredRow = await ctx.env.DB.prepare(`SELECT status FROM cloudflare_oauth_connections WHERE id = ?`)
      .bind(connId)
      .first<{ status: string }>();
    expect(expiredRow?.status).toBe('expired');

    // Local disconnect removes local tokens WITHOUT calling Cloudflare revoke & preserves project
    const disconnectRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/disconnect', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ connectionId: connId }),
      }),
      ctx.env
    );
    expect(disconnectRes.status).toBe(200);
    expect(revokeCalls).toBe(0);

    const projectCheck = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        headers: { Cookie: `wm_session=${owner.sessionToken}` },
      }),
      ctx.env
    );
    const projectsBody = (await projectCheck.json()) as { projects: Array<{ name: string; slug: string }> };
    expect(
      projectsBody.projects.some((p) => p.name === 'Preserved Project' && p.slug.startsWith('preserved-project-'))
    ).toBe(true);

    // Reconnect and test Revoke (including graceful handling when upstream returns 400 already-revoked)
    refreshMode = 'rotate';
    const reconnectRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&connectionId=${encodeURIComponent(connId)}`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    const reState = new URL(((await reconnectRes.json()) as { url: string }).url).searchParams.get('state')!;
    await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=creconn&state=${encodeURIComponent(reState)}`
      ),
      ctx.env
    );

    revokeUpstreamStatus = 400; // simulate already expired/revoked upstream
    const revokeRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/revoke', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ connectionId: connId }),
      }),
      ctx.env
    );
    expect(revokeRes.status).toBe(200);
    expect(revokeCalls).toBe(2); // refresh token + access token attempted

    const revokedDb = await ctx.env.DB.prepare(
      `SELECT status, encrypted_access_token, encrypted_refresh_token FROM cloudflare_oauth_connections WHERE id = ?`
    )
      .bind(connId)
      .first<{ status: string; encrypted_access_token: string | null; encrypted_refresh_token: string | null }>();
    expect(revokedDb?.status).toBe('revoked');
    expect(revokedDb?.encrypted_access_token).toBeNull();
    expect(revokedDb?.encrypted_refresh_token).toBeNull();
  });

  it('F-01: validates delegated client organization context in Cloudflare OAuth callbacks and fails closed when switched or revoked', async () => {
    const clientCfAcct = 'f'.repeat(32);
    const ctx = createTestEnv(async (input) => {
      const u = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (u === 'https://dash.cloudflare.com/oauth2/token') {
        return new Response(
          JSON.stringify({
            access_token: 'cfat_delegated_access_123',
            refresh_token: 'cfrt_delegated_refresh_123',
            expires_in: 3600,
            scope: 'account-settings.read memberships.read user-details.read',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (u === 'https://dash.cloudflare.com/oauth2/userinfo') {
        return new Response(JSON.stringify({ sub: 'cf-sub-delegated', email: 'client-cf@example.com' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (u.includes('/client/v4/accounts')) {
        return new Response(
          JSON.stringify({
            success: true,
            result: [{ id: clientCfAcct, name: 'Client Delegated Edge', type: 'standard' }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response('{}', { status: 200 });
    });
    cleanups.push(ctx.cleanup);
    delete ctx.env.CLOUDFLARE_OAUTH_CLIENT_SECRET;

    const agencyAdmin = await registerTestUser(ctx.app, ctx.env, {
      email: 'agency-oauth@example.com',
      organizationName: 'Agency Home Org',
    });
    const clientAdmin = await registerTestUser(ctx.app, ctx.env, {
      email: 'client-oauth@example.com',
      organizationName: 'Client Target Org',
    });

    // Establish active agency -> client relationship granting 'admin' (includes accounts.write)
    const nowIso = new Date().toISOString();
    await ctx.env.DB.prepare(
      `UPDATE users SET email_verified = 1, email_verified_at = ? WHERE id IN (?, ?)`
    )
      .bind(nowIso, agencyAdmin.user.id, clientAdmin.user.id)
      .run();

    const profileRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/profile', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${agencyAdmin.sessionToken}`,
          'X-CSRF-Token': agencyAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ agencyName: 'Agency OAuth Ops' }),
      }),
      ctx.env
    );
    expect(profileRes.status).toBe(201);

    const relId = crypto.randomUUID();
    await ctx.env.DB.prepare(
      `INSERT INTO agency_client_relationships (
        id, agency_organization_id, client_organization_id,
        status, granted_levels_json, access_preset, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, 'active', ?, 'full_admin', ?, ?, ?)`
    )
      .bind(
        relId,
        agencyAdmin.user.organizationId,
        clientAdmin.user.organizationId,
        JSON.stringify(['overview', 'monitoring', 'deployments', 'domains', 'infrastructure', 'admin']),
        clientAdmin.user.id,
        nowIso,
        nowIso
      )
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO agency_client_assignments (
        id, relationship_id, agency_organization_id, client_organization_id, agency_user_id, max_levels_json, assigned_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        crypto.randomUUID(),
        relId,
        agencyAdmin.user.organizationId,
        clientAdmin.user.organizationId,
        agencyAdmin.user.id,
        JSON.stringify(['overview', 'monitoring', 'deployments', 'domains', 'infrastructure', 'admin']),
        agencyAdmin.user.id,
        nowIso,
        nowIso
      )
      .run();

    // Select delegated client org context on agencyAdmin session
    const selectRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${agencyAdmin.sessionToken}`,
          'X-CSRF-Token': agencyAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ clientOrganizationId: clientAdmin.user.organizationId }),
      }),
      ctx.env
    );
    expect(selectRes.status).toBe(200);

    // 1. Start OAuth in delegated client org and complete callback WITH active session cookie
    const connectDelegated = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
        headers: { Cookie: `wm_session=${agencyAdmin.sessionToken}` },
      }),
      ctx.env
    );
    expect(connectDelegated.status).toBe(200);
    const stateDelegated = new URL(((await connectDelegated.json()) as { url: string }).url).searchParams.get('state')!;

    const cbDelegated = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=cf_del_ok&state=${encodeURIComponent(stateDelegated)}`,
        { headers: { Cookie: `wm_session=${agencyAdmin.sessionToken}` } }
      ),
      ctx.env
    );
    expect(cbDelegated.status).toBe(200);
    expect(await cbDelegated.text()).toContain('CLOUDFLARE_OAUTH_RESULT');

    // Stored strictly in client org, NOT in agency home org
    const clientConn = await ctx.env.DB.prepare(
      `SELECT organization_id, user_id FROM cloudflare_oauth_connections WHERE user_id = ?`
    )
      .bind(agencyAdmin.user.id)
      .all<{ organization_id: string; user_id: string }>();
    expect(clientConn.results).toHaveLength(1);
    expect(clientConn.results[0].organization_id).toBe(clientAdmin.user.organizationId);

    // 2. Start OAuth in delegated client org, then switch back to home org before callback -> 403 mismatch
    const connectForSwitch = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
        headers: { Cookie: `wm_session=${agencyAdmin.sessionToken}` },
      }),
      ctx.env
    );
    const stateSwitch = new URL(((await connectForSwitch.json()) as { url: string }).url).searchParams.get('state')!;

    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/clear', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${agencyAdmin.sessionToken}`,
          'X-CSRF-Token': agencyAdmin.csrfToken,
        },
      }),
      ctx.env
    );

    const cbAfterClear = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=cf_del_mismatch&state=${encodeURIComponent(stateSwitch)}`,
        { headers: { Cookie: `wm_session=${agencyAdmin.sessionToken}` } }
      ),
      ctx.env
    );
    expect(cbAfterClear.status).toBe(403);
    const stateAfterClear = await ctx.env.DB.prepare(
      `SELECT consumed_at FROM oauth_states WHERE state_hash = ?`
    )
      .bind(sha256Hex(stateSwitch))
      .first<{ consumed_at: string | null }>();
    expect(stateAfterClear?.consumed_at).toBeNull();

    // 3. Re-select delegated org, start OAuth, then revoke relationship -> fails closed (403) without home-org fallback
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${agencyAdmin.sessionToken}`,
          'X-CSRF-Token': agencyAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ clientOrganizationId: clientAdmin.user.organizationId }),
      }),
      ctx.env
    );
    const connectBeforeRevoke = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
        headers: { Cookie: `wm_session=${agencyAdmin.sessionToken}` },
      }),
      ctx.env
    );
    const stateRevoke = new URL(((await connectBeforeRevoke.json()) as { url: string }).url).searchParams.get('state')!;

    await ctx.env.DB.prepare(`UPDATE agency_client_relationships SET status = 'revoked' WHERE id = ?`)
      .bind(relId)
      .run();

    const cbAfterRevoke = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=cf_del_revoked&state=${encodeURIComponent(stateRevoke)}`,
        { headers: { Cookie: `wm_session=${agencyAdmin.sessionToken}` } }
      ),
      ctx.env
    );
    expect(cbAfterRevoke.status).toBe(403);
    const stateAfterRevoke = await ctx.env.DB.prepare(
      `SELECT consumed_at FROM oauth_states WHERE state_hash = ?`
    )
      .bind(sha256Hex(stateRevoke))
      .first<{ consumed_at: string | null }>();
    expect(stateAfterRevoke?.consumed_at).toBeNull();
  });
});
