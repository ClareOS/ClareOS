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

function extractTxCookieParts(res: Response): { name: string; value: string; pair: string } {
  const setCookie = res.headers.get('set-cookie') || '';
  const match = setCookie.match(/(clareos_cf_oauth_tx_[A-Za-z0-9_-]+)=([^;]+)/);
  if (!match) {
    return { name: '', value: '', pair: '' };
  }
  return { name: match[1], value: match[2], pair: `${match[1]}=${match[2]}` };
}

function extractTxCookie(res: Response): string {
  return extractTxCookieParts(res).pair;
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
            scope:
              'account-settings.read memberships.read user-details.read workers-scripts.metadata_read workers-scripts.content_read',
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
    const txSetCookie = redirectConnectRes.headers.get('set-cookie') || '';
    expect(txSetCookie).toMatch(/clareos_cf_oauth_tx_[A-Za-z0-9_-]+=/);
    expect(txSetCookie).toContain('HttpOnly');
    expect(txSetCookie).toContain('Secure');
    expect(txSetCookie).toContain('SameSite=Lax');
    expect(txSetCookie).toContain('Path=/api/integrations/cloudflare/callback');
    expect(txSetCookie).not.toMatch(/;\s*Domain=/i);
    const txCookie = extractTxCookie(redirectConnectRes);
    expect(txCookie).toBeTruthy();

    // Execute callback (also supports trailing slash) with browser-bound transaction cookie
    const cbRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback/?code=cf_auth_code_1&state=${encodeURIComponent(state)}`,
        { headers: { Cookie: txCookie } }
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
    const txCookie2 = extractTxCookie(connectRes2);
    const state2 = new URL(((await connectRes2.json()) as { url: string }).url).searchParams.get('state')!;

    const firstUse = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c2&state=${encodeURIComponent(state2)}`,
        { headers: { Cookie: txCookie2 } }
      ),
      ctx.env
    );
    expect(firstUse.status).toBe(200);

    const replayUse = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c2&state=${encodeURIComponent(state2)}`,
        { headers: { Cookie: txCookie2 } }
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
    const zeroTxCookie = extractTxCookie(startZero);
    const zeroState = new URL(((await startZero.json()) as { url: string }).url).searchParams.get('state')!;
    const zeroCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=czero&state=${encodeURIComponent(zeroState)}`,
        { headers: { Cookie: zeroTxCookie } }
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
    const multiTxCookie = extractTxCookie(startMulti);
    const multiState = new URL(((await startMulti.json()) as { url: string }).url).searchParams.get('state')!;
    const multiCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=cmulti&state=${encodeURIComponent(multiState)}`,
        { headers: { Cookie: multiTxCookie } }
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
    const startTxCookie = extractTxCookie(startRes);
    const state = new URL(((await startRes.json()) as { url: string }).url).searchParams.get('state')!;
    await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=ciso&state=${encodeURIComponent(state)}`,
        { headers: { Cookie: startTxCookie } }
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
            scope: 'account-settings.read memberships.read user-details.read',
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
              scope: 'account-settings.read memberships.read user-details.read',
            }),
            { status: 200 }
          );
        }
        return new Response(
          JSON.stringify({
            access_token: 'cfat_initial_1',
            refresh_token: 'cfrt_initial_1',
            expires_in: 3600,
            scope: 'account-settings.read memberships.read user-details.read',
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
    const connectTxCookie = extractTxCookie(connectRes);
    const connectJson = (await connectRes.json()) as { url: string; scopes: string };
    expect(connectJson.scopes).toBe('account-settings.read memberships.read user-details.read');
    const state = new URL(connectJson.url).searchParams.get('state')!;

    await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=clife&state=${encodeURIComponent(state)}`,
        { headers: { Cookie: connectTxCookie } }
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
    const reTxCookie = extractTxCookie(reconnectRes);
    const reState = new URL(((await reconnectRes.json()) as { url: string }).url).searchParams.get('state')!;
    await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=creconn&state=${encodeURIComponent(reState)}`,
        { headers: { Cookie: reTxCookie } }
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

  it('Phase 1E: enforces browser-bound transaction cookie on cookie-less callbacks, rejects forged/mismatched/expired/invalid-session attempts without burning state, and enforces concurrency + verifier/IV cleanup', async () => {
    const acctId = '9'.repeat(32);
    let tokenExchanges = 0;

    const ctx = createTestEnv(async (input, init) => {
      const u = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (u === 'https://dash.cloudflare.com/oauth2/token') {
        tokenExchanges++;
        const params = new URLSearchParams(String(init?.body || ''));
        expect(params.get('code_verifier')).toBeTruthy();
        return new Response(
          JSON.stringify({
            access_token: 'cfat_1e_access_' + tokenExchanges,
            refresh_token: 'cfrt_1e_refresh_' + tokenExchanges,
            expires_in: 3600,
            scope: 'account-settings.read memberships.read user-details.read',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (u === 'https://dash.cloudflare.com/oauth2/userinfo') {
        return new Response(JSON.stringify({ sub: 'sub-1e', email: '1e@example.com' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (u.includes('/client/v4/accounts')) {
        return new Response(
          JSON.stringify({
            success: true,
            result: [{ id: acctId, name: 'Phase 1E Edge', type: 'standard' }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response('{}', { status: 200 });
    });
    cleanups.push(ctx.cleanup);
    delete ctx.env.CLOUDFLARE_OAUTH_CLIENT_SECRET;

    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'phase1e-owner@example.com', organizationName: 'Org 1E A' });
    const otherUser = await registerTestUser(ctx.app, ctx.env, { email: 'phase1e-other@example.com', organizationName: 'Org 1E B' });

    // Create a second org for owner to verify cross-organization protection
    const secondOrgId = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO organizations (id, name, slug, owner_user_id, created_at, updated_at) VALUES (?, 'Org 1E Second', ?, ?, ?, ?)`
    )
      .bind(secondOrgId, `org-1e-${secondOrgId.slice(0, 6)}`, owner.user.id, nowIso, nowIso)
      .run();
    await ctx.env.DB.prepare(
      `INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at)
       VALUES (?, ?, ?, 'org_admin', '{}', ?, ?)`
    )
      .bind(crypto.randomUUID(), secondOrgId, owner.user.id, nowIso, nowIso)
      .run();

    const startState = async (sessionCookie: string) => {
      const res = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
          headers: { Cookie: `wm_session=${sessionCookie}` },
        }),
        ctx.env
      );
      expect(res.status).toBe(200);
      const body = (await res.json()) as { url: string };
      const parts = extractTxCookieParts(res);
      return {
        state: new URL(body.url).searchParams.get('state')!,
        txName: parts.name,
        txValue: parts.value,
        txCookie: parts.pair,
        setCookieHeader: res.headers.get('set-cookie') || '',
      };
    };

    const readState = async (state: string) =>
      ctx.env.DB.prepare(
        `SELECT id, consumed_at, code_verifier_encrypted, code_verifier_iv FROM oauth_states WHERE state_hash = ?`
      )
        .bind(sha256Hex(state))
        .first<{ id: string; consumed_at: string | null; code_verifier_encrypted: string; code_verifier_iv: string }>();

    // Flow A (owner in Org A) & Flow B (otherUser in Org B)
    const flowA = await startState(owner.sessionToken);
    const flowB = await startState(otherUser.sessionToken);
    const stateRowA = await readState(flowA.state);

    // Check cookie security properties (per-state name, HttpOnly, Secure on HTTPS, SameSite=Lax, narrow Path, Max-Age=600, no Domain)
    expect(flowA.txName).toBe(`clareos_cf_oauth_tx_${stateRowA!.id}`);
    expect(flowA.setCookieHeader).toContain(`${flowA.txName}=`);
    expect(flowA.setCookieHeader).toContain('HttpOnly');
    expect(flowA.setCookieHeader).toContain('Secure');
    expect(flowA.setCookieHeader).toContain('SameSite=Lax');
    expect(flowA.setCookieHeader).toContain('Path=/api/integrations/cloudflare/callback');
    expect(flowA.setCookieHeader).toContain('Max-Age=600');
    expect(flowA.setCookieHeader).not.toMatch(/;\s*Domain=/i);

    // 3. Cookie-less callback WITHOUT browser proof is rejected and state stays unconsumed
    const noProofRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_noproof&state=${encodeURIComponent(flowA.state)}`
      ),
      ctx.env
    );
    expect(noProofRes.status).toBe(403);
    expect((await readState(flowA.state))?.consumed_at).toBeNull();

    // 4. Cookie-less callback with malformed/tampered browser proof is rejected and state stays unconsumed
    for (const badCookie of [
      'not-a-valid-token',
      `${flowA.txValue.slice(0, -2)}00`,
      `tamperednonce.${Date.now() + 60000}.${'a'.repeat(64)}`,
    ]) {
      const badRes = await ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_bad&state=${encodeURIComponent(flowA.state)}`,
          { headers: { Cookie: `${flowA.txName}=${badCookie}` } }
        ),
        ctx.env
      );
      expect(badRes.status).toBe(403);
      expect((await readState(flowA.state))?.consumed_at).toBeNull();
    }

    // 5 & 10. Browser proof from another OAuth state / another user is rejected without burning flowA state
    const crossStateWrongNameRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_cross&state=${encodeURIComponent(flowA.state)}`,
        { headers: { Cookie: flowB.txCookie } }
      ),
      ctx.env
    );
    expect(crossStateWrongNameRes.status).toBe(403);
    expect((await readState(flowA.state))?.consumed_at).toBeNull();

    const crossStateSpoofedNameRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_cross2&state=${encodeURIComponent(flowA.state)}`,
        { headers: { Cookie: `${flowA.txName}=${flowB.txValue}` } }
      ),
      ctx.env
    );
    expect(crossStateSpoofedNameRes.status).toBe(403);
    expect((await readState(flowA.state))?.consumed_at).toBeNull();

    // Cross-user authenticated callback is rejected without burning flowA state
    const crossUserSessionRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_cross_u&state=${encodeURIComponent(flowA.state)}`,
        { headers: { Cookie: `wm_session=${otherUser.sessionToken}; ${flowA.txCookie}` } }
      ),
      ctx.env
    );
    expect(crossUserSessionRes.status).toBe(403);
    expect((await readState(flowA.state))?.consumed_at).toBeNull();

    // 12. Invalid session cookie does NOT silently downgrade to cookie-less mode even when valid browser proof cookie is present!
    const invalidSessionWithValidTxRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_downgrade&state=${encodeURIComponent(flowA.state)}`,
        { headers: { Cookie: `wm_session=invalid_revoked_session_token; ${flowA.txCookie}` } }
      ),
      ctx.env
    );
    expect(invalidSessionWithValidTxRes.status).toBe(403);
    expect((await readState(flowA.state))?.consumed_at).toBeNull();

    // MFA-unverified session cookie also MUST NOT downgrade to cookie-less mode
    const mfaFlow = await startState(owner.sessionToken);
    await ctx.env.DB.prepare(`UPDATE users SET mfa_enabled = 1 WHERE id = ?`).bind(owner.user.id).run();
    await ctx.env.DB.prepare(`UPDATE sessions SET mfa_verified = 0 WHERE user_id = ?`).bind(owner.user.id).run();
    const unverifiedMfaRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_mfa&state=${encodeURIComponent(mfaFlow.state)}`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}; ${mfaFlow.txCookie}` } }
      ),
      ctx.env
    );
    expect(unverifiedMfaRes.status).toBe(403);
    expect((await readState(mfaFlow.state))?.consumed_at).toBeNull();
    // Restore MFA verified for owner
    await ctx.env.DB.prepare(`UPDATE sessions SET mfa_verified = 1 WHERE user_id = ?`).bind(owner.user.id).run();
    await ctx.env.DB.prepare(`UPDATE users SET mfa_enabled = 0 WHERE id = ?`).bind(owner.user.id).run();

    // 11. Cross-organization state cannot be completed
    const switchOrgRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/switch-organization', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ organizationId: secondOrgId }),
      }),
      ctx.env
    );
    expect(switchOrgRes.status).toBe(200);
    const secondOrgSessionToken = extractSessionCookie(switchOrgRes) || owner.sessionToken;
    const secondOrgCsrf = ((await switchOrgRes.json()) as { csrfToken: string }).csrfToken;
    const crossOrgRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_org&state=${encodeURIComponent(flowA.state)}`,
        { headers: { Cookie: `wm_session=${secondOrgSessionToken}` } }
      ),
      ctx.env
    );
    expect(crossOrgRes.status).toBe(403);
    expect((await readState(flowA.state))?.consumed_at).toBeNull();

    // Switch back to original org
    const switchBackRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/switch-organization', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${secondOrgSessionToken}`,
          'X-CSRF-Token': secondOrgCsrf,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ organizationId: owner.user.organizationId }),
      }),
      ctx.env
    );
    expect(switchBackRes.status).toBe(200);
    const restoredOwnerSession = extractSessionCookie(switchBackRes) || secondOrgSessionToken;

    // 6. Expired browser proof is rejected even if oauth_states.expires_at is still in the future
    const expProofFlow = await startState(restoredOwnerSession);
    const futureIso = new Date(Date.now() + 60 * 60 * 1000).toISOString();
    await ctx.env.DB.prepare(`UPDATE oauth_states SET expires_at = ? WHERE state_hash = ?`)
      .bind(futureIso, sha256Hex(expProofFlow.state))
      .run();
    const origDateNow = Date.now;
    try {
      Date.now = () => origDateNow() + 15 * 60 * 1000; // past the 10-minute cookie proof lifetime, before DB +60m expiry
      const expiredProofRes = await ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_exp_proof&state=${encodeURIComponent(expProofFlow.state)}`,
          { headers: { Cookie: expProofFlow.txCookie } }
        ),
        ctx.env
      );
      expect(expiredProofRes.status).toBe(403);
      expect((await readState(expProofFlow.state))?.consumed_at).toBeNull();
    } finally {
      Date.now = origDateNow;
    }

    // 9. Concurrent duplicate cookie-less callbacks result in strictly ONE success and ONE rejection
    const [race1, race2] = await Promise.all([
      ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_race&state=${encodeURIComponent(flowA.state)}`,
          { headers: { Cookie: flowA.txCookie } }
        ),
        ctx.env
      ),
      ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_race&state=${encodeURIComponent(flowA.state)}`,
          { headers: { Cookie: flowA.txCookie } }
        ),
        ctx.env
      ),
    ]);
    const raceStatuses = [race1.status, race2.status].sort((a, b) => a - b);
    expect(raceStatuses).toEqual([200, 400]);
    expect(tokenExchanges).toBe(1);

    const winnerRes = race1.status === 200 ? race1 : race2;
    expect(winnerRes.headers.get('set-cookie') || '').toContain(`${flowA.txName}=;`);

    // Verify PKCE verifier AND IV are scrubbed cleanly after consumption
    const consumedStateA = await readState(flowA.state);
    expect(consumedStateA?.consumed_at).toBeTruthy();
    expect(consumedStateA?.code_verifier_encrypted).toBe('[CONSUMED]');
    expect(consumedStateA?.code_verifier_iv).toBe('');

    // Replaying the same consumed state even with the valid transaction cookie MUST fail and not exchange tokens again
    const replayRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_replay&state=${encodeURIComponent(flowA.state)}`,
        { headers: { Cookie: flowA.txCookie } }
      ),
      ctx.env
    );
    expect(replayRes.status).toBe(400);
    expect(tokenExchanges).toBe(1);

    // 1. Valid authenticated callback succeeds (with wm_session, without needing per-state tx cookie)
    const authOnlyRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_auth_ok&state=${encodeURIComponent(mfaFlow.state)}`,
        { headers: { Cookie: `wm_session=${restoredOwnerSession}` } }
      ),
      ctx.env
    );
    expect(authOnlyRes.status).toBe(200);
    expect(tokenExchanges).toBe(2);

    const consumedAuthState = await readState(mfaFlow.state);
    expect(consumedAuthState?.code_verifier_encrypted).toBe('[CONSUMED]');
    expect(consumedAuthState?.code_verifier_iv).toBe('');

    // Verify audit logs never store raw cookies, nonces, OAuth states, codes, or tokens
    const auditRows = await ctx.env.DB.prepare(`SELECT action, details_json FROM audit_logs`).all<{
      action: string;
      details_json: string | null;
    }>();
    const auditBlob = JSON.stringify(auditRows.results);
    expect(auditBlob).not.toContain(flowA.txValue);
    expect(auditBlob).not.toContain(flowA.txValue.split('.')[0]);
    expect(auditBlob).not.toContain(flowA.state);
    expect(auditBlob).not.toContain('c_race');
    expect(auditBlob).not.toContain('cfat_1e_access_1');
    expect(auditBlob).not.toContain('cfrt_1e_refresh_1');
  });

  it('Phase 1E.2: supports concurrent cookie-less OAuth flows via per-state transaction cookies without cross-flow overwriting or clearing', async () => {
    const acctA = '1'.repeat(32);
    const acctB = '2'.repeat(32);
    let exchangeSeq = 0;

    const ctx = createTestEnv(async (input) => {
      const u = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (u === 'https://dash.cloudflare.com/oauth2/token') {
        exchangeSeq += 1;
        return new Response(
          JSON.stringify({
            access_token: `cfat_conc_${exchangeSeq}`,
            refresh_token: `cfrt_conc_${exchangeSeq}`,
            expires_in: 3600,
            scope: 'account-settings.read memberships.read user-details.read',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (u === 'https://dash.cloudflare.com/oauth2/userinfo') {
        return new Response(
          JSON.stringify({ sub: `sub-conc-${exchangeSeq}`, email: `conc-${exchangeSeq}@example.com` }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (u.includes('/client/v4/accounts')) {
        const acctId = exchangeSeq === 1 ? acctA : acctB;
        return new Response(
          JSON.stringify({
            success: true,
            result: [{ id: acctId, name: `Conc Edge ${exchangeSeq}`, type: 'standard' }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response('{}', { status: 200 });
    });
    cleanups.push(ctx.cleanup);
    delete ctx.env.CLOUDFLARE_OAUTH_CLIENT_SECRET;

    const user = await registerTestUser(ctx.app, ctx.env, { email: 'conc-cookie@example.com' });

    const connectA = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
        headers: { Cookie: `wm_session=${user.sessionToken}` },
      }),
      ctx.env
    );
    expect(connectA.status).toBe(200);
    const stateA = new URL(((await connectA.json()) as { url: string }).url).searchParams.get('state')!;
    const cookieA = extractTxCookieParts(connectA);

    const connectB = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
        headers: { Cookie: `wm_session=${user.sessionToken}` },
      }),
      ctx.env
    );
    expect(connectB.status).toBe(200);
    const stateB = new URL(((await connectB.json()) as { url: string }).url).searchParams.get('state')!;
    const cookieB = extractTxCookieParts(connectB);

    // Distinct per-state cookie names mean browser retains both cookies simultaneously
    expect(cookieA.name).not.toBe(cookieB.name);
    expect(cookieA.name.startsWith('clareos_cf_oauth_tx_')).toBe(true);
    expect(cookieB.name.startsWith('clareos_cf_oauth_tx_')).toBe(true);

    // Cross-flow forgery fails in both directions (even when placing the foreign token under the target cookie name)
    const crossAB = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_xab&state=${encodeURIComponent(stateA)}`,
        { headers: { Cookie: `${cookieA.name}=${cookieB.value}; ${cookieB.pair}` } }
      ),
      ctx.env
    );
    expect(crossAB.status).toBe(403);
    expect(crossAB.headers.get('set-cookie') || '').toBe('');

    const crossBA = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_xba&state=${encodeURIComponent(stateB)}`,
        { headers: { Cookie: `${cookieB.name}=${cookieA.value}; ${cookieA.pair}` } }
      ),
      ctx.env
    );
    expect(crossBA.status).toBe(403);
    expect(crossBA.headers.get('set-cookie') || '').toBe('');

    // Provider error on unrelated flow must not clear Flow A or Flow B cookies
    const deniedErrRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?error=access_denied&state=${encodeURIComponent(stateA)}`,
        { headers: { Cookie: `${cookieA.pair}; ${cookieB.pair}; unrelated_pref=keep` } }
      ),
      ctx.env
    );
    expect(deniedErrRes.status).toBe(400);
    expect(deniedErrRes.headers.get('set-cookie') || '').toBe('');

    // Simulate browser jar carrying both Flow A & Flow B transaction cookies plus an unrelated cookie
    const jar = new Map<string, string>([
      [cookieA.name, cookieA.value],
      [cookieB.name, cookieB.value],
      ['unrelated_pref', 'keep'],
    ]);
    const serializeJar = () => Array.from(jar.entries()).map(([k, v]) => `${k}=${v}`).join('; ');

    // Complete Flow A first -> succeeds and clears ONLY Flow A's cookie
    const cbA = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_conc_a&state=${encodeURIComponent(stateA)}`,
        { headers: { Cookie: serializeJar() } }
      ),
      ctx.env
    );
    expect(cbA.status).toBe(200);
    const clearA = cbA.headers.get('set-cookie') || '';
    expect(clearA).toContain(`${cookieA.name}=;`);
    expect(clearA).not.toContain(cookieB.name);
    expect(clearA).not.toContain('unrelated_pref');
    jar.delete(cookieA.name);
    expect(jar.get(cookieB.name)).toBe(cookieB.value);
    expect(jar.get('unrelated_pref')).toBe('keep');

    // Complete Flow B second using remaining jar -> succeeds and clears ONLY Flow B's cookie
    const cbB = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_conc_b&state=${encodeURIComponent(stateB)}`,
        { headers: { Cookie: serializeJar() } }
      ),
      ctx.env
    );
    expect(cbB.status).toBe(200);
    const clearB = cbB.headers.get('set-cookie') || '';
    expect(clearB).toContain(`${cookieB.name}=;`);
    expect(clearB).not.toContain('unrelated_pref');
    expect(exchangeSeq).toBe(2);

    // Replaying either consumed state is rejected
    const replayA = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_conc_a&state=${encodeURIComponent(stateA)}`,
        { headers: { Cookie: cookieA.pair } }
      ),
      ctx.env
    );
    const replayB = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_conc_b&state=${encodeURIComponent(stateB)}`,
        { headers: { Cookie: cookieB.pair } }
      ),
      ctx.env
    );
    expect(replayA.status).toBe(400);
    expect(replayB.status).toBe(400);
    expect(exchangeSeq).toBe(2);
  });

  it('Phase 1E.2: validates transaction cookies across active and previous key rollover and rejects retired or forged signatures', async () => {
    let exchangeCount = 0;
    const ctx = createTestEnv(async (input) => {
      const u = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (u === 'https://dash.cloudflare.com/oauth2/token') {
        exchangeCount += 1;
        return new Response(
          JSON.stringify({ access_token: `cfat_roll_${exchangeCount}`, expires_in: 3600 }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (u === 'https://dash.cloudflare.com/oauth2/userinfo') {
        return new Response(JSON.stringify({ sub: `sub-roll-${exchangeCount}`, email: 'roll@example.com' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (u.includes('/client/v4/accounts')) {
        return new Response(JSON.stringify({ success: true, result: [{ id: '3'.repeat(32), name: 'Rollover Edge' }] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('{}', { status: 200 });
    });
    cleanups.push(ctx.cleanup);
    delete ctx.env.CLOUDFLARE_OAUTH_CLIENT_SECRET;

    const oldKey = ctx.env.ENCRYPTION_KEY!;
    const newKey = Buffer.from(crypto.randomBytes(32)).toString('base64');
    const user = await registerTestUser(ctx.app, ctx.env, { email: 'rollover@example.com' });

    const startUnderEnv = async (envOverride: typeof ctx.env) => {
      const res = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
          headers: { Cookie: `wm_session=${user.sessionToken}` },
        }),
        envOverride
      );
      expect(res.status).toBe(200);
      const state = new URL(((await res.json()) as { url: string }).url).searchParams.get('state')!;
      return { state, cookie: extractTxCookieParts(res) };
    };

    // Start two flows under oldKey and one under rotated newKey
    const oldFlowAccepted = await startUnderEnv(ctx.env);
    const oldFlowRetired = await startUnderEnv(ctx.env);

    const rolloverEnv = {
      ...ctx.env,
      ENCRYPTION_KEY: newKey,
      ENCRYPTION_KEY_VERSION: 'v2',
      ENCRYPTION_KEY_PREVIOUS: `v1:${oldKey}`,
    };
    const activeFlow = await startUnderEnv(rolloverEnv);

    // 1. Cookie signed with active key succeeds
    const activeRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_active&state=${encodeURIComponent(activeFlow.state)}`,
        { headers: { Cookie: activeFlow.cookie.pair } }
      ),
      rolloverEnv
    );
    expect(activeRes.status).toBe(200);

    // 2. Cookie signed with previous key succeeds during rollover window when ENCRYPTION_KEY_PREVIOUS includes oldKey
    const prevWindowRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_prev&state=${encodeURIComponent(oldFlowAccepted.state)}`,
        { headers: { Cookie: oldFlowAccepted.cookie.pair } }
      ),
      rolloverEnv
    );
    expect(prevWindowRes.status).toBe(200);

    // 3. Once oldKey is retired from ENCRYPTION_KEY_PREVIOUS, cookies requiring oldKey are rejected
    const retiredEnv = {
      ...ctx.env,
      ENCRYPTION_KEY: newKey,
      ENCRYPTION_KEY_VERSION: 'v2',
      ENCRYPTION_KEY_PREVIOUS: undefined,
    };
    const retiredRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_retired&state=${encodeURIComponent(oldFlowRetired.state)}`,
        { headers: { Cookie: oldFlowRetired.cookie.pair } }
      ),
      retiredEnv
    );
    expect(retiredRes.status).toBe(403);

    // 4. Forged/malformed signatures remain rejected
    const forgedSig = `${oldFlowRetired.cookie.name}=${oldFlowRetired.cookie.value.slice(0, -4)}dead`;
    const forgedRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_forged&state=${encodeURIComponent(oldFlowRetired.state)}`,
        { headers: { Cookie: forgedSig } }
      ),
      rolloverEnv
    );
    expect(forgedRes.status).toBe(403);
    expect(exchangeCount).toBe(2);
  });

  it('Phase 1E.2: scrubs verifier and IV, clears only the failing transaction cookie, and avoids logging secrets when post-consumption decryption fails', async () => {
    let exchangeCalled = 0;
    const ctx = createTestEnv(async () => {
      exchangeCalled += 1;
      return new Response('{}', { status: 200 });
    });
    cleanups.push(ctx.cleanup);
    delete ctx.env.CLOUDFLARE_OAUTH_CLIENT_SECRET;

    const user = await registerTestUser(ctx.app, ctx.env, { email: 'dec-fail@example.com' });

    const connectFail = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
        headers: { Cookie: `wm_session=${user.sessionToken}` },
      }),
      ctx.env
    );
    expect(connectFail.status).toBe(200);
    const failState = new URL(((await connectFail.json()) as { url: string }).url).searchParams.get('state')!;
    const failCookie = extractTxCookieParts(connectFail);

    // Also start an unrelated active flow to prove failure does not clear other transaction cookies
    const connectOther = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
        headers: { Cookie: `wm_session=${user.sessionToken}` },
      }),
      ctx.env
    );
    expect(connectOther.status).toBe(200);
    const otherCookie = extractTxCookieParts(connectOther);

    // Tamper encrypted verifier ciphertext in DB so decryptSecretWithEnv throws after atomic state consumption
    const originalRow = await ctx.env.DB.prepare(
      `SELECT id, code_verifier_encrypted, code_verifier_iv FROM oauth_states WHERE state_hash = ?`
    )
      .bind(sha256Hex(failState))
      .first<{ id: string; code_verifier_encrypted: string; code_verifier_iv: string }>();
    expect(originalRow).toBeTruthy();
    const corruptedCiphertext = 'v2:v1:corruptedCipherPayloadSecret12345';
    await ctx.env.DB.prepare(`UPDATE oauth_states SET code_verifier_encrypted = ? WHERE id = ?`)
      .bind(corruptedCiphertext, originalRow!.id)
      .run();

    const failCallbackRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_dec_fail&state=${encodeURIComponent(failState)}`,
        { headers: { Cookie: `${failCookie.pair}; ${otherCookie.pair}` } }
      ),
      ctx.env
    );

    expect(failCallbackRes.status).toBe(500);
    const failHtml = await failCallbackRes.text();
    expect(failHtml).toContain('Cloudflare Authorization Failed');
    expect(failHtml).not.toContain('Cloudflare Account Connected');
    expect(exchangeCalled).toBe(0);

    // Clears ONLY the failing transaction cookie
    const setCookieHeader = failCallbackRes.headers.get('set-cookie') || '';
    expect(setCookieHeader).toContain(`${failCookie.name}=;`);
    expect(setCookieHeader).not.toContain(otherCookie.name);

    // State stays consumed, ciphertext is scrubbed, and IV is empty
    const afterRow = await ctx.env.DB.prepare(
      `SELECT consumed_at, code_verifier_encrypted, code_verifier_iv FROM oauth_states WHERE id = ?`
    )
      .bind(originalRow!.id)
      .first<{ consumed_at: string | null; code_verifier_encrypted: string; code_verifier_iv: string }>();
    expect(afterRow?.consumed_at).toBeTruthy();
    expect(afterRow?.code_verifier_encrypted).toBe('[CONSUMED]');
    expect(afterRow?.code_verifier_iv).toBe('');

    // Retrying or reusing the consumed state is rejected
    const retryRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/integrations/cloudflare/callback?code=c_dec_fail&state=${encodeURIComponent(failState)}`,
        { headers: { Cookie: failCookie.pair } }
      ),
      ctx.env
    );
    expect(retryRes.status).toBe(400);

    // Audit log records failure safely without leaking secrets
    const auditRows = await ctx.env.DB.prepare(
      `SELECT action, status, details_json FROM audit_logs WHERE action = 'cloudflare_integration.oauth_failed'`
    ).all<{ action: string; status: string; details_json: string | null }>();
    expect(auditRows.results).toHaveLength(1);
    expect(auditRows.results[0].status).toBe('failure');
    const detailsStr = auditRows.results[0].details_json || '';
    expect(detailsStr).toContain('pkce_verifier_decryption_failed');
    expect(detailsStr).not.toContain(corruptedCiphertext);
    expect(detailsStr).not.toContain(originalRow!.code_verifier_iv);
    expect(detailsStr).not.toContain(failCookie.value);
    expect(detailsStr).not.toContain(failState);
    expect(detailsStr).not.toContain('c_dec_fail');
  });
});
