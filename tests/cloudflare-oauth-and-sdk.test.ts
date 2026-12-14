import { afterEach, describe, expect, it } from 'vitest';
import {
  cloudflareJsonRequest,
  collectPaginated,
  normalizeCloudflareError,
  probeAccountPermissions,
} from '../src/integrations/cloudflare';
import { createTestEnv, registerTestUser } from './test-harness';

describe('Cloudflare OAuth, Pending Selection, 12-Service Probes & SDK Client', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('supports CLOUDFLARE_OAUTH_REDIRECT_URI and rejects untrusted redirectUri overrides', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    ctx.env.CLOUDFLARE_OAUTH_REDIRECT_URI = 'https://clareos.example.com/api/accounts/oauth/callback';
    const reg = await registerTestUser(ctx.app, ctx.env, { email: 'oauth-cfg@example.com' });

    const startDefault = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(startDefault.status).toBe(200);
    const startJson = (await startDefault.json()) as { redirectUri: string; url: string };
    expect(startJson.redirectUri).toBe('https://clareos.example.com/api/accounts/oauth/callback');
    expect(startJson.url).toContain('code_challenge=');
    expect(startJson.url).toContain('code_challenge_method=S256');

    const badRedirect = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ redirectUri: 'https://evil.attacker.example/api/accounts/oauth/callback' }),
      }),
      ctx.env
    );
    expect(badRedirect.status).toBe(400);

    // Production without APP_URL works when CLOUDFLARE_OAUTH_REDIRECT_URI is set, and ALLOWED_CORS_ORIGINS is accepted
    const prodEnv = {
      ...ctx.env,
      ENVIRONMENT: 'production',
      APP_URL: undefined,
      ALLOWED_HOSTS: undefined,
      ALLOWED_CORS_ORIGINS: 'https://selfhosted.custom-client.io',
      CLOUDFLARE_OAUTH_REDIRECT_URI: 'https://api.custom-client.io/custom/cf-callback',
    };
    const cfgRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/config', {
        headers: { Cookie: `wm_session=${reg.sessionToken}` },
      }),
      prodEnv
    );
    expect(cfgRes.status).toBe(200);
    const cfgJson = (await cfgRes.json()) as {
      configured: boolean;
      redirectUri: string | null;
      redirectUriOverridden?: boolean;
    };
    expect(cfgJson.redirectUri).toBe('https://api.custom-client.io/custom/cf-callback');
    expect(cfgJson.redirectUriOverridden).toBe(true);

    const corsOverrideRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          redirectUri: 'https://selfhosted.custom-client.io/api/accounts/oauth/callback',
        }),
      }),
      prodEnv
    );
    expect(corsOverrideRes.status).toBe(200);
    const corsOverrideJson = (await corsOverrideRes.json()) as { redirectUri: string };
    expect(corsOverrideJson.redirectUri).toBe('https://selfhosted.custom-client.io/api/accounts/oauth/callback');
  });

  it('handles OAuth callback with selectAccounts pending flow, 12-service probe, soft disconnect, and expired transitions', async () => {
    const acctA = 'a'.repeat(32);
    const acctB = 'b'.repeat(32);
    let revokedCount = 0;
    let simulateExpiredToken = false;

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;

      if (url === 'https://dash.cloudflare.com/oauth2/token') {
        return new Response(
          JSON.stringify({
            access_token: 'cfat_oauth_access_token_abcdef123456',
            refresh_token: 'cfrt_oauth_refresh_token_abcdef123456',
            expires_in: 3600,
            scope:
              'account-settings.read memberships.read user-details.read workers-scripts.metadata_read workers-scripts.content_read workers-scripts.edit',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (url === 'https://dash.cloudflare.com/oauth2/userinfo') {
        return new Response(JSON.stringify({ email: 'operator@cloudflare.example' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (url === 'https://dash.cloudflare.com/oauth2/revoke') {
        revokedCount++;
        return new Response('', { status: 200 });
      }

      if (url.includes('/client/v4/accounts?')) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: [
              { id: acctA, name: 'Prod Edge', type: 'standard' },
              { id: acctB, name: 'Sandbox Edge', type: 'standard' },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (simulateExpiredToken) {
        return new Response(
          JSON.stringify({ success: false, errors: [{ code: 10000, message: 'Authentication error' }] }),
          { status: 401, headers: { 'Content-Type': 'application/json' } }
        );
      }

      // Deny AI & Turnstile for probe test while granting other services
      if (url.includes('/ai/models/search') || url.includes('/challenges/widgets')) {
        return new Response(JSON.stringify({ success: false, errors: [{ code: 9109, message: 'Forbidden' }] }), {
          status: 403,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      return new Response(JSON.stringify({ success: true, errors: [], result: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);

    const reg = await registerTestUser(ctx.app, ctx.env, { email: 'oauth-select@example.com' });

    const startRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ selectAccounts: true }),
      }),
      ctx.env
    );
    expect(startRes.status).toBe(200);
    const startJson = (await startRes.json()) as { url: string };
    const authUrl = new URL(startJson.url);
    const state = authUrl.searchParams.get('state')!;
    expect(state).toBeTruthy();

    const callbackRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=auth_code_123&state=${encodeURIComponent(state)}`,
        { headers: { Cookie: `wm_session=${reg.sessionToken}` } }
      ),
      ctx.env
    );
    expect(callbackRes.status).toBe(200);
    const html = await callbackRes.text();
    expect(html).toContain('OAUTH_SELECT_ACCOUNTS');
    const pendingMatch = html.match(/"pendingToken":"([^"]+)"/);
    expect(pendingMatch?.[1]).toBeTruthy();
    const pendingToken = pendingMatch![1];

    // Inspect pending accounts list
    const pendingRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/oauth/pending/${encodeURIComponent(pendingToken)}`, {
        headers: { Cookie: `wm_session=${reg.sessionToken}` },
      }),
      ctx.env
    );
    expect(pendingRes.status).toBe(200);
    const pendingJson = (await pendingRes.json()) as {
      accounts: Array<{ id: string; name: string }>;
      subjectEmail: string | null;
      scopes: string;
    };
    expect(pendingJson.accounts.length).toBe(2);
    expect(pendingJson.subjectEmail).toBe('operator@cloudflare.example');

    // Confirm only acctA
    const confirmRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/confirm', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          pendingToken,
          selectedCfAccountIds: [acctA],
        }),
      }),
      ctx.env
    );
    expect(confirmRes.status).toBe(201);
    const confirmJson = (await confirmRes.json()) as {
      connectedCount: number;
      accounts: Array<{ id: string; cf_account_id: string; status: string; permission_probe_json?: string | null }>;
    };
    expect(confirmJson.connectedCount).toBe(1);
    expect(confirmJson.accounts[0].cf_account_id).toBe(acctA);

    // Replaying pending token fails closed
    const replayConfirm = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/confirm', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ pendingToken, selectedCfAccountIds: [acctB] }),
      }),
      ctx.env
    );
    expect(replayConfirm.status).toBe(404);

    // Recheck 12-service permissions
    const accountId = confirmJson.accounts[0].id;
    const recheckRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${accountId}/permissions/recheck`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
        },
      }),
      ctx.env
    );
    expect(recheckRes.status).toBe(200);
    const recheckJson = (await recheckRes.json()) as {
      permissionProbe: { capabilities: Record<string, { state: string }> };
    };
    expect(Object.keys(recheckJson.permissionProbe.capabilities)).toHaveLength(12);
    expect(recheckJson.permissionProbe.capabilities.workers.state).toBe('granted');
    expect(recheckJson.permissionProbe.capabilities.ai.state).toBe('denied');
    expect(recheckJson.permissionProbe.capabilities.turnstile.state).toBe('denied');

    // Simulate expired token on permission probe -> transitions account status to expired
    simulateExpiredToken = true;
    const expiredRecheck = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${accountId}/permissions/recheck`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
        },
      }),
      ctx.env
    );
    expect(expiredRecheck.status).toBe(401);

    const acctRowAfterExpire = await ctx.env.DB.prepare(`SELECT status FROM cloudflare_accounts WHERE id = ?`)
      .bind(accountId)
      .first<{ status: string }>();
    expect(acctRowAfterExpire?.status).toBe('expired');
    simulateExpiredToken = false;

    // Soft disconnect preserves metadata while revoking & wiping encrypted tokens
    const disconnectRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${accountId}/disconnect`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
        },
      }),
      ctx.env
    );
    expect(disconnectRes.status).toBe(200);
    expect(revokedCount).toBe(1);

    const dbAfterDisconnect = await ctx.env.DB.prepare(
      `SELECT status, account_name, encrypted_access_token, encrypted_refresh_token FROM cloudflare_accounts WHERE id = ?`
    )
      .bind(accountId)
      .first<{
        status: string;
        account_name: string;
        encrypted_access_token: string | null;
        encrypted_refresh_token: string | null;
      }>();
    expect(dbAfterDisconnect?.status).toBe('disconnected');
    expect(dbAfterDisconnect?.account_name).toBe('Prod Edge');
    expect(dbAfterDisconnect?.encrypted_access_token).toBeNull();
    expect(dbAfterDisconnect?.encrypted_refresh_token).toBeNull();
  });

  it('normalizes SDK errors with secret redaction, retries 429/5xx, and caps cursor pagination', async () => {
    let attempts = 0;
    const mockFetch: typeof fetch = async () => {
      attempts++;
      if (attempts < 3) {
        return new Response(JSON.stringify({ success: false, errors: [{ message: 'Rate limited' }] }), {
          status: 429,
          headers: { 'Retry-After': '0', 'cf-ray': 'ray-retry-1' },
        });
      }
      return new Response(
        JSON.stringify({
          success: true,
          errors: [],
          result: { ok: true },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    };

    const res = await cloudflareJsonRequest<{ ok: boolean }>({ fetchImpl: mockFetch }, 'cfat_secret_value_123456', '/user', {
      maxRetries: 3,
    });
    expect(attempts).toBe(3);
    expect(res.result.ok).toBe(true);

    const normalized = normalizeCloudflareError(
      new Error('Request failed with Authorization: Bearer cfat_secret_leak_9876543210')
    );
    expect(normalized.message).not.toContain('cfat_secret_leak_9876543210');
    expect(normalized.message).toContain('[REDACTED]');

    async function* fakePages() {
      for (let i = 1; i <= 10; i++) {
        yield { id: i };
      }
    }
    const capped = await collectPaginated(fakePages(), 4);
    expect(capped).toEqual([{ id: 1 }, { id: 2 }, { id: 3 }, { id: 4 }]);

    // Direct 12-service probe check with mixed statuses
    const probeReport = await probeAccountPermissions(
      {
        fetchImpl: async (input) => {
          const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
          if (url.includes('/analytics_engine/sql')) {
            return new Response('Table missing', { status: 400 });
          }
          if (url.includes('/queues')) {
            return new Response('Not enabled', { status: 404 });
          }
          return new Response(JSON.stringify({ success: true, result: [] }), { status: 200 });
        },
      },
      'tok',
      'a'.repeat(32)
    );
    expect(probeReport.capabilities.analytics.state).toBe('granted');
    expect(probeReport.capabilities.queues.state).toBe('unknown');
    expect(probeReport.capabilities.d1.state).toBe('granted');
  });

  it('F-02: enforces session, user, effective org, cross-flow isolation, atomic single-use concurrency, verifier scrubbing, and APP_URL destination on /api/accounts/oauth/callback', async () => {
    const acctId = 'c'.repeat(32);
    let tokenExchangeCount = 0;

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://dash.cloudflare.com/oauth2/token') {
        tokenExchangeCount++;
        return new Response(
          JSON.stringify({
            access_token: 'cfat_f02_access_token_123456',
            refresh_token: 'cfrt_f02_refresh_token_123456',
            expires_in: 3600,
            scope: 'account-settings.read memberships.read user-details.read workers-scripts.metadata_read',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url === 'https://dash.cloudflare.com/oauth2/userinfo') {
        return new Response(JSON.stringify({ email: 'f02-op@cloudflare.example' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/client/v4/accounts?')) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: [{ id: acctId, name: 'F02 Account', type: 'standard' }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    ctx.env.APP_URL = 'https://app.clareos.example';

    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'f02-owner@example.com' });
    const otherUser = await registerTestUser(ctx.app, ctx.env, { email: 'f02-other@example.com' });

    // Create a second organization for owner to test organization mismatch
    const secondOrgId = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO organizations (id, name, slug, owner_user_id, created_at, updated_at) VALUES (?, 'Second Org', ?, ?, ?, ?)`
    )
      .bind(secondOrgId, `second-org-${secondOrgId.slice(0, 6)}`, owner.user.id, nowIso, nowIso)
      .run();
    await ctx.env.DB.prepare(
      `INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at)
       VALUES (?, ?, ?, 'org_admin', '{}', ?, ?)`
    )
      .bind(crypto.randomUUID(), secondOrgId, owner.user.id, nowIso, nowIso)
      .run();

    // Start legacy accounts OAuth flow
    const startRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${owner.sessionToken}`,
          'X-CSRF-Token': owner.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(startRes.status).toBe(200);
    const state = new URL(((await startRes.json()) as { url: string }).url).searchParams.get('state')!;

    const readStateRow = async (s: string) =>
      ctx.env.DB.prepare(
        `SELECT flow_source, consumed_at, code_verifier_encrypted FROM oauth_states WHERE state_hash = ?`
      )
        .bind(
          Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))))
            .map((b) => b.toString(16).padStart(2, '0'))
            .join('')
        )
        .first<{ flow_source: string; consumed_at: string | null; code_verifier_encrypted: string }>();

    expect((await readStateRow(state))?.flow_source).toBe('accounts');

    // 1. Missing session is rejected (401) and does NOT consume state
    const noSessionRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=c1&state=${encodeURIComponent(state)}`
      ),
      ctx.env
    );
    expect(noSessionRes.status).toBe(401);
    expect(await noSessionRes.text()).toContain('OAUTH_AUTH_ERROR');
    expect((await readStateRow(state))?.consumed_at).toBeNull();

    // 2. User mismatch is rejected (403) and does NOT burn owner's state
    const wrongUserRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=c1&state=${encodeURIComponent(state)}`,
        { headers: { Cookie: `wm_session=${otherUser.sessionToken}` } }
      ),
      ctx.env
    );
    expect(wrongUserRes.status).toBe(403);
    expect(await wrongUserRes.text()).toContain('OAUTH_AUTH_ERROR');
    expect((await readStateRow(state))?.consumed_at).toBeNull();

    // 3. Cross-flow state (flow_source = 'integrations') is rejected on /api/accounts/oauth/callback
    const integConnect = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
        headers: { Cookie: `wm_session=${owner.sessionToken}` },
      }),
      ctx.env
    );
    const integState = new URL(((await integConnect.json()) as { url: string }).url).searchParams.get('state')!;
    const crossFlowRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=c_cross&state=${encodeURIComponent(integState)}`,
        { headers: { Cookie: `wm_session=${owner.sessionToken}` } }
      ),
      ctx.env
    );
    expect(crossFlowRes.status).toBe(400);
    expect(await crossFlowRes.text()).toContain('OAUTH_AUTH_ERROR');
    expect((await readStateRow(integState))?.consumed_at).toBeNull();

    // 4. Organization mismatch is rejected (403) without burning state
    const switchToSecond = await ctx.app.fetch(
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
    expect(switchToSecond.status).toBe(200);
    const secondSetCookie = switchToSecond.headers.get('set-cookie') || '';
    const secondSessionMatch = secondSetCookie.match(/wm_session=([^;]+)/);
    const secondSessionToken = secondSessionMatch ? decodeURIComponent(secondSessionMatch[1]) : owner.sessionToken;
    const secondCsrf = ((await switchToSecond.json()) as { csrfToken: string }).csrfToken;

    const wrongOrgRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=c1&state=${encodeURIComponent(state)}`,
        { headers: { Cookie: `wm_session=${secondSessionToken}` } }
      ),
      ctx.env
    );
    expect(wrongOrgRes.status).toBe(403);
    expect((await readStateRow(state))?.consumed_at).toBeNull();

    // Switch back to first org so owner matches state again
    const switchBack = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/switch-organization', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${secondSessionToken}`,
          'X-CSRF-Token': secondCsrf,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ organizationId: owner.user.organizationId }),
      }),
      ctx.env
    );
    expect(switchBack.status).toBe(200);
    const restoredSetCookie = switchBack.headers.get('set-cookie') || '';
    const restoredMatch = restoredSetCookie.match(/wm_session=([^;]+)/);
    const restoredToken = restoredMatch ? decodeURIComponent(restoredMatch[1]) : secondSessionToken;

    // 5. Concurrent callbacks with same valid state: strictly 1 succeeds, 1 fails closed, verifier scrubbed, APP_URL used
    const [raceA, raceB] = await Promise.all([
      ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/accounts/oauth/callback?code=c_win&state=${encodeURIComponent(state)}`,
          { headers: { Cookie: `wm_session=${restoredToken}` } }
        ),
        ctx.env
      ),
      ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/accounts/oauth/callback?code=c_win&state=${encodeURIComponent(state)}`,
          { headers: { Cookie: `wm_session=${restoredToken}` } }
        ),
        ctx.env
      ),
    ]);

    const statuses = [raceA.status, raceB.status].sort();
    expect(statuses).toEqual([200, 400]);
    expect(tokenExchangeCount).toBe(1);

    const winnerHtml = raceA.status === 200 ? await raceA.text() : await raceB.text();
    const loserHtml = raceA.status === 400 ? await raceA.text() : await raceB.text();
    expect(winnerHtml).toContain('OAUTH_AUTH_SUCCESS');
    expect(winnerHtml).toContain('https://app.clareos.example');
    expect(loserHtml).toContain('OAUTH_AUTH_ERROR');

    // Replay after consumption fails and verifier is scrubbed
    const finalRow = await readStateRow(state);
    expect(finalRow?.consumed_at).toBeTruthy();
    expect(finalRow?.code_verifier_encrypted).toBe('[CONSUMED]');

    const replayRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=c_win&state=${encodeURIComponent(state)}`,
        { headers: { Cookie: `wm_session=${restoredToken}` } }
      ),
      ctx.env
    );
    expect(replayRes.status).toBe(400);
  });

  it('Phase 1F-A.9: validates custom redirect URIs consistently across account OAuth and integration OAuth without requiring APP_URL or ALLOWED_HOSTS', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);
    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'a9-redirect@example.com' });

    const baseProdEnv = {
      ...ctx.env,
      ENVIRONMENT: 'production',
      APP_URL: undefined,
      ALLOWED_HOSTS: undefined,
      ALLOWED_CORS_ORIGINS: 'https://selfhosted.custom-client.io',
      CLOUDFLARE_OAUTH_REDIRECT_URI: 'https://api.custom-client.io/custom/cf-callback',
    };

    // 1 & 2 & 11. Explicit trusted custom redirect URI works in production without APP_URL or ALLOWED_HOSTS for BOTH Account & Integration OAuth
    const [acctCfgRes, integStatusRes, acctStartRes, integConnectRes] = await Promise.all([
      ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/accounts/oauth/config', {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        baseProdEnv
      ),
      ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        baseProdEnv
      ),
      ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${owner.sessionToken}`,
            'X-CSRF-Token': owner.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({}),
        }),
        baseProdEnv
      ),
      ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        baseProdEnv
      ),
    ]);

    expect(acctCfgRes.status).toBe(200);
    expect(integStatusRes.status).toBe(200);
    expect(acctStartRes.status).toBe(200);
    expect(integConnectRes.status).toBe(200);

    const acctCfgJson = (await acctCfgRes.json()) as { redirectUri: string; redirectUriOverridden?: boolean };
    const integStatusJson = (await integStatusRes.json()) as { redirectUri: string; redirectUriOverridden?: boolean };
    const acctStartJson = (await acctStartRes.json()) as { redirectUri: string };
    const integConnectJson = (await integConnectRes.json()) as { redirectUri: string };

    expect(acctCfgJson.redirectUri).toBe('https://api.custom-client.io/custom/cf-callback');
    expect(acctCfgJson.redirectUriOverridden).toBe(true);
    expect(integStatusJson.redirectUri).toBe('https://api.custom-client.io/custom/cf-callback');
    expect(integStatusJson.redirectUriOverridden).toBe(true);
    expect(acctStartJson.redirectUri).toBe('https://api.custom-client.io/custom/cf-callback');
    expect(integConnectJson.redirectUri).toBe('https://api.custom-client.io/custom/cf-callback');

    // 3. Missing explicit redirect still fails closed when APP_URL & ALLOWED_HOSTS are absent in production (even if ALLOWED_CORS_ORIGINS is set)
    const missingCanonicalEnv = {
      ...baseProdEnv,
      CLOUDFLARE_OAUTH_REDIRECT_URI: undefined,
    };
    const [missingAcctCfg, missingIntegStatus, missingAcctStart, missingIntegConnect] = await Promise.all([
      ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/accounts/oauth/config', {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        missingCanonicalEnv
      ),
      ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        missingCanonicalEnv
      ),
      ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${owner.sessionToken}`,
            'X-CSRF-Token': owner.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({}),
        }),
        missingCanonicalEnv
      ),
      ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        missingCanonicalEnv
      ),
    ]);
    expect(missingAcctCfg.status).toBe(500);
    expect(missingIntegStatus.status).toBe(500);
    expect(missingAcctStart.status).toBe(400);
    expect(missingIntegConnect.status).toBe(400);

    // 5, 6, 7, 8, 9. Malformed, HTTP in production, URL credentials, unsafe schemes, and URI fragments in CLOUDFLARE_OAUTH_REDIRECT_URI are rejected
    const invalidConfiguredUris = [
      'http://api.custom-client.io/custom/cf-callback', // HTTP in production
      'not-a-valid-url', // malformed
      'https://user:secret@api.custom-client.io/custom/cf-callback', // credentials
      'https://user@api.custom-client.io/custom/cf-callback', // username credential
      'javascript:alert(1)', // unsafe scheme
      'data:text/html,<script>alert(1)</script>', // unsafe scheme
      'https://api.custom-client.io/custom/cf-callback#fragment', // URI fragment
      'https://api.custom-client.io/custom/cf-callback\\evil', // backslash
    ];
    for (const badEnvUri of invalidConfiguredUris) {
      const badEnv = { ...baseProdEnv, CLOUDFLARE_OAUTH_REDIRECT_URI: badEnvUri };
      const [cfgRes, statusRes, startRes, connectRes] = await Promise.all([
        ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/accounts/oauth/config', {
            headers: { Cookie: `wm_session=${owner.sessionToken}` },
          }),
          badEnv
        ),
        ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
            headers: { Cookie: `wm_session=${owner.sessionToken}` },
          }),
          badEnv
        ),
        ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
            method: 'POST',
            headers: {
              Cookie: `wm_session=${owner.sessionToken}`,
              'X-CSRF-Token': owner.csrfToken,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify({}),
          }),
          badEnv
        ),
        ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json', {
            headers: { Cookie: `wm_session=${owner.sessionToken}` },
          }),
          badEnv
        ),
      ]);
      expect(cfgRes.status, badEnvUri).toBe(500);
      expect(statusRes.status, badEnvUri).toBe(500);
      expect(startRes.status, badEnvUri).toBe(400);
      expect(connectRes.status, badEnvUri).toBe(400);
    }

    // 4, 5, 6, 7, 8, 9, 10. Untrusted / malformed / unsafe request-supplied redirectUri overrides are rejected on both endpoints
    const overrideTester = await registerTestUser(ctx.app, ctx.env, { email: 'a9-overrides@example.com' });
    const badExplicitOverrides = [
      'https://evil.attacker.example/api/accounts/oauth/callback',
      'https://evil.attacker.example/api/integrations/cloudflare/callback',
      'https://sub.selfhosted.custom-client.io/api/accounts/oauth/callback', // subdomain of CORS origin not trusted
      'https://selfhosted.custom-client.io:8443/api/accounts/oauth/callback', // port mismatch with CORS origin
      'http://selfhosted.custom-client.io/api/accounts/oauth/callback', // HTTP in production
      'https://selfhosted.custom-client.io/arbitrary/path', // disallowed callback path
      'https://user:pass@selfhosted.custom-client.io/api/accounts/oauth/callback', // credentials
      'https://selfhosted.custom-client.io/api/accounts/oauth/callback#frag', // fragment
      'javascript:alert(1)', // unsafe scheme
      'not-a-url', // malformed
      '   ', // empty
    ];
    for (const badOverride of badExplicitOverrides) {
      const [acctBad, integBad] = await Promise.all([
        ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
            method: 'POST',
            headers: {
              Cookie: `wm_session=${overrideTester.sessionToken}`,
              'X-CSRF-Token': overrideTester.csrfToken,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify({ redirectUri: badOverride }),
          }),
          baseProdEnv
        ),
        ctx.app.fetch(
          new Request(
            `https://test.worker-manager.local/api/integrations/cloudflare/connect?mode=json&redirectUri=${encodeURIComponent(badOverride)}`,
            { headers: { Cookie: `wm_session=${overrideTester.sessionToken}` } }
          ),
          baseProdEnv
        ),
      ]);
      expect(acctBad.status, `account start: ${badOverride}`).toBe(400);
      expect(integBad.status, `integration connect: ${badOverride}`).toBe(400);
    }

    // Bare hostname or wildcard in ALLOWED_CORS_ORIGINS does not establish redirect trust
    const bareCorsEnv = {
      ...baseProdEnv,
      ALLOWED_CORS_ORIGINS: 'selfhosted.custom-client.io,*.custom-client.io',
      CLOUDFLARE_OAUTH_REDIRECT_URI: undefined,
      APP_URL: 'https://app.custom-client.io',
    };
    const bareCorsOverride = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${overrideTester.sessionToken}`,
          'X-CSRF-Token': overrideTester.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          redirectUri: 'https://selfhosted.custom-client.io/api/accounts/oauth/callback',
        }),
      }),
      bareCorsEnv
    );
    expect(bareCorsOverride.status).toBe(400);

    // 12. Existing default redirect behavior with canonical APP_URL remains unchanged
    const defaultProdEnv = {
      ...ctx.env,
      ENVIRONMENT: 'production',
      APP_URL: 'https://console.default-tenant.io',
      ALLOWED_HOSTS: undefined,
      ALLOWED_CORS_ORIGINS: undefined,
      CLOUDFLARE_OAUTH_REDIRECT_URI: undefined,
    };
    const [defaultAcctCfg, defaultIntegStatus] = await Promise.all([
      ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/accounts/oauth/config', {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        defaultProdEnv
      ),
      ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/integrations/cloudflare/status', {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        defaultProdEnv
      ),
    ]);
    expect(defaultAcctCfg.status).toBe(200);
    expect(defaultIntegStatus.status).toBe(200);
    const defaultAcctJson = (await defaultAcctCfg.json()) as { redirectUri: string; redirectUriOverridden?: boolean };
    const defaultIntegJson = (await defaultIntegStatus.json()) as { redirectUri: string; redirectUriOverridden?: boolean };
    expect(defaultAcctJson.redirectUri).toBe('https://console.default-tenant.io/api/accounts/oauth/callback');
    expect(defaultAcctJson.redirectUriOverridden).toBe(false);
    expect(defaultIntegJson.redirectUri).toBe('https://console.default-tenant.io/api/integrations/cloudflare/callback');
    expect(defaultIntegJson.redirectUriOverridden).toBe(false);
  });
});
