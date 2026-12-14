import JSZip from 'jszip';
import { afterEach, describe, expect, it } from 'vitest';
import { createTestEnv, registerTestUser } from './test-harness';

describe('Cloudflare Account Connections, OAuth State, Projects & ZIP Security', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('connects valid API token, rejects invalid token, and rejects insufficient permissions (9109)', async () => {
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const auth = new Headers(init?.headers).get('Authorization') || '';

      if (auth.includes('invalid-token')) {
        return new Response(JSON.stringify({ success: false, errors: [{ code: 10000, message: 'Authentication error' }], result: null }), {
          status: 401,
        });
      }

      if (url.endsWith('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok1', status: 'active' } }));
      }

      if (auth.includes('no-workers-perm') && url.includes('/workers/scripts')) {
        return new Response(
          JSON.stringify({ success: false, errors: [{ code: 9109, message: 'Unauthorized to access requested resource' }], result: null }),
          { status: 403 }
        );
      }

      if (url.match(/\/accounts\/[a-f0-9]{32}$/)) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { id: 'a1'.repeat(16), name: 'Prod CF Account', type: 'standard' } })
        );
      }

      if (url.endsWith('/workers/scripts')) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: [{ id: 'existing-api-worker', etag: 'etag-1', handlers: ['fetch'], modified_on: '2026-11-01T00:00:00Z' }],
          })
        );
      }

      if (url.includes('/settings') || url.includes('/versions') || url.includes('/deployments')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
      }

      return new Response(JSON.stringify({ success: false, errors: [{ message: 'Unhandled mock' }] }), { status: 404 });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    const user = await registerTestUser(ctx.app, ctx.env);

    // 1. Invalid token fails
    const badRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          accountName: 'Bad',
          cfAccountId: 'a1'.repeat(16),
          apiToken: 'invalid-token-123456789012345',
        }),
      }),
      ctx.env
    );
    expect(badRes.status).toBe(401);

    // 2. Insufficient permissions (9109) rejected
    const noPermRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          accountName: 'NoPerm',
          cfAccountId: 'a1'.repeat(16),
          apiToken: 'no-workers-perm-1234567890123',
        }),
      }),
      ctx.env
    );
    expect(noPermRes.status).toBe(403);

    // 3. Valid token succeeds, encrypts token, never returns token, and syncs inventory
    const goodRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          accountName: 'Prod CF Account',
          cfAccountId: 'a1'.repeat(16),
          apiToken: 'valid-cf-token-123456789012345',
        }),
      }),
      ctx.env
    );
    expect(goodRes.status).toBe(201);
    const bodyText = await goodRes.text();
    expect(bodyText).not.toContain('valid-cf-token');
    const parsed = JSON.parse(bodyText);
    expect(parsed.account.workerCount).toBe(1);
    expect(parsed.account.status).toBe('connected');
  });

  it('validates OAuth state, PKCE, and blocks state replay', async () => {
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/oauth2/token')) {
        return new Response(
          JSON.stringify({
            access_token: 'oauth_access_12345',
            refresh_token: 'oauth_refresh_67890',
            expires_in: 3600,
            scope:
              'account-settings.read memberships.read user-details.read workers-scripts.metadata_read workers-scripts.content_read workers-scripts.edit',
          })
        );
      }
      if (url.includes('/oauth2/userinfo')) {
        return new Response(JSON.stringify({ email: 'cf-owner@example.com' }));
      }
      if (url.includes('/accounts?')) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: [{ id: 'b2'.repeat(16), name: 'OAuth Account' }] })
        );
      }
      if (url.includes('/workers/scripts')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
      }
      return new Response('{}', { status: 404 });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    const user = await registerTestUser(ctx.app, ctx.env);

    const startRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(startRes.status).toBe(200);
    const startJson = (await startRes.json()) as { url: string };
    const authUrl = new URL(startJson.url);
    const state = authUrl.searchParams.get('state')!;
    expect(authUrl.searchParams.get('code_challenge_method')).toBe('S256');

    // Invalid state rejected
    const badCb = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/oauth/callback?code=abc&state=tampered`, {
        headers: { Cookie: `wm_session=${user.sessionToken}` },
      }),
      ctx.env
    );
    expect(await badCb.text()).toContain('invalid, expired');

    // Valid callback connects account
    const okCb = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/oauth/callback?code=validcode&state=${encodeURIComponent(state)}`, {
        headers: { Cookie: `wm_session=${user.sessionToken}` },
      }),
      ctx.env
    );
    const okHtml = await okCb.text();
    expect(okHtml).toContain('OAUTH_AUTH_SUCCESS');

    // Replay of same state rejected
    const replayCb = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/oauth/callback?code=validcode&state=${encodeURIComponent(state)}`, {
        headers: { Cookie: `wm_session=${user.sessionToken}` },
      }),
      ctx.env
    );
    expect(await replayCb.text()).toContain('invalid, expired, or already used');
  });

  it('rejects ZIP path traversal (Zip Slip) and validates multi-module source packages', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);
    const user = await registerTestUser(ctx.app, ctx.env);

    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'zip-test-worker' }),
      }),
      ctx.env
    );
    const proj = (await projRes.json()) as { id: string };

    // Malicious ZIP with ../ traversal
    const badZip = new JSZip();
    badZip.file('../../etc/passwd', 'evil');
    const badBuf = await badZip.generateAsync({ type: 'uint8array' });
    const badForm = new FormData();
    badForm.append('archive', new Blob([badBuf as unknown as BlobPart], { type: 'application/zip' }), 'evil.zip');

    const badUpload = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${proj.id}/files`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}` },
        body: badForm,
      }),
      ctx.env
    );
    expect(badUpload.status).toBe(400);

    // Valid multi-module ZIP
    const goodZip = new JSZip();
    goodZip.file('src/index.ts', 'import { greet } from "./lib"; export default { fetch: () => new Response(greet()) };');
    goodZip.file('src/lib.ts', 'export const greet = () => "hello";');
    const goodBuf = await goodZip.generateAsync({ type: 'uint8array' });
    const goodForm = new FormData();
    goodForm.append('archive', new Blob([goodBuf as unknown as BlobPart], { type: 'application/zip' }), 'worker.zip');

    const goodUpload = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${proj.id}/files`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}` },
        body: goodForm,
      }),
      ctx.env
    );
    expect(goodUpload.status).toBe(201);
    const goodJson = (await goodUpload.json()) as { importedCount: number };
    expect(goodJson.importedCount).toBe(2);
  });

  it('supports Quick Connect token refresh, OAuth fallback, verification, and token re-authentication', async () => {
    let failRefresh = false;
    let failVerify = false;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const auth = new Headers(init?.headers).get('Authorization') || '';

      if (url.includes('/oauth2/token')) {
        const bodyStr = typeof init?.body === 'string' ? init.body : init?.body?.toString() || '';
        if (bodyStr.includes('grant_type=refresh_token')) {
          if (failRefresh) {
            return new Response(JSON.stringify({ error: 'invalid_grant' }), { status: 400 });
          }
          return new Response(
            JSON.stringify({
              access_token: 'oauth_refreshed_access_token',
              refresh_token: 'oauth_refreshed_refresh_token',
              expires_in: 3600,
            })
          );
        }
        return new Response(
          JSON.stringify({
            access_token: 'oauth_initial_access',
            refresh_token: 'oauth_initial_refresh',
            expires_in: 3600,
            scope:
              'account-settings.read memberships.read user-details.read workers-scripts.metadata_read workers-scripts.content_read workers-scripts.edit',
          })
        );
      }
      if (url.includes('/oauth2/userinfo')) {
        return new Response(JSON.stringify({ email: 'qc@example.com' }));
      }
      if (url.includes('/accounts?')) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: [{ id: 'c3'.repeat(16), name: 'QC OAuth Account' }] })
        );
      }
      if (url.endsWith('/user/tokens/verify')) {
        if (failVerify && auth.includes('valid-cf-token')) {
          return new Response(JSON.stringify({ success: false, errors: [{ code: 10000, message: 'Token revoked' }], result: null }), {
            status: 401,
          });
        }
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok-qc', status: 'active' } }));
      }
      if (url.match(/\/accounts\/[a-f0-9]{32}$/)) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { id: 'd4'.repeat(16), name: 'QC Token Account' } })
        );
      }
      if (url.endsWith('/workers/scripts')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
      }
      if (url.includes('/settings') || url.includes('/versions') || url.includes('/deployments')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
      }
      return new Response('{}', { status: 404 });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    const user = await registerTestUser(ctx.app, ctx.env);

    // Connect an OAuth account
    const startRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    const startJson = (await startRes.json()) as { url: string };
    const state = new URL(startJson.url).searchParams.get('state')!;
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/oauth/callback?code=code1&state=${encodeURIComponent(state)}`, {
        headers: { Cookie: `wm_session=${user.sessionToken}` },
      }),
      ctx.env
    );

    // Connect an API token account
    const tokRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          accountName: 'QC Token Account',
          cfAccountId: 'd4'.repeat(16),
          apiToken: 'valid-cf-token-123456789012345',
        }),
      }),
      ctx.env
    );
    expect(tokRes.status).toBe(201);

    const listRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts', {
        headers: { Authorization: `Bearer ${user.sessionToken}` },
      }),
      ctx.env
    );
    const listJson = (await listRes.json()) as { accounts: Array<{ id: string; authType: string }> };
    const oauthAcct = listJson.accounts.find((a) => a.authType === 'oauth')!;
    const tokenAcct = listJson.accounts.find((a) => a.authType === 'api_token')!;

    // 1. OAuth Quick Connect refreshes token cleanly
    const qcOauthOk = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${oauthAcct.id}/quick-connect`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'auto' }),
      }),
      ctx.env
    );
    expect(qcOauthOk.status).toBe(200);
    const qcOauthOkJson = (await qcOauthOk.json()) as { mode: string; success: boolean; account: { status: string } };
    expect(qcOauthOkJson.mode).toBe('refreshed');
    expect(qcOauthOkJson.success).toBe(true);
    expect(qcOauthOkJson.account.status).toBe('connected');

    // 2. OAuth Quick Connect falls back to PKCE re-authorization URL when refresh fails
    failRefresh = true;
    const qcOauthFallback = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${oauthAcct.id}/quick-connect`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'auto' }),
      }),
      ctx.env
    );
    expect(qcOauthFallback.status).toBe(200);
    const qcOauthFallbackJson = (await qcOauthFallback.json()) as { mode: string; url: string };
    expect(qcOauthFallbackJson.mode).toBe('reauth_oauth');
    expect(qcOauthFallbackJson.url).toContain('code_challenge_method=S256');

    // 3. API token Quick Connect verifies stored token
    const qcTokenVerify = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${tokenAcct.id}/quick-connect`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'auto' }),
      }),
      ctx.env
    );
    expect(qcTokenVerify.status).toBe(200);
    const qcTokenVerifyJson = (await qcTokenVerify.json()) as { mode: string; success: boolean };
    expect(qcTokenVerifyJson.mode).toBe('verified');
    expect(qcTokenVerifyJson.success).toBe(true);

    // 4. Revoked API token triggers reauth_required, then replacement token re-authenticates
    failVerify = true;
    const qcTokenExpired = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${tokenAcct.id}/quick-connect`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'auto' }),
      }),
      ctx.env
    );
    expect(qcTokenExpired.status).toBe(200);
    const qcTokenExpiredJson = (await qcTokenExpired.json()) as { mode: string; success: boolean };
    expect(qcTokenExpiredJson.mode).toBe('reauth_required');
    expect(qcTokenExpiredJson.success).toBe(false);

    const qcTokenReplace = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${tokenAcct.id}/quick-connect`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ apiToken: 'replacement-cf-token-1234567890' }),
      }),
      ctx.env
    );
    expect(qcTokenReplace.status).toBe(200);
    const qcTokenReplaceText = await qcTokenReplace.text();
    expect(qcTokenReplaceText).not.toContain('replacement-cf-token');
    const qcTokenReplaceJson = JSON.parse(qcTokenReplaceText) as { mode: string; success: boolean; account: { status: string } };
    expect(qcTokenReplaceJson.mode).toBe('reauthenticated');
    expect(qcTokenReplaceJson.success).toBe(true);
    expect(qcTokenReplaceJson.account.status).toBe('connected');
  });
});
