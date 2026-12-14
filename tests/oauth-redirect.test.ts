import vm from 'node:vm';
import { afterEach, describe, expect, it, vi } from 'vitest';
import cloudflareEntry from '../src/worker/cloudflare-entry';
import { generateTotpCode } from '../src/worker/crypto';
import { encryptSecret } from '../src/worker/crypto';
import { getEncryptionKey } from '../src/worker/security';
import { createTestEnv, extractSessionCookie } from './test-harness';

function extractCookieValue(res: Response, name: string): string {
  const rawSetCookie = res.headers.get('set-cookie') || '';
  const match = rawSetCookie.match(new RegExp(`${name}=([^;]+)`));
  return match ? decodeURIComponent(match[1]) : '';
}

function extractInlineScript(html: string): string {
  const match = html.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/);
  if (!match) {
    throw new Error('Expected nonced inline <script> in OAuth callback HTML');
  }
  return match[1];
}

function executeCallbackScript(
  html: string,
  options: {
    locationOrigin: string;
    opener?: { closed: boolean; postMessage: (data: unknown, targetOrigin: string) => void } | null;
    closeBehavior?: 'close' | 'noop';
  }
) {
  vi.useFakeTimers();
  try {
    const script = extractInlineScript(html);
    const replaceCalls: string[] = [];
    let closeCalls = 0;

    const fakeWindow: {
      closed: boolean;
      opener: typeof options.opener;
      location: { origin: string; replace: (url: string) => void };
      close: () => void;
    } = {
      closed: false,
      opener: options.opener ?? null,
      location: {
        origin: options.locationOrigin,
        replace: (url: string) => {
          replaceCalls.push(url);
        },
      },
      close: () => {
        closeCalls += 1;
        if (options.closeBehavior !== 'noop') {
          fakeWindow.closed = true;
        }
      },
    };

    vm.runInNewContext(script, {
      window: fakeWindow,
      setTimeout,
      clearTimeout,
    });

    const immediateRedirects = [...replaceCalls];
    vi.advanceTimersByTime(1500);

    return {
      immediateRedirects,
      allRedirects: replaceCalls,
      closeCalls,
      closed: fakeWindow.closed,
    };
  } finally {
    vi.useRealTimers();
  }
}

function createOAuthMockFetch(provider: 'github' | 'google', opts?: { failToken?: boolean; userEmail?: string; userId?: string }) {
  const email = opts?.userEmail ?? `${provider}-user@acme-test.org`;
  const userId = opts?.userId ?? `${provider}-sub-101`;
  const mockFetch: typeof fetch = async (input) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;

    if (opts?.failToken && (url.includes('oauth/access_token') || url.includes('oauth2.googleapis.com/token'))) {
      return new Response(JSON.stringify({ error_description: 'Simulated token exchange failure' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (provider === 'github') {
      if (url.includes('github.com/login/oauth/access_token')) {
        return new Response(JSON.stringify({ access_token: 'gh-access-secret-token' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url === 'https://api.github.com/user') {
        return new Response(JSON.stringify({ id: 987654, login: 'octocat', name: 'Octo Dev' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url === 'https://api.github.com/user/emails') {
        return new Response(
          JSON.stringify([
            { email: 'secondary@unverified.org', primary: false, verified: false },
            { email, primary: true, verified: true },
          ]),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
    }

    if (provider === 'google') {
      if (url.includes('oauth2.googleapis.com/token')) {
        return new Response(JSON.stringify({ access_token: 'google-access-secret-token' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('openidconnect.googleapis.com/v1/userinfo')) {
        return new Response(
          JSON.stringify({
            sub: userId,
            email,
            email_verified: true,
            name: 'Google Dev',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
    }

    return new Response('{}', { status: 404 });
  };
  return mockFetch;
}

describe('OAuth Dynamic Redirect Resolution & Completion (GitHub + Google)', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    vi.useRealTimers();
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('emits Cross-Origin-Opener-Policy: same-origin-allow-popups on static HTML and API responses while preserving clickjacking guards', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const staticRes = await cloudflareEntry.fetch(
      new Request('https://clareos.acme-internal.org/login'),
      {
        ...ctx.env,
        APP_URL: 'https://clareos.acme-internal.org',
        ASSETS: {
          fetch: async () =>
            new Response('<!doctype html><html><head></head><body>SPA</body></html>', {
              status: 200,
              headers: { 'Content-Type': 'text/html' },
            }),
        },
      }
    );

    expect(staticRes.status).toBe(200);
    expect(staticRes.headers.get('Cross-Origin-Opener-Policy')).toBe('same-origin-allow-popups');
    expect(staticRes.headers.get('X-Frame-Options')).toBe('DENY');
    expect(staticRes.headers.get('Content-Security-Policy')).toContain("frame-ancestors 'none'");
  });

  it.each([
    {
      label: 'hosted deployment (app.clareos.in)',
      provider: 'github' as const,
      appOrigin: 'https://app.clareos.in',
      envOverrides: { ENVIRONMENT: 'production', APP_URL: 'https://app.clareos.in' },
      returnTo: '/?tab=deployments#recent',
      expectSecureCookie: true,
    },
    {
      label: 'hosted deployment (app.clareos.in)',
      provider: 'google' as const,
      appOrigin: 'https://app.clareos.in',
      envOverrides: { ENVIRONMENT: 'production', APP_URL: 'https://app.clareos.in' },
      returnTo: '/',
      expectSecureCookie: true,
    },
    {
      label: 'self-hosted deployment via APP_URL',
      provider: 'github' as const,
      appOrigin: 'https://clareos.acme-internal.org',
      envOverrides: { ENVIRONMENT: 'production', APP_URL: 'https://clareos.acme-internal.org' },
      returnTo: '/docs/security.md',
      expectSecureCookie: true,
    },
    {
      label: 'self-hosted deployment via ALLOWED_HOSTS without APP_URL',
      provider: 'google' as const,
      appOrigin: 'https://panel.custom-corp.net',
      envOverrides: { ENVIRONMENT: 'production', APP_URL: undefined, ALLOWED_HOSTS: 'panel.custom-corp.net' },
      returnTo: '/?tab=workers',
      expectSecureCookie: true,
    },
    {
      label: 'local development HTTP server (localhost:3000)',
      provider: 'github' as const,
      appOrigin: 'http://localhost:3000',
      envOverrides: { ENVIRONMENT: 'development', APP_URL: undefined, ALLOWED_HOSTS: undefined },
      returnTo: '/',
      expectSecureCookie: false,
    },
    {
      label: 'local development Vite server (localhost:5173 -> localhost:3000)',
      provider: 'google' as const,
      appOrigin: 'http://localhost:5173',
      requestOrigin: 'http://localhost:3000',
      envOverrides: { ENVIRONMENT: 'development', APP_URL: undefined, ALLOWED_HOSTS: undefined },
      returnTo: '/?tab=projects',
      expectSecureCookie: false,
    },
  ])(
    'completes $provider OAuth and dynamically returns to $label without hardcoding app.clareos.in',
    async ({ provider, appOrigin, requestOrigin, envOverrides, returnTo, expectSecureCookie }) => {
      const apiOrigin = requestOrigin || appOrigin;
      const ctx = createTestEnv(createOAuthMockFetch(provider));
      cleanups.push(ctx.cleanup);

      const env = {
        ...ctx.env,
        ...envOverrides,
        AUTH_GITHUB_CLIENT_ID: 'gh-id',
        AUTH_GITHUB_CLIENT_SECRET: 'gh-secret',
        AUTH_GOOGLE_CLIENT_ID: 'google-id',
        AUTH_GOOGLE_CLIENT_SECRET: 'google-secret',
      };

      const startRes = await ctx.app.fetch(
        new Request(`${apiOrigin}/api/auth/oauth/${provider}/start`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: appOrigin },
          body: JSON.stringify({ returnTo, appOrigin }),
        }),
        env
      );
      expect(startRes.status).toBe(200);
      const startJson = (await startRes.json()) as {
        url: string;
        redirectUri: string;
        appOrigin: string;
        callbackOrigin: string;
        returnTo: string;
      };
      expect(startJson.redirectUri).toBe(`${apiOrigin}/api/auth/oauth/${provider}/callback`);
      expect(startJson.appOrigin).toBe(appOrigin);

      const state = new URL(startJson.url).searchParams.get('state')!;
      expect(state).toBeTruthy();

      const cbRes = await ctx.app.fetch(
        new Request(`${apiOrigin}/api/auth/oauth/${provider}/callback?code=provider-auth-code&state=${encodeURIComponent(state)}`),
        env
      );
      expect(cbRes.status).toBe(200);

      const sessionCookie = extractSessionCookie(cbRes);
      expect(sessionCookie).toBeTruthy();
      const rawSetCookie = cbRes.headers.get('set-cookie') || '';
      expect(rawSetCookie.toLowerCase()).toContain('httponly');
      expect(rawSetCookie.toLowerCase()).not.toContain('domain=');
      if (expectSecureCookie) {
        expect(rawSetCookie.toLowerCase()).toContain('secure');
        expect(rawSetCookie.toLowerCase()).toContain('samesite=none');
      } else {
        expect(rawSetCookie.toLowerCase()).not.toContain('secure');
        expect(rawSetCookie.toLowerCase()).toContain('samesite=lax');
      }

      const html = await cbRes.text();
      expect(html).toContain('Sign-In Verified');
      const expectedDestination = `${appOrigin}${returnTo}`;
      expect(html).toContain(`href="${expectedDestination}"`);

      if (!appOrigin.includes('app.clareos.in')) {
        expect(html).not.toContain('app.clareos.in');
      }

      // Verify NO sensitive OAuth codes or session tokens appear in the redirect target
      expect(expectedDestination).not.toContain('provider-auth-code');
      expect(expectedDestination).not.toContain('gh-access-secret-token');
      expect(expectedDestination).not.toContain('google-access-secret-token');
      expect(expectedDestination).not.toContain(sessionCookie);

      // 1) Same-window / severed opener (`window.opener === null`) navigates immediately back to ClareOS
      const sameWindowRun = executeCallbackScript(html, { locationOrigin: apiOrigin, opener: null });
      expect(sameWindowRun.immediateRedirects).toEqual([expectedDestination]);

      // 2) Active popup (`window.opener` present) sends postMessage ONLY to validated appOrigin & closes
      const posted: Array<{ data: unknown; origin: string }> = [];
      const popupRun = executeCallbackScript(html, {
        locationOrigin: apiOrigin,
        opener: {
          closed: false,
          postMessage: (data, origin) => posted.push({ data, origin }),
        },
        closeBehavior: 'close',
      });
      expect(posted).toHaveLength(1);
      expect(posted[0].origin).toBe(appOrigin);
      expect((posted[0].data as { type: string }).type).toBe('SSO_AUTH_SUCCESS');
      expect(popupRun.closeCalls).toBe(1);
      expect(popupRun.closed).toBe(true);

      // 3) Popup where browser blocks window.close() falls back after timer instead of hanging
      const stuckPopupRun = executeCallbackScript(html, {
        locationOrigin: apiOrigin,
        opener: {
          closed: false,
          postMessage: () => undefined,
        },
        closeBehavior: 'noop',
      });
      expect(stuckPopupRun.immediateRedirects).toEqual([]);
      expect(stuckPopupRun.allRedirects).toEqual([expectedDestination]);

      // 4) Authenticated session cookie works on /api/auth/me and revokes cleanly on /api/auth/logout
      const meRes = await ctx.app.fetch(
        new Request(`${apiOrigin}/api/auth/me`, {
          headers: { Cookie: `wm_session=${encodeURIComponent(sessionCookie)}` },
        }),
        env
      );
      expect(meRes.status).toBe(200);
      const meBody = (await meRes.json()) as {
        user: { email: string };
        csrfToken: string;
        mfaRequired: boolean;
      };
      expect(meBody.mfaRequired).toBe(false);
      expect(meBody.user.email).toBe(`${provider}-user@acme-test.org`);

      const logoutRes = await ctx.app.fetch(
        new Request(`${apiOrigin}/api/auth/logout`, {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${encodeURIComponent(sessionCookie)}`,
            'X-CSRF-Token': meBody.csrfToken,
          },
        }),
        env
      );
      expect(logoutRes.status).toBe(200);

      const meAfterLogout = await ctx.app.fetch(
        new Request(`${apiOrigin}/api/auth/me`, {
          headers: { Cookie: `wm_session=${encodeURIComponent(sessionCookie)}` },
        }),
        env
      );
      expect(meAfterLogout.status).toBe(401);
    }
  );

  it('supports split frontend/backend custom domain via ALLOWED_CORS_ORIGINS', async () => {
    const ctx = createTestEnv(createOAuthMockFetch('github'));
    cleanups.push(ctx.cleanup);

    const env = {
      ...ctx.env,
      ENVIRONMENT: 'production',
      APP_URL: 'https://api.custom-cloud.io',
      ALLOWED_CORS_ORIGINS: 'https://console.custom-cloud.io',
      AUTH_GITHUB_CLIENT_ID: 'gh-id',
      AUTH_GITHUB_CLIENT_SECRET: 'gh-secret',
    };

    const startRes = await ctx.app.fetch(
      new Request('https://api.custom-cloud.io/api/auth/oauth/github/start', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://console.custom-cloud.io',
        },
        body: JSON.stringify({
          appOrigin: 'https://console.custom-cloud.io',
          returnTo: '/?tab=monitoring',
        }),
      }),
      env
    );
    expect(startRes.status).toBe(200);
    const { url } = (await startRes.json()) as { url: string };
    const state = new URL(url).searchParams.get('state')!;

    const cbRes = await ctx.app.fetch(
      new Request(`https://api.custom-cloud.io/api/auth/oauth/github/callback?code=c1&state=${encodeURIComponent(state)}`),
      env
    );
    expect(cbRes.status).toBe(200);
    const html = await cbRes.text();

    const sameWindowRun = executeCallbackScript(html, {
      locationOrigin: 'https://api.custom-cloud.io',
      opener: null,
    });
    expect(sameWindowRun.immediateRedirects).toEqual(['https://console.custom-cloud.io/?tab=monitoring']);

    const posted: Array<{ origin: string }> = [];
    executeCallbackScript(html, {
      locationOrigin: 'https://api.custom-cloud.io',
      opener: {
        closed: false,
        postMessage: (_data, origin) => posted.push({ origin }),
      },
    });
    expect(posted).toEqual([{ origin: 'https://console.custom-cloud.io' }]);
  });

  it('preserves MFA challenge and multi-org selection across same-window OAuth redirects', async () => {
    const ctx = createTestEnv(
      createOAuthMockFetch('google', { userEmail: 'mfa-multiorg@acme-test.org', userId: 'g-mfa-1' })
    );
    cleanups.push(ctx.cleanup);

    const env = {
      ...ctx.env,
      APP_URL: 'https://selfhosted.acme.org',
      AUTH_GOOGLE_CLIENT_ID: 'google-id',
      AUTH_GOOGLE_CLIENT_SECRET: 'google-secret',
    };

    // 1. Seed a user with MFA enabled and linked Google account
    const now = new Date().toISOString();
    const userId = 'user-mfa-org';
    const org1 = '11111111-1111-4111-8111-111111111111';
    const org2 = '22222222-2222-4222-8222-222222222222';
    const totpSecret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
    const encMfa = await encryptSecret(totpSecret, getEncryptionKey(env), 'v1');

    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO users (id, email, full_name, password_hash, email_verified, mfa_enabled, mfa_secret_encrypted, mfa_secret_iv, created_at, updated_at)
         VALUES (?, ?, 'MultiOrg User', 'placeholder-hash', 1, 1, ?, ?, ?, ?)`
      ).bind(userId, 'mfa-multiorg@acme-test.org', encMfa.ciphertext, encMfa.iv, now, now),
      env.DB.prepare(
        `INSERT INTO organizations (id, name, slug, owner_user_id, created_at, updated_at) VALUES (?, 'Alpha Org', 'alpha-org', ?, ?, ?)`
      ).bind(org1, userId, now, now),
      env.DB.prepare(
        `INSERT INTO organizations (id, name, slug, owner_user_id, created_at, updated_at) VALUES (?, 'Beta Org', 'beta-org', ?, ?, ?)`
      ).bind(org2, userId, now, now),
      env.DB.prepare(
        `INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at)
         VALUES ('mem-1', ?, ?, 'super_admin', '{}', ?, ?)`
      ).bind(org1, userId, now, now),
      env.DB.prepare(
        `INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at)
         VALUES ('mem-2', ?, ?, 'developer', '{}', ?, ?)`
      ).bind(org2, userId, now, now),
      env.DB.prepare(
        `INSERT INTO user_oauth_accounts (id, user_id, provider, provider_user_id, email, display_name, created_at, updated_at)
         VALUES ('oauth-link-1', ?, 'google', 'g-mfa-1', 'mfa-multiorg@acme-test.org', 'MultiOrg User', ?, ?)`
      ).bind(userId, now, now),
    ]);

    const startRes = await ctx.app.fetch(
      new Request('https://selfhosted.acme.org/api/auth/oauth/google/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ appOrigin: 'https://selfhosted.acme.org', returnTo: '/' }),
      }),
      env
    );
    const { url } = (await startRes.json()) as { url: string };
    const state = new URL(url).searchParams.get('state')!;

    const cbRes = await ctx.app.fetch(
      new Request(`https://selfhosted.acme.org/api/auth/oauth/google/callback?code=g-code&state=${encodeURIComponent(state)}`),
      env
    );
    expect(cbRes.status).toBe(200);
    const html = await cbRes.text();
    const orgSelectCookie = extractCookieValue(cbRes, 'wm_org_select');
    expect(orgSelectCookie).toBeTruthy();

    const sameWindow = executeCallbackScript(html, {
      locationOrigin: 'https://selfhosted.acme.org',
      opener: null,
    });
    expect(sameWindow.immediateRedirects).toEqual(['https://selfhosted.acme.org/login?sso_org_select=1']);

    // Fetch pending org selection via cookie (same-window resume)
    const pendingRes = await ctx.app.fetch(
      new Request('https://selfhosted.acme.org/api/auth/oauth/pending-org-select', {
        headers: { Cookie: `wm_org_select=${encodeURIComponent(orgSelectCookie)}` },
      }),
      env
    );
    const pendingJson = (await pendingRes.json()) as {
      pending: boolean;
      orgSelectionToken: string;
      organizations: Array<{ organizationId: string }>;
    };
    expect(pendingJson.pending).toBe(true);
    expect(pendingJson.organizations).toHaveLength(2);

    const selectRes = await ctx.app.fetch(
      new Request('https://selfhosted.acme.org/api/auth/select-organization', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ orgSelectionToken: pendingJson.orgSelectionToken, organizationId: org2 }),
      }),
      env
    );
    expect(selectRes.status).toBe(200);
    const selectBody = (await selectRes.json()) as { mfaRequired: boolean; csrfToken: string };
    expect(selectBody.mfaRequired).toBe(true);
    const partialSessionCookie = extractSessionCookie(selectRes);
    expect(partialSessionCookie).toBeTruthy();

    // Verify /api/auth/me indicates MFA required before verification
    const mePending = await ctx.app.fetch(
      new Request('https://selfhosted.acme.org/api/auth/me', {
        headers: { Cookie: `wm_session=${encodeURIComponent(partialSessionCookie)}` },
      }),
      env
    );
    expect(mePending.status).toBe(200);
    const mePendingBody = (await mePending.json()) as { mfaRequired: boolean; csrfToken: string };
    expect(mePendingBody.mfaRequired).toBe(true);

    // Complete TOTP verification
    const totpCode = await generateTotpCode(totpSecret);
    const verifyRes = await ctx.app.fetch(
      new Request('https://selfhosted.acme.org/api/auth/mfa/verify', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: `wm_session=${encodeURIComponent(partialSessionCookie)}`,
          'X-CSRF-Token': mePendingBody.csrfToken,
        },
        body: JSON.stringify({ code: totpCode }),
      }),
      env
    );
    expect(verifyRes.status).toBe(200);
    const verifiedSession = extractSessionCookie(verifyRes);
    const meFull = await ctx.app.fetch(
      new Request('https://selfhosted.acme.org/api/auth/me', {
        headers: { Cookie: `wm_session=${encodeURIComponent(verifiedSession)}` },
      }),
      env
    );
    const meFullBody = (await meFull.json()) as { mfaRequired: boolean; user: { organizationId: string } };
    expect(meFullBody.mfaRequired).toBe(false);
    expect(meFullBody.user.organizationId).toBe(org2);
  });

  it('rejects untrusted origins, open-redirect returnTo payloads, reused/expired state, and failed token exchanges', async () => {
    const ctx = createTestEnv(createOAuthMockFetch('github', { failToken: true }));
    cleanups.push(ctx.cleanup);

    const env = {
      ...ctx.env,
      ENVIRONMENT: 'production',
      APP_URL: 'https://clareos.acme.org',
      AUTH_GITHUB_CLIENT_ID: 'gh-id',
      AUTH_GITHUB_CLIENT_SECRET: 'gh-secret',
    };

    // 1. Untrusted explicit appOrigin rejected (400)
    const badOriginStart = await ctx.app.fetch(
      new Request('https://clareos.acme.org/api/auth/oauth/github/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ appOrigin: 'https://evil.attacker.com', returnTo: '/' }),
      }),
      env
    );
    expect(badOriginStart.status).toBe(400);

    // 2. Spoofed Origin/Referer/X-Forwarded-Host + open-redirect returnTo are ignored/normalized
    for (const maliciousReturnTo of [
      '//evil.attacker.com',
      '/\\evil.attacker.com',
      'https://evil.attacker.com/steal',
      'javascript:alert(1)',
      '/?code=secret&token=leak&tab=workers',
    ]) {
      const res = await ctx.app.fetch(
        new Request('https://clareos.acme.org/api/auth/oauth/github/start', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: 'https://evil.attacker.com',
            Referer: 'https://evil.attacker.com/phish',
            'X-Forwarded-Host': 'evil.attacker.com',
          },
          body: JSON.stringify({ returnTo: maliciousReturnTo }),
        }),
        env
      );
      expect(res.status).toBe(200);
      const body = (await res.json()) as { appOrigin: string; returnTo: string };
      expect(body.appOrigin).toBe('https://clareos.acme.org');
      if (maliciousReturnTo.includes('tab=workers')) {
        expect(body.returnTo).toBe('/?tab=workers');
      } else {
        expect(body.returnTo).toBe('/');
      }
    }

    // 3. Invalid or missing state creates no user and no session
    const badStateCb = await ctx.app.fetch(
      new Request('https://clareos.acme.org/api/auth/oauth/github/callback?code=c1&state=invalid-state-token'),
      env
    );
    expect(badStateCb.status).toBe(200);
    expect(extractSessionCookie(badStateCb)).toBe('');
    const badStateHtml = await badStateCb.text();
    expect(badStateHtml).toContain('SSO_AUTH_ERROR');
    expect(badStateHtml).toContain('https://clareos.acme.org/login?sso_error=');

    // 4. Failed token exchange does not create a user or session, and state cannot be reused
    const startOk = await ctx.app.fetch(
      new Request('https://clareos.acme.org/api/auth/oauth/github/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ returnTo: '/' }),
      }),
      env
    );
    const { url } = (await startOk.json()) as { url: string };
    const state = new URL(url).searchParams.get('state')!;

    const failExchangeCb = await ctx.app.fetch(
      new Request(`https://clareos.acme.org/api/auth/oauth/github/callback?code=c1&state=${encodeURIComponent(state)}`),
      env
    );
    expect(extractSessionCookie(failExchangeCb)).toBe('');
    expect(await failExchangeCb.text()).toContain('Simulated token exchange failure');

    const userCount = await env.DB.prepare(`SELECT COUNT(*) AS cnt FROM users`).first<{ cnt: number }>();
    expect(userCount?.cnt).toBe(0);

    // State replay is rejected even if token fetch starts succeeding
    env.fetchImpl = createOAuthMockFetch('github');
    const replayCb = await ctx.app.fetch(
      new Request(`https://clareos.acme.org/api/auth/oauth/github/callback?code=c1&state=${encodeURIComponent(state)}`),
      env
    );
    expect(extractSessionCookie(replayCb)).toBe('');
    expect(await replayCb.text()).toContain('Invalid or expired state');
  });

  it('consumes state on provider error cancellation and redirects back to the initiating deployment origin', async () => {
    const ctx = createTestEnv(createOAuthMockFetch('google'));
    cleanups.push(ctx.cleanup);

    const env = {
      ...ctx.env,
      ENVIRONMENT: 'production',
      APP_URL: 'https://clareos.custom-host.dev',
      AUTH_GOOGLE_CLIENT_ID: 'google-id',
      AUTH_GOOGLE_CLIENT_SECRET: 'google-secret',
    };

    const startRes = await ctx.app.fetch(
      new Request('https://clareos.custom-host.dev/api/auth/oauth/google/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ appOrigin: 'https://clareos.custom-host.dev', returnTo: '/' }),
      }),
      env
    );
    const { url } = (await startRes.json()) as { url: string };
    const state = new URL(url).searchParams.get('state')!;

    const cancelCb = await ctx.app.fetch(
      new Request(`https://clareos.custom-host.dev/api/auth/oauth/google/callback?error=access_denied&state=${encodeURIComponent(state)}`),
      env
    );
    expect(cancelCb.status).toBe(200);
    const html = await cancelCb.text();
    const redirRun = executeCallbackScript(html, {
      locationOrigin: 'https://clareos.custom-host.dev',
      opener: null,
    });
    expect(redirRun.immediateRedirects).toEqual([
      'https://clareos.custom-host.dev/login?sso_error=access_denied',
    ]);

    // Original state cannot be replayed after cancellation
    const replayAfterCancel = await ctx.app.fetch(
      new Request(`https://clareos.custom-host.dev/api/auth/oauth/google/callback?code=c1&state=${encodeURIComponent(state)}`),
      env
    );
    expect(extractSessionCookie(replayAfterCancel)).toBe('');
    expect(await replayAfterCancel.text()).toContain('Invalid or expired state');
  });

  it('supports single-use exchangeCode handoff via /api/auth/oauth/exchange-session and /api/auth/oauth/poll when opener is severed in popup mode', async () => {
    const ctx = createTestEnv(createOAuthMockFetch('github'));
    cleanups.push(ctx.cleanup);

    const env = {
      ...ctx.env,
      ENVIRONMENT: 'production',
      APP_URL: 'https://ais-preview.example.run.app',
      AUTH_GITHUB_CLIENT_ID: 'gh-id',
      AUTH_GITHUB_CLIENT_SECRET: 'gh-secret',
    };

    // Flow 1: postMessage exchangeCode handoff sets HttpOnly cookie in initiating iframe and blocks replay
    const start1 = await ctx.app.fetch(
      new Request('https://ais-preview.example.run.app/api/auth/oauth/github/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'https://ais-preview.example.run.app' },
        body: JSON.stringify({ appOrigin: 'https://ais-preview.example.run.app', returnTo: '/', responseMode: 'popup' }),
      }),
      env
    );
    expect(start1.status).toBe(200);
    const start1Json = (await start1.json()) as { url: string; pollToken: string };
    expect(start1Json.pollToken).toBeTruthy();

    const state1 = new URL(start1Json.url).searchParams.get('state')!;
    const cb1 = await ctx.app.fetch(
      new Request(`https://ais-preview.example.run.app/api/auth/oauth/github/callback?code=c1&state=${encodeURIComponent(state1)}`),
      env
    );
    expect(cb1.status).toBe(200);
    const html1 = await cb1.text();

    const posted: Array<{ data: { type?: string; exchangeCode?: string } }> = [];
    const popupRun1 = executeCallbackScript(html1, {
      locationOrigin: 'https://ais-preview.example.run.app',
      opener: {
        closed: false,
        postMessage: (data) => posted.push({ data: data as { type?: string; exchangeCode?: string } }),
      },
      closeBehavior: 'close',
    });
    expect(popupRun1.closed).toBe(true);
    expect(posted[0]?.data?.type).toBe('SSO_AUTH_SUCCESS');
    expect(posted[0]?.data?.exchangeCode).toBeTruthy();

    const exchangeRes = await ctx.app.fetch(
      new Request('https://ais-preview.example.run.app/api/auth/oauth/exchange-session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'https://ais-preview.example.run.app' },
        body: JSON.stringify({ exchangeCode: posted[0].data.exchangeCode }),
      }),
      env
    );
    expect(exchangeRes.status).toBe(200);
    const iframeCookie = extractSessionCookie(exchangeRes);
    expect(iframeCookie).toBeTruthy();
    const exchangeJson = (await exchangeRes.json()) as { kind: string; user: { email: string }; sessionToken?: string };
    expect(exchangeJson.kind).toBe('session');
    expect(exchangeJson.user.email).toBe('github-user@acme-test.org');
    expect(exchangeJson.sessionToken).toBeUndefined();

    // Replay of exchangeCode is rejected
    const replayExchange = await ctx.app.fetch(
      new Request('https://ais-preview.example.run.app/api/auth/oauth/exchange-session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ exchangeCode: posted[0].data.exchangeCode }),
      }),
      env
    );
    expect(replayExchange.status).toBe(410);

    // Flow 2: COOP-severed popup (opener === null in popup mode) closes popup without redirecting it and completes via /api/auth/oauth/poll
    const start2 = await ctx.app.fetch(
      new Request('https://ais-preview.example.run.app/api/auth/oauth/github/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'https://ais-preview.example.run.app' },
        body: JSON.stringify({ appOrigin: 'https://ais-preview.example.run.app', returnTo: '/', responseMode: 'popup' }),
      }),
      env
    );
    const start2Json = (await start2.json()) as { url: string; pollToken: string };
    const state2 = new URL(start2Json.url).searchParams.get('state')!;

    // Pending before callback
    const pollPending = await ctx.app.fetch(
      new Request('https://ais-preview.example.run.app/api/auth/oauth/poll', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pollToken: start2Json.pollToken }),
      }),
      env
    );
    expect((await pollPending.json()) as { status: string }).toEqual({ status: 'pending' });

    const cb2 = await ctx.app.fetch(
      new Request(`https://ais-preview.example.run.app/api/auth/oauth/github/callback?code=c2&state=${encodeURIComponent(state2)}`),
      env
    );
    const html2 = await cb2.text();
    const severedPopupRun = executeCallbackScript(html2, {
      locationOrigin: 'https://ais-preview.example.run.app',
      opener: null,
      closeBehavior: 'close',
    });
    expect(severedPopupRun.closed).toBe(true);
    expect(severedPopupRun.allRedirects).toEqual([]);

    const pollDone = await ctx.app.fetch(
      new Request('https://ais-preview.example.run.app/api/auth/oauth/poll', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'https://ais-preview.example.run.app' },
        body: JSON.stringify({ pollToken: start2Json.pollToken }),
      }),
      env
    );
    expect(pollDone.status).toBe(200);
    const pollCookie = extractSessionCookie(pollDone);
    expect(pollCookie).toBeTruthy();
    const pollDoneJson = (await pollDone.json()) as { status: string; user: { email: string } };
    expect(pollDoneJson.status).toBe('completed');
    expect(pollDoneJson.user.email).toBe('github-user@acme-test.org');
  });

  it('supports custom self-hosted SSO callback URLs via AUTH_*_REDIRECT_URI (even without APP_URL) and returns matching callbackOrigin', async () => {
    let capturedTokenBody = '';
    const baseFetch = createOAuthMockFetch('google');
    const customFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('oauth2.googleapis.com/token')) {
        capturedTokenBody = String(init?.body || '');
      }
      return baseFetch(input, init);
    };

    const ctx = createTestEnv(customFetch);
    cleanups.push(ctx.cleanup);

    const customGoogleCallback = 'https://sso.selfhosted-client.io/custom/oauth/google-cb';
    const customGitHubCallback = 'https://sso.selfhosted-client.io/api/auth/oauth/github/callback';
    const env = {
      ...ctx.env,
      ENVIRONMENT: 'production',
      APP_URL: undefined,
      ALLOWED_HOSTS: 'console.selfhosted-client.io,sso.selfhosted-client.io',
      AUTH_GOOGLE_CLIENT_ID: 'google-id',
      AUTH_GOOGLE_CLIENT_SECRET: 'google-secret',
      AUTH_GOOGLE_REDIRECT_URI: customGoogleCallback,
      AUTH_GITHUB_CLIENT_ID: 'gh-id',
      AUTH_GITHUB_CLIENT_SECRET: 'gh-secret',
      AUTH_GITHUB_REDIRECT_URI: customGitHubCallback,
    };

    // 1. Providers endpoint surfaces custom override URLs and redirectUriOverridden flags
    const providersRes = await ctx.app.fetch(
      new Request('https://console.selfhosted-client.io/api/auth/oauth/providers'),
      env
    );
    expect(providersRes.status).toBe(200);
    const providersJson = (await providersRes.json()) as {
      providers: Array<{
        provider: string;
        configured: boolean;
        redirectUri: string | null;
        redirectUriOverridden?: boolean;
      }>;
    };
    const googleInfo = providersJson.providers.find((p) => p.provider === 'google');
    const githubInfo = providersJson.providers.find((p) => p.provider === 'github');
    expect(googleInfo).toMatchObject({
      configured: true,
      redirectUri: customGoogleCallback,
      redirectUriOverridden: true,
    });
    expect(githubInfo).toMatchObject({
      configured: true,
      redirectUri: customGitHubCallback,
      redirectUriOverridden: true,
    });

    // 2. /start works without APP_URL when AUTH_GOOGLE_REDIRECT_URI is configured and exposes custom callbackOrigin
    const startRes = await ctx.app.fetch(
      new Request('https://console.selfhosted-client.io/api/auth/oauth/google/start', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://console.selfhosted-client.io',
        },
        body: JSON.stringify({
          appOrigin: 'https://console.selfhosted-client.io',
          returnTo: '/',
          responseMode: 'popup',
        }),
      }),
      env
    );
    expect(startRes.status).toBe(200);
    const startJson = (await startRes.json()) as {
      url: string;
      redirectUri: string;
      appOrigin: string;
      callbackOrigin: string;
    };
    expect(startJson.redirectUri).toBe(customGoogleCallback);
    expect(startJson.appOrigin).toBe('https://console.selfhosted-client.io');
    expect(startJson.callbackOrigin).toBe('https://sso.selfhosted-client.io');

    const authUrl = new URL(startJson.url);
    expect(authUrl.searchParams.get('redirect_uri')).toBe(customGoogleCallback);
    const state = authUrl.searchParams.get('state')!;

    // 3. Callback (routed to Worker callback handler) exchanges code using the exact custom redirect_uri and posts back to appOrigin
    const cbRes = await ctx.app.fetch(
      new Request(
        `https://sso.selfhosted-client.io/api/auth/oauth/google/callback?code=g-custom-code&state=${encodeURIComponent(state)}`
      ),
      env
    );
    expect(cbRes.status).toBe(200);
    expect(capturedTokenBody).toContain(`redirect_uri=${encodeURIComponent(customGoogleCallback)}`);

    const html = await cbRes.text();
    const posted: Array<{ origin: string; data: { type?: string } }> = [];
    executeCallbackScript(html, {
      locationOrigin: 'https://sso.selfhosted-client.io',
      opener: {
        closed: false,
        postMessage: (data, origin) => posted.push({ origin, data: data as { type?: string } }),
      },
      closeBehavior: 'close',
    });
    expect(posted).toHaveLength(1);
    expect(posted[0].origin).toBe('https://console.selfhosted-client.io');
    expect(posted[0].data.type).toBe('SSO_AUTH_SUCCESS');
  });

  it('validates explicit redirectUri overrides in /api/auth/oauth/:provider/start against trusted origins and callback paths', async () => {
    const ctx = createTestEnv(createOAuthMockFetch('github'));
    cleanups.push(ctx.cleanup);

    const env = {
      ...ctx.env,
      ENVIRONMENT: 'production',
      APP_URL: 'https://app.clareos.in',
      ALLOWED_CORS_ORIGINS: 'https://tenant.selfhosted.dev',
      AUTH_GITHUB_CLIENT_ID: 'gh-id',
      AUTH_GITHUB_CLIENT_SECRET: 'gh-secret',
    };

    // Trusted ALLOWED_CORS_ORIGINS explicit redirectUri is accepted
    const validRes = await ctx.app.fetch(
      new Request('https://app.clareos.in/api/auth/oauth/github/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          appOrigin: 'https://tenant.selfhosted.dev',
          redirectUri: 'https://tenant.selfhosted.dev/api/auth/oauth/github/callback',
          returnTo: '/',
        }),
      }),
      env
    );
    expect(validRes.status).toBe(200);
    const validJson = (await validRes.json()) as { redirectUri: string; callbackOrigin: string };
    expect(validJson.redirectUri).toBe('https://tenant.selfhosted.dev/api/auth/oauth/github/callback');
    expect(validJson.callbackOrigin).toBe('https://tenant.selfhosted.dev');

    // Untrusted origin, HTTP in production, and wrong path are rejected with 400
    for (const badRedirect of [
      'https://evil.attacker.com/api/auth/oauth/github/callback',
      'http://tenant.selfhosted.dev/api/auth/oauth/github/callback',
      'https://tenant.selfhosted.dev/unexpected/path',
    ]) {
      const badRes = await ctx.app.fetch(
        new Request('https://app.clareos.in/api/auth/oauth/github/start', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ redirectUri: badRedirect }),
        }),
        env
      );
      expect(badRes.status).toBe(400);
    }
  });
});

