import { afterEach, describe, expect, it } from 'vitest';
import { toBase64Url } from '../src/worker/crypto';
import { createTestEnv, extractSessionCookie, registerTestUser } from './test-harness';

async function generateRsaJwt(params: {
  privateKey: CryptoKey;
  kid: string;
  iss: string;
  aud: string | string[];
  sub: string;
  email: string;
  expOffsetSeconds?: number;
  nbfOffsetSeconds?: number;
}): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', kid: params.kid, typ: 'JWT' };
  const payload: Record<string, unknown> = {
    iss: params.iss,
    aud: params.aud,
    sub: params.sub,
    email: params.email,
    iat: nowSec,
    exp: nowSec + (params.expOffsetSeconds ?? 600),
  };
  if (params.nbfOffsetSeconds !== undefined) {
    payload.nbf = nowSec + params.nbfOffsetSeconds;
  }

  const headerB64 = toBase64Url(new TextEncoder().encode(JSON.stringify(header)));
  const payloadB64 = toBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const sig = await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, params.privateKey, signingInput);
  return `${headerB64}.${payloadB64}.${toBase64Url(new Uint8Array(sig))}`;
}

describe('Platform Auth, Magic Link, Email OTP, OAuth Guard, Turnstile & Cloudflare Access', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('exposes security configuration flags and Better Auth adapter health endpoint', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    ctx.env.TURNSTILE_ENABLED = 'true';
    ctx.env.CLOUDFLARE_TURNSTILE_SITE_KEY = '0x4AAAAAAATestSiteKey';
    ctx.env.CLOUDFLARE_TURNSTILE_SECRET_KEY = '0x4AAAAAAATestSecretKey';
    ctx.env.CF_ACCESS_ENABLED = 'true';
    ctx.env.RESEND_API_KEY = 're_test_placeholder';
    ctx.env.EMAIL_FROM = 'noreply@clareos.example';

    const secRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/security-config'),
      ctx.env
    );
    expect(secRes.status).toBe(200);
    const secJson = (await secRes.json()) as {
      turnstileEnabled: boolean;
      turnstileSiteKey: string | null;
      cloudflareAccessEnabled: boolean;
      magicLinkEnabled: boolean;
      emailOtpEnabled: boolean;
    };
    expect(secJson.turnstileEnabled).toBe(true);
    expect(secJson.turnstileSiteKey).toBe('0x4AAAAAAATestSiteKey');
    expect(secJson.cloudflareAccessEnabled).toBe(true);
    expect(secJson.magicLinkEnabled).toBe(true);
    expect(secJson.emailOtpEnabled).toBe(true);

    const betterRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/better/ok'),
      ctx.env
    );
    expect(betterRes.status).toBe(200);
    const betterJson = (await betterRes.json()) as { ok: boolean };
    expect(betterJson.ok).toBe(true);
  });

  it('supports single-use Magic Link login and rejects token replay', async () => {
    const sentEmails: Array<{ to: string[]; text: string; html: string }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://api.resend.com/emails') {
        const payload = JSON.parse(String(init?.body || '{}')) as { to: string[]; text: string; html: string };
        sentEmails.push(payload);
        return new Response(JSON.stringify({ id: 'email_123' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('Not Found', { status: 404 });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    ctx.env.RESEND_API_KEY = 're_test_placeholder';
    ctx.env.EMAIL_FROM = 'auth@clareos.example';

    const reg = await registerTestUser(ctx.app, ctx.env, { email: 'magic@example.com' });
    expect(reg.res.status).toBe(201);

    const startRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/magic-link/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'magic@example.com' }),
      }),
      ctx.env
    );
    expect(startRes.status).toBe(200);
    const magicEmail = sentEmails.find((e) => e.text.includes('magicToken='));
    expect(magicEmail).toBeTruthy();

    const match = magicEmail!.text.match(/magicToken=([^\s&]+)/);
    expect(match?.[1]).toBeTruthy();
    const rawToken = decodeURIComponent(match![1]);

    const verifyRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/magic-link/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: rawToken }),
      }),
      ctx.env
    );
    expect(verifyRes.status).toBe(200);
    expect(extractSessionCookie(verifyRes)).toBeTruthy();

    // Replay must fail closed
    const replayRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/magic-link/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: rawToken }),
      }),
      ctx.env
    );
    expect(replayRes.status).toBe(400);
  });

  it('enforces Email OTP attempt lockout after 5 wrong codes and accepts valid single-use OTP', async () => {
    const sentCodes: string[] = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://api.resend.com/emails') {
        const payload = JSON.parse(String(init?.body || '{}')) as { text: string };
        const codeMatch = payload.text.match(/\b(\d{6})\b/);
        if (codeMatch) sentCodes.push(codeMatch[1]);
        return new Response(JSON.stringify({ id: 'email_otp' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('Not Found', { status: 404 });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    ctx.env.RESEND_API_KEY = 're_test_placeholder';
    ctx.env.EMAIL_FROM = 'auth@clareos.example';

    await registerTestUser(ctx.app, ctx.env, { email: 'otp@example.com' });

    const sendRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/email-otp/send', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'otp@example.com' }),
      }),
      ctx.env
    );
    expect(sendRes.status).toBe(200);
    expect(sentCodes.length).toBe(1);

    const wrongCode = sentCodes[0] === '000000' ? '111111' : '000000';
    for (let i = 0; i < 5; i++) {
      const badRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/email-otp/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: 'otp@example.com', code: wrongCode }),
        }),
        ctx.env
      );
      expect(badRes.status).toBe(401);
    }

    // 6th attempt must lock out even with valid code
    const lockedRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/email-otp/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'otp@example.com', code: sentCodes[0] }),
      }),
      ctx.env
    );
    expect(lockedRes.status).toBe(429);

    // Request a new OTP and verify
    const resendRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/email-otp/send', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'otp@example.com' }),
      }),
      ctx.env
    );
    expect(resendRes.status).toBe(200);
    expect(sentCodes.length).toBe(2);

    const okRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/email-otp/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'otp@example.com', code: sentCodes[1] }),
      }),
      ctx.env
    );
    expect(okRes.status).toBe(200);
    expect(extractSessionCookie(okRes)).toBeTruthy();

    // Replay rejected
    const replayRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/email-otp/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'otp@example.com', code: sentCodes[1] }),
      }),
      ctx.env
    );
    expect(replayRes.status).toBe(401);
  });

  it('prevents unlinking the last OAuth sign-in method when no password or passkey exists', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const reg = await registerTestUser(ctx.app, ctx.env, { email: 'sso-only@example.com' });
    const nowIso = new Date().toISOString();

    // Simulate OAuth-only account by clearing password_updated_at and linking 1 SSO provider
    await ctx.env.DB.prepare(`UPDATE users SET password_updated_at = NULL, email_verified = 1 WHERE id = ?`)
      .bind(reg.user.id)
      .run();

    const oauthRowId = 'oauth-link-1';
    await ctx.env.DB.prepare(
      `INSERT INTO user_oauth_accounts (id, user_id, provider, provider_user_id, email, display_name, created_at, updated_at)
       VALUES (?, ?, 'github', 'gh-12345', 'sso-only@example.com', 'SSO User', ?, ?)`
    )
      .bind(oauthRowId, reg.user.id, nowIso, nowIso)
      .run();

    const blockedRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/auth/oauth/linked/${oauthRowId}`, {
        method: 'DELETE',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
        },
      }),
      ctx.env
    );
    expect(blockedRes.status).toBe(400);

    // Once password login exists, unlinking is allowed
    await ctx.env.DB.prepare(`UPDATE users SET password_updated_at = ? WHERE id = ?`)
      .bind(nowIso, reg.user.id)
      .run();

    const allowedRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/auth/oauth/linked/${oauthRowId}`, {
        method: 'DELETE',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
        },
      }),
      ctx.env
    );
    expect(allowedRes.status).toBe(200);
  });

  it('validates Turnstile tokens via Siteverify, checks action, and blocks token replay', async () => {
    let siteverifyCalls = 0;
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://challenges.cloudflare.com/turnstile/v0/siteverify') {
        siteverifyCalls++;
        const form = new URLSearchParams(String(init?.body || ''));
        const token = form.get('response');
        if (token === 'valid-magic-token') {
          return new Response(
            JSON.stringify({
              success: true,
              action: 'magic_link',
              hostname: 'test.worker-manager.local',
              challenge_ts: new Date().toISOString(),
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        if (token === 'wrong-action-token') {
          return new Response(
            JSON.stringify({
              success: true,
              action: 'login',
              hostname: 'test.worker-manager.local',
              challenge_ts: new Date().toISOString(),
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        return new Response(JSON.stringify({ success: false, 'error-codes': ['invalid-input-response'] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url === 'https://api.resend.com/emails') {
        return new Response(JSON.stringify({ id: 'email_ts' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('Not Found', { status: 404 });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    ctx.env.TURNSTILE_ENABLED = 'true';
    ctx.env.CLOUDFLARE_TURNSTILE_SITE_KEY = '0x4AAAAAAASiteKey';
    ctx.env.CLOUDFLARE_TURNSTILE_SECRET_KEY = '0x4AAAAAAASecretKey';
    ctx.env.RESEND_API_KEY = 're_test_placeholder';
    ctx.env.EMAIL_FROM = 'auth@clareos.example';

    // Action mismatch fails
    const badActionRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/magic-link/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'someone@example.com', turnstileToken: 'wrong-action-token' }),
      }),
      ctx.env
    );
    expect(badActionRes.status).toBe(403);

    // Valid token succeeds
    const okRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/magic-link/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'someone@example.com', turnstileToken: 'valid-magic-token' }),
      }),
      ctx.env
    );
    expect(okRes.status).toBe(200);
    expect(siteverifyCalls).toBe(2);

    // Reusing the exact same Turnstile token is blocked BEFORE calling Siteverify again
    const replayRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/magic-link/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'someone@example.com', turnstileToken: 'valid-magic-token' }),
      }),
      ctx.env
    );
    expect(replayRes.status).toBe(403);
    expect(siteverifyCalls).toBe(2);
  });

  it('verifies Cloudflare Zero Trust Access JWTs via JWKS and rejects bare email headers', async () => {
    const keyPair = await crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['sign', 'verify']
    );
    const publicJwk = (await crypto.subtle.exportKey('jwk', keyPair.publicKey)) as JsonWebKey & {
      kid?: string;
      alg?: string;
    };
    publicJwk.kid = 'access-kid-1';
    publicJwk.alg = 'RS256';

    const teamSubdomain = `clareos-test-${Date.now()}`;
    const teamDomain = `${teamSubdomain}.cloudflareaccess.com`;
    const audTag = 'aud-tag-clareos-prod-01';

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === `https://${teamDomain}/cdn-cgi/access/certs`) {
        return new Response(JSON.stringify({ keys: [publicJwk] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('Not Found', { status: 404 });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    ctx.env.CF_ACCESS_ENABLED = 'true';
    ctx.env.CF_ACCESS_TEAM_DOMAIN = teamDomain;
    ctx.env.CF_ACCESS_AUD = audTag;

    const reg = await registerTestUser(ctx.app, ctx.env, { email: 'zt-user@example.com' });
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1 WHERE id = ?`).bind(reg.user.id).run();

    // 1. Bare email header without JWT must be rejected
    const spoofRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/access/status', {
        headers: { 'Cf-Access-Authenticated-User-Email': 'zt-user@example.com' },
      }),
      ctx.env
    );
    expect(spoofRes.status).toBe(401);

    const spoofLoginRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/access/login', {
        method: 'POST',
        headers: { 'Cf-Access-Authenticated-User-Email': 'zt-user@example.com' },
      }),
      ctx.env
    );
    expect(spoofLoginRes.status).toBe(401);

    // 2. Wrong audience rejected
    const wrongAudJwt = await generateRsaJwt({
      privateKey: keyPair.privateKey,
      kid: 'access-kid-1',
      iss: `https://${teamDomain}`,
      aud: ['wrong-audience-tag'],
      sub: 'sub-1',
      email: 'zt-user@example.com',
    });
    const wrongAudRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/access/login', {
        method: 'POST',
        headers: { 'Cf-Access-Jwt-Assertion': wrongAudJwt },
      }),
      ctx.env
    );
    expect(wrongAudRes.status).toBe(401);

    // 3. Expired JWT rejected
    const expiredJwt = await generateRsaJwt({
      privateKey: keyPair.privateKey,
      kid: 'access-kid-1',
      iss: `https://${teamDomain}`,
      aud: [audTag],
      sub: 'sub-1',
      email: 'zt-user@example.com',
      expOffsetSeconds: -120,
    });
    const expiredRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/access/login', {
        method: 'POST',
        headers: { 'Cf-Access-Jwt-Assertion': expiredJwt },
      }),
      ctx.env
    );
    expect(expiredRes.status).toBe(401);

    // 4. Valid JWT verifies status and logs user into ClareOS session
    const validJwt = await generateRsaJwt({
      privateKey: keyPair.privateKey,
      kid: 'access-kid-1',
      iss: `https://${teamDomain}`,
      aud: [audTag],
      sub: 'sub-1',
      email: 'zt-user@example.com',
    });
    const statusRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/access/status', {
        headers: { 'Cf-Access-Jwt-Assertion': validJwt },
      }),
      ctx.env
    );
    expect(statusRes.status).toBe(200);
    const statusJson = (await statusRes.json()) as { authenticated: boolean; email?: string };
    expect(statusJson.authenticated).toBe(true);
    expect(statusJson.email).toBe('zt-user@example.com');

    const loginRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/access/login', {
        method: 'POST',
        headers: { 'Cf-Access-Jwt-Assertion': validJwt },
      }),
      ctx.env
    );
    expect(loginRes.status).toBe(200);
    expect(extractSessionCookie(loginRes)).toBeTruthy();
  });
});
