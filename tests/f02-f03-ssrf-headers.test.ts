import { afterEach, describe, expect, it } from 'vitest';
import type { Request as ExpressRequest, Response as ExpressResponse } from 'express';
import { handleProxyRequest } from '../src/proxy-worker/proxy-router';
import { resolveAndValidateUpstreamDns, safeOutboundFetch } from '../src/proxy-worker/upstream-fetch';
import { applySecurityHeadersToExpress } from '../src/worker/security-headers';
import { createAlertWebhook, testAlertWebhook } from '../src/worker/services/alerts';
import {
  buildSanitizedExpressBridgeRequest,
  resolveServerBindHost,
} from '../src/worker/trusted-proxy';
import { createTestEnv, registerTestUser } from './test-harness';

describe('F-02 & F-03: Trusted Proxy / Host Spoofing & Fail-Closed SSRF / DNS Rebinding', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('F-02.1 ignores spoofed X-Forwarded-* headers from untrusted peers and defaults bind host to 127.0.0.1', async () => {
    expect(resolveServerBindHost({})).toBe('127.0.0.1');
    expect(resolveServerBindHost({ ALLOW_LAN_ACCESS: 'true' })).toBe('0.0.0.0');
    expect(resolveServerBindHost({ HOST: '127.0.0.2' })).toBe('127.0.0.2');

    // Untrusted peer sending spoofed X-Forwarded-Proto, X-Forwarded-Host, X-Forwarded-For, CF-Connecting-IP
    const spoofedBridge = buildSanitizedExpressBridgeRequest({
      method: 'GET',
      originalUrl: '/api/health',
      headers: {
        host: '127.0.0.1:3000',
        'x-forwarded-proto': 'https',
        'x-forwarded-host': 'evil.attacker.com',
        'x-forwarded-for': '8.8.8.8',
        'cf-connecting-ip': '9.9.9.9',
      },
      remoteAddress: '198.51.100.25',
      socketEncrypted: false,
      port: 3000,
      env: { TRUSTED_PROXIES: '10.0.0.0/8' },
    });
    expect(spoofedBridge.ok).toBe(true);
    if (spoofedBridge.ok) {
      expect(new URL(spoofedBridge.request.url).origin).toBe('http://127.0.0.1:3000');
      expect(spoofedBridge.request.headers.get('x-forwarded-host')).toBeNull();
      expect(spoofedBridge.request.headers.get('x-forwarded-proto')).toBeNull();
      expect(spoofedBridge.request.headers.get('x-forwarded-for')).toBeNull();
      expect(spoofedBridge.request.headers.get('cf-connecting-ip')).toBeNull();
    }

    // Express security headers omit HSTS when socket is plain HTTP and peer is untrusted
    const recordedHeaders: Record<string, string> = {};
    const mockReq = {
      originalUrl: '/',
      headers: {
        host: 'app.example.com',
        'x-forwarded-proto': 'https',
        'x-forwarded-host': 'evil.example.com',
      },
      socket: { remoteAddress: '203.0.113.9', encrypted: false },
    } as unknown as ExpressRequest;
    const mockRes = {
      getHeader: (k: string) => recordedHeaders[k.toLowerCase()],
      setHeader: (k: string, v: string) => {
        recordedHeaders[k.toLowerCase()] = String(v);
      },
    } as unknown as ExpressResponse;

    applySecurityHeadersToExpress(mockReq, mockRes, { isDevViteServer: false });
    expect(recordedHeaders['strict-transport-security']).toBeUndefined();

    // Direct Worker request over HTTP with spoofed X-Forwarded-Proto does not emit HSTS or Secure cookie
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const regRes = await ctx.app.fetch(
      new Request('http://public-plain.example.com/api/auth/register', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Forwarded-Proto': 'https',
          'X-Forwarded-Host': 'evil.attacker.com',
          'X-Forwarded-For': '1.2.3.4',
        },
        body: JSON.stringify({
          email: 'plain@example.com',
          fullName: 'Plain User',
          password: 'ValidPassword123!',
          organizationName: 'Plain Org',
        }),
      }),
      { ...ctx.env, TRUSTED_PROXIES: '10.0.0.0/8' }
    );
    expect(regRes.status).toBe(201);
    expect(regRes.headers.get('Strict-Transport-Security')).toBeNull();
    const setCookie = regRes.headers.get('Set-Cookie') || '';
    expect(setCookie.toLowerCase()).not.toContain('secure');

    const loginLog = await ctx.env.DB.prepare(
      `SELECT ip_address FROM login_history WHERE email = 'plain@example.com' LIMIT 1`
    ).first<{ ip_address: string }>();
    expect(loginLog?.ip_address).not.toBe('1.2.3.4');
  });

  it('F-02.2 honors X-Forwarded-* from configured TRUSTED_PROXIES CIDRs and enforces ALLOWED_HOSTS + canonical APP_URL', async () => {
    const trustedBridge = buildSanitizedExpressBridgeRequest({
      method: 'POST',
      originalUrl: '/api/auth/login',
      headers: {
        host: '10.20.0.5:3000',
        'x-forwarded-proto': 'https',
        'x-forwarded-host': 'clareos.example.com',
        'x-forwarded-for': '203.0.113.42, 10.20.0.5',
      },
      remoteAddress: '::ffff:10.20.0.5',
      socketEncrypted: false,
      port: 3000,
      env: { TRUSTED_PROXIES: '10.0.0.0/8', ALLOWED_HOSTS: 'clareos.example.com' },
    });
    expect(trustedBridge.ok).toBe(true);
    if (trustedBridge.ok) {
      expect(trustedBridge.request.url).toBe('https://clareos.example.com/api/auth/login');
    }

    // Disallowed host rejected with 403
    const blockedHost = buildSanitizedExpressBridgeRequest({
      method: 'GET',
      originalUrl: '/api/health',
      headers: { host: 'evil.example.com' },
      remoteAddress: '127.0.0.1',
      port: 3000,
      env: { ALLOWED_HOSTS: 'clareos.example.com' },
    });
    expect(blockedHost.ok).toBe(false);
    if (!blockedHost.ok) {
      expect(blockedHost.status).toBe(403);
    }

    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    // Worker middleware rejects disallowed Host when ALLOWED_HOSTS is configured
    const disallowedRes = await ctx.app.fetch(
      new Request('https://attacker.example.com/api/health'),
      { ...ctx.env, ALLOWED_HOSTS: 'clareos.example.com' }
    );
    expect(disallowedRes.status).toBe(403);

    // OAuth provider links use canonical APP_URL even under mismatched Host/X-Forwarded-Host
    const providersRes = await ctx.app.fetch(
      new Request('https://other-host.example.com/api/auth/oauth/providers', {
        headers: {
          Host: 'spoofed.example.com',
          'X-Forwarded-Host': 'spoofed.example.com',
        },
      }),
      { ...ctx.env, APP_URL: 'https://canonical.clareos.example.com' }
    );
    expect(providersRes.status).toBe(200);
    const providersBody = (await providersRes.json()) as {
      providers: Array<{ id: string; configured: boolean; redirectUri: string | null }>;
      appUrlConfigured?: boolean;
    };
    expect(providersBody.providers[0].redirectUri).toBe(
      'https://canonical.clareos.example.com/api/auth/oauth/google/callback'
    );

    // Unconfigured OAuth discovery degrades cleanly on arbitrary production hosts without crashing
    const noAppUrlRes = await ctx.app.fetch(
      new Request('https://arbitrary.example.com/api/auth/oauth/providers'),
      { ...ctx.env, ENVIRONMENT: 'production', APP_URL: undefined, ALLOWED_HOSTS: undefined }
    );
    expect(noAppUrlRes.status).toBe(200);
    const noAppUrlBody = (await noAppUrlRes.json()) as {
      providers: Array<{ id: string; redirectUri: string | null }>;
      appUrlConfigured: boolean;
    };
    expect(noAppUrlBody.appUrlConfigured).toBe(false);
    expect(noAppUrlBody.providers.every((p) => p.redirectUri === null)).toBe(true);

    // Configured OAuth login initiation still fails closed (503) when APP_URL is missing on arbitrary host
    const noAppUrlStartRes = await ctx.app.fetch(
      new Request('https://arbitrary.example.com/api/auth/oauth/google/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'https://arbitrary.example.com' },
      }),
      {
        ...ctx.env,
        ENVIRONMENT: 'production',
        APP_URL: undefined,
        ALLOWED_HOSTS: undefined,
        AUTH_GOOGLE_CLIENT_ID: 'google-client-id',
        AUTH_GOOGLE_CLIENT_SECRET: 'google-client-secret',
      }
    );
    expect(noAppUrlStartRes.status).toBe(503);

    // Direct *.workers.dev Worker URLs auto-detect canonical APP_URL without trusting spoofed headers
    const workersDevRes = await ctx.app.fetch(
      new Request('https://clareos.acme-corp.workers.dev/api/auth/oauth/providers', {
        headers: { Host: 'spoofed.attacker.com', 'X-Forwarded-Host': 'spoofed.attacker.com' },
      }),
      { ...ctx.env, ENVIRONMENT: 'production', APP_URL: undefined, ALLOWED_HOSTS: undefined }
    );
    expect(workersDevRes.status).toBe(200);
    const workersDevBody = (await workersDevRes.json()) as {
      providers: Array<{ redirectUri: string | null }>;
      appUrlConfigured: boolean;
    };
    expect(workersDevBody.appUrlConfigured).toBe(true);
    expect(workersDevBody.providers[0].redirectUri).toBe(
      'https://clareos.acme-corp.workers.dev/api/auth/oauth/google/callback'
    );
  });

  it('F-03.1 blocks multi-record DNS rebinding, fails closed on DNS unavailability, and strips DNS-rebinding proxy 3xx Location', async () => {
    // Mixed public + internal IP in DNS response must reject
    await expect(
      resolveAndValidateUpstreamDns('mixed.example.com', {
        dnsLookup: async () => [
          { address: '93.184.216.34', family: 4 },
          { address: '169.254.169.254', family: 4 },
        ],
      })
    ).rejects.toMatchObject({ status: 502, category: 'INVALID_UPSTREAM_URL' });

    // DNS failure fails closed with 502
    await expect(
      resolveAndValidateUpstreamDns('nxdomain-fail.example.com', {
        dnsLookup: async () => {
          throw new Error('ENOTFOUND');
        },
      })
    ).rejects.toMatchObject({ status: 502, category: 'UPSTREAM_UNREACHABLE' });

    // Proxy 302 Location targeting a hostname that DNS-resolves to loopback must strip Location
    const ctx = createTestEnv(async () => {
      return new Response(null, {
        status: 302,
        headers: {
          Location: 'https://rebind-hop.example.com/metadata',
          'X-Safe': 'preserved',
        },
      });
    });
    cleanups.push(ctx.cleanup);

    await ctx.env.APP_KV.put(
      'proxy:host:gateway.example.com',
      JSON.stringify({
        mappingId: 'map-redir-rebind',
        organizationId: 'org-1',
        publicHostname: 'gateway.example.com',
        upstreamUrl: 'https://public-up.sub.workers.dev',
        status: 'active',
        headerPolicy: { forwardAuthorization: false, forwardCookies: false, addForwardedHost: true },
        gatewayPolicy: {},
      })
    );

    const dnsCalls: string[] = [];
    const redirRes = await handleProxyRequest(
      new Request('https://gateway.example.com/test', { headers: { Host: 'gateway.example.com' } }),
      {
        ...ctx.env,
        dnsLookup: async (host) => {
          dnsCalls.push(host);
          if (host === 'rebind-hop.example.com') {
            return [{ address: '127.0.0.1', family: 4 }];
          }
          return [{ address: '93.184.216.34', family: 4 }];
        },
      }
    );
    expect(redirRes.status).toBe(302);
    expect(redirRes.headers.get('Location')).toBeNull();
    expect(redirRes.headers.get('X-Safe')).toBe('preserved');
    expect(dnsCalls).toContain('public-up.sub.workers.dev');
    expect(dnsCalls).toContain('rebind-hop.example.com');
  });

  it('F-03.2 enforces unified SSRF, DNS resolution, cross-origin signature stripping, and redirect blocking on alert webhooks', async () => {
    const received: Array<{ url: string; headers: Record<string, string> }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const hdrs: Record<string, string> = {};
      new Headers(init?.headers).forEach((v, k) => {
        hdrs[k.toLowerCase()] = v;
      });
      received.push({ url, headers: hdrs });

      if (url === 'https://hooks.example.com/redir-metadata') {
        return new Response(null, {
          status: 302,
          headers: { Location: 'https://169.254.169.254/latest/meta-data/' },
        });
      }
      if (url === 'https://hooks.example.com/redir-rebind') {
        return new Response(null, {
          status: 302,
          headers: { Location: 'https://internal-rebind.evil.com/hook' },
        });
      }
      if (url === 'https://hooks.example.com/redir-safe-cross') {
        return new Response(null, {
          status: 307,
          headers: { Location: 'https://other-public.example.com/events' },
        });
      }
      return new Response('ok', { status: 200 });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'alerts-sec@example.com' });

    const envWithDns = {
      ...ctx.env,
      dnsLookup: async (host: string) => {
        if (host === 'rebind-webhook.example.com' || host === 'internal-rebind.evil.com') {
          return [{ address: '10.0.0.8', family: 4 }];
        }
        return [{ address: '93.184.216.34', family: 4 }];
      },
    };

    // 1. Direct DNS rebind on webhook hostname -> blocked before fetch
    const hookRebind = await createAlertWebhook(envWithDns, {
      organizationId: admin.user.organizationId,
      userId: admin.user.id,
      name: 'Rebind Hook',
      provider: 'webhook',
      targetUrl: 'https://rebind-webhook.example.com/events',
      signingSecret: 'super-secret-signing-key',
      events: ['deployment.failed'],
    });
    const res1 = await testAlertWebhook(envWithDns, admin.user.organizationId, hookRebind.id);
    expect(res1.status).toBe('failed');
    expect(received.some((r) => r.url.includes('rebind-webhook.example.com'))).toBe(false);

    // 2. Webhook returning 302 -> 169.254.169.254 is blocked before second hop
    const hookMeta = await createAlertWebhook(envWithDns, {
      organizationId: admin.user.organizationId,
      userId: admin.user.id,
      name: 'Redirect Metadata Hook',
      provider: 'webhook',
      targetUrl: 'https://hooks.example.com/redir-metadata',
      events: ['deployment.failed'],
    });
    const res2 = await testAlertWebhook(envWithDns, admin.user.organizationId, hookMeta.id);
    expect(res2.status).toBe('failed');
    expect(received.some((r) => r.url.includes('169.254.169.254'))).toBe(false);

    // 3. Webhook returning 302 -> internal-rebind.evil.com (DNS resolves 10.0.0.8) is blocked before second hop
    const hookHopRebind = await createAlertWebhook(envWithDns, {
      organizationId: admin.user.organizationId,
      userId: admin.user.id,
      name: 'Redirect Rebind Hook',
      provider: 'webhook',
      targetUrl: 'https://hooks.example.com/redir-rebind',
      events: ['deployment.failed'],
    });
    const res3 = await testAlertWebhook(envWithDns, admin.user.organizationId, hookHopRebind.id);
    expect(res3.status).toBe('failed');
    expect(received.some((r) => r.url.includes('internal-rebind.evil.com'))).toBe(false);

    // 4. Safe cross-origin 307 strips X-ClareOS-Signature-256 header
    received.length = 0;
    const hookSafeCross = await createAlertWebhook(envWithDns, {
      organizationId: admin.user.organizationId,
      userId: admin.user.id,
      name: 'Safe Cross Redirect',
      provider: 'webhook',
      targetUrl: 'https://hooks.example.com/redir-safe-cross',
      signingSecret: 'secret-hmac-1234',
      events: ['deployment.failed'],
    });
    const res4 = await testAlertWebhook(envWithDns, admin.user.organizationId, hookSafeCross.id);
    expect(res4.status).toBe('sent');
    expect(received).toHaveLength(2);
    expect(received[0].headers['x-clareos-signature-256']).toMatch(/^sha256=/);
    expect(received[1].url).toBe('https://other-public.example.com/events');
    expect(received[1].headers['x-clareos-signature-256']).toBeUndefined();

    // 5. SafeOutboundFetch blocks redirect loops cleanly
    await expect(
      safeOutboundFetch('https://hooks.example.com/redir-safe-cross', {
        allowRedirects: true,
        maxRedirects: 0,
        fetchImpl: mockFetch,
        dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
      })
    ).rejects.toMatchObject({ status: 400 });
  });
});
