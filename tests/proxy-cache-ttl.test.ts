import { afterEach, describe, expect, it, vi } from 'vitest';
import { bulkPutKvPairs } from '../src/integrations/cloudflare/kv';
import {
  getProxyKvKey,
  PROXY_CACHE_REFRESH_SECONDS,
  PROXY_CACHE_TTL_SECONDS,
  PROXY_TOMBSTONE_TTL_SECONDS,
  resolveProxyCacheTimings,
  resolveProxyTarget,
} from '../src/proxy-worker/hostname-resolver';
import {
  ensureMinimumKvExpirationTtl,
  InvalidKvTtlError,
  MIN_KV_EXPIRATION_TTL_SECONDS,
  putKvWithValidatedTtl,
  validateKvExpirationTtl,
} from '../src/proxy-worker/kv-ttl';
import { LocalKVNamespace } from '../src/runtime/kv-local';
import { CloudflareApiClient } from '../src/worker/cloudflare-api';
import { encryptSecret, generateUuid } from '../src/worker/crypto';
import {
  createProxyMapping,
  invalidateProxyHostnameCache,
  syncPrimaryProxyWorkerDeployment,
} from '../src/worker/services/proxy-service';
import type { CloudflareAccountRow } from '../src/worker/services/credentials';
import type { KVNamespaceLike, WorkerEnv } from '../src/worker/types';
import { createTestEnv, registerTestUser } from './test-harness';

describe('Cloudflare KV Proxy Cache TTL Validation & Synchronization', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    vi.restoreAllMocks();
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('rejects KV expiration TTL values below 60 seconds and accepts 60 and above', () => {
    expect(MIN_KV_EXPIRATION_TTL_SECONDS).toBe(60);
    expect(PROXY_CACHE_TTL_SECONDS).toBeGreaterThanOrEqual(60);
    expect(PROXY_TOMBSTONE_TTL_SECONDS).toBeGreaterThanOrEqual(60);

    // Below 60 -> rejected
    for (const invalidTtl of [-10, 0, 1, 30, 59, 59.9, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => validateKvExpirationTtl(invalidTtl, 'unit-test')).toThrow(InvalidKvTtlError);
      expect(() => validateKvExpirationTtl(invalidTtl, 'unit-test')).toThrow(/at least 60/i);
    }

    // Exactly 60 -> accepted
    expect(validateKvExpirationTtl(60, 'unit-test')).toBe(60);
    expect(validateKvExpirationTtl(60.8, 'unit-test')).toBe(60);

    // Above 60 -> accepted
    expect(validateKvExpirationTtl(61, 'unit-test')).toBe(61);
    expect(validateKvExpirationTtl(120, 'unit-test')).toBe(120);
    expect(validateKvExpirationTtl(3600, 'unit-test')).toBe(3600);

    // Derived minimum helper clamps valid positive values < 60 to 60 and rejects non-positive
    expect(ensureMinimumKvExpirationTtl(15, 'derived')).toBe(60);
    expect(ensureMinimumKvExpirationTtl(60, 'derived')).toBe(60);
    expect(ensureMinimumKvExpirationTtl(130, 'derived')).toBe(130);
    expect(() => ensureMinimumKvExpirationTtl(0, 'derived')).toThrow(InvalidKvTtlError);
    expect(() => ensureMinimumKvExpirationTtl(-5, 'derived')).toThrow(InvalidKvTtlError);
  });

  it('prevents invalid TTL values from reaching KV.put and LocalKVNamespace.put', async () => {
    const putSpy = vi.fn<KVNamespaceLike['put']>(async () => undefined);
    const spyKv: KVNamespaceLike = {
      get: async () => null,
      put: putSpy,
      delete: async () => undefined,
    };

    // Below 60 -> never reaches underlying KV.put
    await expect(putKvWithValidatedTtl(spyKv, 'k1', 'v1', 30, 'test')).rejects.toThrow(/at least 60/i);
    await expect(putKvWithValidatedTtl(spyKv, 'k2', 'v2', 59, 'test')).rejects.toThrow(/at least 60/i);
    await expect(putKvWithValidatedTtl(spyKv, 'k3', 'v3', 0, 'test')).rejects.toThrow(/at least 60/i);
    expect(putSpy).not.toHaveBeenCalled();

    // Exactly 60 and above 60 -> succeeds
    await putKvWithValidatedTtl(spyKv, 'k60', 'v60', 60, 'test');
    await putKvWithValidatedTtl(spyKv, 'k120', 'v120', 120, 'test');
    expect(putSpy).toHaveBeenCalledTimes(2);
    expect(putSpy).toHaveBeenNthCalledWith(1, 'k60', 'v60', { expirationTtl: 60 });
    expect(putSpy).toHaveBeenNthCalledWith(2, 'k120', 'v120', { expirationTtl: 120 });

    // LocalKVNamespace mirrors Cloudflare KV minimum TTL enforcement
    const localKv = new LocalKVNamespace();
    await expect(localKv.put('local:bad', 'val', { expirationTtl: 30 })).rejects.toThrow(/at least 60/i);
    await expect(localKv.put('local:60', 'val60', { expirationTtl: 60 })).resolves.toBeUndefined();
    await expect(localKv.put('local:90', 'val90', { expirationTtl: 90 })).resolves.toBeUndefined();
    expect(await localKv.get('local:60')).toBe('val60');
    expect(await localKv.get('local:90')).toBe('val90');
  });

  it('prevents invalid expiration_ttl values from reaching Cloudflare KV HTTP API (single and bulk)', async () => {
    const fetchSpy = vi.fn<typeof fetch>(async () => {
      return new Response(JSON.stringify({ success: true, errors: [], result: {} }), { status: 200 });
    });
    const cf = new CloudflareApiClient({ fetchFn: fetchSpy });

    // Below 60 -> rejected before HTTP fetch
    await expect(cf.putKvValue('tok', 'acct', 'ns', 'key', 'val', 30)).rejects.toThrow(/at least 60/i);
    await expect(cf.putKvValue('tok', 'acct', 'ns', 'key', 'val', 59)).rejects.toThrow(/at least 60/i);
    await expect(cf.putKvValue('tok', 'acct', 'ns', 'key', 'val', 0)).rejects.toThrow(/at least 60/i);
    await expect(
      bulkPutKvPairs({ fetchImpl: fetchSpy }, 'tok', 'acct', 'ns', [
        { key: 'a', value: '1', expiration_ttl: 60 },
        { key: 'b', value: '2', expiration_ttl: 30 },
      ])
    ).rejects.toThrow(/at least 60/i);
    expect(fetchSpy).not.toHaveBeenCalled();

    // Exactly 60 and above 60 -> reaches API with valid expiration_ttl
    await cf.putKvValue('tok', 'acct', 'ns', 'key60', 'val', 60);
    await cf.putKvValue('tok', 'acct', 'ns', 'key180', 'val', 180);
    await bulkPutKvPairs({ fetchImpl: fetchSpy }, 'tok', 'acct', 'ns', [
      { key: 'b60', value: '1', expiration_ttl: 60 },
      { key: 'b300', value: '2', expiration_ttl: 300 },
    ]);

    expect(fetchSpy).toHaveBeenCalledTimes(3);
    expect(String(fetchSpy.mock.calls[0]?.[0])).toContain('?expiration_ttl=60');
    expect(String(fetchSpy.mock.calls[1]?.[0])).toContain('?expiration_ttl=180');
    const bulkBody = JSON.parse(String((fetchSpy.mock.calls[2]?.[1] as RequestInit)?.body || '[]')) as Array<{
      key: string;
      expiration_ttl?: number;
    }>;
    expect(bulkBody).toEqual([
      { key: 'b60', value: '1', expiration_ttl: 60 },
      { key: 'b300', value: '2', expiration_ttl: 300 },
    ]);
  });

  it('preserves configurable cache refresh intervals independently of KV expiration TTL (>= 60s)', async () => {
    expect(PROXY_CACHE_REFRESH_SECONDS).toBe(30);
    expect(PROXY_CACHE_TTL_SECONDS).toBe(60);

    // Refresh interval < 60 (e.g. 15s) works alongside KV TTL = 60s or > 60s (e.g. 120s)
    expect(
      resolveProxyCacheTimings({
        PROXY_CACHE_REFRESH_SECONDS: '15',
        PROXY_CACHE_TTL_SECONDS: '120',
      })
    ).toEqual({
      refreshIntervalSeconds: 15,
      kvExpirationTtlSeconds: 120,
      tombstoneTtlSeconds: 120,
    });

    // Refresh interval > 60 (e.g. 300s) also works independently of KV TTL = 60s
    expect(
      resolveProxyCacheTimings({
        PROXY_CACHE_REFRESH_SECONDS: 300,
        PROXY_CACHE_TTL_SECONDS: 60,
      })
    ).toEqual({
      refreshIntervalSeconds: 300,
      kvExpirationTtlSeconds: 60,
      tombstoneTtlSeconds: 120,
    });

    // Configured KV TTL < 60 is rejected
    expect(() => resolveProxyCacheTimings({ PROXY_CACHE_TTL_SECONDS: '30' })).toThrow(InvalidKvTtlError);
    expect(() => resolveProxyCacheTimings({ PROXY_CACHE_TTL_SECONDS: 59 })).toThrow(InvalidKvTtlError);
    expect(() => resolveProxyCacheTimings({ PROXY_TOMBSTONE_TTL_SECONDS: '45' })).toThrow(InvalidKvTtlError);

    // End-to-end check: logical refresh expiry occurs at 15s while KV TTL is 120s
    const kv = new LocalKVNamespace();
    const putCalls: Array<{ key: string; expirationTtl?: number }> = [];
    const trackedKv: KVNamespaceLike = {
      get: (k) => kv.get(k),
      put: async (k, v, opts) => {
        putCalls.push({ key: k, expirationTtl: opts?.expirationTtl });
        await kv.put(k, v, opts);
      },
      delete: (k) => kv.delete(k),
    };

    const cachedAtMs = Date.now();
    await trackedKv.put(
      getProxyKvKey('refresh-test.example.com'),
      JSON.stringify({
        mappingId: 'm-1',
        organizationId: 'org-1',
        publicHostname: 'refresh-test.example.com',
        upstreamUrl: 'https://svc.acct.workers.dev',
        status: 'active',
        source: 'd1',
        cachedAt: new Date(cachedAtMs - 20_000).toISOString(),
        cacheExpiresAt: new Date(cachedAtMs - 5_000).toISOString(),
      }),
      { expirationTtl: 120 }
    );

    // KV still holds the entry (TTL 120s), yet edge resolver treats it as expired due to 15s refresh window
    await expect(
      resolveProxyTarget('refresh-test.example.com', {
        APP_KV: trackedKv,
        PROXY_CACHE_REFRESH_SECONDS: 15,
        PROXY_CACHE_TTL_SECONDS: 120,
      })
    ).rejects.toMatchObject({ status: 404, category: 'UNKNOWN_HOSTNAME' });
    expect(putCalls[0]?.expirationTtl).toBe(120);
  });

  it('synchronizes mail.wendoro.in proxy cache with >= 60s KV TTL and logs hostname/details on sync failures', async () => {
    const strictCloudflareKvWrites: Array<{ key: string; expirationTtl?: number }> = [];
    const backing = new LocalKVNamespace();

    // Simulate Cloudflare KV strict 400 error if expirationTtl < 60 ever reaches KV
    const strictKv: KVNamespaceLike = {
      get: (k) => backing.get(k),
      put: async (k, v, opts) => {
        if (opts?.expirationTtl !== undefined && opts.expirationTtl < 60) {
          throw new Error(
            `KV PUT failed: 400 Invalid expiration_ttl of ${opts.expirationTtl}. Expiration TTL must be at least 60.`
          );
        }
        strictCloudflareKvWrites.push({ key: k, expirationTtl: opts?.expirationTtl });
        await backing.put(k, v, opts);
      },
      delete: (k) => backing.delete(k),
    };

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/zones/zone-wendoro-001/dns_records')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
      }
      if (url.endsWith('/zones/zone-wendoro-001')) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: { id: 'zone-wendoro-001', name: 'wendoro.in', status: 'active' },
          })
        );
      }
      if (url.endsWith('/zones/zone-wendoro-001/workers/routes') && (!init?.method || init.method === 'GET')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
      }
      if (url.endsWith('/zones/zone-wendoro-001/workers/routes') && init?.method === 'POST') {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: { id: 'route-wendoro-1', pattern: '*.wendoro.in/*', script: 'clareos-proxy' },
          })
        );
      }
      if (url.includes('/workers/scripts/clareos-proxy') && init?.method === 'PUT') {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { id: 'clareos-proxy', etag: 'etag-1' } })
        );
      }
      if (url.includes('mail-worker.sec-b.workers.dev')) {
        return new Response('ok', { status: 200 });
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: {} }));
    };

    const ctx = createTestEnv(mockFetch);
    ctx.env.APP_KV = strictKv;
    ctx.env.PROXY_CACHE_REFRESH_SECONDS = 25;
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'wendoro-admin@example.com' });
    const now = new Date().toISOString();
    const acctAId = generateUuid();
    const acctBId = generateUuid();
    const encA = await encryptSecret('cfat_wendoro_primary_secret', ctx.env.ENCRYPTION_KEY!, 'v1');
    const encB = await encryptSecret('cfat_wendoro_secondary_secret', ctx.env.ENCRYPTION_KEY!, 'v1');

    await ctx.env.DB.prepare(
      `INSERT INTO cloudflare_accounts (id, organization_id, account_name, cf_account_id, auth_type, encrypted_api_token, api_token_iv, key_version, status, workers_dev_subdomain, created_at, updated_at)
       VALUES (?, ?, 'PrimaryA', ?, 'api_token', ?, ?, 'v1', 'connected', 'gw-a', ?, ?),
              (?, ?, 'SecondaryB', ?, 'api_token', ?, ?, 'v1', 'connected', 'sec-b', ?, ?)`
    )
      .bind(
        acctAId,
        admin.user.organizationId,
        'a'.repeat(32),
        encA.ciphertext,
        encA.iv,
        now,
        now,
        acctBId,
        admin.user.organizationId,
        'b'.repeat(32),
        encB.ciphertext,
        encB.iv,
        now,
        now
      )
      .run();

    // Creating mapping for mail.wendoro.in succeeds without triggering KV 400
    const created = await createProxyMapping(ctx.env, {
      organizationId: admin.user.organizationId,
      userId: admin.user.id,
      primaryCloudflareAccountId: acctAId,
      primaryZoneId: 'zone-wendoro-001',
      proxyWorkerScriptName: 'clareos-proxy',
      publicHostname: 'mail.wendoro.in',
      secondaryCloudflareAccountId: acctBId,
      secondaryWorkerScriptName: 'mail-worker',
      upstreamWorkerUrl: 'https://mail-worker.sec-b.workers.dev',
    });

    expect(created.publicHostname).toBe('mail.wendoro.in');
    expect(strictCloudflareKvWrites.length).toBeGreaterThan(0);
    for (const write of strictCloudflareKvWrites) {
      expect(write.expirationTtl).toBeGreaterThanOrEqual(60);
    }

    // Stored cache entry preserves independent 25s logical refresh interval while KV expiration is >= 60s
    const cachedRaw = await strictKv.get(getProxyKvKey('mail.wendoro.in'));
    expect(cachedRaw).toBeTruthy();
    const cachedParsed = JSON.parse(cachedRaw!) as { cachedAt: string; cacheExpiresAt: string };
    const deltaMs = Date.parse(cachedParsed.cacheExpiresAt) - Date.parse(cachedParsed.cachedAt);
    expect(deltaMs).toBe(25_000);

    // Resolve via D1 + KV also uses >= 60s KV TTL
    const target = await resolveProxyTarget('mail.wendoro.in', ctx.env);
    expect(target.publicHostname).toBe('mail.wendoro.in');
    expect(target.upstreamHostname).toBe('mail-worker.sec-b.workers.dev');

    // Misconfigured PROXY_CACHE_TTL_SECONDS = 30 fails validation BEFORE reaching KV and logs hostname + details
    const primaryAcctRow = (await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
      .bind(acctAId)
      .first<CloudflareAccountRow>())!;

    const consoleErrSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const kvCallsBeforeInvalid = strictCloudflareKvWrites.length;
    await expect(
      syncPrimaryProxyWorkerDeployment(
        { ...ctx.env, PROXY_CACHE_TTL_SECONDS: 30 },
        admin.user.organizationId,
        primaryAcctRow,
        'clareos-proxy'
      )
    ).rejects.toThrow(/Failed to synchronize proxy cache for "mail\.wendoro\.in":.*at least 60/i);
    expect(strictCloudflareKvWrites.length).toBe(kvCallsBeforeInvalid);
    expect(consoleErrSpy).toHaveBeenCalledWith(
      '[Proxy Cache Sync Error]',
      expect.objectContaining({
        hostname: 'mail.wendoro.in',
        error: expect.stringMatching(/at least 60/i),
      })
    );

    // KV write error in resolveProxyTarget logs affected hostname and details
    consoleErrSpy.mockClear();
    const failingPutKv: KVNamespaceLike = {
      get: async () => null,
      put: async () => {
        throw new Error('Simulated KV write outage');
      },
      delete: async () => undefined,
    };
    const resolvedWithFallbackDelete = await resolveProxyTarget('mail.wendoro.in', {
      ...ctx.env,
      APP_KV: failingPutKv,
    });
    expect(resolvedWithFallbackDelete.publicHostname).toBe('mail.wendoro.in');
    expect(consoleErrSpy).toHaveBeenCalledWith(
      '[Proxy Cache Sync Error]',
      expect.objectContaining({
        hostname: 'mail.wendoro.in',
        expirationTtl: 60,
        error: 'Simulated KV write outage',
      })
    );

    // Invalidation preserves tombstone behavior with >= 60s TTL
    await invalidateProxyHostnameCache(ctx.env, ['mail.wendoro.in'], {
      mappingId: created.mappingId,
      organizationId: admin.user.organizationId,
      deleted: true,
    });
    await expect(resolveProxyTarget('mail.wendoro.in', { APP_KV: strictKv })).rejects.toMatchObject({
      status: 404,
      category: 'UNKNOWN_HOSTNAME',
    });
  });
});
