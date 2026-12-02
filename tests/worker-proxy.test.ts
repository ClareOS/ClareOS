import { afterEach, describe, expect, it } from 'vitest';
import { handleProxyRequest } from '../src/proxy-worker/proxy-router';
import { safeOutboundFetch } from '../src/proxy-worker/upstream-fetch';
import { processDeploymentJob } from '../src/worker/services/deployment-engine';
import { createTestEnv, extractSessionCookie, registerTestUser } from './test-harness';

describe('Centralized Worker Proxy — Multi-Account Gateway Test Suite', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  function createProxyCloudflareMock() {
    const cfAcctA = 'a'.repeat(32); // Primary Gateway Account A
    const cfAcctB = 'b'.repeat(32); // Secondary Account B
    const cfAcctC = 'c'.repeat(32); // Secondary Account C

    const zoneId = 'zone-example-com-001';
    const zoneName = 'example.com';

    const subdomains = new Map<string, string>([
      [cfAcctA, 'primary-gw'],
      [cfAcctB, 'account-b-subdomain'],
      [cfAcctC, 'account-c-subdomain'],
    ]);

    const deployedScripts = new Map<string, Map<string, { bindings: unknown[]; filesCount: number }>>([
      [cfAcctA, new Map()],
      [cfAcctB, new Map([['api-worker', { bindings: [], filesCount: 1 }]])],
      [cfAcctC, new Map([['billing-worker', { bindings: [], filesCount: 1 }]])],
    ]);

    const zoneRoutes = new Map<string, { id: string; pattern: string; script: string }>();
    const dnsRecords: Array<{ id: string; type: string; name: string; content: string; proxied: boolean }> = [];
    let routeSeq = 1;
    let dnsSeq = 1;
    const deletedRoutes: string[] = [];
    const upstreamRequests: Array<{
      url: string;
      method: string;
      headers: Record<string, string>;
      body: string;
    }> = [];
    let simulateUpstreamDown = false;
    let simulateUpstreamTimeout = false;
    let failRouteCreateOnce = false;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();

      // Upstream Secondary Worker traffic simulation (workers.dev)
      if (url.includes('.workers.dev')) {
        if (simulateUpstreamTimeout) {
          const err = new Error('The operation was aborted due to timeout');
          err.name = 'AbortError';
          throw err;
        }
        if (simulateUpstreamDown) {
          throw new Error('ECONNREFUSED upstream unreachable');
        }
        const headersObj: Record<string, string> = {};
        new Headers(init?.headers).forEach((v, k) => {
          headersObj[k.toLowerCase()] = v;
        });
        let bodyText = '';
        if (init?.body) {
          if (typeof init.body === 'string') bodyText = init.body;
          else if (init.body instanceof ArrayBuffer) bodyText = new TextDecoder().decode(init.body);
          else if (ArrayBuffer.isView(init.body)) bodyText = new TextDecoder().decode(init.body);
        }
        upstreamRequests.push({
          url,
          method: init?.method || 'GET',
          headers: headersObj,
          body: bodyText,
        });

        const parsed = new URL(url);
        if (parsed.hostname.startsWith('api-worker.account-b-subdomain.workers.dev')) {
          return new Response(
            JSON.stringify({
              worker: 'account-b-api',
              method: init?.method || 'GET',
              path: parsed.pathname,
              query: parsed.search,
              receivedBody: bodyText || null,
              forwardedHost: headersObj['x-forwarded-host'] || null,
              hadAuthorizationHeader: Boolean(headersObj['authorization']),
              hadCookieHeader: Boolean(headersObj['cookie']),
            }),
            {
              status: init?.method === 'POST' ? 201 : 200,
              headers: {
                'Content-Type': 'application/json',
                'X-Upstream-Account': 'B',
                'Set-Cookie': 'upstream_secret=should_be_stripped',
              },
            }
          );
        }

        if (parsed.hostname.startsWith('billing-worker.account-c-subdomain.workers.dev')) {
          return new Response(
            JSON.stringify({
              worker: 'account-c-billing',
              path: parsed.pathname,
              query: parsed.search,
            }),
            {
              status: 200,
              headers: {
                'Content-Type': 'application/json',
                'X-Upstream-Account': 'C',
              },
            }
          );
        }
      }

      // Cloudflare API v4 endpoints
      if (url.endsWith('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok', status: 'active' } }));
      }

      const acctMatch = url.match(/\/accounts\/([a-f0-9]{32})/);
      const cfAccountId = acctMatch?.[1] || '';

      if (url.match(/\/accounts\/[a-f0-9]{32}$/)) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { id: cfAccountId, name: `Acct-${cfAccountId.slice(0, 4)}` } })
        );
      }

      if (url.endsWith('/workers/subdomain')) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { subdomain: subdomains.get(cfAccountId) || null } })
        );
      }

      const scriptSubMatch = url.match(/\/workers\/scripts\/([^/]+)\/subdomain$/);
      if (scriptSubMatch) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { enabled: true, previews_enabled: true } })
        );
      }

      if (url.endsWith('/workers/scripts')) {
        const list = Array.from(deployedScripts.get(cfAccountId)?.keys() || []).map((id) => ({
          id,
          etag: `etag-${id}`,
        }));
        return new Response(JSON.stringify({ success: true, errors: [], result: list }));
      }

      const uploadMatch = url.match(/\/workers\/scripts\/([^/?]+)$/);
      if (uploadMatch && init?.method === 'PUT') {
        const scriptName = decodeURIComponent(uploadMatch[1]);
        deployedScripts.get(cfAccountId)?.set(scriptName, { bindings: [], filesCount: 1 });
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { id: scriptName, etag: `etag-${scriptName}` } }),
          { status: 200, headers: { 'cf-ray': '8proxy001-SJC' } }
        );
      }

      if (url.endsWith('/versions')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { items: [{ id: 'ver-1' }] } }));
      }

      if (url.endsWith('/deployments')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { deployments: [{ id: 'dep-1' }] } }));
      }

      if (url.endsWith('/settings')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: {} }));
      }

      if (url.includes(`/zones?account.id=${cfAcctA}`)) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: [{ id: zoneId, name: zoneName, status: 'active', account: { id: cfAcctA } }],
          })
        );
      }

      if (url.endsWith(`/zones/${zoneId}`)) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: { id: zoneId, name: zoneName, status: 'active', account: { id: cfAcctA } },
          })
        );
      }

      if (url.includes(`/zones/${zoneId}/dns_records`) && (!init?.method || init.method === 'GET')) {
        const parsed = new URL(url);
        const nameFilter = parsed.searchParams.get('name');
        const filtered = nameFilter ? dnsRecords.filter((r) => r.name === nameFilter) : dnsRecords;
        return new Response(JSON.stringify({ success: true, errors: [], result: filtered }));
      }

      if (url.endsWith(`/zones/${zoneId}/dns_records`) && init?.method === 'POST') {
        const body = JSON.parse(String(init.body || '{}')) as {
          type: string;
          name: string;
          content: string;
          proxied: boolean;
        };
        const rec = { id: `dns-${dnsSeq++}`, ...body };
        dnsRecords.push(rec);
        return new Response(JSON.stringify({ success: true, errors: [], result: rec }));
      }

      if (url.endsWith(`/zones/${zoneId}/workers/routes`) && (!init?.method || init.method === 'GET')) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: Array.from(zoneRoutes.values()),
          })
        );
      }

      if (url.endsWith(`/zones/${zoneId}/workers/routes`) && init?.method === 'POST') {
        if (failRouteCreateOnce) {
          failRouteCreateOnce = false;
          return new Response(
            JSON.stringify({ success: false, errors: [{ code: 10020, message: 'Temporary route API failure' }] }),
            { status: 500 }
          );
        }
        const body = JSON.parse(String(init.body || '{}')) as { pattern: string; script: string };
        const id = `cf-route-${routeSeq++}`;
        const rec = { id, pattern: body.pattern, script: body.script };
        zoneRoutes.set(id, rec);
        return new Response(JSON.stringify({ success: true, errors: [], result: rec }));
      }

      const updateRouteMatch = url.match(/\/zones\/([^/]+)\/workers\/routes\/([^/]+)$/);
      if (updateRouteMatch && init?.method === 'PUT') {
        const rid = updateRouteMatch[2];
        const body = JSON.parse(String(init.body || '{}')) as { pattern: string; script: string };
        const rec = { id: rid, pattern: body.pattern, script: body.script };
        zoneRoutes.set(rid, rec);
        return new Response(JSON.stringify({ success: true, errors: [], result: rec }));
      }

      const delRouteMatch = url.match(/\/zones\/([^/]+)\/workers\/routes\/([^/]+)$/);
      if (delRouteMatch && init?.method === 'DELETE') {
        const rid = delRouteMatch[2];
        zoneRoutes.delete(rid);
        deletedRoutes.push(rid);
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: rid } }));
      }

      if (url.endsWith('/workers/domains')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
      }

      return new Response(JSON.stringify({ success: true, errors: [], result: {} }));
    };

    return {
      cfAcctA,
      cfAcctB,
      cfAcctC,
      zoneId,
      zoneName,
      deployedScripts,
      zoneRoutes,
      dnsRecords,
      deletedRoutes,
      upstreamRequests,
      setUpstreamDown: (down: boolean) => {
        simulateUpstreamDown = down;
      },
      setUpstreamTimeout: (timeout: boolean) => {
        simulateUpstreamTimeout = timeout;
      },
      setFailRouteCreateOnce: (fail: boolean) => {
        failRouteCreateOnce = fail;
      },
      mockFetch,
    };
  }

  async function setupEnvironment() {
    const mock = createProxyCloudflareMock();
    const ctx = createTestEnv(mock.mockFetch);
    cleanups.push(ctx.cleanup);

    const secretTokenA = 'cf-secret-token-account-a-999999999';
    const secretTokenB = 'cf-secret-token-account-b-888888888';
    const secretTokenC = 'cf-secret-token-account-c-777777777';

    const admin = await registerTestUser(ctx.app, ctx.env);

    const connect = async (accountName: string, cfAccountId: string, apiToken: string) => {
      const res = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/accounts/token', {
          method: 'POST',
          headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ accountName, cfAccountId, apiToken }),
        }),
        ctx.env
      );
      expect(res.status).toBe(201);
      return ((await res.json()) as { account: { id: string } }).account.id;
    };

    const acctAId = await connect('Primary A', mock.cfAcctA, secretTokenA);
    const acctBId = await connect('Secondary B', mock.cfAcctB, secretTokenB);
    const acctCId = await connect('Secondary C', mock.cfAcctC, secretTokenC);

    return { mock, ctx, admin, acctAId, acctBId, acctCId, secretTokenA, secretTokenB, secretTokenC };
  }

  it('1. lists Workers deployed in a secondary Cloudflare account with verified workers.dev URLs', async () => {
    const { ctx, admin, acctBId } = await setupEnvironment();
    const res = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/accounts/${acctBId}/workers`, {
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(res.status).toBe(200);
    const json = (await res.json()) as {
      workers: Array<{ scriptName: string; workersDevEnabled: boolean; workersDevUrl: string }>;
    };
    expect(json.workers).toHaveLength(1);
    expect(json.workers[0].scriptName).toBe('api-worker');
    expect(json.workers[0].workersDevUrl).toBe('https://api-worker.account-b-subdomain.workers.dev');
  });

  it('2. retrieves and stores actual workers.dev URL during deployment and URL inspection', async () => {
    const { ctx, admin, acctBId } = await setupEnvironment();
    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'shared-edge-service' }),
      }),
      ctx.env
    );
    const proj = (await projRes.json()) as { id: string };

    const depRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          projectId: proj.id,
          environmentName: 'production',
          mode: 'update-existing',
          targets: [{ cloudflareAccountId: acctBId, targetScriptName: 'api-worker' }],
        }),
      }),
      ctx.env
    );
    expect(depRes.status).toBe(202);
    const depJson = (await depRes.json()) as { deploymentIds: string[] };
    for (const msg of ctx.queue.messages) {
      await processDeploymentJob(ctx.env, msg.body);
    }

    const depRow = await ctx.env.DB.prepare(`SELECT workers_dev_url FROM deployments WHERE id = ?`)
      .bind(depJson.deploymentIds[0])
      .first<{ workers_dev_url: string }>();
    expect(depRow?.workers_dev_url).toBe('https://api-worker.account-b-subdomain.workers.dev');
  });

  it('3. validates primary zone ownership and rejects mismatched hostnames', async () => {
    const { mock, ctx, admin, acctAId, acctBId } = await setupEnvironment();
    const zonesRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/accounts/${acctAId}/zones`, {
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(zonesRes.status).toBe(200);
    const zonesJson = (await zonesRes.json()) as { zones: Array<{ name: string }> };
    expect(zonesJson.zones[0].name).toBe('example.com');

    const badZoneHost = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          primaryCloudflareAccountId: acctAId,
          primaryZoneId: mock.zoneId,
          publicHostname: 'api.other-domain.net',
          secondaryCloudflareAccountId: acctBId,
          secondaryWorkerScriptName: 'api-worker',
          confirmRemoteChanges: true,
        }),
      }),
      ctx.env
    );
    expect(badZoneHost.status).toBe(400);
  });

  it('4. creates wildcard Worker Route and deploys Primary Proxy Worker into Account A', async () => {
    const { mock, ctx, admin, acctAId, acctBId } = await setupEnvironment();
    const res = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          primaryCloudflareAccountId: acctAId,
          primaryZoneId: mock.zoneId,
          proxyWorkerScriptName: 'flareos-proxy',
          publicHostname: 'api.sub.example.com',
          routePattern: '*.sub.example.com/*',
          secondaryCloudflareAccountId: acctBId,
          secondaryWorkerScriptName: 'api-worker',
          confirmRemoteChanges: true,
        }),
      }),
      ctx.env
    );
    expect(res.status).toBe(201);
    const body = (await res.json()) as { operationStatus: string; routePattern: string; routeId: string };
    expect(body.operationStatus).toBe('Active');
    expect(body.routePattern).toBe('*.sub.example.com/*');
    expect(mock.deployedScripts.get(mock.cfAcctA)?.has('flareos-proxy')).toBe(true);
    expect(mock.zoneRoutes.get(body.routeId)?.pattern).toBe('*.sub.example.com/*');
  });

  it('5. detects existing conflicting zone Worker Route and supports explicit route takeover', async () => {
    const { mock, ctx, admin, acctAId, acctBId } = await setupEnvironment();
    mock.zoneRoutes.set('cf-existing-1', {
      id: 'cf-existing-1',
      pattern: '*.sub.example.com/*',
      script: 'legacy-gateway-worker',
    });

    const conflictRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          primaryCloudflareAccountId: acctAId,
          primaryZoneId: mock.zoneId,
          proxyWorkerScriptName: 'flareos-proxy',
          publicHostname: 'api.sub.example.com',
          routePattern: '*.sub.example.com/*',
          secondaryCloudflareAccountId: acctBId,
          secondaryWorkerScriptName: 'api-worker',
          confirmRemoteChanges: true,
        }),
      }),
      ctx.env
    );
    expect(conflictRes.status).toBe(400);

    const takeoverRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          primaryCloudflareAccountId: acctAId,
          primaryZoneId: mock.zoneId,
          proxyWorkerScriptName: 'flareos-proxy',
          publicHostname: 'api.sub.example.com',
          routePattern: '*.sub.example.com/*',
          secondaryCloudflareAccountId: acctBId,
          secondaryWorkerScriptName: 'api-worker',
          allowTakeoverExistingRoute: true,
          confirmRemoteChanges: true,
        }),
      }),
      ctx.env
    );
    expect(takeoverRes.status).toBe(201);
    expect(mock.zoneRoutes.get('cf-existing-1')?.script).toBe('flareos-proxy');
  });

  it('6. supports multiple hostnames and secondary accounts sharing one wildcard route', async () => {
    const { mock, ctx, admin, acctAId, acctBId, acctCId } = await setupEnvironment();

    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          primaryCloudflareAccountId: acctAId,
          primaryZoneId: mock.zoneId,
          publicHostname: 'api.sub.example.com',
          routePattern: '*.sub.example.com/*',
          secondaryCloudflareAccountId: acctBId,
          secondaryWorkerScriptName: 'api-worker',
          confirmRemoteChanges: true,
        }),
      }),
      ctx.env
    );

    const map2 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          primaryCloudflareAccountId: acctAId,
          primaryZoneId: mock.zoneId,
          publicHostname: 'billing.sub.example.com',
          routePattern: '*.sub.example.com/*',
          secondaryCloudflareAccountId: acctCId,
          secondaryWorkerScriptName: 'billing-worker',
          confirmRemoteChanges: true,
        }),
      }),
      ctx.env
    );
    expect(map2.status).toBe(201);
    expect(mock.zoneRoutes.size).toBe(1);

    const billingRes = await handleProxyRequest(
      new Request('https://billing.sub.example.com/invoices', { headers: { Host: 'billing.sub.example.com' } }),
      { DB: ctx.env.DB, APP_KV: ctx.env.APP_KV, fetchImpl: mock.mockFetch }
    );
    expect(billingRes.status).toBe(200);
    const billingBody = (await billingRes.json()) as { worker: string };
    expect(billingBody.worker).toBe('account-c-billing');
  });

  it('7-11. resolves hostname and forwards GET/POST, query params, and sanitized headers', async () => {
    const { mock, ctx, admin, acctAId, acctBId } = await setupEnvironment();
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          primaryCloudflareAccountId: acctAId,
          primaryZoneId: mock.zoneId,
          publicHostname: 'api.sub.example.com',
          secondaryCloudflareAccountId: acctBId,
          secondaryWorkerScriptName: 'api-worker',
          confirmRemoteChanges: true,
        }),
      }),
      ctx.env
    );

    // GET + query preservation + header sanitization
    const getRes = await handleProxyRequest(
      new Request('https://api.sub.example.com/users?role=admin&page=2', {
        method: 'GET',
        headers: {
          Host: 'api.sub.example.com',
          'X-Forwarded-Host': 'spoofed-evil.com',
          Authorization: 'Bearer top-secret-user-jwt',
          Cookie: 'session=secret-cookie',
          'X-Custom-Client': 'hello-edge',
        },
      }),
      { DB: ctx.env.DB, APP_KV: ctx.env.APP_KV, fetchImpl: mock.mockFetch }
    );
    expect(getRes.status).toBe(200);
    expect(getRes.headers.get('Set-Cookie')).toBeNull();
    const getJson = (await getRes.json()) as Record<string, unknown>;
    expect(getJson.path).toBe('/users');
    expect(getJson.query).toBe('?role=admin&page=2');
    expect(getJson.forwardedHost).toBe('api.sub.example.com');
    expect(getJson.hadAuthorizationHeader).toBe(false);
    expect(getJson.hadCookieHeader).toBe(false);

    const lastUpstream = mock.upstreamRequests[mock.upstreamRequests.length - 1];
    expect(lastUpstream.headers['host']).toBeUndefined();
    expect(lastUpstream.headers['x-custom-client']).toBe('hello-edge');

    // POST + JSON body preservation
    const postRes = await handleProxyRequest(
      new Request('https://api.sub.example.com/orders', {
        method: 'POST',
        headers: { Host: 'api.sub.example.com', 'Content-Type': 'application/json' },
        body: JSON.stringify({ sku: 'CF-PROXY-1', qty: 3 }),
      }),
      { DB: ctx.env.DB, APP_KV: ctx.env.APP_KV, fetchImpl: mock.mockFetch }
    );
    expect(postRes.status).toBe(201);
    const postJson = (await postRes.json()) as { receivedBody: string };
    expect(JSON.parse(postJson.receivedBody)).toEqual({ sku: 'CF-PROXY-1', qty: 3 });
  });

  it('12-18. handles unknown host (404), malformed host (400), disabled mapping (503), invalid upstream (400), SSRF (400), timeout (504), and upstream failure (502)', async () => {
    const { mock, ctx, admin, acctAId, acctBId } = await setupEnvironment();
    const createRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          primaryCloudflareAccountId: acctAId,
          primaryZoneId: mock.zoneId,
          publicHostname: 'api.sub.example.com',
          secondaryCloudflareAccountId: acctBId,
          secondaryWorkerScriptName: 'api-worker',
          confirmRemoteChanges: true,
        }),
      }),
      ctx.env
    );
    const { mappingId } = (await createRes.json()) as { mappingId: string };

    // 12. Unknown hostname -> 404
    const unknownRes = await handleProxyRequest(
      new Request('https://missing.sub.example.com/test', { headers: { Host: 'missing.sub.example.com' } }),
      { DB: ctx.env.DB, APP_KV: ctx.env.APP_KV, fetchImpl: mock.mockFetch }
    );
    expect(unknownRes.status).toBe(404);

    // 13. Malformed/disallowed host -> 400
    const badHost = await handleProxyRequest(
      new Request('https://localhost/test', { headers: { Host: 'localhost' } }),
      { DB: ctx.env.DB, APP_KV: ctx.env.APP_KV, fetchImpl: mock.mockFetch }
    );
    expect(badHost.status).toBe(400);

    // 14. Disabled mapping -> 503
    const disRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${mappingId}/disable`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(disRes.status).toBe(200);
    const disabledHit = await handleProxyRequest(
      new Request('https://api.sub.example.com/users', { headers: { Host: 'api.sub.example.com' } }),
      { DB: ctx.env.DB, APP_KV: ctx.env.APP_KV, fetchImpl: mock.mockFetch }
    );
    expect(disabledHit.status).toBe(503);

    // Re-enable for upstream tests
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${mappingId}/enable`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );

    // 15. Non-HTTPS upstream rejected -> 400
    const httpRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          primaryCloudflareAccountId: acctAId,
          primaryZoneId: mock.zoneId,
          publicHostname: 'insecure.sub.example.com',
          secondaryCloudflareAccountId: acctBId,
          secondaryWorkerScriptName: 'api-worker',
          upstreamWorkerUrl: 'http://api.insecure.example.com',
          allowCustomHttpsOrigin: true,
          confirmRemoteChanges: true,
        }),
      }),
      ctx.env
    );
    expect(httpRes.status).toBe(400);

    // 16. SSRF private/metadata IP rejected -> 400
    const ssrfRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          primaryCloudflareAccountId: acctAId,
          primaryZoneId: mock.zoneId,
          publicHostname: 'ssrf.sub.example.com',
          secondaryCloudflareAccountId: acctBId,
          secondaryWorkerScriptName: 'api-worker',
          upstreamWorkerUrl: 'https://169.254.169.254/latest/meta-data',
          allowCustomHttpsOrigin: true,
          confirmRemoteChanges: true,
        }),
      }),
      ctx.env
    );
    expect(ssrfRes.status).toBe(400);

    // 17. Upstream timeout -> 504
    mock.setUpstreamTimeout(true);
    const timeoutRes = await handleProxyRequest(
      new Request('https://api.sub.example.com/slow', { headers: { Host: 'api.sub.example.com' } }),
      { DB: ctx.env.DB, APP_KV: ctx.env.APP_KV, fetchImpl: mock.mockFetch }
    );
    expect(timeoutRes.status).toBe(504);
    mock.setUpstreamTimeout(false);

    // 18. Upstream failure -> 502
    mock.setUpstreamDown(true);
    const downRes = await handleProxyRequest(
      new Request('https://api.sub.example.com/down', { headers: { Host: 'api.sub.example.com' } }),
      { DB: ctx.env.DB, APP_KV: ctx.env.APP_KV, fetchImpl: mock.mockFetch }
    );
    expect(downRes.status).toBe(502);
    mock.setUpstreamDown(false);
  });

  it('19-20. enforces cross-organization isolation and viewer RBAC restrictions', async () => {
    const { mock, ctx, admin, acctAId, acctBId } = await setupEnvironment();
    const createRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          primaryCloudflareAccountId: acctAId,
          primaryZoneId: mock.zoneId,
          publicHostname: 'api.sub.example.com',
          secondaryCloudflareAccountId: acctBId,
          secondaryWorkerScriptName: 'api-worker',
          confirmRemoteChanges: true,
        }),
      }),
      ctx.env
    );
    const { mappingId } = (await createRes.json()) as { mappingId: string };

    // Different organization cannot view org1 mappings
    const org2 = await registerTestUser(ctx.app, ctx.env);
    const org2List = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        headers: { Authorization: `Bearer ${org2.sessionToken}` },
      }),
      ctx.env
    );
    expect(((await org2List.json()) as { mappings: unknown[] }).mappings).toHaveLength(0);

    const org2Detail = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${mappingId}`, {
        headers: { Authorization: `Bearer ${org2.sessionToken}` },
      }),
      ctx.env
    );
    expect(org2Detail.status).toBe(404);

    // Viewer cannot create or delete
    const inviteRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/team/members', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'viewer-proxy@example.com',
          fullName: 'Proxy Viewer',
          role: 'viewer',
          password: 'ViewerPassword123!',
        }),
      }),
      ctx.env
    );
    expect(inviteRes.status).toBe(201);
    const viewerLogin = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'viewer-proxy@example.com', password: 'ViewerPassword123!' }),
      }),
      ctx.env
    );
    const viewerToken = extractSessionCookie(viewerLogin);

    const viewerCreate = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${viewerToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          primaryCloudflareAccountId: acctAId,
          primaryZoneId: mock.zoneId,
          publicHostname: 'hack.sub.example.com',
          secondaryCloudflareAccountId: acctBId,
          secondaryWorkerScriptName: 'api-worker',
          confirmRemoteChanges: true,
        }),
      }),
      ctx.env
    );
    expect(viewerCreate.status).toBe(403);
  });

  it('21. enforces shared route dependency protection (409) and cleans up unused route after last mapping deleted', async () => {
    const { mock, ctx, admin, acctAId, acctBId, acctCId } = await setupEnvironment();

    const m1Res = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          primaryCloudflareAccountId: acctAId,
          primaryZoneId: mock.zoneId,
          publicHostname: 'api.sub.example.com',
          routePattern: '*.sub.example.com/*',
          secondaryCloudflareAccountId: acctBId,
          secondaryWorkerScriptName: 'api-worker',
          confirmRemoteChanges: true,
        }),
      }),
      ctx.env
    );
    const m1 = (await m1Res.json()) as { mappingId: string };

    const m2Res = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          primaryCloudflareAccountId: acctAId,
          primaryZoneId: mock.zoneId,
          publicHostname: 'billing.sub.example.com',
          routePattern: '*.sub.example.com/*',
          secondaryCloudflareAccountId: acctCId,
          secondaryWorkerScriptName: 'billing-worker',
          confirmRemoteChanges: true,
        }),
      }),
      ctx.env
    );
    const m2 = (await m2Res.json()) as { mappingId: string };

    const routesRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/routes', {
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    const routesJson = (await routesRes.json()) as { routes: Array<{ id: string; dependent_mappings_count: number }> };
    expect(routesJson.routes[0].dependent_mappings_count).toBe(2);

    // Deleting shared route directly must fail with 409 Conflict
    const blockedDel = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/routes/${routesJson.routes[0].id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(blockedDel.status).toBe(409);

    // Delete first mapping -> shared route preserved
    const del1 = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${m1.mappingId}?deleteUnusedRoute=true`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    const del1Json = (await del1.json()) as { sharedRoutePreserved: boolean; routeDeleted: boolean };
    expect(del1Json.sharedRoutePreserved).toBe(true);
    expect(del1Json.routeDeleted).toBe(false);

    // Delete second (last) mapping -> unused route deleted cleanly
    const del2 = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${m2.mappingId}?deleteUnusedRoute=true`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    const del2Json = (await del2.json()) as { sharedRoutePreserved: boolean; routeDeleted: boolean };
    expect(del2Json.sharedRoutePreserved).toBe(false);
    expect(del2Json.routeDeleted).toBe(true);
    expect(mock.zoneRoutes.size).toBe(0);
  });

  it('22. supports DNS inspection/creation, mapping edits, health check history, failed retry, and redacts all secrets', async () => {
    const { mock, ctx, admin, acctAId, acctBId, acctCId, secretTokenA, secretTokenB, secretTokenC } =
      await setupEnvironment();

    // DNS check & optional proxied DNS A record creation
    const dnsBefore = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/proxy/accounts/${acctAId}/zones/${mock.zoneId}/dns-check?hostname=api.sub.example.com`,
        { headers: { Authorization: `Bearer ${admin.sessionToken}` } }
      ),
      ctx.env
    );
    expect(((await dnsBefore.json()) as { hasProxiedRecord: boolean }).hasProxiedRecord).toBe(false);

    const dnsCreate = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/proxy/accounts/${acctAId}/zones/${mock.zoneId}/dns-records`,
        {
          method: 'POST',
          headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ hostname: 'api.sub.example.com', type: 'A', content: '192.0.2.1' }),
        }
      ),
      ctx.env
    );
    expect(dnsCreate.status).toBe(201);

    // Simulate failed route creation followed by retry
    mock.setFailRouteCreateOnce(true);
    const failedCreate = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          primaryCloudflareAccountId: acctAId,
          primaryZoneId: mock.zoneId,
          publicHostname: 'api.sub.example.com',
          secondaryCloudflareAccountId: acctBId,
          secondaryWorkerScriptName: 'api-worker',
          confirmRemoteChanges: true,
        }),
      }),
      ctx.env
    );
    expect(failedCreate.status).toBe(400);

    const listFailed = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    const failedMapping = ((await listFailed.json()) as { mappings: Array<{ id: string; status: string }> }).mappings[0];
    expect(failedMapping.status).toBe('error');

    const retryRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${failedMapping.id}/retry`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(retryRes.status).toBe(200);

    // Edit mapping to switch secondary worker to Account C billing-worker
    const editRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${failedMapping.id}`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          secondaryCloudflareAccountId: acctCId,
          secondaryWorkerScriptName: 'billing-worker',
          healthCheckPath: '/health',
        }),
      }),
      ctx.env
    );
    expect(editRes.status).toBe(200);
    const editJson = (await editRes.json()) as { upstreamWorkerUrl: string };
    expect(editJson.upstreamWorkerUrl).toBe('https://billing-worker.account-c-subdomain.workers.dev');

    // Run proxy test & inspect full details (operations + healthChecks + metrics)
    const testRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${failedMapping.id}/test`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ testE2EForward: true }),
      }),
      ctx.env
    );
    expect(testRes.status).toBe(200);

    const detailsRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${failedMapping.id}`, {
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    const detailsText = await detailsRes.text();
    const details = JSON.parse(detailsText) as {
      operations: unknown[];
      healthChecks: unknown[];
      metrics: { totalRequests: number };
    };
    expect(details.operations.length).toBeGreaterThanOrEqual(3);
    expect(details.healthChecks.length).toBeGreaterThanOrEqual(2);
    expect(details.metrics.totalRequests).toBeGreaterThanOrEqual(1);
    expect(detailsText).not.toContain(secretTokenA);
    expect(detailsText).not.toContain(secretTokenB);
    expect(detailsText).not.toContain(secretTokenC);
  });

  it('23. retries without migrations on HTTP 412 DO precondition error, cleans up 404 routes on delete, and rolls back failed updates', async () => {
    const { mock, ctx, admin, acctAId, acctBId, acctCId } = await setupEnvironment();

    let scriptAlreadyMigrated = false;
    let forceScript500 = false;
    const uploadMetadataHistory: Array<Record<string, unknown>> = [];

    const baseFetch = mock.mockFetch;
    ctx.env.fetchImpl = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();

      if (url.includes('/workers/scripts/clareos-proxy') && init?.method === 'PUT') {
        if (forceScript500) {
          return new Response(
            JSON.stringify({ success: false, errors: [{ code: 10000, message: 'Simulated Cloudflare outage' }] }),
            { status: 500, headers: { 'Content-Type': 'application/json' } }
          );
        }
        const form = init.body as FormData;
        const metaRaw = form.get('metadata');
        const metaText = typeof metaRaw === 'string' ? metaRaw : await (metaRaw as Blob).text();
        const metaJson = JSON.parse(metaText) as Record<string, unknown>;
        uploadMetadataHistory.push(metaJson);

        if (scriptAlreadyMigrated && metaJson.migrations) {
          return new Response(
            JSON.stringify({
              success: false,
              errors: [
                {
                  code: 10074,
                  message:
                    "Actor migration tag precondition failed, got tag '' when expected tag is 'v1'. Please make sure the tags match and try again.",
                },
              ],
            }),
            { status: 412, headers: { 'Content-Type': 'application/json' } }
          );
        }
        scriptAlreadyMigrated = true;
      }

      if (url.includes('/workers/routes/') && init?.method === 'DELETE') {
        // Simulate route already deleted directly in Cloudflare dashboard
        return new Response(
          JSON.stringify({ success: false, errors: [{ code: 10007, message: 'Route not found' }] }),
          { status: 404, headers: { 'Content-Type': 'application/json' } }
        );
      }

      return baseFetch(input, init);
    };

    // 1) Initial create applies v1 migration cleanly
    const createRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          primaryCloudflareAccountId: acctAId,
          primaryZoneId: mock.zoneId,
          publicHostname: 'mail.example.com',
          secondaryCloudflareAccountId: acctBId,
          secondaryWorkerScriptName: 'api-worker',
          confirmRemoteChanges: true,
        }),
      }),
      ctx.env
    );
    expect(createRes.status).toBe(201);
    const { mappingId } = (await createRes.json()) as { mappingId: string };
    expect(uploadMetadataHistory).toHaveLength(1);
    expect(uploadMetadataHistory[0].migrations).toBeTruthy();

    // 2) Update triggers Cloudflare 412 precondition error on first attempt and retries cleanly without migrations
    const patchRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${mappingId}`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          secondaryCloudflareAccountId: acctCId,
          secondaryWorkerScriptName: 'billing-worker',
        }),
      }),
      ctx.env
    );
    expect(patchRes.status).toBe(200);
    const patchJson = (await patchRes.json()) as { upstreamWorkerUrl: string };
    expect(patchJson.upstreamWorkerUrl).toBe('https://billing-worker.account-c-subdomain.workers.dev');
    // Attempt 2 hit 412 with migrations, Attempt 3 succeeded without migrations and kept RATE_LIMITER_DO binding
    expect(uploadMetadataHistory.length).toBeGreaterThanOrEqual(3);
    const lastMeta = uploadMetadataHistory[uploadMetadataHistory.length - 1];
    expect(lastMeta.migrations).toBeUndefined();
    expect(
      (lastMeta.bindings as Array<{ name: string }>).some((b) => b.name === 'RATE_LIMITER_DO')
    ).toBe(true);

    // 3) If Cloudflare sync fails with 500 during PATCH, D1 row is rolled back cleanly (no split-brain state)
    forceScript500 = true;
    const failedPatch = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${mappingId}`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          status: 'disabled',
          secondaryCloudflareAccountId: acctBId,
          secondaryWorkerScriptName: 'api-worker',
        }),
      }),
      ctx.env
    );
    expect(failedPatch.status).toBe(400);
    forceScript500 = false;

    const afterFailedPatch = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${mappingId}`, {
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    const detailAfterFail = (await afterFailedPatch.json()) as {
      mapping: { status: string; secondary_worker_script_name: string };
    };
    expect(detailAfterFail.mapping.status).toBe('active');
    expect(detailAfterFail.mapping.secondary_worker_script_name).toBe('billing-worker');

    // 4) E2E test records descriptive error details when upstream fails
    mock.setUpstreamDown(true);
    const failTestRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${mappingId}/test`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ testE2EForward: true }),
      }),
      ctx.env
    );
    expect(failTestRes.status).toBe(200);
    const failTestJson = (await failTestRes.json()) as { healthy: boolean; status: number; error: string | null };
    expect(failTestJson.healthy).toBe(false);
    expect(failTestJson.status).toBe(502);
    expect(failTestJson.error).toContain('Proxy test returned HTTP 502');
    mock.setUpstreamDown(false);

    // 5) Deleting mapping succeeds even with 412 migration precondition retry AND 404 route already deleted remotely
    const delRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${mappingId}?deleteUnusedRoute=true`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(delRes.status).toBe(200);
    const delJson = (await delRes.json()) as { deleted: boolean; routeDeleted: boolean };
    expect(delJson.deleted).toBe(true);
    expect(delJson.routeDeleted).toBe(true);
  });

  it('24. safely uses native Worker fetch instead of node:https options.lookup on Cloudflare Workers runtime', async () => {
    const origFetch = globalThis.fetch;
    const origWsPair = (globalThis as { WebSocketPair?: unknown }).WebSocketPair;
    const calledUrls: string[] = [];

    const workerLikeNativeFetch = Object.assign(
      async (input: RequestInfo | URL) => {
        const u = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        calledUrls.push(u);
        return new Response(JSON.stringify({ ok: true, upstream: 'workers-dev' }), { status: 200 });
      },
      { toString: () => 'function fetch() { [native code] }' }
    ) as unknown as typeof fetch;

    globalThis.fetch = workerLikeNativeFetch;
    (globalThis as { WebSocketPair?: unknown }).WebSocketPair = class {};

    try {
      const result = await safeOutboundFetch('https://mailflare.wendoro-workspaces.workers.dev/health', {
        allowRedirects: false,
        dnsLookup: async () => [{ address: '104.21.10.20', family: 4 }],
      });
      expect(result.response.status).toBe(200);
      expect(calledUrls).toEqual(['https://mailflare.wendoro-workspaces.workers.dev/health']);
    } finally {
      globalThis.fetch = origFetch;
      if (origWsPair === undefined) {
        delete (globalThis as { WebSocketPair?: unknown }).WebSocketPair;
      } else {
        (globalThis as { WebSocketPair?: unknown }).WebSocketPair = origWsPair;
      }
    }
  });
});
