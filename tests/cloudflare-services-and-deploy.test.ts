import { afterEach, describe, expect, it } from 'vitest';
import { createTestEnv, registerTestUser } from './test-harness';

describe('Cloudflare Services, DNS, Storage, Analytics, Security Center, AI & Guided Deployment Center', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  async function seedVerifiedAccount(
    ctx: ReturnType<typeof createTestEnv>,
    reg: Awaited<ReturnType<typeof registerTestUser>>,
    cfAccountId: string
  ): Promise<string> {
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1 WHERE id = ?`).bind(reg.user.id).run();
    const res = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          accountName: 'Primary Edge',
          cfAccountId,
          apiToken: 'cfat_valid_test_token_1234567890abcd',
        }),
      }),
      ctx.env
    );
    expect(res.status).toBe(201);
    const data = (await res.json()) as { account: { id: string } };
    return data.account.id;
  }

  it('supports Workers details, settings, rollback, guarded delete, custom domains, and zone routes', async () => {
    const cfAcct = '11'.repeat(16);
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method || 'GET';

      if (url.includes('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 't1', status: 'active' } }), { status: 200 });
      }
      if (url.endsWith(`/accounts/${cfAcct}`)) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: cfAcct, name: 'Primary Edge' } }), { status: 200 });
      }
      if (url.includes('/workers/scripts/my-worker/settings')) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: { compatibility_date: '2026-01-01', logpush: true, placement: { mode: 'smart' } },
          }),
          { status: 200 }
        );
      }
      if (url.includes('/workers/scripts/my-worker/deployments') && method === 'POST') {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { id: 'dep-rollback-1', strategy: 'percentage' } }),
          { status: 200 }
        );
      }
      if (url.endsWith(`/accounts/${cfAcct}/workers/scripts/my-worker`) && method === 'DELETE') {
        return new Response(JSON.stringify({ success: true, errors: [], result: {} }), { status: 200 });
      }
      if (url.includes('/workers/scripts/my-worker')) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: { id: 'my-worker', etag: 'etag-1' },
          }),
          { status: 200 }
        );
      }
      if (url.includes('/workers/domains')) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: [{ id: 'dom-1', hostname: 'api.example.com', service: 'my-worker' }],
          }),
          { status: 200 }
        );
      }
      if (url.includes('/zones/zone-1/workers/routes')) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: method === 'POST' ? { id: 'rt-2', pattern: 'api.example.com/*', script: 'my-worker' } : [{ id: 'rt-1', pattern: 'edge.example.com/*', script: 'my-worker' }],
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: [] }), { status: 200 });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    const reg = await registerTestUser(ctx.app, ctx.env, { email: 'workers-ops@example.com' });
    const accountId = await seedVerifiedAccount(ctx, reg, cfAcct);

    const detailsRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/workers/${accountId}/my-worker/details`, {
        headers: { Cookie: `wm_session=${reg.sessionToken}` },
      }),
      ctx.env
    );
    expect(detailsRes.status).toBe(200);

    const patchRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/workers/${accountId}/my-worker/settings`, {
        method: 'PATCH',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ compatibilityDate: '2026-01-01', logpush: true, placementMode: 'smart' }),
      }),
      ctx.env
    );
    expect(patchRes.status).toBe(200);

    const rollbackRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/workers/${accountId}/my-worker/rollback`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ versionId: 'ver-123', message: 'Restore stable build' }),
      }),
      ctx.env
    );
    expect(rollbackRes.status).toBe(200);

    const domainsRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/workers/${accountId}/domains`, {
        headers: { Cookie: `wm_session=${reg.sessionToken}` },
      }),
      ctx.env
    );
    expect(domainsRes.status).toBe(200);

    const routeCreate = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/workers/${accountId}/zones/zone-1/routes`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ pattern: 'api.example.com/*', scriptName: 'my-worker' }),
      }),
      ctx.env
    );
    expect(routeCreate.status).toBe(201);

    // Guarded delete rejects missing confirm: true
    const unconfirmedDel = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/workers/${accountId}/my-worker`, {
        method: 'DELETE',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(unconfirmedDel.status).toBe(400);

    const confirmedDel = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/workers/${accountId}/my-worker`, {
        method: 'DELETE',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ confirm: true }),
      }),
      ctx.env
    );
    expect(confirmedDel.status).toBe(200);
  });

  it('manages DNS zones, record validation, BIND import/export, storage ops, and read-only Analytics Engine SQL', async () => {
    const cfAcct = '22'.repeat(16);
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method || 'GET';

      if (url.includes('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 't1', status: 'active' } }), { status: 200 });
      }
      if (url.endsWith(`/accounts/${cfAcct}`)) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: cfAcct, name: 'Primary Edge' } }), { status: 200 });
      }
      if (url.endsWith('/zones') && method === 'POST') {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'zone-new-1', name: 'clareos.dev', status: 'pending' } }), { status: 200 });
      }
      if (url.includes('/zones/zone-1/dns_records/export')) {
        return new Response('$ORIGIN example.com.\n@ 300 IN A 203.0.113.10\n', { status: 200 });
      }
      if (url.includes('/zones/zone-1/dns_records/import')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { recs_added: 1, total_records_parsed: 1 } }), { status: 200 });
      }
      if (url.includes('/zones/zone-1/dns_records')) {
        if (method === 'POST' || method === 'PUT') {
          return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'rec-1', type: 'A', name: 'app.example.com', content: '203.0.113.10' } }), { status: 200 });
        }
        if (method === 'DELETE') {
          return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'rec-1' } }), { status: 200 });
        }
        return new Response(JSON.stringify({ success: true, errors: [], result: [{ id: 'rec-1', type: 'A', name: 'app.example.com', content: '203.0.113.10' }] }), { status: 200 });
      }
      if (url.includes('/d1/database/db-1/export')) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { signed_url: 'https://r2.example.com/dump.sql', status: 'complete' } }),
          { status: 200 }
        );
      }
      if (url.includes('/storage/kv/namespaces/kv-1/keys')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [{ name: 'k1' }, { name: 'k2' }] }), { status: 200 });
      }
      if (url.includes('/storage/kv/namespaces/kv-1/bulk')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { successful_key_count: 1 } }), { status: 200 });
      }
      if (url.includes('/r2/buckets/my-bucket/usage')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { payloadSize: 1024, objectCount: 3 } }), { status: 200 });
      }
      if (url.includes('/r2/buckets/my-bucket/cors')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { rules: [] } }), { status: 200 });
      }
      if (url.includes('/r2/buckets/my-bucket/lifecycle')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { rules: [] } }), { status: 200 });
      }
      if (url.includes('/queues/q-1')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { queue_id: 'q-1', queue_name: 'jobs', consumers: [] } }), { status: 200 });
      }
      if (url.includes('/durable_objects/namespaces')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [{ id: 'do-1', name: 'RateLimiter', class: 'RateLimiter' }] }), { status: 200 });
      }
      if (url.includes('/analytics_engine/sql')) {
        return new Response(JSON.stringify({ meta: [{ name: 'cnt' }], data: [{ cnt: 42 }], rows: 1 }), { status: 200 });
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: [] }), { status: 200 });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    const reg = await registerTestUser(ctx.app, ctx.env, { email: 'dns-storage@example.com' });
    const accountId = await seedVerifiedAccount(ctx, reg, cfAcct);

    // Reject private IP in proxied A record
    const privateIpRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/dns/${accountId}/zones/zone-1/records`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ type: 'A', name: 'internal.example.com', content: '127.0.0.1', proxied: true }),
      }),
      ctx.env
    );
    expect(privateIpRes.status).toBe(400);

    // Create zone + CRUD DNS + BIND export/import
    const zoneRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/dns/${accountId}/zones`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ domainName: 'clareos.dev' }),
      }),
      ctx.env
    );
    expect(zoneRes.status).toBe(201);

    const createRec = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/dns/${accountId}/zones/zone-1/records`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ type: 'A', name: 'app.example.com', content: '93.184.216.34', proxied: true }),
      }),
      ctx.env
    );
    expect(createRec.status).toBe(201);

    const bindExport = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/dns/${accountId}/zones/zone-1/export`, {
        headers: { Cookie: `wm_session=${reg.sessionToken}` },
      }),
      ctx.env
    );
    expect(bindExport.status).toBe(200);
    expect(await bindExport.text()).toContain('$ORIGIN');

    const bindImport = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/dns/${accountId}/zones/zone-1/import`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ bindZoneContent: '@ 300 IN A 203.0.113.11' }),
      }),
      ctx.env
    );
    expect(bindImport.status).toBe(200);

    // Storage: D1 export, KV stats + bulk PUT + bulk delete confirm, R2 metrics/CORS/lifecycle, Queues, DO
    const d1Exp = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${accountId}/d1/db-1/export`, {
        headers: { Cookie: `wm_session=${reg.sessionToken}` },
      }),
      ctx.env
    );
    expect(d1Exp.status).toBe(200);

    const kvBulkPut = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${accountId}/kv/kv-1/bulk`, {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ entries: [{ key: 'feature:dark', value: 'true' }] }),
      }),
      ctx.env
    );
    expect(kvBulkPut.status).toBe(200);

    const kvBulkDelBad = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${accountId}/kv/kv-1/bulk-delete`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ keys: ['feature:dark'] }),
      }),
      ctx.env
    );
    expect(kvBulkDelBad.status).toBe(400);

    const r2Cors = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${accountId}/r2/my-bucket/cors`, {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          rules: [{ allowed: { methods: ['GET'], origins: ['https://app.example.com'] }, maxAgeSeconds: 3600 }],
        }),
      }),
      ctx.env
    );
    expect(r2Cors.status).toBe(200);

    const doRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${accountId}/durable-objects`, {
        headers: { Cookie: `wm_session=${reg.sessionToken}` },
      }),
      ctx.env
    );
    expect(doRes.status).toBe(200);

    // Analytics Engine SQL rejects mutations, allows SELECT
    const badSql = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/observability/analytics-engine/query', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ accountId, sql: 'DELETE FROM my_dataset' }),
      }),
      ctx.env
    );
    expect(badSql.status).toBe(400);

    const okSql = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/observability/analytics-engine/query', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ accountId, sql: 'SELECT COUNT() AS cnt FROM edge_metrics' }),
      }),
      ctx.env
    );
    expect(okSql.status).toBe(200);
    const okSqlJson = (await okSql.json()) as { rows: number };
    expect(okSqlJson.rows).toBe(1);
  });

  it('enforces Security Center, Workers AI quota, Guided Deployment Center, and cross-org isolation', async () => {
    const cfAcct = '33'.repeat(16);
    let createdD1 = false;
    let createdKv = false;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method || 'GET';

      if (url.includes('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 't1', status: 'active' } }), { status: 200 });
      }
      if (url.endsWith(`/accounts/${cfAcct}`)) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: cfAcct, name: 'Primary Edge' } }), { status: 200 });
      }
      if (url.includes('/d1/database') && method === 'POST') {
        createdD1 = true;
        return new Response(JSON.stringify({ success: true, errors: [], result: { uuid: 'd1-created-1', name: 'app-db' } }), { status: 200 });
      }
      if (url.includes('/d1/database')) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: createdD1 ? [{ uuid: 'd1-created-1', name: 'app-db' }] : [] }),
          { status: 200 }
        );
      }
      if (url.includes('/storage/kv/namespaces') && method === 'POST') {
        createdKv = true;
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'kv-created-1', title: 'SESSIONS_KV' } }), { status: 200 });
      }
      if (url.includes('/storage/kv/namespaces')) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: createdKv ? [{ id: 'kv-created-1', title: 'SESSIONS_KV' }] : [] }),
          { status: 200 }
        );
      }
      if (url.includes('/ai/run/')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { response: 'hello from edge AI' } }), { status: 200 });
      }
      if (url.includes('/challenges/widgets') && method === 'POST') {
        return new Response(JSON.stringify({ success: true, errors: [], result: { sitekey: '0x4WidgetNew', name: 'Login Widget' } }), { status: 200 });
      }
      if (url.includes('/zones/zone-1/rulesets/phases/http_request_firewall_custom/entrypoint')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'rs-custom-1', rules: [] } }), { status: 200 });
      }
      if (url === 'https://demo-worker.clareos.workers.dev/health') {
        return new Response('OK', { status: 200 });
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: [] }), { status: 200 });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    ctx.env.AI_DAILY_ORG_REQUEST_LIMIT = '1';

    const orgA = await registerTestUser(ctx.app, ctx.env, { email: 'orga@example.com', organizationName: 'Org A' });
    const orgB = await registerTestUser(ctx.app, ctx.env, { email: 'orgb@example.com', organizationName: 'Org B' });
    const accountId = await seedVerifiedAccount(ctx, orgA, cfAcct);

    // Security Center WAF requires confirm: true
    const wafBad = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountId}/waf/zones/zone-1/custom-rules`, {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${orgA.sessionToken}`,
          'X-CSRF-Token': orgA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ rules: [] }),
      }),
      ctx.env
    );
    expect(wafBad.status).toBe(400);

    const wafOk = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/security/${accountId}/waf/zones/zone-1/custom-rules`, {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${orgA.sessionToken}`,
          'X-CSRF-Token': orgA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          confirm: true,
          rules: [{ expression: '(ip.src eq 203.0.113.5)', action: 'block', description: 'Block test IP' }],
        }),
      }),
      ctx.env
    );
    expect(wafOk.status).toBe(200);

    // Workers AI respects organization daily quota
    const aiOk = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/run`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgA.sessionToken}`,
          'X-CSRF-Token': orgA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ model: '@cf/meta/llama-3.1-8b-instruct', input: { prompt: 'hi' } }),
      }),
      ctx.env
    );
    expect(aiOk.status).toBe(200);

    const aiQuotaExceeded = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/run`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgA.sessionToken}`,
          'X-CSRF-Token': orgA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ model: '@cf/meta/llama-3.1-8b-instruct', input: { prompt: 'hi again' } }),
      }),
      ctx.env
    );
    expect(aiQuotaExceeded.status).toBe(429);

    // Guided Deployment Center: Project + Secret & D1/KV Bindings + Preview + Provision + Health Check
    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgA.sessionToken}`,
          'X-CSRF-Token': orgA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          name: 'Edge API',
          mainModule: 'src/index.ts',
          initialCode: `export default {\n  async fetch(req: Request, env: { DB: D1Database; SESSIONS_KV: KVNamespace; API_SECRET: string }) {\n    return new Response(await env.SESSIONS_KV.get("k") || "ok");\n  }\n};`,
        }),
      }),
      ctx.env
    );
    expect(projRes.status).toBe(201);
    const projJson = (await projRes.json()) as { project: { id: string } };
    const projectId = projJson.project.id;

    // Add secret + D1 + KV bindings (without resourceId so provisioning creates them)
    for (const binding of [
      { bindingType: 'secret_text', bindingName: 'API_SECRET', value: 'super-secret-do-not-leak', approved: true },
      { bindingType: 'd1', bindingName: 'DB', metadata: { name: 'app-db' }, approved: true },
      { bindingType: 'kv_namespace', bindingName: 'SESSIONS_KV', metadata: { title: 'SESSIONS_KV' }, approved: true },
    ]) {
      const bRes = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/projects/${projectId}/bindings`, {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${orgA.sessionToken}`,
            'X-CSRF-Token': orgA.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ environmentName: 'production', ...binding }),
        }),
        ctx.env
      );
      expect(bRes.status).toBe(201);
    }

    // Export wrangler.toml and verify ZERO secret values leak
    const tomlRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${projectId}/wrangler-toml?environment=production`, {
        headers: { Cookie: `wm_session=${orgA.sessionToken}` },
      }),
      ctx.env
    );
    expect(tomlRes.status).toBe(200);
    const tomlJson = (await tomlRes.json()) as { wranglerToml: string };
    expect(tomlJson.wranglerToml).toContain('[[d1_databases]]');
    expect(tomlJson.wranglerToml).toContain('API_SECRET');
    expect(tomlJson.wranglerToml).not.toContain('super-secret-do-not-leak');

    // Preview detects missing D1 + KV
    const previewRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments/preview', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgA.sessionToken}`,
          'X-CSRF-Token': orgA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          projectId,
          environmentName: 'production',
          targets: [{ cloudflareAccountId: accountId }],
        }),
      }),
      ctx.env
    );
    expect(previewRes.status).toBe(200);
    const previewJson = (await previewRes.json()) as {
      summary: { totalMissingResources: number; readyToDeploy: boolean };
      dependencies: { referencedEnvBindings: string[] };
    };
    expect(previewJson.dependencies.referencedEnvBindings).toContain('SESSIONS_KV');
    expect(previewJson.summary.totalMissingResources).toBe(2);

    // Provision creates D1 + KV idempotently
    const provRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments/provision', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgA.sessionToken}`,
          'X-CSRF-Token': orgA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          projectId,
          environmentName: 'production',
          confirm: true,
          targets: [{ cloudflareAccountId: accountId }],
        }),
      }),
      ctx.env
    );
    expect(provRes.status).toBe(200);
    expect(createdD1).toBe(true);
    expect(createdKv).toBe(true);

    // Health check endpoint on a recorded deployment job
    const revId = 'rev-1';
    const batchId = 'batch-health-1';
    const depId = 'dep-health-1';
    const nowIso = new Date().toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO project_revisions (id, organization_id, project_id, revision_number, message, main_module, compatibility_date, manifest_json, r2_snapshot_key, checksum_sha256, created_by, created_at)
       VALUES (?, ?, ?, 1, 'initial', 'src/index.ts', '2025-01-01', '{}', 'snap-1', 'chk-1', ?, ?)`
    )
      .bind(revId, orgA.user.organizationId, projectId, orgA.user.id, nowIso)
      .run();
    await ctx.env.DB.prepare(
      `INSERT INTO deployment_batches (id, organization_id, project_id, revision_id, environment_name, mode, status, total_jobs, initiated_by, created_at, updated_at)
       VALUES (?, ?, ?, ?, 'production', 'update-existing', 'Success', 1, ?, ?, ?)`
    )
      .bind(batchId, orgA.user.organizationId, projectId, revId, orgA.user.id, nowIso, nowIso)
      .run();
    await ctx.env.DB.prepare(
      `INSERT INTO deployments (id, organization_id, batch_id, project_id, revision_id, cloudflare_account_id, target_script_name, environment_name, mode, status, idempotency_key, workers_dev_url, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, 'edge-api', 'production', 'update-existing', 'Success', 'idem-health-1', 'https://demo-worker.clareos.workers.dev/health', ?, ?)`
    )
      .bind(depId, orgA.user.organizationId, batchId, projectId, revId, accountId, nowIso, nowIso)
      .run();

    const healthRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/deployments/${depId}/verify-health`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgA.sessionToken}`,
          'X-CSRF-Token': orgA.csrfToken,
        },
      }),
      ctx.env
    );
    expect(healthRes.status).toBe(200);
    const healthJson = (await healthRes.json()) as { reachable: boolean; statusCode: number };
    expect(healthJson.reachable).toBe(true);
    expect(healthJson.statusCode).toBe(200);

    // Cross-org tenant isolation check
    const crossOrgAccountRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/workers/${accountId}/my-worker/details`, {
        headers: { Cookie: `wm_session=${orgB.sessionToken}` },
      }),
      ctx.env
    );
    expect([403, 404]).toContain(crossOrgAccountRes.status);

    const crossOrgTomlRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${projectId}/wrangler-toml`, {
        headers: { Cookie: `wm_session=${orgB.sessionToken}` },
      }),
      ctx.env
    );
    expect([403, 404]).toContain(crossOrgTomlRes.status);
  });
});
