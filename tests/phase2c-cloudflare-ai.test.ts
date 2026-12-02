import { afterEach, describe, expect, it } from 'vitest';
import { hashPasswordArgon2id } from '../src/worker/crypto';
import { createTestEnv, registerTestUser } from './test-harness';

describe('Phase 2C — Cloudflare AI & AI Gateway', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  async function seedVerifiedAccount(
    ctx: ReturnType<typeof createTestEnv>,
    reg: Awaited<ReturnType<typeof registerTestUser>>,
    cfAccountId: string,
    token = 'cfat_secret_phase2c_cf_token_1234567890'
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
          accountName: `AI-Account-${cfAccountId.slice(0, 6)}`,
          cfAccountId,
          apiToken: token,
        }),
      }),
      ctx.env
    );
    expect(res.status).toBe(201);
    const data = (await res.json()) as { account: { id: string } };
    return data.account.id;
  }

  async function createOrgMemberWithRole(
    ctx: ReturnType<typeof createTestEnv>,
    organizationId: string,
    role: 'viewer' | 'operator' | 'developer' | 'org_admin'
  ) {
    const email = `${role}-${Math.random().toString(36).slice(2)}@example.com`;
    const password = 'MemberPassword123!';
    const userId = crypto.randomUUID();
    const now = new Date().toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO users (id, email, full_name, password_hash, email_verified, email_verified_at, created_at, updated_at)
       VALUES (?, ?, ?, ?, 1, ?, ?, ?)`
    )
      .bind(userId, email, `Test ${role}`, hashPasswordArgon2id(password), now, now, now)
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at)
       VALUES (?, ?, ?, ?, '{}', ?, ?)`
    )
      .bind(crypto.randomUUID(), organizationId, userId, role, now, now)
      .run();

    const loginRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password }),
      }),
      ctx.env
    );
    expect(loginRes.status).toBe(200);
    const cookie = loginRes.headers.get('set-cookie') || '';
    const sessionMatch = cookie.match(/wm_session=([^;]+)/);
    const sessionToken = sessionMatch ? decodeURIComponent(sessionMatch[1]) : '';
    const body = (await loginRes.json()) as { csrfToken: string };
    return { userId, email, sessionToken, csrfToken: body.csrfToken };
  }

  function createAiCloudflareHarness(options?: {
    denyWorkersAi?: boolean;
    denyGatewayLogs?: boolean;
    omitLogTokensAndCost?: boolean;
    timeoutGatewayRun?: boolean;
    leakSecretInUpstreamError?: string;
    openaiVerifyStatus?: number;
  }) {
    const cfAcctA = 'aa'.repeat(16);
    const cfAcctB = 'bb'.repeat(16);

    const gateways = new Map<string, Record<string, unknown>>([
      [
        'prod-gw',
        {
          id: 'prod-gw',
          account_id: cfAcctA,
          collect_logs: true,
          cache_invalidate_on_update: true,
          cache_ttl: 300,
          rate_limiting_interval: 60,
          rate_limiting_limit: 50,
          rate_limiting_technique: 'sliding',
          authentication: true,
          created_at: '2026-01-01T00:00:00Z',
          modified_at: '2026-01-02T00:00:00Z',
        },
      ],
    ]);

    const zones = new Map<string, { id: string; name: string; status: string; account: { id: string; name: string } }>([
      ['zone-a1', { id: 'zone-a1', name: 'example.com', status: 'active', account: { id: cfAcctA, name: 'AI Acct A' } }],
    ]);

    const dnsRecords: Array<Record<string, unknown>> = [];
    let customWafRules: Array<Record<string, unknown>> = [];
    const gatewayRunCalls: Array<{ url: string; headers: Record<string, string>; body: unknown }> = [];
    const dnsCreateCalls: Array<Record<string, unknown>> = [];

    const modelsCatalog = [
      {
        id: 'model-llama3',
        name: '@cf/meta/llama-3.1-8b-instruct',
        description: 'Llama 3.1 8B Instruct',
        task: { name: 'Text Generation', description: 'Generate text' },
        properties: [{ property_id: 'context_window', value: 8192 }],
      },
      {
        id: 'model-bge',
        name: '@cf/baai/bge-base-en-v1.5',
        description: 'BGE Base English Embeddings',
        task: { name: 'Text Embeddings', description: 'Compute vector embeddings' },
        properties: [{ property_id: 'dimensions', value: 768 }],
      },
      {
        id: 'model-sdxl',
        name: '@cf/stabilityai/stable-diffusion-xl-base-1.0',
        description: 'SDXL Image Generation',
        task: { name: 'Text-to-Image', description: 'Generate images' },
        properties: [],
      },
    ];

    const nowMs = Date.now();
    const rawLogs = [
      {
        id: 'log-1',
        created_at: new Date(nowMs - 30 * 60 * 1000).toISOString(),
        provider: 'workers-ai',
        model: '@cf/meta/llama-3.1-8b-instruct',
        success: true,
        cached: false,
        duration: 210,
        status_code: 200,
        ...(options?.omitLogTokensAndCost ? {} : { tokens_in: 120, tokens_out: 80, cost: 0.0002 }),
      },
      {
        id: 'log-2',
        created_at: new Date(nowMs - 20 * 60 * 1000).toISOString(),
        provider: 'openai',
        model: 'gpt-4o-mini',
        success: true,
        cached: true,
        duration: 45,
        status_code: 200,
        ...(options?.omitLogTokensAndCost ? {} : { tokens_in: 50, tokens_out: 25, cost: 0.0001 }),
      },
      {
        id: 'log-3',
        created_at: new Date(nowMs - 10 * 60 * 1000).toISOString(),
        provider: 'openai',
        model: 'gpt-4o-mini',
        success: false,
        cached: false,
        duration: 920,
        status_code: 429,
        ...(options?.omitLogTokensAndCost ? {} : { tokens_in: 40, tokens_out: 0, cost: 0 }),
      },
    ];

    const jsonRes = (body: unknown, status = 200, extraHeaders?: Record<string, string>) =>
      new Response(JSON.stringify(body), {
        status,
        headers: { 'Content-Type': 'application/json', ...(extraHeaders || {}) },
      });

    const fetchImpl: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const parsedUrl = new URL(url);
      const pathname = parsedUrl.pathname;
      const method = (init?.method || 'GET').toUpperCase();

      let bodyObj: Record<string, unknown> | null = null;
      if (init?.body && typeof init.body === 'string') {
        try {
          bodyObj = JSON.parse(init.body) as Record<string, unknown>;
        } catch {
          bodyObj = null;
        }
      }

      if (url.includes('/user/tokens/verify')) {
        return jsonRes({ success: true, errors: [], result: { id: 'tok-ai', status: 'active' } });
      }

      const acctMatch = pathname.match(/\/accounts\/([a-f0-9]{32})$/);
      if (acctMatch && method === 'GET') {
        return jsonRes({ success: true, errors: [], result: { id: acctMatch[1], name: 'AI Acct' } });
      }

      if (pathname.endsWith('/workers/scripts') && method === 'GET') {
        return jsonRes({ success: true, errors: [], result: [] });
      }

      if (pathname.endsWith('/workers/subdomain') && method === 'GET') {
        return jsonRes({ success: true, errors: [], result: { subdomain: 'clareos-ai-test' } });
      }

      // Workers AI Models Search & Schema
      if (pathname.endsWith('/ai/models/search') && method === 'GET') {
        if (options?.denyWorkersAi) {
          return jsonRes(
            {
              success: false,
              errors: [{ code: 10000, message: 'Authentication error: Workers AI Read permission required' }],
            },
            403
          );
        }
        const search = (parsedUrl.searchParams.get('search') || '').toLowerCase();
        const task = (parsedUrl.searchParams.get('task') || '').toLowerCase();
        const filtered = modelsCatalog.filter((m) => {
          if (search && !m.name.toLowerCase().includes(search) && !m.description.toLowerCase().includes(search)) {
            return false;
          }
          if (task && m.task.name.toLowerCase() !== task) {
            return false;
          }
          return true;
        });
        return jsonRes({
          success: true,
          errors: [],
          result: filtered,
          result_info: { count: filtered.length, total_count: filtered.length, page: 1, per_page: 100, total_pages: 1 },
        });
      }

      if (pathname.endsWith('/ai/models/schema') && method === 'GET') {
        const model = parsedUrl.searchParams.get('model') || '';
        const found = modelsCatalog.find((m) => m.name === model);
        if (!found) {
          return jsonRes({ success: false, errors: [{ code: 7000, message: 'No such model' }] }, 404);
        }
        return jsonRes({
          success: true,
          errors: [],
          result: {
            input: { type: 'object', properties: { prompt: { type: 'string' } } },
            output: { type: 'object', properties: { response: { type: 'string' } } },
          },
        });
      }

      // Direct Workers AI Run
      if (pathname.includes('/ai/run/') && method === 'POST') {
        if (options?.leakSecretInUpstreamError) {
          return jsonRes(
            {
              success: false,
              errors: [{ code: 9109, message: `Upstream error with Bearer ${options.leakSecretInUpstreamError}` }],
            },
            403
          );
        }
        return jsonRes({
          success: true,
          errors: [],
          result: {
            response: 'Workers AI direct response OK',
            usage: { prompt_tokens: 12, completion_tokens: 8, total_tokens: 20 },
          },
        });
      }

      // AI Gateway CRUD
      if (pathname.endsWith('/ai-gateway/gateways')) {
        if (method === 'GET') {
          return jsonRes({ success: true, errors: [], result: Array.from(gateways.values()) });
        }
        if (method === 'POST') {
          const id = String(bodyObj?.id || '');
          const record: Record<string, unknown> = {
            id,
            account_id: cfAcctA,
            collect_logs: bodyObj?.collect_logs ?? true,
            cache_invalidate_on_update: bodyObj?.cache_invalidate_on_update ?? true,
            cache_ttl: bodyObj?.cache_ttl ?? 0,
            rate_limiting_interval: bodyObj?.rate_limiting_interval ?? 0,
            rate_limiting_limit: bodyObj?.rate_limiting_limit ?? 0,
            rate_limiting_technique: bodyObj?.rate_limiting_technique ?? 'fixed',
            authentication: bodyObj?.authentication ?? false,
            created_at: new Date().toISOString(),
            modified_at: new Date().toISOString(),
          };
          gateways.set(id, record);
          return jsonRes({ success: true, errors: [], result: record });
        }
      }

      const gwItemMatch = pathname.match(/\/ai-gateway\/gateways\/([^/]+)$/);
      if (gwItemMatch) {
        const gwId = decodeURIComponent(gwItemMatch[1]);
        if (method === 'GET') {
          const gw = gateways.get(gwId);
          if (!gw) {
            return jsonRes({ success: false, errors: [{ code: 7003, message: 'Gateway not found' }] }, 404);
          }
          return jsonRes({ success: true, errors: [], result: gw });
        }
        if (method === 'PUT') {
          const existing = gateways.get(gwId) || { id: gwId };
          const updated = {
            ...existing,
            ...bodyObj,
            id: gwId,
            modified_at: new Date().toISOString(),
          };
          gateways.set(gwId, updated);
          return jsonRes({ success: true, errors: [], result: updated });
        }
        if (method === 'DELETE') {
          gateways.delete(gwId);
          return jsonRes({ success: true, errors: [], result: { id: gwId } });
        }
      }

      // AI Gateway Logs
      const gwLogsMatch = pathname.match(/\/ai-gateway\/gateways\/([^/]+)\/logs$/);
      if (gwLogsMatch && method === 'GET') {
        if (options?.denyGatewayLogs) {
          return jsonRes(
            { success: false, errors: [{ code: 10000, message: 'AI Gateway Read permission denied' }] },
            403
          );
        }
        return jsonRes({
          success: true,
          errors: [],
          result: rawLogs,
          result_info: { count: rawLogs.length, page: 1, per_page: 50 },
        });
      }

      // AI Gateway Runtime Inference (gateway.ai.cloudflare.com)
      if (parsedUrl.hostname === 'gateway.ai.cloudflare.com' && method === 'POST') {
        if (options?.timeoutGatewayRun) {
          return new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () => {
              const err = new Error('The operation was aborted');
              err.name = 'AbortError';
              reject(err);
            });
          });
        }
        const headersRec: Record<string, string> = {};
        if (init?.headers) {
          new Headers(init.headers).forEach((v, k) => {
            headersRec[k.toLowerCase()] = v;
          });
        }
        gatewayRunCalls.push({ url, headers: headersRec, body: bodyObj });

        if (options?.leakSecretInUpstreamError) {
          return jsonRes(
            {
              error: {
                message: `Provider failed with key ${options.leakSecretInUpstreamError} and Bearer ${options.leakSecretInUpstreamError}`,
              },
            },
            401
          );
        }

        if (pathname.includes('/openai/')) {
          return jsonRes(
            {
              id: 'chatcmpl-1',
              choices: [{ message: { role: 'assistant', content: 'OpenAI via Gateway OK' } }],
              usage: { prompt_tokens: 14, completion_tokens: 6, total_tokens: 20 },
            },
            200,
            { 'cf-aig-cache-status': 'MISS' }
          );
        }
        return jsonRes(
          {
            success: true,
            result: {
              response: 'Workers AI via Gateway OK',
              usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 },
            },
          },
          200,
          { 'cf-aig-cache-status': 'HIT' }
        );
      }

      // OpenAI & Google AI Studio provider verify endpoints
      if (parsedUrl.hostname === 'api.openai.com' && pathname === '/v1/models') {
        const status = options?.openaiVerifyStatus ?? 200;
        if (status >= 400) {
          return jsonRes({ error: { message: 'Incorrect API key provided' } }, status);
        }
        return jsonRes({ object: 'list', data: [{ id: 'gpt-4o-mini' }] }, 200);
      }

      if (parsedUrl.hostname === 'generativelanguage.googleapis.com' && pathname === '/v1beta/models') {
        return jsonRes({ models: [{ name: 'models/gemini-2.5-flash' }] }, 200);
      }

      // Zones, DNS & WAF endpoints for Workflow Advisor tests
      if (pathname.endsWith('/zones/zone-a1') && method === 'GET') {
        return jsonRes({ success: true, errors: [], result: zones.get('zone-a1') });
      }
      if (pathname.endsWith('/zones/zone-a1/dns_records')) {
        if (method === 'GET') {
          return jsonRes({ success: true, errors: [], result: dnsRecords, result_info: { total_pages: 1 } });
        }
        if (method === 'POST') {
          const created = { id: `rec-${dnsRecords.length + 1}`, ...(bodyObj || {}) };
          dnsRecords.push(created);
          dnsCreateCalls.push(created);
          return jsonRes({ success: true, errors: [], result: created });
        }
      }
      if (pathname.endsWith('/zones/zone-a1/rulesets/phases/http_request_firewall_custom/entrypoint')) {
        if (method === 'GET') {
          return jsonRes({
            success: true,
            errors: [],
            result: { id: 'rs-custom-1', phase: 'http_request_firewall_custom', rules: customWafRules },
          });
        }
        if (method === 'PUT') {
          customWafRules = Array.isArray(bodyObj?.rules) ? (bodyObj.rules as Array<Record<string, unknown>>) : [];
          return jsonRes({
            success: true,
            errors: [],
            result: { id: 'rs-custom-1', phase: 'http_request_firewall_custom', rules: customWafRules },
          });
        }
      }

      return jsonRes({ success: false, errors: [{ message: `Unhandled mock ${method} ${url}` }] }, 404);
    };

    return {
      cfAcctA,
      cfAcctB,
      gateways,
      dnsRecords,
      dnsCreateCalls,
      gatewayRunCalls,
      fetchImpl,
    };
  }

  it('checks Workers AI availability, discovers live model catalog & task categories, inspects schema, and diagnoses 403 restrictions', async () => {
    const harness = createAiCloudflareHarness();
    const ctx = createTestEnv(harness.fetchImpl);
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env);
    const accountId = await seedVerifiedAccount(ctx, admin, harness.cfAcctA);

    const availRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/availability`, {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(availRes.status).toBe(200);
    const availData = (await availRes.json()) as { availability: { available: boolean; status: string } };
    expect(availData.availability.available).toBe(true);
    expect(availData.availability.status).toBe('available');

    const modelsRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/models`, {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(modelsRes.status).toBe(200);
    const modelsData = (await modelsRes.json()) as {
      available: boolean;
      models: Array<{ name: string; taskName: string }>;
      taskCategories: Array<{ name: string; count: number }>;
    };
    expect(modelsData.available).toBe(true);
    expect(modelsData.models.map((m) => m.name)).toContain('@cf/meta/llama-3.1-8b-instruct');
    expect(modelsData.taskCategories.map((c) => c.name)).toEqual(
      expect.arrayContaining(['Text Generation', 'Text Embeddings', 'Text-to-Image'])
    );

    const detailRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/ai/cloudflare/${accountId}/models/detail?model=${encodeURIComponent(
          '@cf/meta/llama-3.1-8b-instruct'
        )}`,
        { headers: { Cookie: `wm_session=${admin.sessionToken}` } }
      ),
      ctx.env
    );
    expect(detailRes.status).toBe(200);
    const detailData = (await detailRes.json()) as { available: boolean; schema: Record<string, unknown> | null };
    expect(detailData.available).toBe(true);
    expect(detailData.schema).toBeTruthy();

    // Unavailable / missing model returns graceful available: false
    const missingDetailRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/ai/cloudflare/${accountId}/models/detail?model=${encodeURIComponent(
          '@cf/unknown/does-not-exist'
        )}`,
        { headers: { Cookie: `wm_session=${admin.sessionToken}` } }
      ),
      ctx.env
    );
    expect(missingDetailRes.status).toBe(200);
    const missingData = (await missingDetailRes.json()) as { available: boolean; unavailableReason: string | null };
    expect(missingData.available).toBe(false);
    expect(missingData.unavailableReason).toBeTruthy();

    // Permission-denied account reports permission_denied clearly
    const deniedHarness = createAiCloudflareHarness({ denyWorkersAi: true });
    const deniedCtx = createTestEnv(deniedHarness.fetchImpl);
    cleanups.push(deniedCtx.cleanup);
    const deniedAdmin = await registerTestUser(deniedCtx.app, deniedCtx.env);
    const deniedAcctId = await seedVerifiedAccount(deniedCtx, deniedAdmin, deniedHarness.cfAcctA);

    const deniedAvailRes = await deniedCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${deniedAcctId}/availability`, {
        headers: { Cookie: `wm_session=${deniedAdmin.sessionToken}` },
      }),
      deniedCtx.env
    );
    expect(deniedAvailRes.status).toBe(200);
    const deniedAvail = (await deniedAvailRes.json()) as {
      availability: { available: boolean; status: string; permissionsHint: string | null };
    };
    expect(deniedAvail.availability.available).toBe(false);
    expect(deniedAvail.availability.status).toBe('permission_denied');
    expect(deniedAvail.availability.permissionsHint).toMatch(/Workers AI/i);
  });

  it('manages AI Gateways with saved_only vs applied sync status, non-destructive updates, drift detection, and confirmed deletion', async () => {
    const harness = createAiCloudflareHarness();
    const ctx = createTestEnv(harness.fetchImpl);
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env);
    const accountId = await seedVerifiedAccount(ctx, admin, harness.cfAcctA);

    // Non-destructive update on existing prod-gw preserves rate_limiting_technique='sliding' & collect_logs=true
    const putRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/gateways/prod-gw`, {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ cacheTtl: 900, applyToCloudflare: true }),
      }),
      ctx.env
    );
    expect(putRes.status).toBe(200);
    const updatedRemote = harness.gateways.get('prod-gw');
    expect(updatedRemote?.cache_ttl).toBe(900);
    expect(updatedRemote?.rate_limiting_technique).toBe('sliding');
    expect(updatedRemote?.rate_limiting_limit).toBe(50);
    expect(updatedRemote?.collect_logs).toBe(true);

    // Simulate external drift in Cloudflare
    harness.gateways.set('prod-gw', { ...updatedRemote, cache_ttl: 120 });
    const driftDetailRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/gateways/prod-gw`, {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(driftDetailRes.status).toBe(200);
    const driftDetail = (await driftDetailRes.json()) as { gateway: { syncStatus: string } };
    expect(driftDetail.gateway.syncStatus).toBe('drift');

    // Create draft gateway (saved_only) without applying to Cloudflare yet
    const draftRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/gateways`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          id: 'staging-gw',
          collectLogs: true,
          cacheTtl: 600,
          applyToCloudflare: false,
        }),
      }),
      ctx.env
    );
    expect(draftRes.status).toBe(201);
    const draftData = (await draftRes.json()) as { managedGateway: { syncStatus: string } };
    expect(draftData.managedGateway.syncStatus).toBe('saved_only');
    expect(harness.gateways.has('staging-gw')).toBe(false);

    // Explicit sync pushes staging-gw to Cloudflare and marks applied
    const syncRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/gateways/staging-gw/sync`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
        },
      }),
      ctx.env
    );
    expect(syncRes.status).toBe(200);
    const syncData = (await syncRes.json()) as { managedGateway: { syncStatus: string } };
    expect(syncData.managedGateway.syncStatus).toBe('applied');
    expect(harness.gateways.has('staging-gw')).toBe(true);

    // Deletion requires confirm: true
    const unconfirmedDel = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/gateways/staging-gw`, {
        method: 'DELETE',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ confirm: false }),
      }),
      ctx.env
    );
    expect(unconfirmedDel.status).toBe(400);
    expect(harness.gateways.has('staging-gw')).toBe(true);

    const confirmedDel = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/gateways/staging-gw`, {
        method: 'DELETE',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ confirm: true }),
      }),
      ctx.env
    );
    expect(confirmedDel.status).toBe(200);
    expect(harness.gateways.has('staging-gw')).toBe(false);
  });

  it('encrypts provider credentials at rest, rejects SSRF baseUrls, rotates, verifies, and never leaks raw secrets', async () => {
    const harness = createAiCloudflareHarness({ openaiVerifyStatus: 200 });
    const ctx = createTestEnv(harness.fetchImpl);
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env);
    const accountId = await seedVerifiedAccount(ctx, admin, harness.cfAcctA);

    const rawSecret = 'sk-proj-supersecret_openai_key_99887766';

    // Reject loopback/metadata SSRF baseUrl
    const ssrfRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/providers`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          provider: 'custom',
          label: 'Local Ollama SSRF',
          secret: rawSecret,
          baseUrl: 'http://169.254.169.254/latest/meta-data',
        }),
      }),
      ctx.env
    );
    expect(ssrfRes.status).toBe(400);

    // Create OpenAI credential
    const createRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/providers`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          provider: 'openai',
          label: 'Primary OpenAI Key',
          secret: rawSecret,
          gatewayId: 'prod-gw',
        }),
      }),
      ctx.env
    );
    expect(createRes.status).toBe(201);
    const createText = await createRes.text();
    expect(createText).not.toContain(rawSecret);
    const created = JSON.parse(createText) as {
      credential: { id: string; provider: string; configured: boolean; lastVerifyStatus: string };
    };
    expect(created.credential.configured).toBe(true);
    expect(created.credential.lastVerifyStatus).toBe('unverified');

    // Confirm D1 stores AES-GCM ciphertext + IV and zero plaintext secret
    const dbRow = await ctx.env.DB.prepare(
      `SELECT encrypted_secret, secret_iv FROM ai_provider_credentials WHERE id = ?`
    )
      .bind(created.credential.id)
      .first<{ encrypted_secret: string; secret_iv: string }>();
    expect(dbRow?.encrypted_secret).toBeTruthy();
    expect(dbRow?.secret_iv).toBeTruthy();
    expect(dbRow?.encrypted_secret).not.toContain(rawSecret);

    // Verify OpenAI credential
    const verifyRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/ai/cloudflare/${accountId}/providers/${created.credential.id}/verify`,
        {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
          },
        }
      ),
      ctx.env
    );
    expect(verifyRes.status).toBe(200);
    const verifyData = (await verifyRes.json()) as { credential: { lastVerifyStatus: string } };
    expect(verifyData.credential.lastVerifyStatus).toBe('verified');

    // Rotate secret
    const rotatedSecret = 'sk-proj-rotated_openai_key_1122334455';
    const rotateRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/ai/cloudflare/${accountId}/providers/${created.credential.id}`,
        {
          method: 'PUT',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            provider: 'openai',
            label: 'Primary OpenAI Key (Rotated)',
            secret: rotatedSecret,
            gatewayId: 'prod-gw',
          }),
        }
      ),
      ctx.env
    );
    expect(rotateRes.status).toBe(200);
    const rotateText = await rotateRes.text();
    expect(rotateText).not.toContain(rotatedSecret);

    // Delete requires confirm: true
    const unconfirmedDel = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/ai/cloudflare/${accountId}/providers/${created.credential.id}`,
        {
          method: 'DELETE',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ confirm: false }),
        }
      ),
      ctx.env
    );
    expect(unconfirmedDel.status).toBe(400);

    const confirmedDel = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/ai/cloudflare/${accountId}/providers/${created.credential.id}`,
        {
          method: 'DELETE',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ confirm: true }),
        }
      ),
      ctx.env
    );
    expect(confirmedDel.status).toBe(200);
  });

  it('aggregates AI Gateway analytics accurately without inventing missing tokens or cost, and reports unavailable telemetry honestly', async () => {
    const harness = createAiCloudflareHarness({ omitLogTokensAndCost: true });
    const ctx = createTestEnv(harness.fetchImpl);
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env);
    const accountId = await seedVerifiedAccount(ctx, admin, harness.cfAcctA);

    const res = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/ai/cloudflare/${accountId}/gateways/prod-gw/analytics?hours=24`,
        { headers: { Cookie: `wm_session=${admin.sessionToken}` } }
      ),
      ctx.env
    );
    expect(res.status).toBe(200);
    const data = (await res.json()) as {
      analytics: {
        logsAvailable: boolean;
        metrics: {
          requestCount: number;
          successCount: number;
          failureCount: number;
          cacheHits: number;
          tokenMetricsAvailable: boolean;
          costMetricsAvailable: boolean;
          totalTokens: number | null;
          estimatedCostUsd: number | null;
        };
        byProvider: Array<{ provider: string; requests: number }>;
      };
    };

    expect(data.analytics.logsAvailable).toBe(true);
    expect(data.analytics.metrics.requestCount).toBe(3);
    expect(data.analytics.metrics.successCount).toBe(2);
    expect(data.analytics.metrics.failureCount).toBe(1);
    expect(data.analytics.metrics.cacheHits).toBe(1);
    expect(data.analytics.metrics.tokenMetricsAvailable).toBe(false);
    expect(data.analytics.metrics.costMetricsAvailable).toBe(false);
    expect(data.analytics.metrics.totalTokens).toBeNull();
    expect(data.analytics.metrics.estimatedCostUsd).toBeNull();
    expect(data.analytics.byProvider.find((p) => p.provider === 'openai')?.requests).toBe(2);

    // When logs API returns 403 -> logsAvailable: false with reason
    const deniedHarness = createAiCloudflareHarness({ denyGatewayLogs: true });
    const deniedCtx = createTestEnv(deniedHarness.fetchImpl);
    cleanups.push(deniedCtx.cleanup);
    const deniedAdmin = await registerTestUser(deniedCtx.app, deniedCtx.env);
    const deniedAcctId = await seedVerifiedAccount(deniedCtx, deniedAdmin, deniedHarness.cfAcctA);

    const unavailRes = await deniedCtx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/ai/cloudflare/${deniedAcctId}/gateways/prod-gw/analytics?hours=24`,
        { headers: { Cookie: `wm_session=${deniedAdmin.sessionToken}` } }
      ),
      deniedCtx.env
    );
    expect(unavailRes.status).toBe(200);
    const unavailData = (await unavailRes.json()) as {
      analytics: { logsAvailable: boolean; unavailableReason: string | null };
    };
    expect(unavailData.analytics.logsAvailable).toBe(false);
    expect(unavailData.analytics.unavailableReason).toBeTruthy();
  });

  it('enforces playground size cap (413), daily quota (429), timeout (504), server-side secret usage, and audit logging', async () => {
    const harness = createAiCloudflareHarness();
    const ctx = createTestEnv(harness.fetchImpl);
    ctx.env.AI_DAILY_ORG_REQUEST_LIMIT = '2';
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env);
    const accountId = await seedVerifiedAccount(ctx, admin, harness.cfAcctA);

    const openaiKey = 'sk-proj-playground_secret_key_5544332211';
    const credRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/providers`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          provider: 'openai',
          label: 'Playground Key',
          secret: openaiKey,
          gatewayId: 'prod-gw',
        }),
      }),
      ctx.env
    );
    expect(credRes.status).toBe(201);

    // 1. Oversized input (> 32 KB) -> 413
    const hugeRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/playground/run`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          provider: 'workers-ai',
          model: '@cf/meta/llama-3.1-8b-instruct',
          input: { prompt: 'x'.repeat(35_000) },
        }),
      }),
      ctx.env
    );
    expect(hugeRes.status).toBe(413);

    // 2. Execute OpenAI through AI Gateway using server-side decrypted key
    const gwRunRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/playground/run`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          gatewayId: 'prod-gw',
          provider: 'openai',
          model: 'gpt-4o-mini',
          input: { messages: [{ role: 'user', content: 'Say hi' }] },
        }),
      }),
      ctx.env
    );
    expect(gwRunRes.status).toBe(200);
    const gwRunText = await gwRunRes.text();
    expect(gwRunText).not.toContain(openaiKey);
    const gwRunData = JSON.parse(gwRunText) as { routeMode: string; cacheStatus: string | null };
    expect(gwRunData.routeMode).toBe('ai_gateway_provider');
    expect(gwRunData.cacheStatus).toBe('MISS');
    expect(harness.gatewayRunCalls[0]?.headers.authorization).toBe(`Bearer ${openaiKey}`);

    // 3. Second request succeeds; third request hits daily org quota -> 429
    const directRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/playground/run`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          provider: 'workers-ai',
          model: '@cf/meta/llama-3.1-8b-instruct',
          input: { prompt: 'Hello' },
        }),
      }),
      ctx.env
    );
    expect(directRes.status).toBe(200);

    const quotaRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/playground/run`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          provider: 'workers-ai',
          model: '@cf/meta/llama-3.1-8b-instruct',
          input: { prompt: 'Third request over limit' },
        }),
      }),
      ctx.env
    );
    expect(quotaRes.status).toBe(429);

    // 4. Verify audit log entry exists and never stores secrets
    const auditRows = await ctx.env.DB.prepare(
      `SELECT action, details_json FROM audit_logs WHERE organization_id = ? AND action = 'ai.playground.executed'`
    )
      .bind(admin.user.organizationId)
      .all<{ action: string; details_json: string }>();
    expect((auditRows.results || []).length).toBe(2);
    expect(JSON.stringify(auditRows.results)).not.toContain(openaiKey);

    // 5. Timeout triggers 504
    const slowHarness = createAiCloudflareHarness({ timeoutGatewayRun: true });
    const slowCtx = createTestEnv(slowHarness.fetchImpl);
    cleanups.push(slowCtx.cleanup);
    const slowAdmin = await registerTestUser(slowCtx.app, slowCtx.env);
    const slowAcctId = await seedVerifiedAccount(slowCtx, slowAdmin, slowHarness.cfAcctA);

    const timeoutRes = await slowCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${slowAcctId}/playground/run`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${slowAdmin.sessionToken}`,
          'X-CSRF-Token': slowAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          gatewayId: 'prod-gw',
          provider: 'workers-ai',
          model: '@cf/meta/llama-3.1-8b-instruct',
          input: { prompt: 'Hang' },
          timeoutMs: 2000,
        }),
      }),
      slowCtx.env
    );
    expect(timeoutRes.status).toBe(504);
  }, 15_000);

  it('enforces organization isolation, RBAC boundaries, and secret redaction on upstream errors', async () => {
    const leakedSecret = 'sk-proj-upstream_error_secret_1234567890';
    const harness = createAiCloudflareHarness({ leakSecretInUpstreamError: leakedSecret });
    const ctx = createTestEnv(harness.fetchImpl);
    cleanups.push(ctx.cleanup);

    const orgAAdmin = await registerTestUser(ctx.app, ctx.env);
    const accountA = await seedVerifiedAccount(ctx, orgAAdmin, harness.cfAcctA);

    // Different org user gets 404 when targeting Org A account
    const orgBAdmin = await registerTestUser(ctx.app, ctx.env);
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1 WHERE id = ?`).bind(orgBAdmin.user.id).run();
    const crossOrgRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountA}/overview`, {
        headers: { Cookie: `wm_session=${orgBAdmin.sessionToken}` },
      }),
      ctx.env
    );
    expect(crossOrgRes.status).toBe(404);

    // Viewer cannot access AI routes (403)
    const viewer = await createOrgMemberWithRole(ctx, orgAAdmin.user.organizationId, 'viewer');
    const viewerRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountA}/overview`, {
        headers: { Cookie: `wm_session=${viewer.sessionToken}` },
      }),
      ctx.env
    );
    expect(viewerRes.status).toBe(403);

    // Operator can read AI models & run playground, but cannot mutate gateways (requires resources.write)
    const operator = await createOrgMemberWithRole(ctx, orgAAdmin.user.organizationId, 'operator');
    const opModelsRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountA}/models`, {
        headers: { Cookie: `wm_session=${operator.sessionToken}` },
      }),
      ctx.env
    );
    expect(opModelsRes.status).toBe(200);

    const opCreateGwRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountA}/gateways`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${operator.sessionToken}`,
          'X-CSRF-Token': operator.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ id: 'op-gw' }),
      }),
      ctx.env
    );
    expect(opCreateGwRes.status).toBe(403);

    // Upstream error redacts leaked token / API key
    const leakedErrRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountA}/playground/run`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgAAdmin.sessionToken}`,
          'X-CSRF-Token': orgAAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          gatewayId: 'prod-gw',
          provider: 'workers-ai',
          model: '@cf/meta/llama-3.1-8b-instruct',
          input: { prompt: 'Trigger error' },
        }),
      }),
      ctx.env
    );
    expect(leakedErrRes.status).toBe(401);
    const leakedBody = await leakedErrRes.text();
    expect(leakedBody).not.toContain(leakedSecret);
    expect(leakedBody).toContain('[REDACTED');
  });

  it('validates AI workflow proposals deterministically, blocks unsafe AI suggestions, enforces RBAC & explicit confirmation, and prevents replay', async () => {
    const harness = createAiCloudflareHarness();
    const ctx = createTestEnv(harness.fetchImpl);
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env);
    const accountA = await seedVerifiedAccount(ctx, admin, harness.cfAcctA);
    const developer = await createOrgMemberWithRole(ctx, admin.user.organizationId, 'developer');

    // 1. Unsafe AI proposal: DNS A record targeting loopback 127.0.0.1 is rejected by deterministic backend validator
    const unsafeDnsRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/ai/workflows/diagnose-and-propose', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          domain: 'dns',
          question: 'Point api.example.com to 127.0.0.1',
          accountId: accountA,
          zoneId: 'zone-a1',
          candidateProposal: {
            actionType: 'create_dns_record',
            title: 'Create unsafe loopback A record',
            summary: 'Points api.example.com to 127.0.0.1',
            target: { accountId: accountA, zoneId: 'zone-a1' },
            parameters: { type: 'A', name: 'api', content: '127.0.0.1', proxied: false, ttl: 1 },
          },
        }),
      }),
      ctx.env
    );
    expect(unsafeDnsRes.status).toBe(200);
    const unsafeDnsData = (await unsafeDnsRes.json()) as {
      proposal: { id: string; validationStatus: string; validationErrors: string[] };
    };
    expect(unsafeDnsData.proposal.validationStatus).toBe('invalid');
    expect(unsafeDnsData.proposal.validationErrors.length).toBeGreaterThan(0);

    // Attempting to execute an invalid proposal is blocked even with confirm: true
    const execInvalidRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/ai/workflows/proposals/${unsafeDnsData.proposal.id}/confirm`,
        {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ confirm: true }),
        }
      ),
      ctx.env
    );
    expect(execInvalidRes.status).toBe(400);
    expect(harness.dnsCreateCalls).toHaveLength(0);

    // 2. Valid DNS proposal requires confirm: true, executes once, and prevents replay
    const validDnsRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/ai/workflows/diagnose-and-propose', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${developer.sessionToken}`,
          'X-CSRF-Token': developer.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          domain: 'dns',
          question: 'Point api.example.com to 93.184.216.34 proxied',
          accountId: accountA,
          zoneId: 'zone-a1',
          candidateProposal: {
            actionType: 'create_dns_record',
            title: 'Create proxied api A record',
            summary: 'Points api.example.com to origin 93.184.216.34',
            target: { accountId: accountA, zoneId: 'zone-a1' },
            parameters: { type: 'A', name: 'api', content: '93.184.216.34', proxied: true, ttl: 1 },
          },
        }),
      }),
      ctx.env
    );
    expect(validDnsRes.status).toBe(200);
    const validDnsData = (await validDnsRes.json()) as {
      proposal: { id: string; validationStatus: string };
    };
    expect(validDnsData.proposal.validationStatus).toBe('valid');

    const unconfirmedExec = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/ai/workflows/proposals/${validDnsData.proposal.id}/confirm`,
        {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${developer.sessionToken}`,
            'X-CSRF-Token': developer.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ confirm: false }),
        }
      ),
      ctx.env
    );
    expect(unconfirmedExec.status).toBe(400);
    expect(harness.dnsCreateCalls).toHaveLength(0);

    const confirmedExec = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/ai/workflows/proposals/${validDnsData.proposal.id}/confirm`,
        {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${developer.sessionToken}`,
            'X-CSRF-Token': developer.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ confirm: true }),
        }
      ),
      ctx.env
    );
    expect(confirmedExec.status).toBe(200);
    const confirmedData = (await confirmedExec.json()) as { proposal: { status: string } };
    expect(confirmedData.proposal.status).toBe('executed');
    expect(harness.dnsCreateCalls).toHaveLength(1);

    // Replay returns 409
    const replayExec = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/ai/workflows/proposals/${validDnsData.proposal.id}/confirm`,
        {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${developer.sessionToken}`,
            'X-CSRF-Token': developer.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ confirm: true }),
        }
      ),
      ctx.env
    );
    expect(replayExec.status).toBe(409);

    // 3. Security WAF proposal: developer lacks security.manage -> 403; org_admin executes -> 200
    const wafProposalRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/ai/workflows/diagnose-and-propose', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${developer.sessionToken}`,
          'X-CSRF-Token': developer.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          domain: 'security',
          question: 'Challenge abusive wp-login POSTs',
          accountId: accountA,
          zoneId: 'zone-a1',
          candidateProposal: {
            actionType: 'create_waf_custom_rule',
            title: 'Challenge /wp-login.php',
            summary: 'Adds managed challenge on /wp-login.php',
            target: { accountId: accountA, zoneId: 'zone-a1' },
            parameters: {
              expression: '(http.request.uri.path eq "/wp-login.php")',
              action: 'managed_challenge',
              description: 'Protect login',
              enabled: true,
            },
          },
        }),
      }),
      ctx.env
    );
    expect(wafProposalRes.status).toBe(200);
    const wafProposalData = (await wafProposalRes.json()) as {
      proposal: { id: string; validationStatus: string; requiredPermission: string };
    };
    expect(wafProposalData.proposal.validationStatus).toBe('valid');
    expect(wafProposalData.proposal.requiredPermission).toBe('security.manage');

    const devConfirmWaf = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/ai/workflows/proposals/${wafProposalData.proposal.id}/confirm`,
        {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${developer.sessionToken}`,
            'X-CSRF-Token': developer.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ confirm: true }),
        }
      ),
      ctx.env
    );
    expect(devConfirmWaf.status).toBe(403);

    const adminConfirmWaf = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/ai/workflows/proposals/${wafProposalData.proposal.id}/confirm`,
        {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ confirm: true }),
        }
      ),
      ctx.env
    );
    expect(adminConfirmWaf.status).toBe(200);

    // 4. Reject flow marks proposal rejected and blocks confirmation
    const rejectTargetRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/ai/workflows/diagnose-and-propose', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          domain: 'ai_gateway',
          question: 'Raise gateway cache TTL',
          accountId: accountA,
          gatewayId: 'prod-gw',
          candidateProposal: {
            actionType: 'update_ai_gateway',
            title: 'Set cache TTL to 1800s',
            summary: 'Updates prod-gw cache TTL',
            target: { accountId: accountA, gatewayId: 'prod-gw' },
            parameters: { cacheTtl: 1800 },
          },
        }),
      }),
      ctx.env
    );
    const rejectTargetData = (await rejectTargetRes.json()) as { proposal: { id: string } };
    const rejectRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/ai/workflows/proposals/${rejectTargetData.proposal.id}/reject`,
        {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
          },
        }
      ),
      ctx.env
    );
    expect(rejectRes.status).toBe(200);
    const rejectBody = (await rejectRes.json()) as { proposal: { status: string } };
    expect(rejectBody.proposal.status).toBe('rejected');

    // 5. Reject attempting to confirm an already rejected proposal (409)
    const confirmRejectedRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/ai/workflows/proposals/${rejectTargetData.proposal.id}/confirm`,
        {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ confirm: true }),
        }
      ),
      ctx.env
    );
    expect(confirmRejectedRes.status).toBe(409);

    // 6. Workers AI fallback for AI Workflow Advisor when GEMINI_API_KEY is unset
    delete ctx.env.GEMINI_API_KEY;
    const workersFallbackRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/ai/workflows/diagnose-and-propose', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          domain: 'ai_gateway',
          question: 'Explain why caching helps reduce latency',
          accountId: accountA,
          gatewayId: 'prod-gw',
          workersAiModel: '@cf/meta/llama-3.1-8b-instruct',
        }),
      }),
      ctx.env
    );
    expect(workersFallbackRes.status).toBe(200);
    const fallbackData = (await workersFallbackRes.json()) as {
      providerUsed: string;
      analysis: { summary: string; explanation: string };
    };
    expect(fallbackData.providerUsed).toBe('workers-ai');
    expect(fallbackData.analysis.explanation).toContain('Workers AI direct response OK');
  });

  it('validates gateway bounds, aggregates reported tokens & cost when present, verifies Google AI Studio keys, and enforces email verification', async () => {
    const harness = createAiCloudflareHarness();
    const ctx = createTestEnv(harness.fetchImpl);
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env);
    const accountId = await seedVerifiedAccount(ctx, admin, harness.cfAcctA);

    // Gateway validation: negative cacheTtl or invalid gateway ID rejected (400)
    const badGwRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/gateways`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          id: 'Invalid_GW!',
          cacheTtl: -5,
        }),
      }),
      ctx.env
    );
    expect(badGwRes.status).toBe(400);

    // Analytics with reported tokens & cost returns exact sums (120+50+40 = 210 in, 80+25+0 = 105 out -> 315 total; cost = 0.0003)
    const analyticsRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/ai/cloudflare/${accountId}/gateways/prod-gw/analytics?hours=24&provider=openai`,
        { headers: { Cookie: `wm_session=${admin.sessionToken}` } }
      ),
      ctx.env
    );
    expect(analyticsRes.status).toBe(200);
    const analyticsData = (await analyticsRes.json()) as {
      analytics: {
        metrics: {
          requestCount: number;
          tokenMetricsAvailable: boolean;
          costMetricsAvailable: boolean;
          totalTokensIn: number | null;
          totalTokensOut: number | null;
          totalTokens: number | null;
          estimatedCostUsd: number | null;
        };
      };
    };
    expect(analyticsData.analytics.metrics.requestCount).toBe(2);
    expect(analyticsData.analytics.metrics.tokenMetricsAvailable).toBe(true);
    expect(analyticsData.analytics.metrics.totalTokensIn).toBe(90);
    expect(analyticsData.analytics.metrics.totalTokensOut).toBe(25);
    expect(analyticsData.analytics.metrics.totalTokens).toBe(115);
    expect(analyticsData.analytics.metrics.costMetricsAvailable).toBe(true);
    expect(analyticsData.analytics.metrics.estimatedCostUsd).toBe(0.0001);

    // Google AI Studio credential non-billable verify -> verified; Anthropic -> unsupported
    const googleCredRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/providers`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          provider: 'google-ai-studio',
          label: 'Gemini Key',
          secret: 'AIzaSyTestSecretKeyForPhase2C123456',
        }),
      }),
      ctx.env
    );
    expect(googleCredRes.status).toBe(201);
    const googleCred = (await googleCredRes.json()) as { credential: { id: string } };
    const googleVerifyRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/ai/cloudflare/${accountId}/providers/${googleCred.credential.id}/verify`,
        {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
          },
        }
      ),
      ctx.env
    );
    expect(googleVerifyRes.status).toBe(200);
    const googleVerifyBody = (await googleVerifyRes.json()) as { credential: { lastVerifyStatus: string } };
    expect(googleVerifyBody.credential.lastVerifyStatus).toBe('verified');

    const anthropicCredRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/providers`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          provider: 'anthropic',
          label: 'Claude Key',
          secret: 'sk-ant-api03-test-secret-key-123456',
        }),
      }),
      ctx.env
    );
    expect(anthropicCredRes.status).toBe(201);
    const anthropicCred = (await anthropicCredRes.json()) as { credential: { id: string } };
    const anthropicVerifyRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/ai/cloudflare/${accountId}/providers/${anthropicCred.credential.id}/verify`,
        {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
          },
        }
      ),
      ctx.env
    );
    expect(anthropicVerifyRes.status).toBe(200);
    const anthropicVerifyBody = (await anthropicVerifyRes.json()) as { credential: { lastVerifyStatus: string } };
    expect(anthropicVerifyBody.credential.lastVerifyStatus).toBe('unsupported');

    // Unverified email user is blocked from sensitive playground & mutation endpoints (403)
    const dev = await createOrgMemberWithRole(ctx, admin.user.organizationId, 'developer');
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 0 WHERE id = ?`).bind(dev.userId).run();
    const unverifiedPlayRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/ai/cloudflare/${accountId}/playground/run`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${dev.sessionToken}`,
          'X-CSRF-Token': dev.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          provider: 'workers-ai',
          model: '@cf/meta/llama-3.1-8b-instruct',
          input: { prompt: 'Test' },
        }),
      }),
      { ...ctx.env, REQUIRE_EMAIL_VERIFICATION: 'true' }
    );
    expect(unverifiedPlayRes.status).toBe(403);
  });
});
