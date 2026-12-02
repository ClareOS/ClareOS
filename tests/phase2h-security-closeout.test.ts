import { afterEach, describe, expect, it } from 'vitest';
import { hashPasswordArgon2id } from '../src/worker/crypto';
import { processQueuedPreviewDeploymentForTest } from '../src/worker/services/preview-environments-service';
import type { Role } from '../src/worker/types';
import { createTestEnv, extractSessionCookie, registerTestUser } from './test-harness';

describe('Phase 2H Security & Staging Closeout', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  function authHeaders(
    sessionToken: string,
    csrfToken: string,
    extra?: Record<string, string>
  ): Record<string, string> {
    return {
      Cookie: `wm_session=${sessionToken}`,
      'X-CSRF-Token': csrfToken,
      'Content-Type': 'application/json',
      ...(extra || {}),
    };
  }

  interface MockCfState {
    cfAccountId: string;
    workersDevSubdomain: string | null;
    zoneId: string;
    zoneName: string;
    scripts: Map<string, { id: string; moduleUploads: number; secrets: Record<string, string> }>;
    d1s: Array<{ uuid: string; name: string; version: string }>;
    kvs: Array<{ id: string; title: string }>;
    r2s: Array<{ name: string; creation_date: string }>;
    queues: Array<{ queue_id: string; queue_name: string }>;
    customDomains: Array<{ id: string; hostname: string; zone_id: string; service: string; environment: string }>;
    workerRoutes: Array<{ id: string; pattern: string; script: string }>;
    dnsRecords: Array<{ id: string; type: string; name: string; content: string }>;
    deletedScripts: string[];
    deletedD1Ids: string[];
    deletedKvIds: string[];
    deletedR2Names: string[];
    deletedQueueIds: string[];
    deletedCustomDomainIds: string[];
    deletedRouteIds: string[];
    deletedDnsRecordIds: string[];
    failCreateKvOnce?: boolean;
    failCreateR2Once?: boolean;
    failCreateQueueOnce?: boolean;
    failCreateWorkerRouteOnce?: boolean;
    failAttachCustomDomainOnce?: boolean;
    failWorkerUploadOnce?: boolean;
    failWorkerUploadStatus?: number;
    onKvCreated?: () => Promise<void> | void;
    buildRunnerMode: 'succeeded' | 'queued' | 'error' | 'unavailable';
    buildDispatchCount: number;
    healthResponseStatus: number;
    healthRequests: string[];
    createD1Calls: number;
    createKvCalls: number;
    createR2Calls: number;
    createQueueCalls: number;
    createCustomDomainCalls: number;
    createDnsCalls: number;
    createRouteCalls: number;
  }

  function createCloseoutHarness(overrides?: Partial<MockCfState>) {
    const cfAccountId = overrides?.cfAccountId || 'aa'.repeat(16);
    const zoneId = overrides?.zoneId || 'zz'.repeat(16);
    const zoneName = overrides?.zoneName || 'example-preview.test';

    const state: MockCfState = {
      cfAccountId,
      workersDevSubdomain: overrides?.workersDevSubdomain !== undefined ? overrides.workersDevSubdomain : 'acme-edge',
      zoneId,
      zoneName,
      scripts:
        overrides?.scripts ||
        new Map([['prod-app', { id: 'prod-app', moduleUploads: 1, secrets: { PROD_API_KEY: 'present' } }]]),
      d1s: overrides?.d1s || [{ uuid: 'prod-d1-uuid', name: 'prod-db', version: 'production' }],
      kvs: overrides?.kvs || [{ id: 'prod-kv-id', title: 'PROD_KV' }],
      r2s: overrides?.r2s || [{ name: 'prod-bucket', creation_date: '2026-01-01T00:00:00.000Z' }],
      queues: overrides?.queues || [{ queue_id: 'prod-queue-id', queue_name: 'prod-jobs' }],
      customDomains: overrides?.customDomains || [],
      workerRoutes: overrides?.workerRoutes || [],
      dnsRecords: overrides?.dnsRecords || [],
      deletedScripts: [],
      deletedD1Ids: [],
      deletedKvIds: [],
      deletedR2Names: [],
      deletedQueueIds: [],
      deletedCustomDomainIds: [],
      deletedRouteIds: [],
      deletedDnsRecordIds: [],
      failCreateKvOnce: overrides?.failCreateKvOnce ?? false,
      failCreateR2Once: overrides?.failCreateR2Once ?? false,
      failCreateQueueOnce: overrides?.failCreateQueueOnce ?? false,
      failCreateWorkerRouteOnce: overrides?.failCreateWorkerRouteOnce ?? false,
      failAttachCustomDomainOnce: overrides?.failAttachCustomDomainOnce ?? false,
      failWorkerUploadOnce: overrides?.failWorkerUploadOnce ?? false,
      failWorkerUploadStatus: overrides?.failWorkerUploadStatus ?? 400,
      buildRunnerMode: overrides?.buildRunnerMode || 'succeeded',
      buildDispatchCount: 0,
      healthResponseStatus: overrides?.healthResponseStatus ?? 200,
      healthRequests: [],
      createD1Calls: 0,
      createKvCalls: 0,
      createR2Calls: 0,
      createQueueCalls: 0,
      createCustomDomainCalls: 0,
      createDnsCalls: 0,
      createRouteCalls: 0,
    };

    let idCounter = 1;
    const nextId = (prefix: string) => `${prefix}-${idCounter++}`;
    const cfJson = (result: unknown, status = 200) =>
      new Response(JSON.stringify({ success: true, errors: [], messages: [], result }), {
        status,
        headers: { 'Content-Type': 'application/json' },
      });
    const cfError = (message: string, status = 400, code = 10000) =>
      new Response(JSON.stringify({ success: false, errors: [{ code, message }], messages: [], result: null }), {
        status,
        headers: { 'Content-Type': 'application/json' },
      });

    const fetchImpl: typeof fetch = async (input, init) => {
      const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const url = new URL(urlStr);
      const method = (init?.method || 'GET').toUpperCase();

      if (url.hostname === 'builder.example-ci.test') {
        state.buildDispatchCount++;
        if (state.buildRunnerMode === 'unavailable') {
          throw new Error('ECONNREFUSED builder.example-ci.test');
        }
        if (state.buildRunnerMode === 'error') {
          return new Response(JSON.stringify({ error: 'Build compilation failed' }), { status: 500 });
        }
        if (state.buildRunnerMode === 'queued') {
          return new Response(
            JSON.stringify({ status: 'queued', runId: `ext-build-${state.buildDispatchCount}` }),
            { status: 202, headers: { 'Content-Type': 'application/json' } }
          );
        }
        return new Response(
          JSON.stringify({ status: 'succeeded', runId: `ext-build-${state.buildDispatchCount}` }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (url.hostname.endsWith('.workers.dev') || url.hostname.endsWith(`.${state.zoneName}`) || url.hostname === state.zoneName) {
        state.healthRequests.push(url.toString());
        return new Response(JSON.stringify({ ok: state.healthResponseStatus < 400 }), {
          status: state.healthResponseStatus,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (url.hostname === 'api.cloudflare.com') {
        const apiPath = url.pathname.replace(/^\/client\/v4/, '');
        if (apiPath === '/user/tokens/verify') return cfJson({ id: 'cf-tok-1', status: 'active' });
        if (apiPath === `/accounts/${state.cfAccountId}`) {
          return cfJson({ id: state.cfAccountId, name: 'Acme Cloudflare', settings: { enforce_twofactor: false } });
        }
        if (apiPath === `/accounts/${state.cfAccountId}/workers/scripts` && method === 'GET') {
          return cfJson(Array.from(state.scripts.values()).map((s) => ({ id: s.id, etag: `etag-${s.id}` })));
        }
        if (apiPath === `/accounts/${state.cfAccountId}/workers/subdomain` && method === 'GET') {
          return state.workersDevSubdomain
            ? cfJson({ subdomain: state.workersDevSubdomain })
            : cfError('No subdomain', 404, 10007);
        }

        const scriptMatch = apiPath.match(/^\/accounts\/([^/]+)\/workers\/scripts\/([^/]+)(.*)$/);
        if (scriptMatch && scriptMatch[1] === state.cfAccountId) {
          const scriptName = decodeURIComponent(scriptMatch[2]);
          const tail = scriptMatch[3] || '';
          if (tail === '' && method === 'PUT') {
            if (state.failWorkerUploadOnce) {
              state.failWorkerUploadOnce = false;
              return cfError('Simulated Worker script upload rejection', state.failWorkerUploadStatus || 400, 10015);
            }
            const existing = state.scripts.get(scriptName) || { id: scriptName, moduleUploads: 0, secrets: {} };
            existing.moduleUploads++;
            state.scripts.set(scriptName, existing);
            return cfJson({ id: scriptName, etag: `etag-${existing.moduleUploads}` });
          }
          if (tail === '' && method === 'DELETE') {
            state.deletedScripts.push(scriptName);
            if (!state.scripts.has(scriptName)) return cfError('Not found', 404, 10007);
            state.scripts.delete(scriptName);
            return cfJson({ id: scriptName });
          }
          if (tail === '/versions' && method === 'GET') {
            return cfJson({ items: [{ id: `cf-ver-${scriptName}-1`, number: 1, metadata: {} }] });
          }
          if (tail === '/deployments' && method === 'POST') {
            return cfJson({ id: nextId('cf-dep'), versions: [{ version_id: `cf-ver-${scriptName}-1`, percentage: 100 }] });
          }
          if (tail === '/deployments' && method === 'GET') return cfJson({ items: [] });
          if (tail === '/subdomain' && (method === 'POST' || method === 'GET')) return cfJson({ enabled: true });
          if (tail === '/settings' && method === 'GET') return cfJson({ bindings: [], compatibility_date: '2026-01-01' });
        }

        if (apiPath === `/accounts/${state.cfAccountId}/d1/database`) {
          if (method === 'GET') return cfJson(state.d1s);
          if (method === 'POST') {
            state.createD1Calls++;
            const body = JSON.parse(String(init?.body || '{}')) as { name: string };
            const created = { uuid: nextId('cf-d1'), name: body.name, version: 'production' };
            state.d1s.push(created);
            return cfJson(created);
          }
        }
        const d1Del = apiPath.match(/^\/accounts\/([^/]+)\/d1\/database\/([^/]+)$/);
        if (d1Del && method === 'DELETE') {
          const id = decodeURIComponent(d1Del[2]);
          state.deletedD1Ids.push(id);
          state.d1s = state.d1s.filter((d) => d.uuid !== id);
          return cfJson({});
        }

        if (apiPath === `/accounts/${state.cfAccountId}/storage/kv/namespaces`) {
          if (method === 'GET') return cfJson(state.kvs);
          if (method === 'POST') {
            state.createKvCalls++;
            if (state.failCreateKvOnce) {
              state.failCreateKvOnce = false;
              return cfError('Simulated KV creation failure', 500, 10018);
            }
            const body = JSON.parse(String(init?.body || '{}')) as { title: string };
            const created = { id: nextId('cf-kv'), title: body.title };
            state.kvs.push(created);
            if (state.onKvCreated) {
              const cb = state.onKvCreated;
              state.onKvCreated = undefined;
              await cb();
            }
            return cfJson(created);
          }
        }
        const kvDel = apiPath.match(/^\/accounts\/([^/]+)\/storage\/kv\/namespaces\/([^/]+)$/);
        if (kvDel && method === 'DELETE') {
          const id = decodeURIComponent(kvDel[2]);
          state.deletedKvIds.push(id);
          state.kvs = state.kvs.filter((k) => k.id !== id);
          return cfJson({});
        }

        if (apiPath === `/accounts/${state.cfAccountId}/r2/buckets`) {
          if (method === 'GET') return cfJson({ buckets: state.r2s });
          if (method === 'POST') {
            state.createR2Calls++;
            if (state.failCreateR2Once) {
              state.failCreateR2Once = false;
              return cfError('Simulated R2 creation failure', 500, 10019);
            }
            const body = JSON.parse(String(init?.body || '{}')) as { name: string };
            const created = { name: body.name, creation_date: new Date().toISOString() };
            state.r2s.push(created);
            return cfJson(created);
          }
        }
        const r2Del = apiPath.match(/^\/accounts\/([^/]+)\/r2\/buckets\/([^/]+)$/);
        if (r2Del && method === 'DELETE') {
          const name = decodeURIComponent(r2Del[2]);
          state.deletedR2Names.push(name);
          state.r2s = state.r2s.filter((r) => r.name !== name);
          return cfJson({});
        }

        if (apiPath === `/accounts/${state.cfAccountId}/queues`) {
          if (method === 'GET') return cfJson(state.queues);
          if (method === 'POST') {
            state.createQueueCalls++;
            if (state.failCreateQueueOnce) {
              state.failCreateQueueOnce = false;
              return cfError('Simulated Queue creation failure', 500, 10020);
            }
            const body = JSON.parse(String(init?.body || '{}')) as { queue_name: string };
            const created = { queue_id: nextId('cf-q'), queue_name: body.queue_name };
            state.queues.push(created);
            return cfJson(created);
          }
        }
        const qDel = apiPath.match(/^\/accounts\/([^/]+)\/queues\/([^/]+)$/);
        if (qDel && method === 'DELETE') {
          const id = decodeURIComponent(qDel[2]);
          state.deletedQueueIds.push(id);
          state.queues = state.queues.filter((q) => q.queue_id !== id);
          return cfJson({});
        }

        if (apiPath === `/accounts/${state.cfAccountId}/workers/domains`) {
          if (method === 'GET') return cfJson(state.customDomains);
          if (method === 'PUT') {
            state.createCustomDomainCalls++;
            if (state.failAttachCustomDomainOnce) {
              state.failAttachCustomDomainOnce = false;
              return cfError('Simulated custom domain attachment failure', 500, 10023);
            }
            const body = JSON.parse(String(init?.body || '{}')) as {
              hostname: string;
              zone_id: string;
              service: string;
              environment?: string;
            };
            const created = {
              id: nextId('cf-cd'),
              hostname: body.hostname,
              zone_id: body.zone_id,
              zone_name: state.zoneName,
              service: body.service,
              environment: body.environment || 'production',
            };
            state.customDomains.push(created);
            return cfJson(created);
          }
        }
        const cdDel = apiPath.match(/^\/accounts\/([^/]+)\/workers\/domains\/([^/]+)$/);
        if (cdDel && method === 'DELETE') {
          const id = decodeURIComponent(cdDel[2]);
          state.deletedCustomDomainIds.push(id);
          state.customDomains = state.customDomains.filter((d) => d.id !== id);
          return cfJson({});
        }

        if (apiPath === '/zones' && method === 'GET') {
          return cfJson([{ id: state.zoneId, name: state.zoneName, status: 'active', account: { id: state.cfAccountId, name: 'Acme Cloudflare' } }]);
        }

        if (apiPath === `/zones/${state.zoneId}` && method === 'GET') {
          return cfJson({ id: state.zoneId, name: state.zoneName, status: 'active' });
        }
        if (apiPath === `/zones/${state.zoneId}/workers/routes`) {
          if (method === 'GET') return cfJson(state.workerRoutes);
          if (method === 'POST') {
            state.createRouteCalls++;
            if (state.failCreateWorkerRouteOnce) {
              state.failCreateWorkerRouteOnce = false;
              return cfError('Simulated worker route creation error', 500, 10022);
            }
            const body = JSON.parse(String(init?.body || '{}')) as { pattern: string; script: string };
            const created = { id: nextId('cf-route'), pattern: body.pattern, script: body.script };
            state.workerRoutes.push(created);
            return cfJson(created);
          }
        }
        const routeDel = apiPath.match(/^\/zones\/([^/]+)\/workers\/routes\/([^/]+)$/);
        if (routeDel && method === 'DELETE') {
          const id = decodeURIComponent(routeDel[2]);
          state.deletedRouteIds.push(id);
          state.workerRoutes = state.workerRoutes.filter((r) => r.id !== id);
          return cfJson({ id });
        }
        if (apiPath === `/zones/${state.zoneId}/dns_records`) {
          if (method === 'GET') {
            const nameFilter = url.searchParams.get('name')?.toLowerCase();
            return cfJson(
              nameFilter ? state.dnsRecords.filter((r) => r.name.toLowerCase() === nameFilter) : state.dnsRecords
            );
          }
          if (method === 'POST') {
            state.createDnsCalls++;
            const body = JSON.parse(String(init?.body || '{}')) as { type: string; name: string; content: string };
            const created = { id: nextId('cf-dns'), type: body.type, name: body.name, content: body.content };
            state.dnsRecords.push(created);
            return cfJson(created);
          }
        }
        const dnsDel = apiPath.match(/^\/zones\/([^/]+)\/dns_records\/([^/]+)$/);
        if (dnsDel && method === 'DELETE') {
          const id = decodeURIComponent(dnsDel[2]);
          state.deletedDnsRecordIds.push(id);
          state.dnsRecords = state.dnsRecords.filter((d) => d.id !== id);
          return cfJson({ id });
        }

        return cfError(`Unmocked Cloudflare path: ${method} ${apiPath}`, 404);
      }

      return new Response(JSON.stringify({ error: `Unexpected outbound host: ${url.hostname}` }), { status: 500 });
    };

    const ctx = createTestEnv(fetchImpl);
    ctx.env.dnsLookup = async () => [{ address: '104.21.10.20', family: 4 }];
    cleanups.push(ctx.cleanup);
    return { ctx, state };
  }

  async function seedVerifiedAccount(
    ctx: ReturnType<typeof createTestEnv>,
    reg: Awaited<ReturnType<typeof registerTestUser>>,
    cfAccountId: string
  ): Promise<string> {
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1, email_verified_at = ? WHERE id = ?`)
      .bind(new Date().toISOString(), reg.user.id)
      .run();
    const res = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          accountName: 'Acme Cloudflare',
          cfAccountId,
          apiToken: 'cfat_secret_preview_closeout_token_12345',
        }),
      }),
      ctx.env
    );
    expect(res.status).toBe(201);
    return ((await res.json()) as { account: { id: string } }).account.id;
  }

  async function seedProject(
    ctx: ReturnType<typeof createTestEnv>,
    reg: Awaited<ReturnType<typeof registerTestUser>>,
    accountId: string,
    opts?: { name?: string; packageBuild?: boolean }
  ) {
    const createRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          name: opts?.name || 'Prod App',
          mainModule: 'src/index.ts',
          compatibilityDate: '2026-01-01',
          initialCode: `export default { async fetch() { return Response.json({ ok: true }); } };`,
        }),
      }),
      ctx.env
    );
    expect(createRes.status).toBe(201);
    const proj = (await createRes.json()) as { id: string; slug: string; current_revision_id: string };

    if (opts?.packageBuild) {
      await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/projects/${proj.id}/files`, {
          method: 'POST',
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
          body: JSON.stringify({
            filePath: 'package.json',
            contentText: JSON.stringify({ name: 'prod-app', scripts: { build: 'vite build' }, dependencies: { hono: '^4.0.0' } }),
          }),
        }),
        ctx.env
      );
    }
    const revRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${proj.id}/revisions`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ message: opts?.packageBuild ? 'Add package build' : 'Initial snapshot' }),
      }),
      ctx.env
    );
    expect(revRes.status).toBe(201);
    const revisionId = ((await revRes.json()) as { revisionId: string }).revisionId;

    const now = new Date().toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO worker_configurations (
        id, organization_id, project_id, environment_name, cloudflare_account_id,
        compatibility_date, compatibility_flags_json, observability_enabled, created_at, updated_at
      ) VALUES (?, ?, ?, 'production', ?, '2026-01-01', '[]', 1, ?, ?)`
    )
      .bind(crypto.randomUUID(), reg.user.organizationId, proj.id, accountId, now, now)
      .run();

    return { id: proj.id, slug: proj.slug, revisionId };
  }

  async function seedProdBindings(
    ctx: ReturnType<typeof createTestEnv>,
    organizationId: string,
    projectId: string,
    accountId: string
  ) {
    const now = new Date().toISOString();
    const items = [
      { type: 'd1', name: 'DB', id: 'prod-d1-uuid', meta: { database_name: 'prod-db' } },
      { type: 'kv_namespace', name: 'KV', id: 'prod-kv-id', meta: { title: 'PROD_KV' } },
      { type: 'r2_bucket', name: 'BUCKET', id: 'prod-bucket', meta: { bucket_name: 'prod-bucket' } },
    ];
    for (const item of items) {
      await ctx.env.DB.prepare(
        `INSERT INTO worker_bindings (
          id, organization_id, project_id, cloudflare_account_id, environment_name,
          binding_type, binding_name, resource_id, metadata_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, 'production', ?, ?, ?, ?, ?, ?)`
      )
        .bind(crypto.randomUUID(), organizationId, projectId, accountId, item.type, item.name, item.id, JSON.stringify(item.meta), now, now)
        .run();
    }
  }

  async function createOrgMember(
    ctx: ReturnType<typeof createTestEnv>,
    organizationId: string,
    role: Role,
    verified = true,
    customPermissions: Record<string, boolean> = {}
  ) {
    const email = `${role}-${Math.random().toString(36).slice(2)}@example.com`;
    const password = 'MemberPassword123!';
    const userId = crypto.randomUUID();
    const now = new Date().toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO users (id, email, full_name, password_hash, email_verified, email_verified_at, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(userId, email, `Member ${role}`, hashPasswordArgon2id(password), verified ? 1 : 0, verified ? now : null, now, now)
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(crypto.randomUUID(), organizationId, userId, role, JSON.stringify(customPermissions), now, now)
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
    return {
      userId,
      email,
      sessionToken: extractSessionCookie(loginRes),
      csrfToken: ((await loginRes.json()) as { csrfToken: string }).csrfToken,
    };
  }

  it('enforces concurrent deploy lock, read-only GET safety, async redeploy resumption, same-origin health checks, and non-preview route isolation', async () => {
    const { ctx, state } = createCloseoutHarness({ buildRunnerMode: 'queued' });
    const reg = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Concurrency Org' });
    const accountId = await seedVerifiedAccount(ctx, reg, state.cfAccountId);
    const project = await seedProject(ctx, reg, accountId, { packageBuild: true });
    await seedProdBindings(ctx, reg.user.organizationId, project.id, accountId);

    // Configure external build runner
    const runnerRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/builds/runner`, {
        method: 'PUT',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          runnerType: 'external_webhook',
          webhookUrl: 'https://builder.example-ci.test/build',
          authToken: 'runner-secret-token-1234',
        }),
      }),
      ctx.env
    );
    expect(runnerRes.status).toBe(200);

    const createRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          slug: 'pr-race',
          cloudflareAccountId: accountId,
          sourceRevisionId: project.revisionId,
        }),
      }),
      ctx.env
    );
    expect(createRes.status).toBe(201);
    const previewId = ((await createRes.json()) as { preview: { id: string } }).preview.id;

    const detail1 = await (
      await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${previewId}`, {
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
        }),
        ctx.env
      )
    ).json() as { plan: { confirmationDigest: string } };

    // 1. Concurrent deploy calls without idempotencyKey -> atomic D1 lock admits one and blocks the other (409)
    const [depA, depB] = await Promise.all([
      ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${previewId}/deploy`, {
          method: 'POST',
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
          body: JSON.stringify({ confirmed: true, confirmationDigest: detail1.plan.confirmationDigest }),
        }),
        ctx.env
      ),
      ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${previewId}/deploy`, {
          method: 'POST',
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
          body: JSON.stringify({ confirmed: true, confirmationDigest: detail1.plan.confirmationDigest }),
        }),
        ctx.env
      ),
    ]);
    const statuses = [depA.status, depB.status].sort((a, b) => a - b);
    expect(statuses).toEqual([200, 409]);
    expect(state.buildDispatchCount).toBe(1);

    const winnerBody = depA.status === 200 ? await depA.json() : await depB.json();
    const build1Id = (winnerBody as { preview: { lastBuildRunId: string } }).preview.lastBuildRunId;
    await ctx.env.DB.prepare(
      `UPDATE project_build_runs SET status = 'succeeded', completed_at = ?, updated_at = ? WHERE id = ?`
    )
      .bind(new Date().toISOString(), new Date().toISOString(), build1Id)
      .run();

    // 2. GET endpoints must remain strictly read-only and NEVER auto-provision or deploy on build completion
    const getDetailAfterBuild = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}`, {
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
      }),
      ctx.env
    );
    expect(getDetailAfterBuild.status).toBe(200);
    const getJson = (await getDetailAfterBuild.json()) as {
      preview: { status: string; lastDeploymentId: string | null };
    };
    expect(getJson.preview.status).toBe('building');
    expect(getJson.preview.lastDeploymentId).toBeNull();
    expect(state.createD1Calls).toBe(0);

    // Explicit concurrent POST /sync -> atomic claim ensures exactly one provisioning & deploy dispatch
    const [syncA, syncB] = await Promise.all([
      ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${previewId}/sync`, {
          method: 'POST',
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
        }),
        ctx.env
      ),
      ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${previewId}/sync`, {
          method: 'POST',
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
        }),
        ctx.env
      ),
    ]);
    expect(syncA.status).toBe(200);
    expect(syncB.status).toBe(200);
    expect(state.createD1Calls).toBe(1);
    const syncBody = (await syncA.json()) as { preview: { lastDeploymentId: string } };
    expect(syncBody.preview.lastDeploymentId).toBeTruthy();

    const readyV1 = await processQueuedPreviewDeploymentForTest(
      ctx.env,
      syncBody.preview.lastDeploymentId,
      reg.user.organizationId
    );
    expect(readyV1.status).toBe('ready');
    expect(readyV1.previewUrl).toBe(`https://${project.slug}-preview-pr-race.acme-edge.workers.dev`);

    // 3. Health-check rejects arbitrary/production targetUrl origin while allowing same-origin path
    state.healthRequests = [];
    const badHealth = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/health-check`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ targetUrl: 'https://prod.example.com/secret-probe' }),
      }),
      ctx.env
    );
    expect(badHealth.status).toBe(400);
    expect(state.healthRequests).toHaveLength(0);

    const goodHealth = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/health-check`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ targetUrl: '/healthz' }),
      }),
      ctx.env
    );
    expect(goodHealth.status).toBe(200);
    expect(state.healthRequests[0]).toBe(`${readyV1.previewUrl}/healthz`);

    // 4. Async queued REDEPLOY clears previous lastDeploymentId and resumes v2 deployment cleanly on /sync
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${project.id}/files`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          filePath: 'src/index.ts',
          contentText: `export default { async fetch() { return Response.json({ ok: true, v: 2 }); } };`,
        }),
      }),
      ctx.env
    );
    const snap2 = await (
      await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/projects/${project.id}/revisions`, {
          method: 'POST',
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
          body: JSON.stringify({ message: 'r2 update' }),
        }),
        ctx.env
      )
    ).json() as { revisionId: string };

    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/revision`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ sourceRevisionId: snap2.revisionId }),
      }),
      ctx.env
    );
    const detail2 = await (
      await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${previewId}`, {
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
        }),
        ctx.env
      )
    ).json() as { plan: { confirmationDigest: string } };

    const redeployRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/redeploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmed: true, confirmationDigest: detail2.plan.confirmationDigest }),
      }),
      ctx.env
    );
    expect(redeployRes.status).toBe(200);
    const redeployJson = (await redeployRes.json()) as {
      preview: { status: string; lastBuildRunId: string; lastDeploymentId: string | null };
    };
    expect(redeployJson.preview.status).toBe('building');
    expect(redeployJson.preview.lastDeploymentId).toBeNull();

    await ctx.env.DB.prepare(
      `UPDATE project_build_runs SET status = 'succeeded', completed_at = ?, updated_at = ? WHERE id = ?`
    )
      .bind(new Date().toISOString(), new Date().toISOString(), redeployJson.preview.lastBuildRunId)
      .run();

    const syncV2 = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/sync`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
      }),
      ctx.env
    );
    expect(syncV2.status).toBe(200);
    const syncV2Json = (await syncV2.json()) as { preview: { status: string; lastDeploymentId: string | null } };
    expect(syncV2Json.preview.status).toBe('deploying');
    expect(syncV2Json.preview.lastDeploymentId).toBeTruthy();
    expect(syncV2Json.preview.lastDeploymentId).not.toBe(readyV1.lastDeploymentId);

    const readyV2 = await processQueuedPreviewDeploymentForTest(
      ctx.env,
      syncV2Json.preview.lastDeploymentId!,
      reg.user.organizationId
    );
    expect(readyV2.status).toBe('ready');
    expect(readyV2.deployedRevisionId).toBe(snap2.revisionId);

    // 5. Production isolation guards across non-preview routes
    const provPreviewEnv = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments/provision', {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          projectId: project.id,
          environmentName: 'preview-pr-race',
          confirm: true,
          targets: [{ cloudflareAccountId: accountId }],
        }),
      }),
      ctx.env
    );
    expect(provPreviewEnv.status).toBe(400);

    const provActiveScript = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments/provision', {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          projectId: project.id,
          environmentName: 'production',
          confirm: true,
          targets: [{ cloudflareAccountId: accountId, targetScriptName: readyV2.targetScriptName }],
        }),
      }),
      ctx.env
    );
    expect(provActiveScript.status).toBe(409);

    const rollbackActiveScript = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${project.id}/rollback`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          revisionId: project.revisionId,
          environmentName: 'production',
          targets: [{ cloudflareAccountId: accountId, targetScriptName: readyV2.targetScriptName }],
        }),
      }),
      ctx.env
    );
    expect(rollbackActiveScript.status).toBe(409);

    const savePreviewBindingDirectly = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${project.id}/bindings`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          environmentName: 'preview-pr-race',
          bindingType: 'plain_text',
          bindingName: 'HIJACK',
          plainValue: 'bad',
        }),
      }),
      ctx.env
    );
    expect(savePreviewBindingDirectly.status).toBe(400);

    // Concurrent production deploy targeting active preview script fails 409, while production deploy to prod script succeeds
    const [prodBad, prodOk] = await Promise.all([
      ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/deployments', {
          method: 'POST',
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
          body: JSON.stringify({
            projectId: project.id,
            environmentName: 'production',
            mode: 'update-existing',
            targets: [{ cloudflareAccountId: accountId, targetScriptName: readyV2.targetScriptName }],
          }),
        }),
        ctx.env
      ),
      ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/deployments', {
          method: 'POST',
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
          body: JSON.stringify({
            projectId: project.id,
            environmentName: 'production',
            mode: 'update-existing',
            targets: [{ cloudflareAccountId: accountId, targetScriptName: 'prod-app' }],
          }),
        }),
        ctx.env
      ),
    ]);
    expect(prodBad.status).toBe(409);
    expect(prodOk.status).toBe(202);

    // Deleting project while active preview exists is blocked (409), preventing orphaned cloud resources
    const delProjBlocked = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${project.id}`, {
        method: 'DELETE',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
      }),
      ctx.env
    );
    expect(delProjBlocked.status).toBe(409);

    // External metadata-name binding on a preview R2 bucket preserves it on cleanup without deleting
    const previewBucket = state.r2s.find((b) => b.name.includes('preview-pr-race'));
    expect(previewBucket).toBeDefined();
    await ctx.env.DB.prepare(
      `INSERT INTO worker_bindings (
        id, organization_id, project_id, cloudflare_account_id, environment_name,
        binding_type, binding_name, plain_value, metadata_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, 'staging', 'r2_bucket', 'STAGING_REF', ?, ?, ?, ?)`
    )
      .bind(
        crypto.randomUUID(),
        reg.user.organizationId,
        project.id,
        accountId,
        previewBucket!.name,
        JSON.stringify({ bucket_name: previewBucket!.name }),
        new Date().toISOString(),
        new Date().toISOString()
      )
      .run();

    const delPreviewRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}`, {
        method: 'DELETE',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
      }),
      ctx.env
    );
    expect(delPreviewRes.status).toBe(200);
    const delJson = (await delPreviewRes.json()) as { preservedCount: number; cleanedCount: number };
    expect(delJson.preservedCount).toBeGreaterThanOrEqual(1);
    expect(state.deletedR2Names).not.toContain(previewBucket!.name);
    expect(state.deletedD1Ids).not.toContain('prod-d1-uuid');
    expect(state.deletedScripts).not.toContain('prod-app');

    // Now deleting project succeeds once no active previews remain
    const delProjOk = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${project.id}`, {
        method: 'DELETE',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
      }),
      ctx.env
    );
    expect(delProjOk.status).toBe(200);
  });

  it('recovers idempotently from partial failures across provisioning, snapshot dispatch, worker deploy, and DNS/route setup', async () => {
    const { ctx, state } = createCloseoutHarness({
      failCreateKvOnce: true,
      failWorkerUploadOnce: true,
      failCreateWorkerRouteOnce: true,
    });
    const reg = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Recovery Org' });
    const accountId = await seedVerifiedAccount(ctx, reg, state.cfAccountId);
    const project = await seedProject(ctx, reg, accountId);
    await seedProdBindings(ctx, reg.user.organizationId, project.id, accountId);

    const createRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          slug: 'pr-recov',
          cloudflareAccountId: accountId,
          sourceRevisionId: project.revisionId,
          routingMode: 'worker_route',
          previewHostname: 'pr-recov.example-preview.test',
          previewRoutePattern: 'pr-recov.example-preview.test/*',
          cfZoneId: state.zoneId,
        }),
      }),
      ctx.env
    );
    expect(createRes.status).toBe(201);
    const previewId = ((await createRes.json()) as { preview: { id: string } }).preview.id;

    const detail = await (
      await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${previewId}`, {
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
        }),
        ctx.env
      )
    ).json() as { plan: { confirmationDigest: string } };

    // Stage 1 Failure: D1 succeeds, KV creation fails -> state becomes 'failed', D1 ownership is saved cleanly
    const depFailKv = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmed: true, confirmationDigest: detail.plan.confirmationDigest }),
      }),
      ctx.env
    );
    expect(depFailKv.status).toBe(500);
    expect(state.createD1Calls).toBe(1);
    expect(state.createKvCalls).toBe(1);

    const afterKvFail = await (
      await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${previewId}`, {
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
        }),
        ctx.env
      )
    ).json() as { preview: { status: string }; resources: Array<{ bindingType: string; resourceId: string }> };
    expect(afterKvFail.preview.status).toBe('failed');
    expect(afterKvFail.resources.some((r) => r.bindingType === 'd1')).toBe(true);

    // Stage 2 Failure: Simulate missing source R2 snapshot occurring after provisioning succeeds -> transitions cleanly to 'failed'
    const revRow = await ctx.env.DB.prepare(`SELECT r2_snapshot_key FROM project_revisions WHERE id = ?`)
      .bind(project.revisionId)
      .first<{ r2_snapshot_key: string }>();
    const savedSnapshotObj = await ctx.env.SOURCE_BUCKET.get(revRow!.r2_snapshot_key);
    const savedSnapshotText = await savedSnapshotObj!.text();
    state.onKvCreated = async () => {
      await ctx.env.SOURCE_BUCKET.delete(revRow!.r2_snapshot_key);
    };

    const depFailSnap = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmed: true, confirmationDigest: detail.plan.confirmationDigest }),
      }),
      ctx.env
    );
    expect(depFailSnap.status).toBe(409);
    expect(state.createD1Calls).toBe(1);
    expect(state.createKvCalls).toBe(2);

    const afterSnapFail = await (
      await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${previewId}`, {
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
        }),
        ctx.env
      )
    ).json() as { preview: { status: string; lifecycleStep: string } };
    expect(afterSnapFail.preview.status).toBe('failed');
    expect(afterSnapFail.preview.lifecycleStep).toBe('deploy_dispatch_failed');

    // Restore snapshot & retry -> succeeds queuing deployment cleanly without duplicate D1/KV creation
    await ctx.env.SOURCE_BUCKET.put(revRow!.r2_snapshot_key, savedSnapshotText);
    const depOkQueue = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmed: true, confirmationDigest: detail.plan.confirmationDigest }),
      }),
      ctx.env
    );
    expect(depOkQueue.status).toBe(200);
    expect(state.createD1Calls).toBe(1);
    expect(state.createKvCalls).toBe(2);
    const dep1Id = ((await depOkQueue.json()) as { deploymentId: string }).deploymentId;

    // Stage 3 Failure: Worker upload fails during queue processing -> preview marks 'failed'
    const failedUploadState = await processQueuedPreviewDeploymentForTest(ctx.env, dep1Id, reg.user.organizationId);
    expect(failedUploadState.status).toBe('failed');

    // Retry deploy -> Worker upload succeeds, then Stage 4 Failure: DNS record created, Worker route creation fails
    const depRetry = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmed: true, confirmationDigest: detail.plan.confirmationDigest }),
      }),
      ctx.env
    );
    expect(depRetry.status).toBe(200);
    const dep2Id = ((await depRetry.json()) as { deploymentId: string }).deploymentId;
    const afterRouteFail = await processQueuedPreviewDeploymentForTest(ctx.env, dep2Id, reg.user.organizationId);
    expect(afterRouteFail.status).toBe('ready');
    expect(afterRouteFail.routingStatus).toBe('failed');
    expect(afterRouteFail.dnsRecordId).toBeTruthy();
    expect(state.createDnsCalls).toBe(1);
    expect(state.createRouteCalls).toBe(1);

    // Retry /sync -> reuses saved dnsRecordId without self-collision and creates Worker route cleanly
    const syncRouteOk = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/sync`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
      }),
      ctx.env
    );
    expect(syncRouteOk.status).toBe(200);
    const syncedBody = (await syncRouteOk.json()) as { preview: { routingStatus: string; previewUrl: string } };
    expect(syncedBody.preview.routingStatus).toBe('active');
    expect(syncedBody.preview.previewUrl).toBe('https://pr-recov.example-preview.test');
    expect(state.createDnsCalls).toBe(1);
    expect(state.createRouteCalls).toBe(2);

    // Delete preview -> cleans up route, DNS record, script, D1, KV, R2 cleanly while preserving production resources
    const delRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}`, {
        method: 'DELETE',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
      }),
      ctx.env
    );
    expect(delRes.status).toBe(200);
    expect(state.deletedDnsRecordIds).toHaveLength(1);
    expect(state.deletedRouteIds).toHaveLength(1);
    expect(state.deletedD1Ids).toHaveLength(1);
    expect(state.deletedKvIds).toHaveLength(1);
    expect(state.d1s.some((d) => d.uuid === 'prod-d1-uuid')).toBe(true);
    expect(state.scripts.has('prod-app')).toBe(true);
  });

  it('verifies full tenant isolation, verified-email requirement, all 6 agency delegated levels separately, and immediate suspension revocation', async () => {
    const { ctx, state } = createCloseoutHarness();
    const clientAdmin = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Client Matrix Org' });
    const accountId = await seedVerifiedAccount(ctx, clientAdmin, state.cfAccountId);
    const project = await seedProject(ctx, clientAdmin, accountId);

    // Create initial preview as verified client admin
    const cRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
        method: 'POST',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({ slug: 'pr-matrix', cloudflareAccountId: accountId, sourceRevisionId: project.revisionId }),
      }),
      ctx.env
    );
    expect(cRes.status).toBe(201);
    const previewId = ((await cRes.json()) as { preview: { id: string } }).preview.id;

    // 1. Unverified org_admin user in home org is blocked (403) on sensitive preview mutations when strict verification is active
    ctx.env.REQUIRE_EMAIL_VERIFICATION = 'true';
    const unverifiedAdmin = await createOrgMember(ctx, clientAdmin.user.organizationId, 'org_admin', false);
    const sensitiveOps: Array<[string, string, unknown?]> = [
      ['POST', `/api/sites-apps/${project.id}/previews`, { slug: 'pr-unver', cloudflareAccountId: accountId }],
      ['PATCH', `/api/previews/${previewId}/config`, { name: 'Rename' }],
      ['PUT', `/api/previews/${previewId}/secrets`, { secretName: 'S1', secretValue: 'v1' }],
      ['POST', `/api/previews/${previewId}/confirm`, {}],
      ['POST', `/api/previews/${previewId}/deploy`, { confirmed: true }],
      ['POST', `/api/previews/${previewId}/sync`, {}],
      ['POST', `/api/previews/${previewId}/health-check`, {}],
      ['POST', `/api/previews/${previewId}/expire`, {}],
      ['DELETE', `/api/previews/${previewId}`],
    ];
    for (const [method, path, body] of sensitiveOps) {
      const r = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local${path}`, {
          method,
          headers: authHeaders(unverifiedAdmin.sessionToken, unverifiedAdmin.csrfToken),
          ...(body ? { body: JSON.stringify(body) } : {}),
        }),
        ctx.env
      );
      expect(r.status).toBe(403);
    }

    // Setup agency relationship and test ALL 6 delegated levels separately
    const agencyAdmin = await registerTestUser(ctx.app, ctx.env, {
      organizationName: 'Matrix Agency',
      fullName: 'Agency Owner',
    });
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1, email_verified_at = ? WHERE id = ?`)
      .bind(new Date().toISOString(), agencyAdmin.user.id)
      .run();

    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/profile', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ agencyName: 'Matrix Agency', contactEmail: agencyAdmin.user.email }),
      }),
      ctx.env
    );
    const clientOrgRow = await ctx.env.DB.prepare(`SELECT slug FROM organizations WHERE id = ?`)
      .bind(clientAdmin.user.organizationId)
      .first<{ slug: string }>();

    const invRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/invitations', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({
          targetIdentifier: clientOrgRow!.slug,
          requestedLevels: ['overview', 'monitoring', 'deployments', 'domains', 'infrastructure', 'admin'],
        }),
      }),
      ctx.env
    );
    const invitationId = ((await invRes.json()) as { invitation: { id: string } }).invitation.id;
    const accRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/invitations/${invitationId}/accept`, {
        method: 'POST',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({ grantedLevels: ['overview'] }),
      }),
      ctx.env
    );
    const relationshipId = ((await accRes.json()) as { relationship: { relationshipId: string } }).relationship.relationshipId;

    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/relationships/${relationshipId}/assignments`, {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ agencyUserId: agencyAdmin.user.id }),
      }),
      ctx.env
    );
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ clientOrganizationId: clientAdmin.user.organizationId }),
      }),
      ctx.env
    );

    const setGrantedLevels = async (levels: string[]) => {
      const r = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/agency/client/relationships/${relationshipId}/permissions`, {
          method: 'PATCH',
          headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
          body: JSON.stringify({ grantedLevels: levels }),
        }),
        ctx.env
      );
      expect(r.status).toBe(200);
    };

    const callAsAgency = (method: string, path: string, body?: unknown) =>
      ctx.app.fetch(
        new Request(`https://test.worker-manager.local${path}`, {
          method,
          headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken, {
            'X-ClareOS-Client-Org': clientAdmin.user.organizationId,
          }),
          ...(body ? { body: JSON.stringify(body) } : {}),
        }),
        ctx.env
      );

    // Level 1: overview ONLY -> 403 on all preview read and write endpoints
    expect((await callAsAgency('GET', '/api/previews')).status).toBe(403);
    expect((await callAsAgency('GET', `/api/previews/${previewId}`)).status).toBe(403);
    expect((await callAsAgency('POST', `/api/sites-apps/${project.id}/previews`, { slug: 'pr-ov', cloudflareAccountId: accountId })).status).toBe(403);

    // Level 2: monitoring ONLY -> 403 on preview endpoints (even health-check!)
    await setGrantedLevels(['monitoring']);
    expect((await callAsAgency('GET', '/api/previews')).status).toBe(403);
    expect((await callAsAgency('POST', `/api/previews/${previewId}/health-check`, {})).status).toBe(403);

    // Level 3: domains ONLY -> 403 on preview endpoints
    await setGrantedLevels(['domains']);
    expect((await callAsAgency('GET', `/api/previews/${previewId}`)).status).toBe(403);
    expect((await callAsAgency('PATCH', `/api/previews/${previewId}/config`, { name: 'Blocked' })).status).toBe(403);

    // Level 4: deployments ONLY -> read/list/plan/diff/logs allowed (200); all mutations blocked (403)
    await setGrantedLevels(['deployments']);
    expect((await callAsAgency('GET', '/api/previews')).status).toBe(200);
    expect((await callAsAgency('GET', `/api/previews/${previewId}`)).status).toBe(200);
    expect((await callAsAgency('GET', `/api/previews/${previewId}/plan`)).status).toBe(200);
    expect((await callAsAgency('GET', `/api/previews/${previewId}/diff`)).status).toBe(200);
    expect((await callAsAgency('GET', `/api/previews/${previewId}/logs`)).status).toBe(200);
    expect((await callAsAgency('POST', `/api/previews/${previewId}/confirm`, {})).status).toBe(403);
    expect((await callAsAgency('POST', `/api/previews/${previewId}/deploy`, { confirmed: true })).status).toBe(403);
    expect((await callAsAgency('DELETE', `/api/previews/${previewId}`)).status).toBe(403);

    // Level 5: infrastructure ONLY -> lifecycle + config + health-check + cleanup allowed; secret overrides/reuse blocked (403)
    await setGrantedLevels(['infrastructure']);
    const infCfg = await callAsAgency('PATCH', `/api/previews/${previewId}/config`, { name: 'Infra Updated' });
    expect(infCfg.status).toBe(200);
    const infSecretOverride = await callAsAgency('PUT', `/api/previews/${previewId}/secrets`, { secretName: 'API_KEY', secretValue: 'val' });
    expect(infSecretOverride.status).toBe(403);
    const infSecretReuse = await callAsAgency('PUT', `/api/previews/${previewId}/secrets/reuse`, { authorizedSecretReuse: ['API_KEY'] });
    expect(infSecretReuse.status).toBe(403);

    // Level 6: admin -> secret overrides + reuse + expire allowed
    await setGrantedLevels(['admin']);
    const admSecret = await callAsAgency('PUT', `/api/previews/${previewId}/secrets`, { secretName: 'API_KEY', secretValue: 'super-secret-value' });
    expect(admSecret.status).toBe(200);
    expect(JSON.stringify(await admSecret.json())).not.toContain('super-secret-value');

    // Immediate revocation via relationship suspension
    const suspRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/client/relationships/${relationshipId}/suspend`, {
        method: 'POST',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({ reason: 'Security review pause' }),
      }),
      ctx.env
    );
    expect(suspRes.status).toBe(200);
    expect((await callAsAgency('GET', `/api/previews/${previewId}`)).status).toBe(403);
    expect((await callAsAgency('DELETE', `/api/previews/${previewId}`)).status).toBe(403);
  });

  it('blocks non-preview worker, wrangler, canary, git, domain, and dns mutations against active previews and preserves shared scripts on cleanup', async () => {
    const { ctx, state } = createCloseoutHarness();
    const reg = await registerTestUser(ctx.app, ctx.env, { organizationName: 'NonPreview Isolation Org' });
    const accountId = await seedVerifiedAccount(ctx, reg, state.cfAccountId);
    const project = await seedProject(ctx, reg, accountId);
    const now = new Date().toISOString();

    // Seed a production Queue binding so preview provisions an isolated preview-owned queue
    await ctx.env.DB.prepare(
      `INSERT INTO worker_bindings (
        id, organization_id, project_id, cloudflare_account_id, environment_name,
        binding_type, binding_name, resource_id, metadata_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, 'production', 'queue', 'JOBS', 'prod-jobs', '{"queue_name":"prod-jobs"}', ?, ?)`
    )
      .bind(crypto.randomUUID(), reg.user.organizationId, project.id, accountId, now, now)
      .run();

    // Create & deploy preview with isolated worker_route + DNS record + queue
    const createRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          slug: 'pr-iso',
          cloudflareAccountId: accountId,
          sourceRevisionId: project.revisionId,
          routingMode: 'worker_route',
          previewHostname: 'pr-iso.example-preview.test',
          previewRoutePattern: 'pr-iso.example-preview.test/*',
          cfZoneId: state.zoneId,
        }),
      }),
      ctx.env
    );
    expect(createRes.status).toBe(201);
    const preview = ((await createRes.json()) as { preview: { id: string; targetScriptName: string; environmentName: string } }).preview;

    const depRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${preview.id}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmed: true }),
      }),
      ctx.env
    );
    expect(depRes.status).toBe(200);
    const depBody = (await depRes.json()) as { deploymentId: string };
    const ready = await processQueuedPreviewDeploymentForTest(ctx.env, depBody.deploymentId, reg.user.organizationId);
    expect(ready.status).toBe('ready');
    expect(ready.routingStatus).toBe('active');
    expect(ready.dnsRecordId).toBeTruthy();

    // Verify dns_record is persisted as preview_owned active resource
    const dnsRow = await ctx.env.DB.prepare(
      `SELECT resource_id, ownership_mode, cleanup_status FROM preview_environment_resources
       WHERE preview_environment_id = ? AND binding_type = 'dns_record' LIMIT 1`
    )
      .bind(preview.id)
      .first<{ resource_id: string; ownership_mode: string; cleanup_status: string }>();
    expect(dnsRow?.resource_id).toBe(ready.dnsRecordId);
    expect(dnsRow?.ownership_mode).toBe('preview_owned');

    const queueRow = await ctx.env.DB.prepare(
      `SELECT resource_id, resource_name FROM preview_environment_resources
       WHERE preview_environment_id = ? AND binding_type = 'queue' LIMIT 1`
    )
      .bind(preview.id)
      .first<{ resource_id: string; resource_name: string }>();
    expect(queueRow).toBeTruthy();

    // 1. Workers routes cannot mutate, rollback, route, or delete active preview script or attach colliding route pattern
    const wSettings = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/workers/${accountId}/${preview.targetScriptName}/settings`, {
        method: 'PATCH',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ logpush: true }),
      }),
      ctx.env
    );
    expect(wSettings.status).toBe(409);

    const wRollback = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/workers/${accountId}/${preview.targetScriptName}/rollback`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ versionId: 'ver-1' }),
      }),
      ctx.env
    );
    expect(wRollback.status).toBe(409);

    const wRouteScript = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/workers/${accountId}/zones/${state.zoneId}/routes`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ pattern: 'other.example-preview.test/*', scriptName: preview.targetScriptName }),
      }),
      ctx.env
    );
    expect(wRouteScript.status).toBe(409);

    const wRoutePattern = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/workers/${accountId}/zones/${state.zoneId}/routes`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ pattern: 'pr-iso.example-preview.test/*', scriptName: 'prod-app' }),
      }),
      ctx.env
    );
    expect(wRoutePattern.status).toBe(409);

    const wDelete = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/workers/${accountId}/${preview.targetScriptName}`, {
        method: 'DELETE',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirm: true }),
      }),
      ctx.env
    );
    expect(wDelete.status).toBe(409);

    // 2. Wrangler routes block preview-* environments, active preview scripts, preview queues, and preview-* bindings
    const wrImport = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/import`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ environmentName: preview.environmentName, rawText: 'name = "bad"' }),
      }),
      ctx.env
    );
    expect(wrImport.status).toBe(400);

    const wrConfig = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/config`, {
        method: 'PUT',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ environmentName: preview.environmentName }),
      }),
      ctx.env
    );
    expect(wrConfig.status).toBe(400);

    const wrProvExec = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/provisioning/execute`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          confirm: true,
          cloudflareAccountId: accountId,
          environmentName: 'production',
          targetScriptName: preview.targetScriptName,
        }),
      }),
      ctx.env
    );
    expect(wrProvExec.status).toBe(409);

    const wrQueueConsumer = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/queues/consumer`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          confirm: true,
          cloudflareAccountId: accountId,
          queueNameOrId: queueRow!.resource_name,
          scriptName: 'prod-app',
        }),
      }),
      ctx.env
    );
    expect(wrQueueConsumer.status).toBe(409);

    const previewBindingId = crypto.randomUUID();
    await ctx.env.DB.prepare(
      `INSERT INTO worker_bindings (
        id, organization_id, project_id, cloudflare_account_id, environment_name,
        binding_type, binding_name, plain_value, metadata_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'plain_text', 'PV_VAR', 'x', '{}', ?, ?)`
    )
      .bind(previewBindingId, reg.user.organizationId, project.id, accountId, preview.environmentName, now, now)
      .run();

    const wrPatchBinding = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/bindings/${previewBindingId}`, {
        method: 'PATCH',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ plainValue: 'hijack' }),
      }),
      ctx.env
    );
    expect(wrPatchBinding.status).toBe(409);

    const wrDelBinding = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/bindings/${previewBindingId}`, {
        method: 'DELETE',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
      }),
      ctx.env
    );
    expect(wrDelBinding.status).toBe(409);

    // 3. Canary rollouts block active preview scripts
    const canaryRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/canary/rollouts', {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          cloudflareAccountId: accountId,
          scriptName: preview.targetScriptName,
          projectId: project.id,
          stableVersionId: 'ver-stable-1',
          canaryVersionId: 'ver-canary-2',
          canaryPercentage: 10,
        }),
      }),
      ctx.env
    );
    expect(canaryRes.status).toBe(409);

    // 4. Git triggers block preview-* env, preview script overrides, AND pre-existing trigger targeting script once claimed by preview
    const gitPreviewEnv = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/git/triggers', {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          projectId: project.id,
          repoFullName: 'acme/worker-repo',
          environmentName: preview.environmentName,
          targetAccountIds: [accountId],
        }),
      }),
      ctx.env
    );
    expect(gitPreviewEnv.status).toBe(409);

    const gitSafeCreate = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/git/triggers', {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          projectId: project.id,
          repoFullName: 'acme/worker-repo',
          environmentName: 'staging',
          scriptNameOverride: 'other-safe-script',
          targetAccountIds: [accountId],
        }),
      }),
      ctx.env
    );
    expect(gitSafeCreate.status).toBe(201);
    const gitTriggerId = ((await gitSafeCreate.json()) as { trigger: { id: string } }).trigger.id;

    const gitUpdateToPreview = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/git/triggers/${gitTriggerId}`, {
        method: 'PATCH',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ scriptNameOverride: preview.targetScriptName }),
      }),
      ctx.env
    );
    expect(gitUpdateToPreview.status).toBe(409);

    await ctx.env.DB.prepare(
      `UPDATE project_git_triggers SET script_name_override = ? WHERE id = ?`
    )
      .bind(preview.targetScriptName, gitTriggerId)
      .run();

    const gitExecBlocked = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/git/triggers/${gitTriggerId}/test`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
      }),
      ctx.env
    );
    expect(gitExecBlocked.status).toBe(409);

    // 5. Domains workspace plan/apply and DNS record edit/delete block active preview hostnames, scripts, and preview-owned DNS records
    const domPlanHost = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/domains/wizard/plan', {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          accountId,
          zoneId: state.zoneId,
          hostname: 'pr-iso.example-preview.test',
          destinationType: 'clareos_app',
          targetAccountId: accountId,
          targetScriptName: 'prod-app',
        }),
      }),
      ctx.env
    );
    expect(domPlanHost.status).toBe(409);

    const domApplyScript = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/domains/wizard/apply', {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          confirm: true,
          accountId,
          zoneId: state.zoneId,
          hostname: 'unrelated.example-preview.test',
          destinationType: 'clareos_app',
          targetAccountId: accountId,
          targetScriptName: preview.targetScriptName,
        }),
      }),
      ctx.env
    );
    expect(domApplyScript.status).toBe(409);

    const dnsDelBlocked = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/dns/${accountId}/zones/${state.zoneId}/records/${ready.dnsRecordId}`, {
        method: 'DELETE',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirm: true }),
      }),
      ctx.env
    );
    expect(dnsDelBlocked.status).toBe(409);

    // 6. Active provisioning/deploying lock rejects config, secrets, revision, confirm, expire, and delete (409)
    await ctx.env.DB.prepare(`UPDATE preview_environments SET status = 'provisioning' WHERE id = ?`)
      .bind(preview.id)
      .run();
    const lockedCalls = await Promise.all([
      ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${preview.id}/config`, {
          method: 'PATCH',
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
          body: JSON.stringify({ name: 'Race' }),
        }),
        ctx.env
      ),
      ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${preview.id}/secrets`, {
          method: 'PUT',
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
          body: JSON.stringify({ secretName: 'RACE', secretValue: 'v' }),
        }),
        ctx.env
      ),
      ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${preview.id}/revision`, {
          method: 'POST',
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
          body: JSON.stringify({ sourceRevisionId: project.revisionId }),
        }),
        ctx.env
      ),
      ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${preview.id}/confirm`, {
          method: 'POST',
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
          body: JSON.stringify({}),
        }),
        ctx.env
      ),
      ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${preview.id}/expire`, {
          method: 'POST',
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
          body: JSON.stringify({}),
        }),
        ctx.env
      ),
      ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${preview.id}`, {
          method: 'DELETE',
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
        }),
        ctx.env
      ),
    ]);
    for (const r of lockedCalls) {
      expect(r.status).toBe(409);
    }

    // 7. Preserved script referenced externally is not deleted remoteside AND keeps inventory & deployment version active
    await ctx.env.DB.prepare(`UPDATE preview_environments SET status = 'ready' WHERE id = ?`)
      .bind(preview.id)
      .run();
    await ctx.env.DB.prepare(
      `INSERT INTO domain_mappings (
        id, organization_id, cloudflare_account_id, cf_zone_id, zone_name, hostname,
        route_pattern, destination_type, target_account_id, target_script_name, status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'shared-ref.example-preview.test', 'shared-ref.example-preview.test/*', 'clareos_app', ?, ?, 'active', ?, ?)`
    )
      .bind(crypto.randomUUID(), reg.user.organizationId, accountId, state.zoneId, state.zoneName, accountId, preview.targetScriptName, now, now)
      .run();

    const cleanupPreserved = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${preview.id}`, {
        method: 'DELETE',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
      }),
      ctx.env
    );
    expect(cleanupPreserved.status).toBe(200);
    expect(state.scripts.has(preview.targetScriptName)).toBe(true);
    expect(state.deletedScripts).not.toContain(preview.targetScriptName);
    const invRow = await ctx.env.DB.prepare(
      `SELECT is_deleted_remote FROM account_worker_inventory WHERE cloudflare_account_id = ? AND script_name = ?`
    )
      .bind(accountId, preview.targetScriptName)
      .first<{ is_deleted_remote: number }>();
    expect(invRow?.is_deleted_remote).toBe(0);
    const dvRow = await ctx.env.DB.prepare(
      `SELECT is_active FROM deployment_versions WHERE cloudflare_account_id = ? AND script_name = ? ORDER BY created_at DESC LIMIT 1`
    )
      .bind(accountId, preview.targetScriptName)
      .first<{ is_active: number }>();
    expect(dvRow?.is_active).toBe(1);
  });

  it('recovers across R2, Queue, DO metadata, build runner unavailable/failed, and custom_domain stages without duplicates', async () => {
    const { ctx, state } = createCloseoutHarness({
      failCreateR2Once: true,
      failCreateQueueOnce: true,
      failAttachCustomDomainOnce: true,
      buildRunnerMode: 'unavailable',
    });
    const reg = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Full Stage Recovery Org' });
    const accountId = await seedVerifiedAccount(ctx, reg, state.cfAccountId);
    const project = await seedProject(ctx, reg, accountId, { packageBuild: true });
    const now = new Date().toISOString();

    await ctx.env.DB.prepare(
      `INSERT INTO worker_bindings (
        id, organization_id, project_id, cloudflare_account_id, environment_name,
        binding_type, binding_name, resource_id, metadata_json, created_at, updated_at
      ) VALUES
        (?, ?, ?, ?, 'production', 'r2_bucket', 'ASSETS', 'prod-bucket', '{"bucket_name":"prod-bucket"}', ?, ?),
        (?, ?, ?, ?, 'production', 'queue', 'WORK_Q', 'prod-jobs', '{"queue_name":"prod-jobs"}', ?, ?),
        (?, ?, ?, ?, 'production', 'durable_object_namespace', 'COUNTER_DO', 'CounterDO', '{"class_name":"CounterDO","script_name":"prod-app"}', ?, ?)`
    )
      .bind(
        crypto.randomUUID(), reg.user.organizationId, project.id, accountId, now, now,
        crypto.randomUUID(), reg.user.organizationId, project.id, accountId, now, now,
        crypto.randomUUID(), reg.user.organizationId, project.id, accountId, now, now
      )
      .run();

    const createRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          slug: 'pr-stages',
          cloudflareAccountId: accountId,
          sourceRevisionId: project.revisionId,
          routingMode: 'custom_domain',
          previewHostname: 'pr-stages.example-preview.test',
          cfZoneId: state.zoneId,
          sharedResourceApprovals: {
            COUNTER_DO: {
              mode: 'shared_approved',
              approved: true,
              reason: 'Shared staging DO namespace approved',
            },
          },
        }),
      }),
      ctx.env
    );
    expect(createRes.status).toBe(201);
    const previewId = ((await createRes.json()) as { preview: { id: string; environmentName: string } }).preview.id;

    // 1. No build runner configured -> marks preview 'unavailable' (409 BUILD_RUNNER_UNAVAILABLE) before any CF provisioning
    const depUnavail = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmed: true }),
      }),
      ctx.env
    );
    expect(depUnavail.status).toBe(409);
    expect(state.createR2Calls).toBe(0);
    const unavailDetail = (await (await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}`, {
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
      }),
      ctx.env
    )).json()) as { preview: { status: string; lifecycleStep: string } };
    expect(unavailDetail.preview.status).toBe('unavailable');
    expect(unavailDetail.preview.lifecycleStep).toBe('build_runner_unavailable');

    // 2. Configure external build runner that fails (500) -> marks preview 'failed' (422 BUILD_FAILED)
    const runnerRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/builds/runner`, {
        method: 'PUT',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          runnerType: 'external_webhook',
          webhookUrl: 'https://builder.example-ci.test/build',
          authToken: 'runner-secret-token-1234',
        }),
      }),
      ctx.env
    );
    expect(runnerRes.status).toBe(200);
    state.buildRunnerMode = 'error';
    const depBuildFail = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmed: true }),
      }),
      ctx.env
    );
    expect(depBuildFail.status).toBe(422);
    expect(state.createR2Calls).toBe(0);

    // 3. Build succeeds -> R2 creation fails cleanly before Queue
    state.buildRunnerMode = 'succeeded';
    const depR2Fail = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmed: true }),
      }),
      ctx.env
    );
    expect(depR2Fail.status).toBe(500);
    expect(state.createR2Calls).toBe(1);
    expect(state.createQueueCalls).toBe(0);

    // 4. Retry -> R2 creation succeeds (2nd attempt), then Queue creation fails cleanly
    const depQueueFail = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmed: true }),
      }),
      ctx.env
    );
    expect(depQueueFail.status).toBe(500);
    expect(state.createR2Calls).toBe(2);
    expect(state.createQueueCalls).toBe(1);

    // 5. Retry -> R2 is idempotently reused (stays 2), Queue succeeds (2nd attempt), DO shared binding retains script_name & empty do_migrations_json, deploys Worker
    const depOk = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmed: true }),
      }),
      ctx.env
    );
    expect(depOk.status).toBe(200);
    expect(state.createR2Calls).toBe(2);
    expect(state.createQueueCalls).toBe(2);

    const doBinding = await ctx.env.DB.prepare(
      `SELECT metadata_json FROM worker_bindings
       WHERE project_id = ? AND environment_name = 'preview-pr-stages' AND binding_type = 'durable_object_namespace'`
    )
      .bind(project.id)
      .first<{ metadata_json: string }>();
    const parsedDoMeta = JSON.parse(doBinding!.metadata_json) as { class_name?: string; script_name?: string };
    expect(parsedDoMeta.class_name).toBe('CounterDO');
    expect(parsedDoMeta.script_name).toBe('prod-app');

    const pvConfig = await ctx.env.DB.prepare(
      `SELECT do_migrations_json FROM worker_configurations WHERE project_id = ? AND environment_name = 'preview-pr-stages'`
    )
      .bind(project.id)
      .first<{ do_migrations_json: string }>();
    expect(pvConfig?.do_migrations_json).toBe('[]');

    // 6. Deployment succeeds, custom_domain routing fails once, then /sync recovers custom_domain idempotently
    const depId = ((await depOk.json()) as { deploymentId: string }).deploymentId;
    const afterCdFail = await processQueuedPreviewDeploymentForTest(ctx.env, depId, reg.user.organizationId);
    expect(afterCdFail.status).toBe('ready');
    expect(afterCdFail.routingStatus).toBe('failed');
    expect(state.createCustomDomainCalls).toBe(1);

    const syncCdOk = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/sync`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
      }),
      ctx.env
    );
    expect(syncCdOk.status).toBe(200);
    const cdBody = (await syncCdOk.json()) as { preview: { routingStatus: string; previewUrl: string } };
    expect(cdBody.preview.routingStatus).toBe('active');
    expect(cdBody.preview.previewUrl).toBe('https://pr-stages.example-preview.test');
    expect(state.createCustomDomainCalls).toBe(2);
  });

  it('enforces cross-tenant isolation, home-org RBAC, assignment maxLevels caps, and immediate revocation upon assignment removal', async () => {
    const { ctx, state } = createCloseoutHarness();
    const clientAdmin = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Client RBAC Org' });
    const otherTenant = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Foreign Tenant Org' });
    const accountId = await seedVerifiedAccount(ctx, clientAdmin, state.cfAccountId);
    const project = await seedProject(ctx, clientAdmin, accountId);

    const createRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
        method: 'POST',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({ slug: 'pr-rbac', cloudflareAccountId: accountId, sourceRevisionId: project.revisionId }),
      }),
      ctx.env
    );
    expect(createRes.status).toBe(201);
    const previewId = ((await createRes.json()) as { preview: { id: string } }).preview.id;

    // 1. Cross-tenant isolation: foreign org user cannot read or mutate client previews
    for (const [method, path, body] of [
      ['GET', `/api/previews/${previewId}`],
      ['GET', `/api/previews/${previewId}/plan`],
      ['GET', `/api/previews/${previewId}/diff`],
      ['GET', `/api/previews/${previewId}/logs`],
      ['PATCH', `/api/previews/${previewId}/config`, { name: 'Stolen' }],
      ['PUT', `/api/previews/${previewId}/secrets`, { secretName: 'X', secretValue: 'Y' }],
      ['POST', `/api/previews/${previewId}/deploy`, { confirmed: true }],
      ['DELETE', `/api/previews/${previewId}`],
    ] as Array<[string, string, unknown?]>) {
      const r = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local${path}`, {
          method,
          headers: authHeaders(otherTenant.sessionToken, otherTenant.csrfToken),
          ...(body ? { body: JSON.stringify(body) } : {}),
        }),
        ctx.env
      );
      expect([403, 404]).toContain(r.status);
    }

    // 2. Home-org RBAC: viewer is read-only; operator lacks config/secrets/delete; developer without projects.secrets cannot manage secrets
    const viewer = await createOrgMember(ctx, clientAdmin.user.organizationId, 'viewer', true);
    expect(
      (await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${previewId}`, {
          headers: authHeaders(viewer.sessionToken, viewer.csrfToken),
        }),
        ctx.env
      )).status
    ).toBe(200);
    expect(
      (await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${previewId}/deploy`, {
          method: 'POST',
          headers: authHeaders(viewer.sessionToken, viewer.csrfToken),
          body: JSON.stringify({ confirmed: true }),
        }),
        ctx.env
      )).status
    ).toBe(403);

    const operator = await createOrgMember(ctx, clientAdmin.user.organizationId, 'operator', true);
    expect(
      (await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${previewId}/config`, {
          method: 'PATCH',
          headers: authHeaders(operator.sessionToken, operator.csrfToken),
          body: JSON.stringify({ name: 'OpBlocked' }),
        }),
        ctx.env
      )).status
    ).toBe(403);
    expect(
      (await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${previewId}/secrets`, {
          method: 'PUT',
          headers: authHeaders(operator.sessionToken, operator.csrfToken),
          body: JSON.stringify({ secretName: 'OP_SEC', secretValue: 'bad' }),
        }),
        ctx.env
      )).status
    ).toBe(403);

    const restrictedDeveloper = await createOrgMember(ctx, clientAdmin.user.organizationId, 'developer', true, {
      'projects.secrets': false,
    });
    expect(
      (await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${previewId}/config`, {
          method: 'PATCH',
          headers: authHeaders(restrictedDeveloper.sessionToken, restrictedDeveloper.csrfToken),
          body: JSON.stringify({ name: 'Dev Allowed Config' }),
        }),
        ctx.env
      )).status
    ).toBe(200);
    expect(
      (await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${previewId}/secrets`, {
          method: 'PUT',
          headers: authHeaders(restrictedDeveloper.sessionToken, restrictedDeveloper.csrfToken),
          body: JSON.stringify({ secretName: 'DEV_SEC', secretValue: 'bad' }),
        }),
        ctx.env
      )).status
    ).toBe(403);
    expect(
      (await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${previewId}/secrets/reuse`, {
          method: 'PUT',
          headers: authHeaders(restrictedDeveloper.sessionToken, restrictedDeveloper.csrfToken),
          body: JSON.stringify({ authorizedSecretReuse: ['PROD_API_KEY'] }),
        }),
        ctx.env
      )).status
    ).toBe(403);

    // 3. Agency assignment maxLevels cap + immediate revocation upon assignment removal
    const agencyAdmin = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Capped Agency' });
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1, email_verified_at = ? WHERE id = ?`)
      .bind(new Date().toISOString(), agencyAdmin.user.id)
      .run();
    const agencyOperator = await createOrgMember(ctx, agencyAdmin.user.organizationId, 'org_admin', true);

    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/profile', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ agencyName: 'Capped Agency', contactEmail: agencyAdmin.user.email }),
      }),
      ctx.env
    );
    const clientOrgRow = await ctx.env.DB.prepare(`SELECT slug FROM organizations WHERE id = ?`)
      .bind(clientAdmin.user.organizationId)
      .first<{ slug: string }>();
    const invRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/invitations', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ targetIdentifier: clientOrgRow!.slug, requestedLevels: ['admin'] }),
      }),
      ctx.env
    );
    const invId = ((await invRes.json()) as { invitation: { id: string } }).invitation.id;
    const accRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/invitations/${invId}/accept`, {
        method: 'POST',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({ grantedLevels: ['admin'] }),
      }),
      ctx.env
    );
    const relId = ((await accRes.json()) as { relationship: { relationshipId: string } }).relationship.relationshipId;

    // Assign agencyOperator with maxLevels capped to ['deployments'] even though client granted ['admin']
    const assignRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/relationships/${relId}/assignments`, {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ agencyUserId: agencyOperator.userId, maxLevels: ['deployments'] }),
      }),
      ctx.env
    );
    expect(assignRes.status).toBe(200);

    const switchRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(agencyOperator.sessionToken, agencyOperator.csrfToken),
        body: JSON.stringify({ clientOrganizationId: clientAdmin.user.organizationId }),
      }),
      ctx.env
    );
    expect(switchRes.status).toBe(200);

    const callAsOp = (method: string, path: string, body?: unknown) =>
      ctx.app.fetch(
        new Request(`https://test.worker-manager.local${path}`, {
          method,
          headers: authHeaders(agencyOperator.sessionToken, agencyOperator.csrfToken, {
            'X-ClareOS-Client-Org': clientAdmin.user.organizationId,
          }),
          ...(body ? { body: JSON.stringify(body) } : {}),
        }),
        ctx.env
      );

    expect((await callAsOp('GET', `/api/previews/${previewId}`)).status).toBe(200);
    expect((await callAsOp('PATCH', `/api/previews/${previewId}/config`, { name: 'Blocked' })).status).toBe(403);
    expect((await callAsOp('PUT', `/api/previews/${previewId}/secrets`, { secretName: 'S', secretValue: 'V' })).status).toBe(403);

    // Immediate revocation when agency removes the member's assignment (even before session reload!)
    const removeAssignRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/relationships/${relId}/assignments/${agencyOperator.userId}`, {
        method: 'DELETE',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(removeAssignRes.status).toBe(200);
    expect((await callAsOp('GET', `/api/previews/${previewId}`)).status).toBe(403);
  });
});
