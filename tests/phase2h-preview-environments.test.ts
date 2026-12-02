import { afterEach, describe, expect, it } from 'vitest';
import { hashPasswordArgon2id } from '../src/worker/crypto';
import { runScheduledSyncTasks } from '../src/worker/index';
import {
  cleanupExpiredPreviewEnvironments,
  processQueuedPreviewDeploymentForTest,
} from '../src/worker/services/preview-environments-service';
import type { Role } from '../src/worker/types';
import { createTestEnv, extractSessionCookie, registerTestUser } from './test-harness';

describe('Phase 2H — Preview Environments & Safe Lifecycle Management', () => {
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
    failDeleteQueueList?: boolean;
    failDeleteD1Ids: Set<string>;
    buildRunnerMode: 'succeeded' | 'queued' | 'error';
    buildDispatchCount: number;
    healthResponseStatus: number;
    healthResponseBody: string;
  }

  function createPreviewHarness(overrides?: Partial<MockCfState>) {
    const cfAccountId = overrides?.cfAccountId || 'aa'.repeat(16);
    const zoneId = overrides?.zoneId || 'zz'.repeat(16);
    const zoneName = overrides?.zoneName || 'example-preview.test';

    const state: MockCfState = {
      cfAccountId,
      workersDevSubdomain: overrides?.workersDevSubdomain !== undefined ? overrides.workersDevSubdomain : 'acme-edge',
      zoneId,
      zoneName,
      scripts: overrides?.scripts || new Map([['prod-app', { id: 'prod-app', moduleUploads: 1, secrets: { PROD_API_KEY: 'present' } }]]),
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
      failDeleteQueueList: overrides?.failDeleteQueueList ?? false,
      failDeleteD1Ids: overrides?.failDeleteD1Ids || new Set<string>(),
      buildRunnerMode: overrides?.buildRunnerMode || 'succeeded',
      buildDispatchCount: 0,
      healthResponseStatus: overrides?.healthResponseStatus ?? 200,
      healthResponseBody: overrides?.healthResponseBody ?? JSON.stringify({ ok: true, env: 'preview' }),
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

      // External Build Runner mock
      if (url.hostname === 'builder.example-ci.test') {
        state.buildDispatchCount++;
        if (state.buildRunnerMode === 'error') {
          return new Response(JSON.stringify({ error: 'Build compilation failed cleanly' }), { status: 500 });
        }
        if (state.buildRunnerMode === 'queued') {
          return new Response(
            JSON.stringify({ status: 'queued', runId: `ext-build-${state.buildDispatchCount}`, runUrl: 'https://builder.example-ci.test/runs/1' }),
            { status: 202, headers: { 'Content-Type': 'application/json' } }
          );
        }
        return new Response(
          JSON.stringify({ status: 'succeeded', runId: `ext-build-${state.buildDispatchCount}`, runUrl: 'https://builder.example-ci.test/runs/1' }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      // Preview Health Probe target mock
      if (url.hostname.endsWith('.workers.dev') || url.hostname.endsWith(`.${state.zoneName}`) || url.hostname === state.zoneName) {
        return new Response(state.healthResponseBody, {
          status: state.healthResponseStatus,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      // Cloudflare API v4 mock
      if (url.hostname === 'api.cloudflare.com') {
        const apiPath = url.pathname.replace(/^\/client\/v4/, '');

        if (apiPath === '/user/tokens/verify') {
          return cfJson({ id: 'cf-tok-1', status: 'active' });
        }
        if (apiPath === `/accounts/${state.cfAccountId}`) {
          return cfJson({ id: state.cfAccountId, name: 'Acme Cloudflare', settings: { enforce_twofactor: false } });
        }

        // Workers scripts list
        if (apiPath === `/accounts/${state.cfAccountId}/workers/scripts` && method === 'GET') {
          return cfJson(
            Array.from(state.scripts.values()).map((s) => ({
              id: s.id,
              etag: `etag-${s.id}`,
              created_on: '2026-01-01T00:00:00.000Z',
              modified_on: '2026-01-01T00:00:00.000Z',
            }))
          );
        }

        // Workers subdomain at account level
        if (apiPath === `/accounts/${state.cfAccountId}/workers/subdomain` && method === 'GET') {
          if (!state.workersDevSubdomain) {
            return cfError('workers.dev subdomain is not configured', 404, 10007);
          }
          return cfJson({ subdomain: state.workersDevSubdomain });
        }

        // Worker script-specific routes
        const scriptMatch = apiPath.match(/^\/accounts\/([^/]+)\/workers\/scripts\/([^/]+)(.*)$/);
        if (scriptMatch && scriptMatch[1] === state.cfAccountId) {
          const scriptName = decodeURIComponent(scriptMatch[2]);
          const tail = scriptMatch[3] || '';

          if (tail === '' && method === 'PUT') {
            const existing = state.scripts.get(scriptName) || { id: scriptName, moduleUploads: 0, secrets: {} };
            existing.moduleUploads++;
            state.scripts.set(scriptName, existing);
            return cfJson({ id: scriptName, etag: `etag-${existing.moduleUploads}` });
          }
          if (tail === '' && method === 'DELETE') {
            state.deletedScripts.push(scriptName);
            if (!state.scripts.has(scriptName)) {
              return cfError('Script not found', 404, 10007);
            }
            state.scripts.delete(scriptName);
            return cfJson({ id: scriptName });
          }
          if (tail === '/secrets' && method === 'PUT') {
            const body = JSON.parse(String(init?.body || '{}')) as { name: string; text: string };
            const existing = state.scripts.get(scriptName) || { id: scriptName, moduleUploads: 0, secrets: {} };
            existing.secrets[body.name] = body.text;
            state.scripts.set(scriptName, existing);
            return cfJson({ name: body.name, type: 'secret_text' });
          }
          if (tail === '/versions' && method === 'GET') {
            return cfJson({
              items: [{ id: `cf-ver-${scriptName}-1`, number: 1, metadata: { created_on: new Date().toISOString() } }],
            });
          }
          if (tail === '/deployments' && method === 'POST') {
            return cfJson({
              id: nextId('cf-dep'),
              created_on: new Date().toISOString(),
              versions: [{ version_id: `cf-ver-${scriptName}-1`, percentage: 100 }],
            });
          }
          if (tail === '/deployments' && method === 'GET') {
            return cfJson({ items: [] });
          }
          if (tail === '/subdomain' && (method === 'POST' || method === 'GET')) {
            return cfJson({ enabled: true });
          }
          if (tail === '/settings' && method === 'GET') {
            return cfJson({ bindings: [], compatibility_date: '2026-01-01', compatibility_flags: [] });
          }
        }

        // D1 databases
        if (apiPath === `/accounts/${state.cfAccountId}/d1/database`) {
          if (method === 'GET') return cfJson(state.d1s);
          if (method === 'POST') {
            const body = JSON.parse(String(init?.body || '{}')) as { name: string };
            const created = { uuid: nextId('cf-d1'), name: body.name, version: 'production' };
            state.d1s.push(created);
            return cfJson(created);
          }
        }
        const d1DelMatch = apiPath.match(/^\/accounts\/([^/]+)\/d1\/database\/([^/]+)$/);
        if (d1DelMatch && method === 'DELETE') {
          const dbId = decodeURIComponent(d1DelMatch[2]);
          if (state.failDeleteD1Ids.has(dbId)) {
            return cfError('Simulated D1 deletion failure', 500, 7400);
          }
          state.deletedD1Ids.push(dbId);
          state.d1s = state.d1s.filter((d) => d.uuid !== dbId);
          return cfJson({});
        }

        // KV namespaces
        if (apiPath === `/accounts/${state.cfAccountId}/storage/kv/namespaces`) {
          if (method === 'GET') return cfJson(state.kvs);
          if (method === 'POST') {
            const body = JSON.parse(String(init?.body || '{}')) as { title: string };
            const created = { id: nextId('cf-kv'), title: body.title };
            state.kvs.push(created);
            return cfJson(created);
          }
        }
        const kvDelMatch = apiPath.match(/^\/accounts\/([^/]+)\/storage\/kv\/namespaces\/([^/]+)$/);
        if (kvDelMatch && method === 'DELETE') {
          const kvId = decodeURIComponent(kvDelMatch[2]);
          state.deletedKvIds.push(kvId);
          state.kvs = state.kvs.filter((k) => k.id !== kvId);
          return cfJson({});
        }

        // R2 buckets
        if (apiPath === `/accounts/${state.cfAccountId}/r2/buckets`) {
          if (method === 'GET') return cfJson({ buckets: state.r2s });
          if (method === 'POST') {
            const body = JSON.parse(String(init?.body || '{}')) as { name: string };
            const created = { name: body.name, creation_date: new Date().toISOString() };
            state.r2s.push(created);
            return cfJson(created);
          }
        }
        const r2DelMatch = apiPath.match(/^\/accounts\/([^/]+)\/r2\/buckets\/([^/]+)$/);
        if (r2DelMatch && method === 'DELETE') {
          const bucketName = decodeURIComponent(r2DelMatch[2]);
          state.deletedR2Names.push(bucketName);
          state.r2s = state.r2s.filter((r) => r.name !== bucketName);
          return cfJson({});
        }

        // Queues
        if (apiPath === `/accounts/${state.cfAccountId}/queues`) {
          if (method === 'GET') {
            if (state.failDeleteQueueList) {
              return cfError('Simulated Queue list outage', 503, 10000);
            }
            return cfJson(state.queues);
          }
          if (method === 'POST') {
            const body = JSON.parse(String(init?.body || '{}')) as { queue_name: string };
            const created = { queue_id: nextId('cf-q'), queue_name: body.queue_name };
            state.queues.push(created);
            return cfJson(created);
          }
        }
        const qDelMatch = apiPath.match(/^\/accounts\/([^/]+)\/queues\/([^/]+)$/);
        if (qDelMatch && method === 'DELETE') {
          const queueId = decodeURIComponent(qDelMatch[2]);
          state.deletedQueueIds.push(queueId);
          state.queues = state.queues.filter((q) => q.queue_id !== queueId);
          return cfJson({});
        }

        // Custom domains
        if (
          apiPath === `/accounts/${state.cfAccountId}/workers/domains` ||
          apiPath === `/accounts/${state.cfAccountId}/workers/domains/records`
        ) {
          if (method === 'GET') return cfJson(state.customDomains);
          if (method === 'PUT') {
            const body = JSON.parse(String(init?.body || '{}')) as {
              hostname: string;
              zone_id: string;
              service: string;
              environment?: string;
            };
            const created = {
              id: nextId('cf-dom'),
              hostname: body.hostname,
              zone_id: body.zone_id,
              service: body.service,
              environment: body.environment || 'production',
            };
            state.customDomains.push(created);
            return cfJson(created);
          }
        }
        const domDelMatch = apiPath.match(/^\/accounts\/([^/]+)\/workers\/domains\/([^/]+)$/);
        if (domDelMatch && method === 'DELETE') {
          const domId = decodeURIComponent(domDelMatch[2]);
          state.deletedCustomDomainIds.push(domId);
          state.customDomains = state.customDomains.filter((d) => d.id !== domId);
          return cfJson({});
        }

        // Zones, Worker Routes, DNS records
        if (apiPath === `/zones/${state.zoneId}` && method === 'GET') {
          return cfJson({ id: state.zoneId, name: state.zoneName, status: 'active' });
        }
        if (apiPath === `/zones/${state.zoneId}/workers/routes`) {
          if (method === 'GET') return cfJson(state.workerRoutes);
          if (method === 'POST') {
            const body = JSON.parse(String(init?.body || '{}')) as { pattern: string; script: string };
            const created = { id: nextId('cf-route'), pattern: body.pattern, script: body.script };
            state.workerRoutes.push(created);
            return cfJson(created);
          }
        }
        const routeDelMatch = apiPath.match(/^\/zones\/([^/]+)\/workers\/routes\/([^/]+)$/);
        if (routeDelMatch && method === 'DELETE') {
          const rId = decodeURIComponent(routeDelMatch[2]);
          state.deletedRouteIds.push(rId);
          state.workerRoutes = state.workerRoutes.filter((r) => r.id !== rId);
          return cfJson({ id: rId });
        }
        if (apiPath === `/zones/${state.zoneId}/dns_records`) {
          if (method === 'GET') {
            const nameFilter = url.searchParams.get('name')?.toLowerCase();
            return cfJson(
              nameFilter
                ? state.dnsRecords.filter((r) => r.name.toLowerCase() === nameFilter)
                : state.dnsRecords
            );
          }
          if (method === 'POST') {
            const body = JSON.parse(String(init?.body || '{}')) as { type: string; name: string; content: string };
            const created = { id: nextId('cf-dns'), type: body.type, name: body.name, content: body.content };
            state.dnsRecords.push(created);
            return cfJson(created);
          }
        }
        const dnsDelMatch = apiPath.match(/^\/zones\/([^/]+)\/dns_records\/([^/]+)$/);
        if (dnsDelMatch && method === 'DELETE') {
          const recId = decodeURIComponent(dnsDelMatch[2]);
          state.deletedDnsRecordIds.push(recId);
          state.dnsRecords = state.dnsRecords.filter((d) => d.id !== recId);
          return cfJson({ id: recId });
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
          apiToken: 'cfat_secret_preview_test_token_1234567890',
        }),
      }),
      ctx.env
    );
    expect(res.status).toBe(201);
    const data = (await res.json()) as { account: { id: string } };
    return data.account.id;
  }

  async function seedProjectWithFiles(
    ctx: ReturnType<typeof createTestEnv>,
    reg: Awaited<ReturnType<typeof registerTestUser>>,
    opts?: {
      name?: string;
      accountId?: string;
      scriptName?: string;
      extraFiles?: Array<{ path: string; content: string }>;
    }
  ): Promise<{ id: string; slug: string; initialRevisionId: string }> {
    const createRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          name: opts?.name || 'Acme Storefront',
          mainModule: 'src/index.ts',
          compatibilityDate: '2026-01-01',
          initialCode: `export default {\n  async fetch(_req: Request, env: any) {\n    return Response.json({ version: 'r1', hasDb: Boolean(env.DB) });\n  },\n};\n`,
        }),
      }),
      ctx.env
    );
    expect(createRes.status).toBe(201);
    const project = (await createRes.json()) as { id: string; slug: string; current_revision_id: string };

    if (opts?.extraFiles && opts.extraFiles.length > 0) {
      for (const f of opts.extraFiles) {
        const fileRes = await ctx.app.fetch(
          new Request(`https://test.worker-manager.local/api/projects/${project.id}/files`, {
            method: 'POST',
            headers: authHeaders(reg.sessionToken, reg.csrfToken),
            body: JSON.stringify({ filePath: f.path, contentText: f.content }),
          }),
          ctx.env
        );
        expect([200, 201]).toContain(fileRes.status);
      }
      const snapRes = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/projects/${project.id}/revisions`, {
          method: 'POST',
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
          body: JSON.stringify({ message: 'Revision with project files' }),
        }),
        ctx.env
      );
      expect(snapRes.status).toBe(201);
      const snapBody = (await snapRes.json()) as { revisionId: string };
      project.current_revision_id = snapBody.revisionId;
    }

    if (opts?.accountId) {
      const now = new Date().toISOString();
      await ctx.env.DB.prepare(
        `INSERT INTO worker_configurations (
          id, organization_id, project_id, environment_name, cloudflare_account_id,
          compatibility_date, compatibility_flags_json, observability_enabled, created_at, updated_at
        ) VALUES (?, ?, ?, 'production', ?, '2026-01-01', '[]', 1, ?, ?)`
      )
        .bind(
          crypto.randomUUID(),
          reg.user.organizationId,
          project.id,
          opts.accountId,
          now,
          now
        )
        .run();

      await ctx.env.DB.prepare(
        `INSERT INTO worker_bindings (
          id, organization_id, project_id, cloudflare_account_id, environment_name,
          binding_type, binding_name, plain_value, metadata_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, 'production', 'plain_text', 'PUBLIC_STAGE', 'production', '{}', ?, ?),
                 (?, ?, ?, ?, 'production', 'plain_text', 'FEATURE_X', 'off', '{}', ?, ?)`
      )
        .bind(
          crypto.randomUUID(),
          reg.user.organizationId,
          project.id,
          opts.accountId,
          now,
          now,
          crypto.randomUUID(),
          reg.user.organizationId,
          project.id,
          opts.accountId,
          now,
          now
        )
        .run();
    }

    return {
      id: project.id,
      slug: project.slug,
      initialRevisionId: project.current_revision_id,
    };
  }

  async function seedProductionBindings(
    ctx: ReturnType<typeof createTestEnv>,
    organizationId: string,
    projectId: string,
    accountId: string,
    bindings: Array<{ name: string; type: 'd1' | 'kv_namespace' | 'r2_bucket' | 'queue' | 'durable_object_namespace' | 'service'; resourceId: string; resourceName?: string }>
  ) {
    const now = new Date().toISOString();
    for (const b of bindings) {
      await ctx.env.DB.prepare(
        `INSERT INTO worker_bindings (
          id, organization_id, project_id, cloudflare_account_id, environment_name,
          binding_type, binding_name, resource_id, metadata_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, 'production', ?, ?, ?, ?, ?, ?)`
      )
        .bind(
          crypto.randomUUID(),
          organizationId,
          projectId,
          accountId,
          b.type,
          b.name,
          b.resourceId,
          JSON.stringify({ resourceName: b.resourceName || b.resourceId }),
          now,
          now
        )
        .run();
    }
  }

  async function seedProductionSecret(
    ctx: ReturnType<typeof createTestEnv>,
    organizationId: string,
    projectId: string,
    accountId: string,
    secretName: string,
    secretValue: string
  ) {
    const { encryptSecret } = await import('../src/worker/crypto');
    const enc = await encryptSecret(secretValue, ctx.env.ENCRYPTION_KEY || 'test-key');
    const now = new Date().toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO worker_bindings (
        id, organization_id, project_id, cloudflare_account_id, environment_name,
        binding_type, binding_name, encrypted_value, value_iv, key_version, metadata_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, 'production', 'secret_text', ?, ?, ?, ?, '{}', ?, ?)`
    )
      .bind(
        crypto.randomUUID(),
        organizationId,
        projectId,
        accountId,
        secretName,
        enc.ciphertext,
        enc.iv,
        enc.keyVersion,
        now,
        now
      )
      .run();
  }

  async function fetchPreviewDetail(
    ctx: ReturnType<typeof createTestEnv>,
    reg: { sessionToken: string; csrfToken: string },
    previewId: string
  ) {
    const res = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}`, {
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
      }),
      ctx.env
    );
    expect(res.status).toBe(200);
    return (await res.json()) as {
      preview: {
        id: string;
        status: string;
        targetScriptName: string;
        confirmationDigest: string;
        requiresConfirmation: boolean;
        sourceRevisionId: string;
      };
      diff: {
        secrets: Array<{
          name: string;
          productionConfigured: boolean;
          previewOverrideConfigured: boolean;
          authorizedReuse: boolean;
          isolationStatus: string;
        }>;
      };
      plan: {
        confirmationDigest: string;
        blockers: string[];
        warnings: string[];
        resources: Array<{ targetName: string; plannedMode: string }>;
      };
    };
  }

  async function createOrgMember(
    ctx: ReturnType<typeof createTestEnv>,
    organizationId: string,
    role: Role
  ) {
    const email = `${role}-${Math.random().toString(36).slice(2)}@example.com`;
    const password = 'MemberPassword123!';
    const userId = crypto.randomUUID();
    const now = new Date().toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO users (id, email, full_name, password_hash, email_verified, email_verified_at, created_at, updated_at)
       VALUES (?, ?, ?, ?, 1, ?, ?, ?)`
    )
      .bind(userId, email, `Member ${role}`, hashPasswordArgon2id(password), now, now, now)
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
    return {
      userId,
      email,
      sessionToken: extractSessionCookie(loginRes),
      csrfToken: ((await loginRes.json()) as { csrfToken: string }).csrfToken,
    };
  }

  async function setupAgencyWithAccess(
    ctx: ReturnType<typeof createTestEnv>,
    clientAdmin: Awaited<ReturnType<typeof registerTestUser>>,
    grantedLevels: string[]
  ) {
    const agencyAdmin = await registerTestUser(ctx.app, ctx.env, {
      organizationName: 'Northstar Ops',
      fullName: 'Northstar Admin',
    });
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1, email_verified_at = ? WHERE id = ?`)
      .bind(new Date().toISOString(), agencyAdmin.user.id)
      .run();

    const profRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/profile', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ agencyName: 'Northstar Ops', contactEmail: agencyAdmin.user.email }),
      }),
      ctx.env
    );
    expect(profRes.status).toBe(201);

    const orgRow = await ctx.env.DB.prepare(`SELECT slug FROM organizations WHERE id = ?`)
      .bind(clientAdmin.user.organizationId)
      .first<{ slug: string }>();

    const invRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/invitations', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({
          targetIdentifier: orgRow!.slug,
          requestedLevels: ['overview', 'monitoring', 'deployments', 'domains', 'infrastructure', 'admin'],
        }),
      }),
      ctx.env
    );
    expect(invRes.status).toBe(201);
    const { invitation } = (await invRes.json()) as { invitation: { id: string } };

    const acceptRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/invitations/${invitation.id}/accept`, {
        method: 'POST',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({ grantedLevels }),
      }),
      ctx.env
    );
    expect(acceptRes.status).toBe(200);
    const { relationship } = (await acceptRes.json()) as { relationship: { relationshipId: string } };

    // Agency member assigned explicitly to client relationship
    const operatorMember = await createOrgMember(ctx, agencyAdmin.user.organizationId, 'org_admin');
    for (const userId of [agencyAdmin.user.id, operatorMember.userId]) {
      const assignRes = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/agency/relationships/${relationship.relationshipId}/assignments`, {
          method: 'POST',
          headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
          body: JSON.stringify({ agencyUserId: userId }),
        }),
        ctx.env
      );
      expect(assignRes.status).toBe(200);
    }

    // Switch context to client
    const switchRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(operatorMember.sessionToken, operatorMember.csrfToken),
        body: JSON.stringify({ clientOrganizationId: clientAdmin.user.organizationId }),
      }),
      ctx.env
    );
    expect(switchRes.status).toBe(200);

    return {
      agencyAdmin,
      operatorMember,
      relationshipId: relationship.relationshipId,
    };
  }

  it('executes full preview lifecycle, exact immutable revision deploy, confirmation staleness, redeploy, and blocks derived/preview misuse on production endpoints', async () => {
    const { ctx, state } = createPreviewHarness();
    const reg = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Lifecycle Org' });
    const accountId = await seedVerifiedAccount(ctx, reg, state.cfAccountId);
    const project = await seedProjectWithFiles(ctx, reg, { accountId, scriptName: 'prod-app' });
    await seedProductionBindings(ctx, reg.user.organizationId, project.id, accountId, [
      { name: 'DB', type: 'd1', resourceId: 'prod-d1-uuid', resourceName: 'prod-db' },
      { name: 'KV', type: 'kv_namespace', resourceId: 'prod-kv-id', resourceName: 'PROD_KV' },
    ]);

    // 1. Create preview from r1
    const createRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          slug: 'pr-101',
          name: 'PR 101 Checkout',
          cloudflareAccountId: accountId,
          sourceRevisionId: project.initialRevisionId,
          gitRef: 'feat/pr-101',
          gitCommitSha: 'abcdef1234567890',
          ttlHours: 24,
          configOverrides: { vars: { PUBLIC_STAGE: 'preview', FEATURE_X: 'on' } },
          idempotencyKey: 'create-pr-101',
        }),
      }),
      ctx.env
    );
    expect(createRes.status).toBe(201);
    const createdRaw = (await createRes.json()) as { preview: { id: string; status: string; targetScriptName: string; sourceRevisionId: string } };
    const previewId = createdRaw.preview.id;
    const createdJson = await fetchPreviewDetail(ctx, reg, previewId);
    expect(createdJson.preview.status).toBe('pending');
    expect(createdJson.preview.targetScriptName).toBe(`${project.slug}-preview-pr-101`);
    expect(createdJson.plan.resources.some((i) => i.plannedMode === 'preview_owned')).toBe(true);

    // 2. Deploying without confirmation fails cleanly
    const unconfirmedDeploy = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmed: false }),
      }),
      ctx.env
    );
    expect(unconfirmedDeploy.status).toBe(409);

    // 3. Confirm plan, then change config -> stale confirmation digest must be rejected
    const confirm1 = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/confirm`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmationDigest: createdJson.plan.confirmationDigest }),
      }),
      ctx.env
    );
    expect(confirm1.status).toBe(200);

    const updateRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/config`, {
        method: 'PATCH',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ configOverrides: { vars: { PUBLIC_STAGE: 'preview-v2', FEATURE_X: 'on' } } }),
      }),
      ctx.env
    );
    expect(updateRes.status).toBe(200);
    const updatedDetail = await fetchPreviewDetail(ctx, reg, previewId);
    expect(updatedDetail.preview.requiresConfirmation).toBe(true);
    expect(updatedDetail.plan.confirmationDigest).not.toBe(createdJson.plan.confirmationDigest);

    const staleDeploy = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          confirmed: true,
          confirmationDigest: createdJson.plan.confirmationDigest,
        }),
      }),
      ctx.env
    );
    expect(staleDeploy.status).toBe(409);

    // 4. Confirm new digest and deploy
    const confirm2 = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/confirm`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmationDigest: updatedDetail.plan.confirmationDigest }),
      }),
      ctx.env
    );
    expect(confirm2.status).toBe(200);

    const deployRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          confirmed: true,
          confirmationDigest: updatedDetail.plan.confirmationDigest,
          idempotencyKey: 'deploy-pr-101-r1',
        }),
      }),
      ctx.env
    );
    expect(deployRes.status).toBe(200);
    const deployJson = (await deployRes.json()) as {
      preview: { status: string; lastDeploymentId: string; effectiveRevisionId: string };
      deploymentId: string;
    };
    expect(deployJson.preview.status).toBe('deploying');

    // Process queued deployment job and confirm ready + isolated URL
    const readyPreview = await processQueuedPreviewDeploymentForTest(
      ctx.env,
      deployJson.deploymentId,
      reg.user.organizationId
    );
    expect(readyPreview.status).toBe('ready');
    expect(readyPreview.routingStatus).toBe('active');
    expect(readyPreview.previewUrl).toBe(`https://${project.slug}-preview-pr-101.acme-edge.workers.dev`);

    // Verify isolated Cloudflare resources created and production ones untouched
    expect(state.scripts.has('prod-app')).toBe(true);
    expect(state.scripts.has(`${project.slug}-preview-pr-101`)).toBe(true);
    expect(state.d1s.some((d) => d.uuid === 'prod-d1-uuid')).toBe(true);
    expect(state.d1s.length).toBeGreaterThan(1);
    expect(state.kvs.length).toBeGreaterThan(1);

    // 5. Derived preview revision must NOT pollute /api/projects/:id/versions, rollback, or new previews
    const versionsRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${project.id}/versions`, {
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
      }),
      ctx.env
    );
    expect(versionsRes.status).toBe(200);
    const versionsData = (await versionsRes.json()) as { revisions: Array<{ id: string; message: string }> };
    expect(versionsData.revisions.some((r) => r.id === deployJson.preview.effectiveRevisionId)).toBe(false);

    const rollbackDerived = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${project.id}/rollback`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          cloudflareAccountId: accountId,
          environmentName: 'production',
          scriptName: 'prod-app',
          revisionId: deployJson.preview.effectiveRevisionId,
        }),
      }),
      ctx.env
    );
    expect(rollbackDerived.status).toBe(400);

    // Direct deployment routes cannot hijack preview environment or target_script_name
    const directPreviewEnvDeploy = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments', {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          projectId: project.id,
          environmentName: 'preview-pr-101',
          mode: 'create-new',
          targets: [
            {
              cloudflareAccountId: accountId,
              targetScriptName: `${project.slug}-preview-pr-101`,
            },
          ],
        }),
      }),
      ctx.env
    );
    expect(directPreviewEnvDeploy.status).toBe(400);

    const directPreviewScriptDeploy = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments/one-click', {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          projectId: project.id,
          environmentName: 'staging',
          accountIds: [accountId],
          scriptOverrides: {
            [accountId]: `${project.slug}-preview-pr-101`,
          },
        }),
      }),
      ctx.env
    );
    expect(directPreviewScriptDeploy.status).toBe(409);

    const createFromDerived = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          slug: 'pr-bad-rev',
          cloudflareAccountId: accountId,
          sourceRevisionId: deployJson.preview.effectiveRevisionId,
        }),
      }),
      ctx.env
    );
    expect(createFromDerived.status).toBe(400);

    // 6. Create r2 and redeploy the preview from the new immutable revision
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${project.id}/files`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          filePath: 'src/index.ts',
          contentText: `export default { async fetch() { return Response.json({ version: 'r2' }); } };`,
        }),
      }),
      ctx.env
    );
    const snap2Res = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${project.id}/revisions`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ message: 'r2 feature update' }),
      }),
      ctx.env
    );
    const rev2Id = ((await snap2Res.json()) as { revisionId: string }).revisionId;

    const selectRevRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/revision`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ sourceRevisionId: rev2Id, gitCommitSha: 'deadbeef2222' }),
      }),
      ctx.env
    );
    expect(selectRevRes.status).toBe(200);
    const rev2Detail = await fetchPreviewDetail(ctx, reg, previewId);
    expect(rev2Detail.preview.sourceRevisionId).toBe(rev2Id);

    const confirm3 = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/confirm`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmationDigest: rev2Detail.plan.confirmationDigest }),
      }),
      ctx.env
    );
    expect(confirm3.status).toBe(200);

    const redeployRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}/redeploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          confirmed: true,
          confirmationDigest: rev2Detail.plan.confirmationDigest,
          idempotencyKey: 'deploy-pr-101-r2',
        }),
      }),
      ctx.env
    );
    expect(redeployRes.status).toBe(200);
    const redeployBody = (await redeployRes.json()) as { deploymentId: string };
    const redeployedReady = await processQueuedPreviewDeploymentForTest(
      ctx.env,
      redeployBody.deploymentId,
      reg.user.organizationId
    );
    expect(redeployedReady.status).toBe('ready');
    expect(redeployedReady.sourceRevisionId).toBe(rev2Id);
  });

  it('handles build runner unavailability, build failures, and async queued build resumption on sync without re-dispatching', async () => {
    const { ctx, state } = createPreviewHarness({ buildRunnerMode: 'queued' });
    const reg = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Build Runner Org' });
    const accountId = await seedVerifiedAccount(ctx, reg, state.cfAccountId);
    const project = await seedProjectWithFiles(ctx, reg, {
      accountId,
      extraFiles: [
        {
          path: 'package.json',
          content: JSON.stringify({
            name: 'acme-web',
            scripts: { build: 'vite build' },
            dependencies: { hono: '^4.0.0' },
          }),
        },
      ],
    });

    // No build runner configured yet -> runner_unavailable -> preview unavailable
    const createRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          slug: 'build-test',
          cloudflareAccountId: accountId,
          sourceRevisionId: project.initialRevisionId,
        }),
      }),
      ctx.env
    );
    expect(createRes.status).toBe(201);
    const createdBuildPreview = ((await createRes.json()) as { preview: { id: string } }).preview;
    const { preview, plan } = await fetchPreviewDetail(ctx, reg, createdBuildPreview.id);

    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${preview.id}/confirm`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmationDigest: plan.confirmationDigest }),
      }),
      ctx.env
    );

    const unavailableDeploy = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${preview.id}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmed: true, confirmationDigest: plan.confirmationDigest }),
      }),
      ctx.env
    );
    expect(unavailableDeploy.status).toBe(409);

    const afterUnavailable = await (
      await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${preview.id}`, {
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
        }),
        ctx.env
      )
    ).json() as { preview: { status: string } };
    expect(afterUnavailable.preview.status).toBe('unavailable');

    // Configure external webhook build runner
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

    // 2. Failing build runner puts preview in failed state
    state.buildRunnerMode = 'error';
    const failedBuildDeploy = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${preview.id}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmed: true, confirmationDigest: plan.confirmationDigest }),
      }),
      ctx.env
    );
    expect(failedBuildDeploy.status).toBe(422);

    // 3. Async queued build transitions to building, then resumes provisioning + deploy once build succeeds
    state.buildRunnerMode = 'queued';
    state.buildDispatchCount = 0;
    const queuedDeploy = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${preview.id}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmed: true, confirmationDigest: plan.confirmationDigest }),
      }),
      ctx.env
    );
    expect(queuedDeploy.status).toBe(200);
    const queuedJson = (await queuedDeploy.json()) as {
      preview: { status: string; lastBuildRunId: string };
    };
    expect(queuedJson.preview.status).toBe('building');
    expect(state.buildDispatchCount).toBe(1);

    // Complete external build run in DB, then call /sync -> resumes without re-dispatching build
    await ctx.env.DB.prepare(
      `UPDATE project_build_runs SET status = 'succeeded', completed_at = ?, updated_at = ? WHERE id = ?`
    )
      .bind(new Date().toISOString(), new Date().toISOString(), queuedJson.preview.lastBuildRunId)
      .run();

    const syncRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${preview.id}/sync`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
      }),
      ctx.env
    );
    expect(syncRes.status).toBe(200);
    const syncBody = (await syncRes.json()) as {
      preview: { status: string; lastDeploymentId: string | null };
    };
    expect(state.buildDispatchCount).toBe(1);
    expect(syncBody.preview.status).toBe('deploying');
    expect(syncBody.preview.lastDeploymentId).toBeTruthy();

    const finalPreview = await processQueuedPreviewDeploymentForTest(
      ctx.env,
      syncBody.preview.lastDeploymentId!,
      reg.user.organizationId
    );
    expect(finalPreview.status).toBe('ready');
  });

  it('reuses Wrangler parser validation on pinned snapshots: blocks invalid wrangler.toml and warns on stripped production routes', async () => {
    const { ctx, state } = createPreviewHarness();
    const reg = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Wrangler Preview Org' });
    const accountId = await seedVerifiedAccount(ctx, reg, state.cfAccountId);

    const invalidProject = await seedProjectWithFiles(ctx, reg, {
      name: 'Invalid Wrangler App',
      accountId,
      extraFiles: [{ path: 'wrangler.toml', content: 'name = "app"\ncompatibility_date = "not-a-date"\n[broken' }],
    });

    const badPreviewRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${invalidProject.id}/previews`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          slug: 'bad-wrangler',
          cloudflareAccountId: accountId,
          sourceRevisionId: invalidProject.initialRevisionId,
        }),
      }),
      ctx.env
    );
    expect(badPreviewRes.status).toBe(201);
    const badCreated = ((await badPreviewRes.json()) as { preview: { id: string } }).preview;
    const badJson = await fetchPreviewDetail(ctx, reg, badCreated.id);
    expect(badJson.plan.blockers.some((b) => /wrangler/i.test(b))).toBe(true);

    const badConfirm = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${badJson.preview.id}/confirm`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmationDigest: badJson.plan.confirmationDigest }),
      }),
      ctx.env
    );
    expect(badConfirm.status).toBe(409);

    // Valid wrangler.toml with production routes warns & keeps preview isolated
    const routedProject = await seedProjectWithFiles(ctx, reg, {
      name: 'Routed Wrangler App',
      accountId,
      extraFiles: [
        {
          path: 'wrangler.toml',
          content: `name = "prod-app"\nmain = "src/index.ts"\ncompatibility_date = "2026-01-15"\nroutes = [{ pattern = "shop.example.com/*", zone_name = "example.com" }]\n`,
        },
      ],
    });
    const goodPreviewRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${routedProject.id}/previews`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          slug: 'routed-wrangler',
          cloudflareAccountId: accountId,
          sourceRevisionId: routedProject.initialRevisionId,
        }),
      }),
      ctx.env
    );
    expect(goodPreviewRes.status).toBe(201);
    const goodCreated = ((await goodPreviewRes.json()) as { preview: { id: string } }).preview;
    const goodJson = await fetchPreviewDetail(ctx, reg, goodCreated.id);
    expect(goodJson.plan.blockers).toHaveLength(0);
    expect(goodJson.plan.warnings.some((w) => /production route|custom domain/i.test(w))).toBe(true);
  });

  it('handles idempotent retries and concurrent preview creation safely without duplicates or 500s', async () => {
    const { ctx, state } = createPreviewHarness();
    const reg = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Concurrency Org' });
    const accountId = await seedVerifiedAccount(ctx, reg, state.cfAccountId);
    const project = await seedProjectWithFiles(ctx, reg, { accountId });

    // Concurrent identical idempotency keys
    const idempCalls = await Promise.all(
      Array.from({ length: 4 }, () =>
        ctx.app.fetch(
          new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
            method: 'POST',
            headers: authHeaders(reg.sessionToken, reg.csrfToken),
            body: JSON.stringify({
              slug: 'pr-race',
              cloudflareAccountId: accountId,
              sourceRevisionId: project.initialRevisionId,
              idempotencyKey: 'same-key-race',
            }),
          }),
          ctx.env
        )
      )
    );
    expect(idempCalls.every((r) => r.status === 201 || r.status === 200)).toBe(true);
    const ids = await Promise.all(idempCalls.map(async (r) => ((await r.json()) as { preview: { id: string } }).preview.id));
    expect(new Set(ids).size).toBe(1);

    // Concurrent colliding slug without shared idempotencyKey -> 1 succeeds, others return 409 (never 500)
    const slugCalls = await Promise.all(
      Array.from({ length: 3 }, (_, idx) =>
        ctx.app.fetch(
          new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
            method: 'POST',
            headers: authHeaders(reg.sessionToken, reg.csrfToken),
            body: JSON.stringify({
              slug: 'pr-collision',
              cloudflareAccountId: accountId,
              sourceRevisionId: project.initialRevisionId,
              idempotencyKey: `distinct-key-${idx}`,
            }),
          }),
          ctx.env
        )
      )
    );
    const statuses = slugCalls.map((r) => r.status);
    expect(statuses.filter((s) => s === 201).length).toBe(1);
    expect(statuses.filter((s) => s === 409).length).toBe(2);
    expect(statuses.some((s) => s >= 500)).toBe(false);
  });

  it('enforces resource ownership, blocks unapproved shared bindings and production resource hijacking, and preserves shared resources on delete', async () => {
    const { ctx, state } = createPreviewHarness();
    const reg = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Isolation Org' });
    const accountId = await seedVerifiedAccount(ctx, reg, state.cfAccountId);
    const project = await seedProjectWithFiles(ctx, reg, { accountId });
    await seedProductionBindings(ctx, reg.user.organizationId, project.id, accountId, [
      { name: 'DB', type: 'd1', resourceId: 'prod-d1-uuid', resourceName: 'prod-db' },
      { name: 'BUCKET', type: 'r2_bucket', resourceId: 'prod-bucket', resourceName: 'prod-bucket' },
      { name: 'JOBS', type: 'queue', resourceId: 'prod-queue-id', resourceName: 'prod-jobs' },
      { name: 'ROOM_DO', type: 'durable_object_namespace', resourceId: 'ChatRoom', resourceName: 'ChatRoom' },
    ]);

    // 1. Create without DO approval -> blocker present, confirmation fails
    const createRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          slug: 'pr-res',
          cloudflareAccountId: accountId,
          sourceRevisionId: project.initialRevisionId,
        }),
      }),
      ctx.env
    );
    expect(createRes.status).toBe(201);
    const createdResPrev = ((await createRes.json()) as { preview: { id: string } }).preview;
    const createBody = await fetchPreviewDetail(ctx, reg, createdResPrev.id);
    expect(createBody.plan.blockers.some((b) => /ROOM_DO|Durable Object/i.test(b))).toBe(true);

    const blockedConfirm = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${createBody.preview.id}/confirm`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmationDigest: createBody.plan.confirmationDigest }),
      }),
      ctx.env
    );
    expect(blockedConfirm.status).toBe(409);

    // 2. Attempt to reuse production D1 ID while marking mode preview_owned or colliding resource -> blocked on deploy/provision
    const patchHijack = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${createBody.preview.id}/config`, {
        method: 'PATCH',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          sharedResourceApprovals: {
            ROOM_DO: { mode: 'shared_approved', approved: true, resourceId: 'ChatRoom', reason: 'Shared DO class' },
            DB: { mode: 'preview_owned', approved: true, resourceId: 'prod-d1-uuid', resourceName: 'prod-db' },
          },
        }),
      }),
      ctx.env
    );
    expect(patchHijack.status).toBe(200);
    const hijackDigest = (await fetchPreviewDetail(ctx, reg, createBody.preview.id)).plan.confirmationDigest;

    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${createBody.preview.id}/confirm`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmationDigest: hijackDigest }),
      }),
      ctx.env
    );
    const hijackDeploy = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${createBody.preview.id}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmed: true, confirmationDigest: hijackDigest }),
      }),
      ctx.env
    );
    expect(hijackDeploy.status).toBe(409);

    // 3. Valid isolated preview_owned D1/R2/Queue + explicit shared_approved BUCKET (prod-bucket) & ROOM_DO
    const validPatch = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${createBody.preview.id}/config`, {
        method: 'PATCH',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          sharedResourceApprovals: {
            ROOM_DO: { mode: 'shared_approved', approved: true, resourceId: 'ChatRoom', reason: 'Explicit shared DO' },
            BUCKET: { mode: 'shared_approved', approved: true, resourceId: 'prod-bucket', resourceName: 'prod-bucket', reason: 'Read-only shared assets' },
            DB: { mode: 'preview_owned', approved: true },
            JOBS: { mode: 'preview_owned', approved: true },
          },
        }),
      }),
      ctx.env
    );
    expect(validPatch.status).toBe(200);
    const validDigest = (await fetchPreviewDetail(ctx, reg, createBody.preview.id)).plan.confirmationDigest;
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${createBody.preview.id}/confirm`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmationDigest: validDigest }),
      }),
      ctx.env
    );
    const goodDeploy = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${createBody.preview.id}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmed: true, confirmationDigest: validDigest }),
      }),
      ctx.env
    );
    expect(goodDeploy.status).toBe(200);
    const goodDepBody = (await goodDeploy.json()) as { deploymentId: string };
    const ready = await processQueuedPreviewDeploymentForTest(ctx.env, goodDepBody.deploymentId, reg.user.organizationId);
    expect(ready.status).toBe('ready');

    // Delete preview: isolated D1, Queue, and preview worker script MUST be deleted; shared prod-bucket & prod-d1 MUST NOT be deleted
    const delRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${createBody.preview.id}`, {
        method: 'DELETE',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
      }),
      ctx.env
    );
    expect(delRes.status).toBe(200);
    const delBody = (await delRes.json()) as { preview: { status: string }; cleanedCount: number; preservedCount: number };
    expect(delBody.preview.status).toBe('deleted');
    expect(delBody.cleanedCount).toBeGreaterThanOrEqual(3);
    expect(delBody.preservedCount).toBeGreaterThanOrEqual(2);
    expect(state.deletedD1Ids).not.toContain('prod-d1-uuid');
    expect(state.deletedR2Names).not.toContain('prod-bucket');
    expect(state.deletedQueueIds).not.toContain('prod-queue-id');
    expect(state.deletedScripts).not.toContain('prod-app');
    expect(state.deletedScripts).toContain(`${project.slug}-preview-pr-res`);
  });

  it('isolates secrets, blocks unapproved/non-admin secret reuse, and never leaks secret values in responses, diffs, logs, or audit logs', async () => {
    const { ctx, state } = createPreviewHarness();
    const reg = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Secrets Org' });
    const accountId = await seedVerifiedAccount(ctx, reg, state.cfAccountId);
    const project = await seedProjectWithFiles(ctx, reg, { accountId });
    const PROD_SECRET = 'super_secret_prod_value_NEVER_LEAK_9911';
    const PREVIEW_SECRET = 'super_secret_preview_value_NEVER_LEAK_8822';
    await seedProductionSecret(ctx, reg.user.organizationId, project.id, accountId, 'STRIPE_SECRET', PROD_SECRET);

    const createRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          slug: 'pr-secrets',
          cloudflareAccountId: accountId,
          sourceRevisionId: project.initialRevisionId,
        }),
      }),
      ctx.env
    );
    expect(createRes.status).toBe(201);
    const createdRawSec = ((await createRes.json()) as { preview: { id: string } }).preview;
    const created = await fetchPreviewDetail(ctx, reg, createdRawSec.id);
    const stripeDiff = created.diff.secrets.find((s) => s.name === 'STRIPE_SECRET');
    expect(stripeDiff?.productionConfigured).toBe(true);
    expect(stripeDiff?.authorizedReuse).toBe(false);

    // Set preview-only secret
    const setSecRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${created.preview.id}/secrets`, {
        method: 'PUT',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ secretName: 'PREVIEW_API_KEY', secretValue: PREVIEW_SECRET }),
      }),
      ctx.env
    );
    expect(setSecRes.status).toBe(200);

    // Operator (no projects.secrets) cannot set secrets or authorize secret reuse
    const operator = await createOrgMember(ctx, reg.user.organizationId, 'operator');
    const opReuseRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${created.preview.id}/secrets/reuse`, {
        method: 'PUT',
        headers: authHeaders(operator.sessionToken, operator.csrfToken),
        body: JSON.stringify({ authorizedSecretReuse: ['STRIPE_SECRET'] }),
      }),
      ctx.env
    );
    expect(opReuseRes.status).toBe(403);

    // Confirm and deploy without authorizing STRIPE_SECRET -> only PREVIEW_API_KEY uploaded to preview script
    const detailRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${created.preview.id}`, {
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
      }),
      ctx.env
    );
    const detailText = await detailRes.text();
    expect(detailText).not.toContain(PROD_SECRET);
    expect(detailText).not.toContain(PREVIEW_SECRET);
    const detailJson = JSON.parse(detailText) as { plan: { confirmationDigest: string } };

    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${created.preview.id}/confirm`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmationDigest: detailJson.plan.confirmationDigest }),
      }),
      ctx.env
    );
    const deployRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${created.preview.id}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmed: true, confirmationDigest: detailJson.plan.confirmationDigest }),
      }),
      ctx.env
    );
    expect(deployRes.status).toBe(200);
    const depId = ((await deployRes.json()) as { deploymentId: string }).deploymentId;
    await processQueuedPreviewDeploymentForTest(ctx.env, depId, reg.user.organizationId);

    const previewScript = state.scripts.get(`${project.slug}-preview-pr-secrets`);
    expect(previewScript?.secrets.PREVIEW_API_KEY).toBe(PREVIEW_SECRET);
    expect(previewScript?.secrets.STRIPE_SECRET).toBeUndefined();

    // Verify logs, diffs, events, and audit logs never contain plaintext secrets
    const logsRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${created.preview.id}/logs`, {
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
      }),
      ctx.env
    );
    const logsText = await logsRes.text();
    expect(logsText).not.toContain(PROD_SECRET);
    expect(logsText).not.toContain(PREVIEW_SECRET);

    const auditRows = await ctx.env.DB.prepare(`SELECT details_json FROM audit_logs WHERE organization_id = ?`)
      .bind(reg.user.organizationId)
      .all<{ details_json: string }>();
    for (const row of auditRows.results) {
      expect(row.details_json).not.toContain(PROD_SECRET);
      expect(row.details_json).not.toContain(PREVIEW_SECRET);
    }
  });

  it('prevents DNS/route collisions across domain mappings, proxy mappings, remote CF records, and reports unavailable workers.dev cleanly', async () => {
    // Part A: Absent workers.dev subdomain reports routingStatus: unavailable and previewUrl: null
    const noSub = createPreviewHarness({ workersDevSubdomain: null });
    const regA = await registerTestUser(noSub.ctx.app, noSub.ctx.env, { organizationName: 'No Subdomain Org' });
    const acctA = await seedVerifiedAccount(noSub.ctx, regA, noSub.state.cfAccountId);
    const projA = await seedProjectWithFiles(noSub.ctx, regA, { accountId: acctA });

    const createNoSub = await noSub.ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${projA.id}/previews`, {
        method: 'POST',
        headers: authHeaders(regA.sessionToken, regA.csrfToken),
        body: JSON.stringify({ slug: 'pr-no-sub', cloudflareAccountId: acctA, sourceRevisionId: projA.initialRevisionId }),
      }),
      noSub.ctx.env
    );
    expect(createNoSub.status).toBe(201);
    const noSubCreated = ((await createNoSub.json()) as { preview: { id: string } }).preview;
    const noSubBody = await fetchPreviewDetail(noSub.ctx, regA, noSubCreated.id);
    await noSub.ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${noSubBody.preview.id}/confirm`, {
        method: 'POST',
        headers: authHeaders(regA.sessionToken, regA.csrfToken),
        body: JSON.stringify({ confirmationDigest: noSubBody.plan.confirmationDigest }),
      }),
      noSub.ctx.env
    );
    const depNoSub = await (
      await noSub.ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${noSubBody.preview.id}/deploy`, {
          method: 'POST',
          headers: authHeaders(regA.sessionToken, regA.csrfToken),
          body: JSON.stringify({ confirmed: true, confirmationDigest: noSubBody.plan.confirmationDigest }),
        }),
        noSub.ctx.env
      )
    ).json() as { deploymentId: string };
    const readyNoSub = await processQueuedPreviewDeploymentForTest(noSub.ctx.env, depNoSub.deploymentId, regA.user.organizationId);
    expect(readyNoSub.status).toBe('ready');
    expect(readyNoSub.routingStatus).toBe('unavailable');
    expect(readyNoSub.previewUrl).toBeNull();

    // Part B: Custom domain & worker route collision checks + remote custom domain & DNS protection
    const { ctx, state } = createPreviewHarness({
      dnsRecords: [{ id: 'existing-dns-1', type: 'CNAME', name: 'taken-dns.example-preview.test', content: 'prod.target' }],
      customDomains: [
        {
          id: 'existing-cf-dom-1',
          hostname: 'taken-cf.example-preview.test',
          zone_id: 'zz'.repeat(16),
          service: 'prod-app',
          environment: 'production',
        },
      ],
    });
    const reg = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Routing Collision Org' });
    const accountId = await seedVerifiedAccount(ctx, reg, state.cfAccountId);
    const project = await seedProjectWithFiles(ctx, reg, { accountId });

    // Seed local production domain_mapping collision
    const now = new Date().toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO domain_mappings (
        id, organization_id, cloudflare_account_id, cf_zone_id, zone_name,
        hostname, route_pattern, destination_type, project_id, target_account_id, target_script_name,
        status, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'app.example-preview.test', '', 'clareos_app', ?, ?, 'prod-app', 'active', ?, ?, ?)`
    )
      .bind(crypto.randomUUID(), reg.user.organizationId, accountId, state.zoneId, state.zoneName, project.id, accountId, reg.user.id, now, now)
      .run();

    // Local production domain collision blocked at create
    const localColRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          slug: 'col-local',
          cloudflareAccountId: accountId,
          sourceRevisionId: project.initialRevisionId,
          routingMode: 'custom_domain',
          previewHostname: 'app.example-preview.test',
          cfZoneId: state.zoneId,
        }),
      }),
      ctx.env
    );
    expect(localColRes.status).toBe(409);

    // Remote DNS collision detected immediately on preview creation
    const dnsColRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          slug: 'col-dns',
          cloudflareAccountId: accountId,
          sourceRevisionId: project.initialRevisionId,
          routingMode: 'custom_domain',
          previewHostname: 'taken-dns.example-preview.test',
          cfZoneId: state.zoneId,
        }),
      }),
      ctx.env
    );
    expect(dnsColRes.status).toBe(409);

    // Late-arriving remote DNS collision added after confirm is also blocked before deploy
    const lateDnsCreate = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          slug: 'col-late-dns',
          cloudflareAccountId: accountId,
          sourceRevisionId: project.initialRevisionId,
          routingMode: 'custom_domain',
          previewHostname: 'late-dns.example-preview.test',
          cfZoneId: state.zoneId,
        }),
      }),
      ctx.env
    );
    expect(lateDnsCreate.status).toBe(201);
    const lateDnsCreated = ((await lateDnsCreate.json()) as { preview: { id: string } }).preview;
    const lateDnsBody = await fetchPreviewDetail(ctx, reg, lateDnsCreated.id);
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${lateDnsBody.preview.id}/confirm`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmationDigest: lateDnsBody.plan.confirmationDigest }),
      }),
      ctx.env
    );
    state.dnsRecords.push({
      id: 'dns-late-1',
      type: 'CNAME',
      name: 'late-dns.example-preview.test',
      content: 'external.target.test',
    });
    const dnsDepRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${lateDnsBody.preview.id}/deploy`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmed: true, confirmationDigest: lateDnsBody.plan.confirmationDigest }),
      }),
      ctx.env
    );
    expect(dnsDepRes.status).toBe(409);
    expect(state.customDomains.some((d) => d.hostname === 'taken-dns.example-preview.test')).toBe(false);
    expect(state.customDomains.some((d) => d.hostname === 'late-dns.example-preview.test')).toBe(false);

    // Isolated free custom preview subdomain succeeds & removes custom domain safely on delete
    const freeRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          slug: 'pr-custom-ok',
          cloudflareAccountId: accountId,
          sourceRevisionId: project.initialRevisionId,
          routingMode: 'custom_domain',
          previewHostname: 'pr-custom-ok.example-preview.test',
          cfZoneId: state.zoneId,
        }),
      }),
      ctx.env
    );
    expect(freeRes.status).toBe(201);
    const freeCreated = ((await freeRes.json()) as { preview: { id: string } }).preview;
    const freeBody = await fetchPreviewDetail(ctx, reg, freeCreated.id);
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${freeBody.preview.id}/confirm`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmationDigest: freeBody.plan.confirmationDigest }),
      }),
      ctx.env
    );
    const freeDep = await (
      await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${freeBody.preview.id}/deploy`, {
          method: 'POST',
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
          body: JSON.stringify({ confirmed: true, confirmationDigest: freeBody.plan.confirmationDigest }),
        }),
        ctx.env
      )
    ).json() as { deploymentId: string };
    const customReady = await processQueuedPreviewDeploymentForTest(ctx.env, freeDep.deploymentId, reg.user.organizationId);
    expect(customReady.routingStatus).toBe('active');
    expect(customReady.previewUrl).toBe('https://pr-custom-ok.example-preview.test');

    // Run preview health check (succeeds, then fails -> isolated from production app monitoring)
    const hcOk = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${freeBody.preview.id}/health-check`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(hcOk.status).toBe(200);
    expect(((await hcOk.json()) as { check: { checkStatus: string } }).check.checkStatus).toBe('succeeded');

    state.healthResponseStatus = 502;
    const hcFail = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${freeBody.preview.id}/health-check`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(hcFail.status).toBe(200);
    expect(((await hcFail.json()) as { check: { checkStatus: string } }).check.checkStatus).toBe('failed');

    const prodIncidents = await ctx.env.DB.prepare(`SELECT COUNT(*) AS cnt FROM monitoring_incidents WHERE organization_id = ?`)
      .bind(reg.user.organizationId)
      .first<{ cnt: number }>();
    expect(prodIncidents?.cnt ?? 0).toBe(0);

    // Delete custom-domain preview -> deletes preview custom domain but preserves existing-cf-dom-1
    const delFree = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${freeBody.preview.id}`, {
        method: 'DELETE',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
      }),
      ctx.env
    );
    expect(delFree.status).toBe(200);
    expect(state.deletedCustomDomainIds).not.toContain('existing-cf-dom-1');
    expect(state.customDomains.some((d) => d.id === 'existing-cf-dom-1')).toBe(true);
  });

  it('supports manual expiration, scheduled cleanup with bounded batches, cleanup failure recovery (including queue list outages), and preserves history', async () => {
    const { ctx, state } = createPreviewHarness();
    const reg = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Cleanup Org' });
    const accountId = await seedVerifiedAccount(ctx, reg, state.cfAccountId);
    const project = await seedProjectWithFiles(ctx, reg, { accountId });
    await seedProductionBindings(ctx, reg.user.organizationId, project.id, accountId, [
      { name: 'JOBS', type: 'queue', resourceId: 'prod-queue-id', resourceName: 'prod-jobs' },
    ]);

    // Create 2 previews: pr-exp-1 (manual expire + queue list outage failure -> retry success) and pr-exp-2 (TTL expired for scheduled cleanup)
    const p1Res = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ slug: 'pr-exp-1', cloudflareAccountId: accountId, sourceRevisionId: project.initialRevisionId }),
      }),
      ctx.env
    );
    expect(p1Res.status).toBe(201);
    const p1Created = ((await p1Res.json()) as { preview: { id: string } }).preview;
    const p1 = await fetchPreviewDetail(ctx, reg, p1Created.id);
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${p1.preview.id}/confirm`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ confirmationDigest: p1.plan.confirmationDigest }),
      }),
      ctx.env
    );
    const d1 = (await (
      await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/previews/${p1.preview.id}/deploy`, {
          method: 'POST',
          headers: authHeaders(reg.sessionToken, reg.csrfToken),
          body: JSON.stringify({ confirmed: true, confirmationDigest: p1.plan.confirmationDigest }),
        }),
        ctx.env
      )
    ).json()) as { deploymentId: string };
    await processQueuedPreviewDeploymentForTest(ctx.env, d1.deploymentId, reg.user.organizationId);

    const p2Res = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ slug: 'pr-exp-2', cloudflareAccountId: accountId, sourceRevisionId: project.initialRevisionId }),
      }),
      ctx.env
    );
    expect(p2Res.status).toBe(201);
    const p2 = (await p2Res.json()) as { preview: { id: string } };

    // Simulate queue list outage during manual expire+cleanupNow of p1 -> must record cleanup_failed (NOT falsely deleted!)
    state.failDeleteQueueList = true;
    const exp1Res = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${p1.preview.id}/expire`, {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({ cleanupNow: true }),
      }),
      ctx.env
    );
    expect(exp1Res.status).toBe(200);
    const exp1Body = (await exp1Res.json()) as { preview: { status: string; cleanupStatus: string } };
    expect(exp1Body.preview.cleanupStatus).toBe('cleanup_failed');
    expect(exp1Body.preview.status).toBe('deleting');

    // Backdate p2 expiry and run scheduled cleanup -> p1 retries & succeeds once outage clears, p2 also deleted; bounded batch does not spin
    state.failDeleteQueueList = false;
    const pastIso = new Date(Date.now() - 60_000).toISOString();
    await ctx.env.DB.prepare(`UPDATE preview_environments SET expires_at = ? WHERE id = ?`).bind(pastIso, p2.preview.id).run();

    const schedRes = await cleanupExpiredPreviewEnvironments(ctx.env, { batchSize: 1, maxBatches: 5 });
    expect(schedRes.expiredMarked).toBe(1);
    expect(schedRes.deleted).toBe(2);
    expect(schedRes.failed).toBe(0);

    // Scheduled runner hook also exposes previewCleanup summary safely
    const schedFull = await runScheduledSyncTasks(ctx.env);
    expect(schedFull.previewCleanup).not.toBeNull();
    expect(schedFull.previewCleanup?.failed).toBe(0);

    // Deployment and audit logs preserved after deletion
    const depCount = await ctx.env.DB.prepare(`SELECT COUNT(*) AS cnt FROM deployments WHERE id = ?`)
      .bind(d1.deploymentId)
      .first<{ cnt: number }>();
    expect(depCount?.cnt).toBe(1);

    const auditActions = await ctx.env.DB.prepare(`SELECT action FROM audit_logs WHERE resource_id = ?`)
      .bind(p1.preview.id)
      .all<{ action: string }>();
    const actionNames = auditActions.results.map((r) => r.action);
    expect(actionNames).toContain('preview.created');
    expect(actionNames).toContain('preview.confirmed');
    expect(actionNames).toContain('preview.deploy_started');
    expect(actionNames).toContain('preview.expired');
    expect(actionNames).toContain('preview.cleanup_failed');
    expect(actionNames).toContain('preview.deleted');
  });

  it('enforces cross-tenant isolation, RBAC roles, agency delegated levels, and immediate revocation', async () => {
    const { ctx, state } = createPreviewHarness();
    const clientAdmin = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Client Org' });
    const otherTenant = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Other Tenant Org' });
    const accountId = await seedVerifiedAccount(ctx, clientAdmin, state.cfAccountId);
    const project = await seedProjectWithFiles(ctx, clientAdmin, { accountId });
    await seedProductionSecret(ctx, clientAdmin.user.organizationId, project.id, accountId, 'PROD_SECRET', 'secret-val-1');

    const createRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
        method: 'POST',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({ slug: 'pr-rbac', cloudflareAccountId: accountId, sourceRevisionId: project.initialRevisionId }),
      }),
      ctx.env
    );
    const previewId = ((await createRes.json()) as { preview: { id: string } }).preview.id;

    // Cross-tenant access blocked
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1 WHERE id = ?`).bind(otherTenant.user.id).run();
    const crossTenantGet = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${previewId}`, {
        headers: authHeaders(otherTenant.sessionToken, otherTenant.csrfToken),
      }),
      ctx.env
    );
    expect(crossTenantGet.status).toBe(404);

    // Home-org viewer can read but cannot mutate or delete; operator can deploy but cannot delete
    const viewer = await createOrgMember(ctx, clientAdmin.user.organizationId, 'viewer');
    const operator = await createOrgMember(ctx, clientAdmin.user.organizationId, 'operator');

    expect(
      (
        await ctx.app.fetch(
          new Request(`https://test.worker-manager.local/api/previews/${previewId}`, {
            headers: authHeaders(viewer.sessionToken, viewer.csrfToken),
          }),
          ctx.env
        )
      ).status
    ).toBe(200);

    expect(
      (
        await ctx.app.fetch(
          new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
            method: 'POST',
            headers: authHeaders(viewer.sessionToken, viewer.csrfToken),
            body: JSON.stringify({ slug: 'pr-viewer', cloudflareAccountId: accountId }),
          }),
          ctx.env
        )
      ).status
    ).toBe(403);

    expect(
      (
        await ctx.app.fetch(
          new Request(`https://test.worker-manager.local/api/previews/${previewId}`, {
            method: 'DELETE',
            headers: authHeaders(operator.sessionToken, operator.csrfToken),
          }),
          ctx.env
        )
      ).status
    ).toBe(403);

    // Agency delegated access: deployments level -> read only, no mutate/delete
    const agencyDeploy = await setupAgencyWithAccess(ctx, clientAdmin, ['overview', 'deployments']);
    expect(
      (
        await ctx.app.fetch(
          new Request(`https://test.worker-manager.local/api/previews/${previewId}`, {
            headers: authHeaders(agencyDeploy.operatorMember.sessionToken, agencyDeploy.operatorMember.csrfToken),
          }),
          ctx.env
        )
      ).status
    ).toBe(200);
    expect(
      (
        await ctx.app.fetch(
          new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
            method: 'POST',
            headers: authHeaders(agencyDeploy.operatorMember.sessionToken, agencyDeploy.operatorMember.csrfToken),
            body: JSON.stringify({ slug: 'pr-ag-deny', cloudflareAccountId: accountId }),
          }),
          ctx.env
        )
      ).status
    ).toBe(403);

    // Upgrade relationship to infrastructure: can create & confirm, CANNOT authorize secret reuse
    const upgInfra = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/client/relationships/${agencyDeploy.relationshipId}/permissions`, {
        method: 'PATCH',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({ grantedLevels: ['overview', 'deployments', 'infrastructure'] }),
      }),
      ctx.env
    );
    expect(upgInfra.status).toBe(200);

    const infraCreate = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/previews`, {
        method: 'POST',
        headers: authHeaders(agencyDeploy.operatorMember.sessionToken, agencyDeploy.operatorMember.csrfToken),
        body: JSON.stringify({
          slug: 'pr-ag-infra',
          cloudflareAccountId: accountId,
          sourceRevisionId: project.initialRevisionId,
        }),
      }),
      ctx.env
    );
    expect(infraCreate.status).toBe(201);
    const infraPreviewId = ((await infraCreate.json()) as { preview: { id: string } }).preview.id;

    const infraSecretReuse = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${infraPreviewId}/secrets/reuse`, {
        method: 'PUT',
        headers: authHeaders(agencyDeploy.operatorMember.sessionToken, agencyDeploy.operatorMember.csrfToken),
        body: JSON.stringify({ authorizedSecretReuse: ['PROD_SECRET'] }),
      }),
      ctx.env
    );
    expect(infraSecretReuse.status).toBe(403);

    // Unassign operator -> immediate access loss
    const delAssignRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/agency/relationships/${agencyDeploy.relationshipId}/assignments/${agencyDeploy.operatorMember.userId}`,
        {
          method: 'DELETE',
          headers: authHeaders(agencyDeploy.agencyAdmin.sessionToken, agencyDeploy.agencyAdmin.csrfToken),
        }
      ),
      ctx.env
    );
    expect(delAssignRes.status).toBe(200);
    // Unassign clears active delegated session immediately (404 from home org) and denies explicit client-org header (403)
    const afterUnassign = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${infraPreviewId}`, {
        headers: authHeaders(agencyDeploy.operatorMember.sessionToken, agencyDeploy.operatorMember.csrfToken),
      }),
      ctx.env
    );
    expect(afterUnassign.status).toBe(404);
    const afterUnassignHeader = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${infraPreviewId}`, {
        headers: {
          ...authHeaders(agencyDeploy.operatorMember.sessionToken, agencyDeploy.operatorMember.csrfToken),
          'X-ClareOS-Client-Org': clientAdmin.user.organizationId,
        },
      }),
      ctx.env
    );
    expect(afterUnassignHeader.status).toBe(403);

    // Upgrade agencyAdmin to admin level -> can authorize secret reuse and delete preview; then revoke relationship -> immediate loss
    const upgAdmin = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/client/relationships/${agencyDeploy.relationshipId}/permissions`, {
        method: 'PATCH',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({ grantedLevels: ['overview', 'deployments', 'infrastructure', 'admin'] }),
      }),
      ctx.env
    );
    expect(upgAdmin.status).toBe(200);
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(agencyDeploy.agencyAdmin.sessionToken, agencyDeploy.agencyAdmin.csrfToken),
        body: JSON.stringify({ clientOrganizationId: clientAdmin.user.organizationId }),
      }),
      ctx.env
    );

    const adminSecretReuse = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${infraPreviewId}/secrets/reuse`, {
        method: 'PUT',
        headers: authHeaders(agencyDeploy.agencyAdmin.sessionToken, agencyDeploy.agencyAdmin.csrfToken),
        body: JSON.stringify({ authorizedSecretReuse: ['PROD_SECRET'] }),
      }),
      ctx.env
    );
    expect(adminSecretReuse.status).toBe(200);

    const revokeRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/client/relationships/${agencyDeploy.relationshipId}/revoke`, {
        method: 'POST',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({ reason: 'Engagement ended' }),
      }),
      ctx.env
    );
    expect(revokeRes.status).toBe(200);

    // Revoking relationship immediately clears delegated context (404 from home org) and denies explicit client-org header (403)
    const afterRevoke = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${infraPreviewId}`, {
        headers: authHeaders(agencyDeploy.agencyAdmin.sessionToken, agencyDeploy.agencyAdmin.csrfToken),
      }),
      ctx.env
    );
    expect(afterRevoke.status).toBe(404);
    const afterRevokeHeader = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${infraPreviewId}`, {
        headers: {
          ...authHeaders(agencyDeploy.agencyAdmin.sessionToken, agencyDeploy.agencyAdmin.csrfToken),
          'X-ClareOS-Client-Org': clientAdmin.user.organizationId,
        },
      }),
      ctx.env
    );
    expect(afterRevokeHeader.status).toBe(403);
  });
});
