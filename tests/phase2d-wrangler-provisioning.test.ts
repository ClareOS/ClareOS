import { afterEach, describe, expect, it } from 'vitest';
import { hashPasswordArgon2id } from '../src/worker/crypto';
import { createTestEnv, registerTestUser } from './test-harness';

describe('Phase 2D — Wrangler Configuration & Resource Provisioning', () => {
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
    token = 'cfat_secret_phase2d_cf_token_1234567890'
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
          accountName: `Wrangler-Acct-${cfAccountId.slice(0, 6)}`,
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

  async function createProject(
    ctx: ReturnType<typeof createTestEnv>,
    reg: Awaited<ReturnType<typeof registerTestUser>>,
    name = 'Phase 2D App'
  ): Promise<{ id: string; slug: string }> {
    const res = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          name,
          mainModule: 'src/index.ts',
          compatibilityDate: '2026-01-01',
          initialCode: `export class ChatRoom {\n  fetch() { return new Response('do'); }\n}\nexport default {\n  async fetch(_req: Request, env: any) {\n    return Response.json({ ok: Boolean(env.DB && env.KV && env.BUCKET) });\n  },\n};\n`,
        }),
      }),
      ctx.env
    );
    expect(res.status).toBe(201);
    const data = (await res.json()) as { id: string; slug: string };
    return data;
  }

  async function createOrgMember(
    ctx: ReturnType<typeof createTestEnv>,
    organizationId: string,
    role: 'viewer' | 'developer' | 'org_admin',
    customPermissions: Record<string, boolean> = {}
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
    const cookie = loginRes.headers.get('set-cookie') || '';
    const sessionMatch = cookie.match(/wm_session=([^;]+)/);
    const sessionToken = sessionMatch ? decodeURIComponent(sessionMatch[1]) : '';
    const body = (await loginRes.json()) as { csrfToken: string };
    return { userId, email, sessionToken, csrfToken: body.csrfToken };
  }

  function createCloudflareProvisioningHarness(options?: {
    failD1Create?: boolean;
    omitD1AfterCreate?: boolean;
  }) {
    const cfAcctId = 'cc'.repeat(16);
    const d1Databases: Array<{ uuid: string; name: string; version: string }> = [
      { uuid: 'd1-existing-uuid-1', name: 'existing-app-db', version: 'alpha' },
    ];
    const kvNamespaces: Array<{ id: string; title: string }> = [
      { id: 'kv-existing-id-1', title: 'EXISTING_CACHE' },
    ];
    const r2Buckets: Array<{ name: string; creation_date: string }> = [
      { name: 'existing-assets-bucket', creation_date: '2026-01-01T00:00:00Z' },
    ];
    const queues: Array<{ queue_id: string; queue_name: string }> = [
      { queue_id: 'q-existing-1', queue_name: 'existing-jobs' },
    ];
    const durableObjects = [{ id: 'do-ns-1', name: 'ChatRoom', script: 'other-worker', class: 'ChatRoom' }];
    const workers = [{ id: 'auth-service', modified_on: '2026-01-02T00:00:00Z' }];
    const zones = [{ id: 'zone-1', name: 'example.com', status: 'active' }];

    const cfDeletesCalled: string[] = [];
    const queueConsumerCalls: Array<{ queueId: string; body: unknown }> = [];
    const buildWebhookCalls: Array<{ url: string; headers: Record<string, string>; body: unknown }> = [];
    const githubDispatchCalls: Array<{ url: string; headers: Record<string, string>; body: unknown }> = [];

    const fetchImpl: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      const method = (init?.method || 'GET').toUpperCase();
      const bodyStr = typeof init?.body === 'string' ? init.body : '';
      const bodyObj = bodyStr ? (JSON.parse(bodyStr) as Record<string, unknown>) : {};
      const headersRecord: Record<string, string> = {};
      if (init?.headers) {
        const h = new Headers(init.headers);
        h.forEach((v, k) => {
          headersRecord[k.toLowerCase()] = v;
        });
      }

      // External Build Runner Webhook mock
      if (url.startsWith('https://runner.example.com/')) {
        buildWebhookCalls.push({ url, headers: headersRecord, body: bodyObj });
        return Response.json({
          runId: 'runner-job-9001',
          runUrl: 'https://runner.example.com/jobs/9001',
          status: 'queued',
        });
      }

      // GitHub Actions dispatch mock
      if (url.startsWith('https://api.github.com/repos/')) {
        githubDispatchCalls.push({ url, headers: headersRecord, body: bodyObj });
        return new Response(null, { status: 204 });
      }

      // Track any Cloudflare DELETE call so we can assert Safe Binding Detach never invokes remote deletes
      if (method === 'DELETE' && url.includes('api.cloudflare.com')) {
        cfDeletesCalled.push(url);
      }

      if (url.endsWith('/user/tokens/verify')) {
        return Response.json({ success: true, result: { id: 'tok-1', status: 'active' } });
      }
      if (url.endsWith(`/accounts/${cfAcctId}`) && method === 'GET') {
        return Response.json({ success: true, result: { id: cfAcctId, name: 'Wrangler Test Account', type: 'standard' } });
      }
      if (url.endsWith(`/accounts/${cfAcctId}/workers/subdomain`)) {
        return Response.json({ success: true, result: { subdomain: 'clareos-test' } });
      }
      if (url.includes(`/accounts/${cfAcctId}/d1/database`)) {
        const singleMatch = url.match(/\/d1\/database\/([^/?]+)$/);
        if (singleMatch && method === 'GET') {
          const id = singleMatch[1];
          const found = d1Databases.find((d) => d.uuid === id);
          if (!found) {
            return Response.json({ success: false, errors: [{ code: 7404, message: 'D1 not found' }] }, { status: 404 });
          }
          return Response.json({ success: true, result: found });
        }
        if (method === 'GET') {
          return Response.json({ success: true, result: d1Databases });
        }
        if (method === 'POST') {
          if (options?.failD1Create) {
            return Response.json(
              { success: false, errors: [{ code: 7500, message: 'D1 quota limit exceeded on Cloudflare' }] },
              { status: 429 }
            );
          }
          const uuid = `d1-created-${d1Databases.length + 1}`;
          const rec = { uuid, name: String(bodyObj.name || 'new-db'), version: 'production' };
          if (!options?.omitD1AfterCreate) {
            d1Databases.push(rec);
          }
          return Response.json({ success: true, result: rec });
        }
      }

      if (url.includes(`/accounts/${cfAcctId}/storage/kv/namespaces`)) {
        if (method === 'GET') {
          return Response.json({ success: true, result: kvNamespaces });
        }
        if (method === 'POST') {
          const ns = { id: `kv-created-${kvNamespaces.length + 1}`, title: String(bodyObj.title || 'new-kv') };
          kvNamespaces.push(ns);
          return Response.json({ success: true, result: ns });
        }
      }

      if (url.includes(`/accounts/${cfAcctId}/r2/buckets`)) {
        if (method === 'GET') {
          return Response.json({ success: true, result: { buckets: r2Buckets } });
        }
        if (method === 'POST') {
          const b = { name: String(bodyObj.name || 'new-bucket'), creation_date: new Date().toISOString() };
          r2Buckets.push(b);
          return Response.json({ success: true, result: b });
        }
      }

      if (url.includes(`/accounts/${cfAcctId}/queues`)) {
        const consumerMatch = url.match(/\/queues\/([^/]+)\/consumers/);
        if (consumerMatch && method === 'POST') {
          queueConsumerCalls.push({ queueId: consumerMatch[1], body: bodyObj });
          return Response.json({
            success: true,
            result: { consumer_id: 'cons-1', script_name: bodyObj.script_name || 'worker' },
          });
        }
        const singleQ = url.match(/\/queues\/([^/?]+)$/);
        if (singleQ && method === 'GET') {
          const q = queues.find((item) => item.queue_id === singleQ[1] || item.queue_name === singleQ[1]);
          if (!q) {
            return Response.json({ success: false, errors: [{ code: 10002, message: 'Queue not found' }] }, { status: 404 });
          }
          return Response.json({ success: true, result: q });
        }
        if (method === 'GET') {
          return Response.json({ success: true, result: queues });
        }
        if (method === 'POST') {
          const q = {
            queue_id: `q-created-${queues.length + 1}`,
            queue_name: String(bodyObj.queue_name || 'new-queue'),
          };
          queues.push(q);
          return Response.json({ success: true, result: q });
        }
      }

      if (url.includes(`/accounts/${cfAcctId}/workers/durable_objects/namespaces`)) {
        return Response.json({ success: true, result: durableObjects });
      }
      if (url.includes(`/accounts/${cfAcctId}/workers/scripts`)) {
        return Response.json({ success: true, result: workers });
      }
      if (url.includes(`/accounts/${cfAcctId}/workers/domains`)) {
        return Response.json({ success: true, result: [] });
      }
      if (url.includes('/zones')) {
        return Response.json({ success: true, result: zones });
      }

      return Response.json({ success: true, result: {} });
    };

    return {
      cfAcctId,
      fetchImpl,
      cfDeletesCalled,
      queueConsumerCalls,
      buildWebhookCalls,
      githubDispatchCalls,
      d1Databases,
    };
  }

  it('parses, validates, preserves unknown TOML & JSONC fields/comments, previews diffs, and tracks Saved vs Deployed state', async () => {
    const harness = createCloudflareProvisioningHarness();
    const ctx = createTestEnv(harness.fetchImpl);
    cleanups.push(ctx.cleanup);

    const reg = await registerTestUser(ctx.app, ctx.env);
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1 WHERE id = ?`).bind(reg.user.id).run();
    const project = await createProject(ctx, reg, 'Wrangler Roundtrip');

    // Add a write-only secret first so we can verify it is never exposed and never dropped
    const addSec = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${project.id}/bindings`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          environmentName: 'production',
          bindingType: 'secret_text',
          bindingName: 'INTERNAL_SIGNING_SECRET',
          value: 'super-sensitive-secret-value-999',
        }),
      }),
      ctx.env
    );
    expect(addSec.status).toBe(201);

    // 1. Parse invalid TOML (plaintext secret warning + duplicate binding + path traversal build cwd)
    const badToml = `
name = "${project.slug}"
main = "src/index.ts"
compatibility_date = "2026-01-01"

[[d1_databases]]
binding = "SHARED"
database_name = "db1"

[[kv_namespaces]]
binding = "SHARED"
id = "kv-1"

[vars]
API_SECRET_KEY = "plaintext-secret-oops"

[build]
cwd = "../outside"
`;
    const parseBad = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/parse`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ rawText: badToml, format: 'toml' }),
      }),
      ctx.env
    );
    expect(parseBad.status).toBe(200);
    const badBody = (await parseBad.json()) as {
      validation: { valid: boolean; errors: string[]; warnings: string[]; issues: Array<{ title: string }> };
    };
    expect(badBody.validation.valid).toBe(false);
    expect(badBody.validation.errors.some((e) => e.includes('SHARED'))).toBe(true);
    expect(badBody.validation.errors.some((e) => e.includes('..'))).toBe(true);
    expect(badBody.validation.warnings.some((w) => w.includes('API_SECRET_KEY'))).toBe(true);

    // 2. Import rich JSONC with comments and unknown keys
    const jsoncInput = `{
  // Keep this JSONC comment across edits!
  "name": "${project.slug}",
  "main": "src/index.ts",
  "compatibility_date": "2026-02-01",
  "compatibility_flags": ["nodejs_compat"],
  "observability": { "enabled": true },
  "triggers": { "crons": ["0 * * * *"] },
  "d1_databases": [
    { "binding": "DB", "database_name": "app-db", "database_id": "d1-existing-uuid-1" }
  ],
  "kv_namespaces": [
    { "binding": "KV", "id": "kv-existing-id-1" }
  ],
  "r2_buckets": [
    { "binding": "BUCKET", "bucket_name": "existing-assets-bucket" }
  ],
  "durable_objects": {
    "bindings": [{ "name": "ROOM", "class_name": "ChatRoom" }]
  },
  "migrations": [
    { "tag": "v1", "new_sqlite_classes": ["ChatRoom"] }
  ],
  "queues": {
    "producers": [{ "binding": "JOBS", "queue": "existing-jobs" }],
    "consumers": [{ "queue": "existing-jobs", "max_batch_size": 15, "max_retries": 3 }]
  },
  "services": [
    { "binding": "AUTH", "service": "auth-service" }
  ],
  "vars": { "PUBLIC_MODE": "enabled" },
  "build": { "command": "npm run build", "cwd": "." },
  "assets": { "directory": "dist", "binding": "ASSETS" }
}`;

    const importRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/import`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          rawText: jsoncInput,
          format: 'jsonc',
          environmentName: 'production',
          saveAsFile: true,
        }),
      }),
      ctx.env
    );
    expect(importRes.status).toBe(200);
    const importData = (await importRes.json()) as {
      savedFilePath: string;
      workspace: {
        syncState: { status: string; lastSavedAt: string | null; lastDeployedAt: string | null };
        normalized: {
          preservedUnknown: Record<string, unknown>;
          secret_names: string[];
          migrations: Array<{ tag: string }>;
          queues_consumers: Array<{ queue: string; max_batch_size: number }>;
        };
        renderedJsonc: string;
      };
    };
    expect(importData.savedFilePath).toBe('wrangler.jsonc');
    expect(importData.workspace.syncState.status).toBe('saved_only');
    expect(importData.workspace.syncState.lastSavedAt).toBeTruthy();
    expect(importData.workspace.syncState.lastDeployedAt).toBeNull();
    expect(importData.workspace.normalized.preservedUnknown).toHaveProperty('triggers');
    expect(importData.workspace.normalized.secret_names).toContain('INTERNAL_SIGNING_SECRET');
    expect(importData.workspace.normalized.migrations[0]?.tag).toBe('v1');
    expect(importData.workspace.normalized.queues_consumers[0]?.max_batch_size).toBe(15);
    expect(importData.workspace.renderedJsonc).toContain('Keep this JSONC comment');
    expect(importData.workspace.renderedJsonc).not.toContain('super-sensitive-secret-value-999');

    // 3. Preview structured change without persisting
    const previewRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/config`, {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          environmentName: 'production',
          format: 'jsonc',
          previewOnly: true,
          compatibilityDate: '2026-03-15',
        }),
      }),
      ctx.env
    );
    expect(previewRes.status).toBe(200);
    const previewBody = (await previewRes.json()) as {
      previewOnly: boolean;
      diff: { changed: boolean; addedLines: number };
      renderedText: string;
    };
    expect(previewBody.previewOnly).toBe(true);
    expect(previewBody.diff.changed).toBe(true);
    expect(previewBody.renderedText).toContain('2026-03-15');
    expect(previewBody.renderedText).toContain('Keep this JSONC comment');
    expect(previewBody.renderedText).toContain('triggers');

    // Confirm preview did NOT mutate persisted DB
    const wsCheck = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/workspace?format=jsonc`, {
        headers: { Cookie: `wm_session=${reg.sessionToken}` },
      }),
      ctx.env
    );
    const wsBody = (await wsCheck.json()) as { normalized: { compatibility_date: string } };
    expect(wsBody.normalized.compatibility_date).toBe('2026-02-01');

    // 4. Test replaceBindings confirmation gate & verify secret_text is preserved even on replace
    const replaceNoConfirm = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/import`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          rawText: `name = "${project.slug}"\nmain = "src/index.ts"\ncompatibility_date = "2026-03-20"\n[vars]\nPUBLIC_MODE = "updated"\n`,
          format: 'toml',
          replaceBindings: true,
          confirm: false,
        }),
      }),
      ctx.env
    );
    expect(replaceNoConfirm.status).toBe(400);
    const noConfirmBody = (await replaceNoConfirm.json()) as { requiresConfirmation: boolean };
    expect(noConfirmBody.requiresConfirmation).toBe(true);

    const replaceConfirmed = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/import`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          rawText: `name = "${project.slug}"\nmain = "src/index.ts"\ncompatibility_date = "2026-03-20"\n[vars]\nPUBLIC_MODE = "updated"\n`,
          format: 'toml',
          replaceBindings: true,
          confirm: true,
        }),
      }),
      ctx.env
    );
    expect(replaceConfirmed.status).toBe(200);
    const replacedData = (await replaceConfirmed.json()) as {
      importResult: { bindingsRemoved: number };
      workspace: { normalized: { secret_names: string[] } };
    };
    expect(replacedData.importResult.bindingsRemoved).toBeGreaterThan(0);
    expect(replacedData.workspace.normalized.secret_names).toContain('INTERNAL_SIGNING_SECRET');
  });

  it('discovers resources, diagnoses bindings, plans/executes provisioning with read-after-write verification, syncs queue consumers, and detaches safely without remote delete', async () => {
    const harness = createCloudflareProvisioningHarness();
    const ctx = createTestEnv(harness.fetchImpl);
    cleanups.push(ctx.cleanup);

    const reg = await registerTestUser(ctx.app, ctx.env);
    const accountId = await seedVerifiedAccount(ctx, reg, harness.cfAcctId);
    const project = await createProject(ctx, reg, 'Provisioning App');

    // Add unlinked D1, missing KV, new R2, existing Queue, missing Service binding
    const addBinding = async (payload: Record<string, unknown>) => {
      const r = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/projects/${project.id}/bindings`, {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${reg.sessionToken}`,
            'X-CSRF-Token': reg.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(payload),
        }),
        ctx.env
      );
      expect(r.status).toBe(201);
      return (await r.json()) as { id: string };
    };

    const d1Binding = await addBinding({
      environmentName: 'production',
      bindingType: 'd1',
      bindingName: 'DB',
      approved: true,
    });
    await addBinding({
      environmentName: 'production',
      bindingType: 'kv_namespace',
      bindingName: 'CACHE',
      resourceId: 'kv-deleted-remotely-999',
      approved: true,
    });
    await addBinding({
      environmentName: 'production',
      bindingType: 'r2_bucket',
      bindingName: 'UPLOADS',
      resourceId: 'brand-new-uploads-bucket',
      approved: true,
    });
    await addBinding({
      environmentName: 'production',
      bindingType: 'queue',
      bindingName: 'JOBS',
      resourceId: 'existing-jobs',
      approved: true,
    });

    // Discover & diagnose
    const discRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/wrangler/projects/${project.id}/resources/discover?accountId=${accountId}&environment=production`,
        { headers: { Cookie: `wm_session=${reg.sessionToken}` } }
      ),
      ctx.env
    );
    expect(discRes.status).toBe(200);
    const discBody = (await discRes.json()) as {
      discovered: { d1: Array<{ uuid: string }>; kv: Array<{ id: string }>; queues: Array<{ queue_name: string }> };
      diagnostics: Array<{ bindingName: string; status: string }>;
    };
    expect(discBody.discovered.d1.length).toBe(1);
    expect(discBody.diagnostics.find((d) => d.bindingName === 'DB')?.status).toBe('unlinked');
    expect(discBody.diagnostics.find((d) => d.bindingName === 'CACHE')?.status).toBe('missing_resource');
    expect(discBody.diagnostics.find((d) => d.bindingName === 'JOBS')?.status).toBe('valid');

    // Plan with selection override: use existing D1, create new KV, skip nothing
    const overrides = {
      DB: { action: 'use_existing', selectedResourceId: 'd1-existing-uuid-1' },
      CACHE: { action: 'create_new', desiredName: 'app-prod-cache' },
    };
    const planRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/provisioning/plan`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          cloudflareAccountId: accountId,
          environmentName: 'production',
          selectionOverrides: overrides,
        }),
      }),
      ctx.env
    );
    expect(planRes.status).toBe(200);
    const planBody = (await planRes.json()) as {
      plan: { missingCount: number; items: Array<{ bindingName: string; status: string }> };
    };
    expect(planBody.plan.items.find((i) => i.bindingName === 'DB')?.status).toBe('existing');
    expect(planBody.plan.items.find((i) => i.bindingName === 'CACHE')?.status).toBe('missing_to_create');
    expect(planBody.plan.items.find((i) => i.bindingName === 'UPLOADS')?.status).toBe('missing_to_create');

    // Execute without confirm: true must fail (400)
    const unconfirmedExec = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/provisioning/execute`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          cloudflareAccountId: accountId,
          environmentName: 'production',
          selectionOverrides: overrides,
          confirm: false,
        }),
      }),
      ctx.env
    );
    expect(unconfirmedExec.status).toBe(400);

    // Execute with confirm: true and idempotencyKey
    const execRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/provisioning/execute`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          cloudflareAccountId: accountId,
          environmentName: 'production',
          selectionOverrides: overrides,
          idempotencyKey: 'prov-idem-test-001',
          confirm: true,
        }),
      }),
      ctx.env
    );
    expect(execRes.status).toBe(200);
    const execBody = (await execRes.json()) as {
      status: string;
      created: Array<{ bindingName: string; resourceId: string }>;
      existingLinked: Array<{ bindingName: string; resourceId: string }>;
      verifications: Array<{ bindingName: string; verified: boolean }>;
    };
    expect(execBody.status).toBe('completed');
    expect(execBody.created.map((c) => c.bindingName).sort()).toEqual(['CACHE', 'UPLOADS']);
    expect(execBody.existingLinked.some((e) => e.bindingName === 'DB' && e.resourceId === 'd1-existing-uuid-1')).toBe(
      true
    );
    expect(execBody.verifications.every((v) => v.verified)).toBe(true);

    // Idempotent replay check
    const replayRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/provisioning/execute`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          cloudflareAccountId: accountId,
          environmentName: 'production',
          selectionOverrides: overrides,
          idempotencyKey: 'prov-idem-test-001',
          confirm: true,
        }),
      }),
      ctx.env
    );
    expect(replayRes.status).toBe(200);
    const replayBody = (await replayRes.json()) as { idempotentReplay?: boolean };
    expect(replayBody.idempotentReplay).toBe(true);

    // Queue consumer sync
    const qSyncRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/queues/consumer`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          cloudflareAccountId: accountId,
          queueNameOrId: 'existing-jobs',
          scriptName: project.slug,
          batchSize: 20,
          maxRetries: 4,
          confirm: true,
        }),
      }),
      ctx.env
    );
    expect(qSyncRes.status).toBe(200);
    expect(harness.queueConsumerCalls.length).toBe(1);

    // Safe binding detach MUST NOT invoke Cloudflare DELETE API
    const detachRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/bindings/${d1Binding.id}`, {
        method: 'DELETE',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
        },
      }),
      ctx.env
    );
    expect(detachRes.status).toBe(200);
    const detachBody = (await detachRes.json()) as { remoteResourceDeleted: boolean };
    expect(detachBody.remoteResourceDeleted).toBe(false);
    expect(harness.cfDeletesCalled.length).toBe(0);
  });

  it('propagates real Cloudflare provisioning errors instead of faking success', async () => {
    const harness = createCloudflareProvisioningHarness({ failD1Create: true });
    const ctx = createTestEnv(harness.fetchImpl);
    cleanups.push(ctx.cleanup);

    const reg = await registerTestUser(ctx.app, ctx.env);
    const accountId = await seedVerifiedAccount(ctx, reg, harness.cfAcctId);
    const project = await createProject(ctx, reg, 'Error Propagation App');

    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${project.id}/bindings`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          environmentName: 'production',
          bindingType: 'd1',
          bindingName: 'DB_FAIL',
          approved: true,
        }),
      }),
      ctx.env
    );

    const execRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/provisioning/execute`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          cloudflareAccountId: accountId,
          environmentName: 'production',
          confirm: true,
        }),
      }),
      ctx.env
    );
    expect(execRes.status).toBe(400);
    const errBody = (await execRes.json()) as { error: string };
    expect(errBody.error).toContain('D1 quota limit exceeded');
  });

  it('inspects manifests safely, records runner_unavailable when unconfigured, blocks SSRF URLs, dispatches webhooks & GitHub Actions, enforces RBAC and org isolation', async () => {
    const harness = createCloudflareProvisioningHarness();
    const ctx = createTestEnv(harness.fetchImpl);
    cleanups.push(ctx.cleanup);

    const reg = await registerTestUser(ctx.app, ctx.env);
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1 WHERE id = ?`).bind(reg.user.id).run();
    const project = await createProject(ctx, reg, 'Build Lifecycle App');

    // Add package.json + pnpm-lock.yaml + tsconfig.json as inert project files
    const addFile = async (filePath: string, contentText: string) => {
      const res = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/projects/${project.id}/files`, {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${reg.sessionToken}`,
            'X-CSRF-Token': reg.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ filePath, contentText }),
        }),
        ctx.env
      );
      expect(res.status).toBe(201);
    };

    await addFile(
      'package.json',
      JSON.stringify({
        name: 'worker-build-demo',
        scripts: { build: 'vite build && tsc --noEmit' },
        dependencies: { hono: '^4.0.0' },
      })
    );
    await addFile('pnpm-lock.yaml', 'lockfileVersion: 9.0\n');
    await addFile('tsconfig.json', '{"compilerOptions":{"strict":true}}');

    // Inspect build manifest without runner
    const buildsRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/builds`, {
        headers: { Cookie: `wm_session=${reg.sessionToken}` },
      }),
      ctx.env
    );
    expect(buildsRes.status).toBe(200);
    const buildsBody = (await buildsRes.json()) as {
      manifest: {
        packageManager: string;
        lockfileDetected: string;
        suggestedBuildCommand: string;
        readiness: string;
      };
      runnerConfig: { configured: boolean };
    };
    expect(buildsBody.manifest.packageManager).toBe('pnpm');
    expect(buildsBody.manifest.lockfileDetected).toBe('pnpm-lock.yaml');
    expect(buildsBody.manifest.suggestedBuildCommand).toBe('pnpm run build');
    expect(buildsBody.manifest.readiness).toBe('needs_runner');
    expect(buildsBody.runnerConfig.configured).toBe(false);

    // Execute build when runner unconfigured -> honest runner_unavailable
    const unavailRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/builds/execute`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ environmentName: 'production', confirm: true }),
      }),
      ctx.env
    );
    expect(unavailRes.status).toBe(200);
    const unavailBody = (await unavailRes.json()) as { run: { status: string; errorMessage: string } };
    expect(unavailBody.run.status).toBe('runner_unavailable');
    expect(unavailBody.run.errorMessage).toContain('external Build Runner');

    // SSRF guard must reject loopback/private IP runner URLs
    const ssrfRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/builds/runner`, {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          runnerType: 'external_webhook',
          webhookUrl: 'https://169.254.169.254/latest/meta-data',
        }),
      }),
      ctx.env
    );
    expect(ssrfRes.status).toBe(400);

    // Configure external HTTPS webhook runner with write-only secret token
    const runnerSave = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/builds/runner`, {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          runnerType: 'external_webhook',
          webhookUrl: 'https://runner.example.com/clareos/build',
          authToken: 'runner-secret-bearer-token-abc',
        }),
      }),
      ctx.env
    );
    expect(runnerSave.status).toBe(200);
    const runnerSavedBody = (await runnerSave.json()) as {
      runnerConfig: { configured: boolean; tokenConfigured: boolean };
    };
    expect(runnerSavedBody.runnerConfig.configured).toBe(true);
    expect(runnerSavedBody.runnerConfig.tokenConfigured).toBe(true);
    expect(JSON.stringify(runnerSavedBody)).not.toContain('runner-secret-bearer-token-abc');

    // Dispatch build run -> verify outbound fetch & cancellation
    const execBuild = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/builds/execute`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ environmentName: 'production', confirm: true }),
      }),
      ctx.env
    );
    expect(execBuild.status).toBe(201);
    const execBuildBody = (await execBuild.json()) as {
      run: { id: string; status: string; externalRunId: string | null };
    };
    expect(execBuildBody.run.status).toBe('queued');
    expect(execBuildBody.run.externalRunId).toBe('runner-job-9001');
    expect(harness.buildWebhookCalls.length).toBe(1);
    expect(harness.buildWebhookCalls[0]?.headers.authorization).toBe('Bearer runner-secret-bearer-token-abc');

    const cancelRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/wrangler/projects/${project.id}/builds/${execBuildBody.run.id}/cancel`,
        {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${reg.sessionToken}`,
            'X-CSRF-Token': reg.csrfToken,
          },
        }
      ),
      ctx.env
    );
    expect(cancelRes.status).toBe(200);
    const cancelBody = (await cancelRes.json()) as { run: { status: string } };
    expect(cancelBody.run.status).toBe('cancelled');

    // Switch runner to GitHub Actions and verify workflow_dispatch
    const ghRunnerSave = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/builds/runner`, {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          runnerType: 'github_actions',
          githubRepo: 'acme/worker-app',
          githubWorkflowId: 'deploy.yml',
          githubRef: 'main',
          authToken: 'ghp_1234567890abcdefghijklmnop',
        }),
      }),
      ctx.env
    );
    expect(ghRunnerSave.status).toBe(200);

    const ghBuild = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/builds/execute`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${reg.sessionToken}`,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ environmentName: 'production', confirm: true }),
      }),
      ctx.env
    );
    expect(ghBuild.status).toBe(201);
    expect(harness.githubDispatchCalls.length).toBe(1);

    // RBAC checks: viewer denied writes/builds; developer without projects.secrets denied secret writes
    const viewer = await createOrgMember(ctx, reg.user.organizationId, 'viewer');
    const devNoSecrets = await createOrgMember(ctx, reg.user.organizationId, 'developer', {
      'projects.secrets': false,
    });

    const viewerConfigTry = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/config`, {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${viewer.sessionToken}`,
          'X-CSRF-Token': viewer.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ compatibilityDate: '2026-04-01' }),
      }),
      ctx.env
    );
    expect(viewerConfigTry.status).toBe(403);

    const devSecretTokenTry = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/builds/runner`, {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${devNoSecrets.sessionToken}`,
          'X-CSRF-Token': devNoSecrets.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          runnerType: 'external_webhook',
          webhookUrl: 'https://runner.example.com/clareos/build',
          authToken: 'blocked-secret',
        }),
      }),
      ctx.env
    );
    expect(devSecretTokenTry.status).toBe(403);

    // Cross-organization isolation check
    const orgB = await registerTestUser(ctx.app, ctx.env);
    const crossOrgRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${project.id}/workspace`, {
        headers: { Cookie: `wm_session=${orgB.sessionToken}` },
      }),
      ctx.env
    );
    expect(crossOrgRes.status).toBe(404);

    // Verify audit logs captured Phase 2D actions
    const logs = await ctx.env.DB.prepare(
      `SELECT action FROM audit_logs WHERE organization_id = ?`
    )
      .bind(reg.user.organizationId)
      .all<{ action: string }>();
    const actions = logs.results.map((r) => r.action);
    expect(actions).toContain('project.build_runner_updated');
    expect(actions).toContain('project.build_runner_unavailable');
    expect(actions).toContain('project.build_dispatched');
    expect(actions).toContain('project.build_cancelled');
  });
});
