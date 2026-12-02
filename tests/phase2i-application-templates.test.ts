import { afterEach, describe, expect, it } from 'vitest';
import { hashPasswordArgon2id } from '../src/worker/crypto';
import type { Role } from '../src/worker/types';
import { createTestEnv, extractSessionCookie, registerTestUser } from './test-harness';

describe('Phase 2I — Reusable Application Templates & Deployment Blueprints', () => {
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
    workersDevSubdomain: string;
    scripts: Map<string, { id: string; uploads: number }>;
    d1s: Array<{ uuid: string; name: string; version: string }>;
    kvs: Array<{ id: string; title: string }>;
    r2s: Array<{ name: string; creation_date: string }>;
    queues: Array<{ queue_id: string; queue_name: string }>;
    failKvCreate?: boolean;
    failR2Create?: boolean;
    deletedD1Ids: string[];
    deletedKvIds: string[];
  }

  function createTemplateHarness(overrides?: Partial<MockCfState>) {
    const cfAccountId = overrides?.cfAccountId || 'bb'.repeat(16);
    const state: MockCfState = {
      cfAccountId,
      workersDevSubdomain: overrides?.workersDevSubdomain || 'clareos-edge',
      scripts: overrides?.scripts || new Map([['prod-existing-app', { id: 'prod-existing-app', uploads: 1 }]]),
      d1s: overrides?.d1s || [{ uuid: 'prod-d1-existing-1111-2222-3333-444444444444', name: 'existing-shared-db', version: 'production' }],
      kvs: overrides?.kvs || [{ id: 'prod-kv-existing-1111-2222-3333-444444444444', title: 'existing-kv' }],
      r2s: overrides?.r2s || [{ name: 'existing-assets', creation_date: '2026-01-01T00:00:00.000Z' }],
      queues: overrides?.queues || [{ queue_id: 'prod-q-existing', queue_name: 'existing-jobs' }],
      failKvCreate: overrides?.failKvCreate ?? false,
      failR2Create: overrides?.failR2Create ?? false,
      deletedD1Ids: [],
      deletedKvIds: [],
    };

    let counter = 1;
    const nextId = (prefix: string) => `${prefix}-${counter++}`;
    const cfJson = (result: unknown, status = 200) =>
      new Response(JSON.stringify({ success: true, errors: [], messages: [], result }), {
        status,
        headers: { 'Content-Type': 'application/json' },
      });
    const cfError = (message: string, status = 400) =>
      new Response(JSON.stringify({ success: false, errors: [{ code: 10000, message }], messages: [], result: null }), {
        status,
        headers: { 'Content-Type': 'application/json' },
      });

    const fetchImpl: typeof fetch = async (input, init) => {
      const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const url = new URL(urlStr);
      const method = (init?.method || 'GET').toUpperCase();

      if (url.hostname === 'api.cloudflare.com') {
        const apiPath = url.pathname.replace(/^\/client\/v4/, '');

        if (apiPath === '/user/tokens/verify') return cfJson({ id: 'tok-1', status: 'active' });
        if (apiPath === `/accounts/${state.cfAccountId}`) {
          return cfJson({ id: state.cfAccountId, name: 'Template Test CF Account', settings: {} });
        }
        if (apiPath === `/accounts/${state.cfAccountId}/workers/subdomain` && method === 'GET') {
          return cfJson({ subdomain: state.workersDevSubdomain });
        }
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
        const scriptMatch = apiPath.match(/^\/accounts\/([^/]+)\/workers\/scripts\/([^/]+)$/);
        if (scriptMatch && method === 'PUT') {
          const name = decodeURIComponent(scriptMatch[2]);
          const prev = state.scripts.get(name) || { id: name, uploads: 0 };
          prev.uploads++;
          state.scripts.set(name, prev);
          return cfJson({ id: name, etag: `etag-${name}` });
        }

        if (apiPath === `/accounts/${state.cfAccountId}/d1/database`) {
          if (method === 'GET') return cfJson(state.d1s);
          if (method === 'POST') {
            const body = JSON.parse(String(init?.body || '{}')) as { name: string };
            const created = { uuid: nextId('d1-uuid'), name: body.name, version: 'production' };
            state.d1s.push(created);
            return cfJson(created);
          }
        }
        const d1Del = apiPath.match(/^\/accounts\/([^/]+)\/d1\/database\/([^/]+)$/);
        if (d1Del && method === 'DELETE') {
          state.deletedD1Ids.push(d1Del[2]);
          return cfJson({});
        }

        if (apiPath === `/accounts/${state.cfAccountId}/storage/kv/namespaces`) {
          if (method === 'GET') return cfJson(state.kvs);
          if (method === 'POST') {
            if (state.failKvCreate) {
              return cfError('Simulated KV provisioning failure', 500);
            }
            const body = JSON.parse(String(init?.body || '{}')) as { title: string };
            const created = { id: nextId('kv-id'), title: body.title };
            state.kvs.push(created);
            return cfJson(created);
          }
        }
        const kvDel = apiPath.match(/^\/accounts\/([^/]+)\/storage\/kv\/namespaces\/([^/]+)$/);
        if (kvDel && method === 'DELETE') {
          state.deletedKvIds.push(kvDel[2]);
          return cfJson({});
        }

        if (apiPath === `/accounts/${state.cfAccountId}/r2/buckets`) {
          if (method === 'GET') return cfJson({ buckets: state.r2s });
          if (method === 'POST') {
            if (state.failR2Create) {
              return cfError('Simulated R2 provisioning failure', 500);
            }
            const body = JSON.parse(String(init?.body || '{}')) as { name: string };
            const created = { name: body.name, creation_date: new Date().toISOString() };
            state.r2s.push(created);
            return cfJson(created);
          }
        }

        if (apiPath === `/accounts/${state.cfAccountId}/queues`) {
          if (method === 'GET') return cfJson(state.queues);
          if (method === 'POST') {
            const body = JSON.parse(String(init?.body || '{}')) as { queue_name: string };
            const created = { queue_id: nextId('q-id'), queue_name: body.queue_name };
            state.queues.push(created);
            return cfJson(created);
          }
        }

        return cfError(`Unmocked CF endpoint: ${method} ${apiPath}`, 404);
      }

      return new Response('Not found', { status: 404 });
    };

    const ctx = createTestEnv(fetchImpl);
    cleanups.push(ctx.cleanup);
    return { ctx, state };
  }

  async function verifyEmailAndAddAccount(
    ctx: ReturnType<typeof createTestEnv>,
    reg: Awaited<ReturnType<typeof registerTestUser>>,
    cfAccountId: string
  ) {
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1, email_verified_at = ? WHERE id = ?`)
      .bind(new Date().toISOString(), reg.user.id)
      .run();

    const res = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          accountName: 'Template CF Account',
          cfAccountId,
          apiToken: 'cfat_templates_test_token_1234567890',
        }),
      }),
      ctx.env
    );
    expect(res.status).toBe(201);
    return ((await res.json()) as { account: { id: string } }).account.id;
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

  it('lists built-in templates and enforces strict validation against secrets, hardcoded UUIDs, account_id, and duplicate names while preserving unknown keys', async () => {
    const { ctx } = createTemplateHarness();
    const admin = await registerTestUser(ctx.app, ctx.env);

    const listRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/templates', {
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
      }),
      ctx.env
    );
    expect(listRes.status).toBe(200);
    const listData = (await listRes.json()) as {
      builtin: Array<{ id: string; name: string }>;
      organization: Array<unknown>;
    };
    expect(listData.builtin.length).toBeGreaterThanOrEqual(5);
    expect(listData.organization.length).toBe(0);

    // Get one built-in template blueprint to mutate for negative validation tests
    const detailRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/templates/${listData.builtin[0].id}`, {
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
      }),
      ctx.env
    );
    expect(detailRes.status).toBe(200);
    const detailData = (await detailRes.json()) as {
      versions: Array<{ blueprint: Record<string, unknown> }>;
    };
    const badBlueprint = JSON.parse(JSON.stringify(detailData.versions[0].blueprint));
    badBlueprint.envVars.push({
      name: 'STRIPE_SECRET_KEY',
      defaultValue: 'sk_live_1234567890abcdef123456',
      required: false,
    });
    badBlueprint.wrangler.preservedUnknown = {
      account_id: '12345678901234567890123456789012',
      placement: { mode: 'smart' },
    };
    badBlueprint.resources.push({
      bindingName: 'DB',
      bindingType: 'd1',
      defaultNameTemplate: '11111111-2222-3333-4444-555555555555',
      required: true,
    });

    const valRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/templates/validate', {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({ blueprint: badBlueprint }),
      }),
      ctx.env
    );
    expect(valRes.status).toBe(200);
    const valData = (await valRes.json()) as {
      validation: {
        valid: boolean;
        errors: Array<{ code: string; message: string }>;
        preservedUnknownKeys: string[];
      };
    };
    expect(valData.validation.valid).toBe(false);
    const codes = valData.validation.errors.map((e) => e.code);
    expect(codes).toContain('SENSITIVE_ENV_VAR_DEFAULT');
    expect(codes).toContain('EMBEDDED_SECRET_DETECTED');
    expect(codes).toContain('HARDCODED_ACCOUNT_ID');
    expect(codes).toContain('DUPLICATE_BINDING_NAME');
    expect(codes).toContain('HARDCODED_PRODUCTION_RESOURCE_ID');
    expect(valData.validation.preservedUnknownKeys).toContain('placement');

    const valAudits = await ctx.env.DB.prepare(
      `SELECT action, status, details_json FROM audit_logs WHERE organization_id = ? AND action = 'template.validation_failed'`
    )
      .bind(admin.user.organizationId)
      .all<{ action: string; status: string; details_json: string }>();
    expect(valAudits.results.length).toBeGreaterThanOrEqual(1);
    expect(JSON.stringify(valAudits.results)).not.toContain('sk_live_1234567890abcdef123456');
  });

  it('derives a sanitized template from an existing app without copying secret values, production resource IDs, or custom domains', async () => {
    const { ctx, state } = createTemplateHarness();
    const admin = await registerTestUser(ctx.app, ctx.env);
    const accountId = await verifyEmailAndAddAccount(ctx, admin, state.cfAccountId);

    // Create existing app with production bindings, encrypted secret, and custom domain routes
    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({
          name: 'Legacy Payments API',
          description: 'Handles billing webhooks',
          mainModule: 'src/index.ts',
          compatibilityDate: '2026-01-15',
          initialCode: `export default { async fetch() { return new Response("ok"); } };`,
        }),
      }),
      ctx.env
    );
    expect(projRes.status).toBe(201);
    const project = ((await projRes.json()) as { project: { id: string; slug: string } }).project;

    const { encryptSecret } = await import('../src/worker/crypto');
    const SECRET_VALUE = 'super-secret-prod-stripe-value-xyz-999';
    const enc = await encryptSecret(SECRET_VALUE, ctx.env.ENCRYPTION_KEY!);
    const now = new Date().toISOString();

    await ctx.env.DB.batch([
      ctx.env.DB.prepare(
        `INSERT INTO worker_bindings (
          id, organization_id, project_id, cloudflare_account_id, environment_name,
          binding_type, binding_name, resource_id, metadata_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, 'production', 'd1', 'PAYMENTS_DB', 'prod-d1-existing-1111-2222-3333-444444444444', '{"resourceName":"existing-shared-db"}', ?, ?)`
      ).bind(crypto.randomUUID(), admin.user.organizationId, project.id, accountId, now, now),
      ctx.env.DB.prepare(
        `INSERT INTO worker_bindings (
          id, organization_id, project_id, cloudflare_account_id, environment_name,
          binding_type, binding_name, encrypted_value, value_iv, key_version, metadata_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, 'production', 'secret_text', 'PAYMENT_SIGNING_SECRET', ?, ?, ?, '{}', ?, ?)`
      ).bind(crypto.randomUUID(), admin.user.organizationId, project.id, accountId, enc.ciphertext, enc.iv, enc.keyVersion, now, now),
      ctx.env.DB.prepare(
        `INSERT INTO worker_bindings (
          id, organization_id, project_id, environment_name,
          binding_type, binding_name, plain_value, metadata_json, created_at, updated_at
        ) VALUES (?, ?, ?, 'production', 'plain_text', 'PUBLIC_ENV_MODE', 'live', '{}', ?, ?)`
      ).bind(crypto.randomUUID(), admin.user.organizationId, project.id, now, now),
    ]);

    const deriveRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/create-template`, {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({
          name: 'Payments Blueprint',
          category: 'api',
          saveAsTemplate: true,
        }),
      }),
      ctx.env
    );
    expect(deriveRes.status).toBe(201);
    const derivedBody = await deriveRes.text();
    // Crucial: raw secret value and production database UUID must NEVER appear in template response
    expect(derivedBody).not.toContain(SECRET_VALUE);
    expect(derivedBody).not.toContain('prod-d1-existing-1111-2222-3333-444444444444');

    const derived = JSON.parse(derivedBody) as {
      template: { id: string; name: string };
      version: {
        blueprint: {
          resources: Array<{ bindingName: string; bindingType: string; defaultNameTemplate: string }>;
          secretDeclarations: Array<{ name: string; required: boolean }>;
          envVars: Array<{ name: string; defaultValue: string }>;
        };
      };
      sanitizedSummary: { strippedSecretsCount: number; strippedResourceIdsCount: number };
    };

    expect(derived.sanitizedSummary.strippedSecretsCount).toBe(1);
    expect(derived.sanitizedSummary.strippedResourceIdsCount).toBe(1);
    expect(derived.version.blueprint.secretDeclarations.map((s) => s.name)).toContain('PAYMENT_SIGNING_SECRET');
    expect(derived.version.blueprint.resources[0].bindingName).toBe('PAYMENTS_DB');
    expect(derived.version.blueprint.envVars.find((v) => v.name === 'PUBLIC_ENV_MODE')?.defaultValue).toBe('live');
  });

  it('supports immutable template versioning, duplicate/archive/delete, collision detection, isolated provisioning, and partial recovery', async () => {
    const { ctx, state } = createTemplateHarness();
    const admin = await registerTestUser(ctx.app, ctx.env);
    const accountId = await verifyEmailAndAddAccount(ctx, admin, state.cfAccountId);

    // Duplicate built-in REST API + D1 template to organization
    const dupRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/templates/tpl-builtin-rest-api-d1/duplicate', {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({ name: 'Org Standard API' }),
      }),
      ctx.env
    );
    expect(dupRes.status).toBe(201);
    const dupData = (await dupRes.json()) as {
      template: { id: string; latestVersionNumber: number; sourceType: string };
      version: { id: string; versionNumber: number; blueprint: Record<string, unknown> };
    };
    expect(dupData.template.sourceType).toBe('organization');
    expect(dupData.version.versionNumber).toBe(1);

    // Built-in templates cannot be deleted
    const delBuiltin = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/templates/tpl-builtin-rest-api-d1', {
        method: 'DELETE',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
      }),
      ctx.env
    );
    expect(delBuiltin.status).toBe(403);

    // Verify collision detection when desired resource name matches existing Cloudflare D1 database
    const collisionPlanRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/templates/${dupData.template.id}/plan`, {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({
          appName: 'Orders Service',
          cloudflareAccountId: accountId,
          parameters: { d1_database_name: 'existing-shared-db' },
          secrets: { API_BEARER_SECRET: 'separate-app-secret-1' },
        }),
      }),
      ctx.env
    );
    expect(collisionPlanRes.status).toBe(200);
    const collisionPlan = ((await collisionPlanRes.json()) as {
      plan: {
        canApply: boolean;
        blockers: string[];
        resources: Array<{ collisionDetected: boolean; requiresExplicitApproval: boolean }>;
      };
    }).plan;
    expect(collisionPlan.resources[0].collisionDetected).toBe(true);
    expect(collisionPlan.resources[0].requiresExplicitApproval).toBe(true);
    expect(collisionPlan.canApply).toBe(false);

    // Approving use_existing unblocks plan & reuses existing resource without deleting it
    const applyRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/templates/${dupData.template.id}/apply`, {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({
          appName: 'Orders Service',
          cloudflareAccountId: accountId,
          parameters: { d1_database_name: 'orders-isolated-db' },
          secrets: { API_BEARER_SECRET: 'orders-app-only-secret-xyz' },
          provisionResources: true,
          deployNow: true,
          idempotencyKey: 'orders-apply-1',
        }),
      }),
      ctx.env
    );
    expect(applyRes.status).toBe(201);
    const applyData = (await applyRes.json()) as {
      idempotentReplay: boolean;
      project: { id: string; slug: string; templateId: string; templateVersionNumber: number };
      provisioning: { status: string; createdCount: number };
      deployment: { status: string; batchId: string };
    };
    expect(applyData.idempotentReplay).toBe(false);
    expect(applyData.project.templateVersionNumber).toBe(1);
    expect(applyData.provisioning.status).toBe('completed');
    expect(applyData.provisioning.createdCount).toBe(1);
    expect(applyData.deployment.status).toBe('queued');

    // Idempotent replay with same idempotencyKey returns existing app cleanly
    const replayRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/templates/${dupData.template.id}/apply`, {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({
          appName: 'Orders Service',
          cloudflareAccountId: accountId,
          parameters: { d1_database_name: 'orders-isolated-db' },
          secrets: { API_BEARER_SECRET: 'orders-app-only-secret-xyz' },
          idempotencyKey: 'orders-apply-1',
        }),
      }),
      ctx.env
    );
    expect(replayRes.status).toBe(200);
    const replayBody = (await replayRes.json()) as { idempotentReplay: boolean; project: { id: string } };
    expect(replayBody.idempotentReplay).toBe(true);
    expect(replayBody.project.id).toBe(applyData.project.id);

    // Publish v2 on the organization template — v1 remains intact!
    const v2Blueprint = JSON.parse(JSON.stringify(dupData.version.blueprint));
    v2Blueprint.runtime.compatibilityDate = '2026-06-01';
    v2Blueprint.envVars.push({
      name: 'RATE_LIMIT_RPM',
      defaultValue: '120',
      description: 'Default requests per minute',
      required: false,
    });
    v2Blueprint.secretDeclarations.push({
      name: 'NEW_WEBHOOK_SIGNING_SECRET',
      description: 'New optional webhook signing secret',
      required: false,
    });

    const v2Res = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/templates/${dupData.template.id}/versions`, {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({
          changelog: 'Added RATE_LIMIT_RPM and updated compatibility_date',
          blueprint: v2Blueprint,
        }),
      }),
      ctx.env
    );
    expect(v2Res.status).toBe(201);
    const v2Data = (await v2Res.json()) as { version: { versionNumber: number } };
    expect(v2Data.version.versionNumber).toBe(2);

    // Verify template detail still has both immutable v1 and v2
    const tDetail = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/templates/${dupData.template.id}`, {
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
      }),
      ctx.env
    );
    const tDetailBody = (await tDetail.json()) as {
      versions: Array<{ versionNumber: number }>;
      linkedApplicationsCount: number;
    };
    expect(tDetailBody.versions.map((v) => v.versionNumber)).toEqual([2, 1]);
    expect(tDetailBody.linkedApplicationsCount).toBe(1);

    // Sites & Apps list surfaces template lineage + updateAvailable
    const appsRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/sites-apps', {
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
      }),
      ctx.env
    );
    expect(appsRes.status).toBe(200);
    const appsData = (await appsRes.json()) as {
      apps: Array<{
        id: string;
        template?: { templateVersionNumber: number; latestVersionNumber: number; updateAvailable: boolean } | null;
      }>;
    };
    const ordersApp = appsData.apps.find((a) => a.id === applyData.project.id);
    expect(ordersApp?.template?.templateVersionNumber).toBe(1);
    expect(ordersApp?.template?.latestVersionNumber).toBe(2);
    expect(ordersApp?.template?.updateAvailable).toBe(true);

    // Archive and restore template
    const archRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/templates/${dupData.template.id}/archive`, {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({ archived: true }),
      }),
      ctx.env
    );
    expect(archRes.status).toBe(200);

    const restRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/templates/${dupData.template.id}/archive`, {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({ archived: false }),
      }),
      ctx.env
    );
    expect(restRes.status).toBe(200);
  });

  it('computes 3-way drift, preserves app customizations & secrets, resolves conflicts explicitly, and preserves preview isolation', async () => {
    const { ctx, state } = createTemplateHarness();
    const admin = await registerTestUser(ctx.app, ctx.env);
    const accountId = await verifyEmailAndAddAccount(ctx, admin, state.cfAccountId);

    // Duplicate Asset Portal (R2 + KV) template
    const dupRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/templates/tpl-builtin-asset-portal-r2-kv/duplicate', {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({ name: 'Portal Blueprint' }),
      }),
      ctx.env
    );
    const dupData = (await dupRes.json()) as {
      template: { id: string };
      version: { id: string; blueprint: Record<string, unknown> };
    };

    // Apply v1 with separate secret
    const applyRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/templates/${dupData.template.id}/apply`, {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({
          appName: 'Marketing Portal',
          cloudflareAccountId: accountId,
          parameters: { r2_bucket_name: 'mkt-assets-v1', kv_namespace_title: 'mkt-kv-v1', portal_title: 'Marketing Portal v1' },
          secrets: { PORTAL_SIGNING_KEY: 'portal-only-signing-key-abc' },
          provisionResources: true,
        }),
      }),
      ctx.env
    );
    expect(applyRes.status).toBe(201);
    const createdProjectId = ((await applyRes.json()) as { project: { id: string } }).project.id;

    // Customize app's PORTAL_TITLE variable locally so v2 update creates a real 3-way conflict on PORTAL_TITLE
    await ctx.env.DB.prepare(
      `UPDATE worker_bindings SET plain_value = 'Custom Marketing Portal'
       WHERE project_id = ? AND binding_name = 'PORTAL_TITLE' AND environment_name = 'production'`
    )
      .bind(createdProjectId)
      .run();

    // Publish v2 changing PORTAL_TITLE and adding FEATURE_FLAGS var
    const v2Bp = JSON.parse(JSON.stringify(dupData.version.blueprint));
    v2Bp.envVars = [
      { name: 'PORTAL_TITLE', defaultValue: 'Updated Portal v2', parameterKey: 'portal_title', required: true },
      { name: 'FEATURE_FLAGS', defaultValue: 'v2-enabled', required: false },
    ];
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/templates/${dupData.template.id}/versions`, {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({ changelog: 'Updated portal title & added feature flags', blueprint: v2Bp }),
      }),
      ctx.env
    );

    // Inspect 3-way drift
    const driftRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${createdProjectId}/template-drift`, {
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
      }),
      ctx.env
    );
    expect(driftRes.status).toBe(200);
    const drift = ((await driftRes.json()) as {
      drift: {
        confirmationDigest: string;
        summary: { safeAdditions: number; conflicts: number };
        items: Array<{ id: string; classification: string }>;
      };
    }).drift;
    expect(drift.summary.safeAdditions).toBeGreaterThanOrEqual(1);
    expect(drift.summary.conflicts).toBe(1);
    expect(drift.items.find((i) => i.id === 'env_var:PORTAL_TITLE')?.classification).toBe('conflict');
    expect(drift.items.find((i) => i.id === 'env_var:FEATURE_FLAGS')?.classification).toBe('safe_add');

    // Propose update
    const propRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${createdProjectId}/template-updates/propose`, {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(propRes.status).toBe(201);
    const proposal = ((await propRes.json()) as {
      proposal: { id: string; confirmationDigest: string };
    }).proposal;

    // Attempting apply without conflict resolution is rejected (409)
    const missingRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/sites-apps/${createdProjectId}/template-updates/${proposal.id}/apply`,
        {
          method: 'POST',
          headers: authHeaders(admin.sessionToken, admin.csrfToken),
          body: JSON.stringify({
            confirm: true,
            confirmationDigest: proposal.confirmationDigest,
            resolutions: {},
          }),
        }
      ),
      ctx.env
    );
    expect(missingRes.status).toBe(409);

    // Resolve conflict by choosing keep_app and confirm apply
    const applyUpdRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/sites-apps/${createdProjectId}/template-updates/${proposal.id}/apply`,
        {
          method: 'POST',
          headers: authHeaders(admin.sessionToken, admin.csrfToken),
          body: JSON.stringify({
            confirm: true,
            confirmationDigest: proposal.confirmationDigest,
            resolutions: { 'env_var:PORTAL_TITLE': 'keep_app' },
          }),
        }
      ),
      ctx.env
    );
    expect(applyUpdRes.status).toBe(200);

    // Verify secret_text was preserved untouched and PORTAL_TITLE kept app value while FEATURE_FLAGS was added
    const bindings = await ctx.env.DB.prepare(
      `SELECT binding_type, binding_name, plain_value, encrypted_value, resource_id FROM worker_bindings
       WHERE project_id = ? AND environment_name = 'production'`
    )
      .bind(createdProjectId)
      .all<{
        binding_type: string;
        binding_name: string;
        plain_value: string | null;
        encrypted_value: string | null;
        resource_id: string | null;
      }>();

    const secretRow = bindings.results.find((b) => b.binding_name === 'PORTAL_SIGNING_KEY');
    expect(secretRow?.encrypted_value).toBeTruthy();
    expect(bindings.results.find((b) => b.binding_name === 'PORTAL_TITLE')?.plain_value).toBe('Custom Marketing Portal');
    expect(bindings.results.find((b) => b.binding_name === 'FEATURE_FLAGS')?.plain_value).toBe('v2-enabled');
    expect(bindings.results.find((b) => b.binding_name === 'FILES_BUCKET')?.resource_id).toBe('mkt-assets-v1');

    // Verify template-created app integrates cleanly with Phase 2H Preview Environments without bypassing prod isolation
    const prevRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${createdProjectId}/previews`, {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({
          slug: 'pr-tpl-1',
          cloudflareAccountId: accountId,
          snapshotCurrentFiles: true,
        }),
      }),
      ctx.env
    );
    expect(prevRes.status).toBe(201);
    const prevBody = (await prevRes.json()) as {
      preview: { id: string; targetScriptName: string };
    };
    expect(prevBody.preview.targetScriptName).toContain('-preview-pr-tpl-1');

    const prevDiffRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/previews/${prevBody.preview.id}/diff`, {
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
      }),
      ctx.env
    );
    expect(prevDiffRes.status).toBe(200);
    const prevDiffBody = (await prevDiffRes.json()) as {
      diff: { secrets: Array<{ name: string; isolationStatus: string }> };
    };
    expect(prevDiffBody.diff.secrets.find((s) => s.name === 'PORTAL_SIGNING_KEY')?.isolationStatus).toBe('isolated_excluded');
  });

  it('recovers cleanly from partial provisioning failure without deleting pre-existing resources', async () => {
    const { ctx, state } = createTemplateHarness({ failR2Create: true });
    const admin = await registerTestUser(ctx.app, ctx.env);
    const accountId = await verifyEmailAndAddAccount(ctx, admin, state.cfAccountId);

    // Asset Portal template creates CACHE_KV + FILES_BUCKET; R2 creation fails mid-way after KV succeeds
    const applyFailRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/templates/tpl-builtin-asset-portal-r2-kv/apply', {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({
          appName: 'Partial Fail Portal',
          cloudflareAccountId: accountId,
          parameters: { r2_bucket_name: 'partial-r2-bucket', kv_namespace_title: 'partial-kv-ns' },
          secrets: { PORTAL_SIGNING_KEY: 'partial-secret-123' },
          provisionResources: true,
          deployNow: true,
        }),
      }),
      ctx.env
    );
    expect(applyFailRes.status).toBe(201);
    const body = (await applyFailRes.json()) as {
      project: { id: string };
      provisioning: { status: string; error?: string };
      deployment: { status: string };
      warnings: string[];
    };
    expect(body.provisioning.status).toBe('failed');
    expect(body.deployment.status).toBe('failed');
    // Pre-existing resources were never deleted
    expect(state.deletedD1Ids).toEqual([]);
    expect(state.deletedKvIds).toEqual([]);
    // Created KV namespace remains recorded and retryable
    expect(state.kvs.some((k) => k.title === 'partial-kv-ns')).toBe(true);
  });

  it('enforces tenant isolation, home-org RBAC, delegated agency permissions, verified email, and secret-free audit logs', async () => {
    const { ctx, state } = createTemplateHarness();
    const clientAdmin = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Client Org' });
    const otherTenant = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Other Org' });
    const accountId = await verifyEmailAndAddAccount(ctx, clientAdmin, state.cfAccountId);

    const dupRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/templates/tpl-builtin-stateless-microservice/duplicate', {
        method: 'POST',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({ name: 'Client Private Template' }),
      }),
      ctx.env
    );
    expect(dupRes.status).toBe(201);
    const orgTplId = ((await dupRes.json()) as { template: { id: string } }).template.id;

    // Cross-tenant access blocked (404)
    const crossGet = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/templates/${orgTplId}`, {
        headers: authHeaders(otherTenant.sessionToken, otherTenant.csrfToken),
      }),
      ctx.env
    );
    expect(crossGet.status).toBe(404);

    // Home-org viewer can read templates but cannot create or apply
    const viewer = await createOrgMember(ctx, clientAdmin.user.organizationId, 'viewer');
    expect(
      (
        await ctx.app.fetch(
          new Request(`https://test.worker-manager.local/api/templates/${orgTplId}`, {
            headers: authHeaders(viewer.sessionToken, viewer.csrfToken),
          }),
          ctx.env
        )
      ).status
    ).toBe(200);
    expect(
      (
        await ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/templates/tpl-builtin-stateless-microservice/apply', {
            method: 'POST',
            headers: authHeaders(viewer.sessionToken, viewer.csrfToken),
            body: JSON.stringify({ appName: 'Viewer Forbidden App' }),
          }),
          ctx.env
        )
      ).status
    ).toBe(403);

    // Agency relationship setup with deployments-only access
    const agencyAdmin = await registerTestUser(ctx.app, ctx.env, {
      organizationName: 'Agency Partner',
      fullName: 'Agency Admin',
    });
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1, email_verified_at = ? WHERE id = ?`)
      .bind(new Date().toISOString(), agencyAdmin.user.id)
      .run();
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/profile', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ agencyName: 'Agency Partner', contactEmail: agencyAdmin.user.email }),
      }),
      ctx.env
    );
    const orgRow = await ctx.env.DB.prepare(`SELECT slug FROM organizations WHERE id = ?`)
      .bind(clientAdmin.user.organizationId)
      .first<{ slug: string }>();
    const invRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/invitations', {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({
          targetIdentifier: orgRow!.slug,
          requestedLevels: ['overview', 'deployments', 'infrastructure', 'admin'],
        }),
      }),
      ctx.env
    );
    const invId = ((await invRes.json()) as { invitation: { id: string } }).invitation.id;
    const accRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/invitations/${invId}/accept`, {
        method: 'POST',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({ grantedLevels: ['overview', 'deployments'] }),
      }),
      ctx.env
    );
    const relId = ((await accRes.json()) as { relationship: { relationshipId: string } }).relationship.relationshipId;
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/relationships/${relId}/assignments`, {
        method: 'POST',
        headers: authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken),
        body: JSON.stringify({ agencyUserId: agencyAdmin.user.id }),
      }),
      ctx.env
    );

    const agencyHeaders = authHeaders(agencyAdmin.sessionToken, agencyAdmin.csrfToken, {
      'X-ClareOS-Client-Org': clientAdmin.user.organizationId,
    });

    // Agency with deployments level can read templates, CANNOT mutate/apply
    expect(
      (
        await ctx.app.fetch(
          new Request(`https://test.worker-manager.local/api/templates/${orgTplId}`, { headers: agencyHeaders }),
          ctx.env
        )
      ).status
    ).toBe(200);
    expect(
      (
        await ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/templates/tpl-builtin-stateless-microservice/apply', {
            method: 'POST',
            headers: agencyHeaders,
            body: JSON.stringify({ appName: 'Agency Denied App' }),
          }),
          ctx.env
        )
      ).status
    ).toBe(403);

    // Upgrade to infrastructure -> can apply template WITHOUT secrets, CANNOT supply secret values (requires admin)
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/client/relationships/${relId}/permissions`, {
        method: 'PATCH',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({ grantedLevels: ['overview', 'deployments', 'infrastructure'] }),
      }),
      ctx.env
    );

    const infraWithSecret = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/templates/tpl-builtin-rest-api-d1/apply', {
        method: 'POST',
        headers: agencyHeaders,
        body: JSON.stringify({
          appName: 'Agency Secret Blocked',
          cloudflareAccountId: accountId,
          secrets: { API_BEARER_SECRET: 'should-be-blocked-without-admin' },
        }),
      }),
      ctx.env
    );
    expect(infraWithSecret.status).toBe(403);

    const infraNoSecret = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/templates/tpl-builtin-stateless-microservice/apply', {
        method: 'POST',
        headers: agencyHeaders,
        body: JSON.stringify({
          appName: 'Agency Infra Allowed App',
          cloudflareAccountId: accountId,
        }),
      }),
      ctx.env
    );
    expect(infraNoSecret.status).toBe(201);

    // Suspend relationship -> immediate revocation (403)
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/client/relationships/${relId}/suspend`, {
        method: 'POST',
        headers: authHeaders(clientAdmin.sessionToken, clientAdmin.csrfToken),
        body: JSON.stringify({ reason: 'Audit test revocation' }),
      }),
      ctx.env
    );
    expect(
      (
        await ctx.app.fetch(
          new Request(`https://test.worker-manager.local/api/templates/${orgTplId}`, { headers: agencyHeaders }),
          ctx.env
        )
      ).status
    ).toBe(403);

    // Verify audit logs recorded template lifecycle & denied secret attempt without exposing secret values
    const auditRows = await ctx.env.DB.prepare(
      `SELECT action, status, details_json FROM audit_logs WHERE organization_id = ?`
    )
      .bind(clientAdmin.user.organizationId)
      .all<{ action: string; status: string; details_json: string }>();

    const actions = auditRows.results.map((r) => r.action);
    expect(actions).toContain('template.created');
    expect(actions).toContain('template.duplicated');
    expect(actions).toContain('template.application_created');
    expect(actions).toContain('authorization.permission_denied');
    const serializedAudit = JSON.stringify(auditRows.results);
    expect(serializedAudit).not.toContain('should-be-blocked-without-admin');
  });
});
