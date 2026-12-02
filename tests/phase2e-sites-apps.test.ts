import { afterEach, describe, expect, it } from 'vitest';
import { hashPasswordArgon2id } from '../src/worker/crypto';
import { createTestEnv, registerTestUser } from './test-harness';

describe('Phase 2E — Unified Sites & Apps, Guided Onboarding, Readiness Engine & Health Diagnostics', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  async function seedVerifiedAccount(
    ctx: ReturnType<typeof createTestEnv>,
    reg: Awaited<ReturnType<typeof registerTestUser>>,
    cfAccountId = 'ee'.repeat(16),
    token = 'cfat_secret_phase2e_token_1234567890'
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
          accountName: `Sites-Acct-${cfAccountId.slice(0, 6)}`,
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
    name = 'Phase 2E Storefront'
  ): Promise<{ id: string; slug: string; name: string }> {
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1 WHERE id = ?`).bind(reg.user.id).run();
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
          description: 'Customer storefront edge worker',
          mainModule: 'src/index.ts',
          compatibilityDate: '2026-02-01',
          initialCode: `export default {\n  async fetch() {\n    return new Response('ok');\n  },\n};\n`,
        }),
      }),
      ctx.env
    );
    expect(res.status).toBe(201);
    const data = (await res.json()) as { project: { id: string; slug: string; name: string } };
    return data.project;
  }

  async function createOrgMember(
    ctx: ReturnType<typeof createTestEnv>,
    organizationId: string,
    role: 'viewer' | 'developer' | 'org_admin',
    options?: { verified?: boolean }
  ) {
    const email = `${role}-${Math.random().toString(36).slice(2)}@example.com`;
    const password = 'MemberPassword123!';
    const userId = crypto.randomUUID();
    const now = new Date().toISOString();
    const verified = options?.verified ?? true;
    await ctx.env.DB.prepare(
      `INSERT INTO users (id, email, full_name, password_hash, email_verified, email_verified_at, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(userId, email, `Test ${role}`, hashPasswordArgon2id(password), verified ? 1 : 0, verified ? now : null, now, now)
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

  it('aggregates Sites & Apps overview, enforces tenant isolation, and exposes factual readiness pillars without numeric scores', async () => {
    const cfAcctId = 'aa'.repeat(16);
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.endsWith('/user/tokens/verify')) {
        return Response.json({ success: true, result: { id: 'tok-1', status: 'active' } });
      }
      if (url.endsWith(`/accounts/${cfAcctId}`)) {
        return Response.json({ success: true, result: { id: cfAcctId, name: 'Acme Edge Account' } });
      }
      if (url.endsWith(`/accounts/${cfAcctId}/workers/subdomain`)) {
        return Response.json({ success: true, result: { subdomain: 'acme-edge' } });
      }
      return Response.json({ success: true, result: [] });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);

    const orgA = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Org Alpha' });
    const orgB = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Org Beta' });

    const accountId = await seedVerifiedAccount(ctx, orgA, cfAcctId);
    const proj = await createProject(ctx, orgA, 'Billing Portal');

    // Seed active deployment, version, git trigger, and domain mapping
    const now = new Date().toISOString();
    const revRow = await ctx.env.DB.prepare(
      `SELECT id FROM project_revisions WHERE project_id = ? LIMIT 1`
    )
      .bind(proj.id)
      .first<{ id: string }>();

    await ctx.env.DB.prepare(
      `INSERT INTO project_git_triggers (
         id, organization_id, project_id, repo_full_name, branch_pattern, environment_name,
         webhook_token, encrypted_webhook_secret, webhook_secret_iv, enabled, target_account_ids_json,
         last_sync_status, created_by, created_at, updated_at
       ) VALUES (?, ?, ?, 'acme/billing-worker', 'main', 'production', ?, 'enc', 'iv', 1, ?, 'synced', ?, ?, ?)`
    )
      .bind(
        crypto.randomUUID(),
        orgA.user.organizationId,
        proj.id,
        `tok-${crypto.randomUUID()}`,
        JSON.stringify([accountId]),
        orgA.user.id,
        now,
        now
      )
      .run();

    let revisionId = revRow?.id;
    if (!revisionId) {
      revisionId = crypto.randomUUID();
      await ctx.env.DB.prepare(
        `INSERT INTO project_revisions (
           id, organization_id, project_id, revision_number, message, main_module,
           compatibility_date, compatibility_flags_json, manifest_json, r2_snapshot_key,
           checksum_sha256, created_by, created_at
         ) VALUES (?, ?, ?, 1, 'Initial release', 'src/index.ts', '2026-02-01', '[]', '{}', 'snap/rev1', 'abc123', ?, ?)`
      )
        .bind(revisionId, orgA.user.organizationId, proj.id, orgA.user.id, now)
        .run();
    }

    const batchId = crypto.randomUUID();
    await ctx.env.DB.prepare(
      `INSERT INTO deployment_batches (
         id, organization_id, project_id, revision_id, environment_name, mode, status,
         total_jobs, succeeded_jobs, failed_jobs, initiated_by, created_at, updated_at
       ) VALUES (?, ?, ?, ?, 'production', 'update-existing', 'Success', 1, 1, 0, ?, ?, ?)`
    )
      .bind(batchId, orgA.user.organizationId, proj.id, revisionId, orgA.user.id, now, now)
      .run();

    const depId = crypto.randomUUID();
    await ctx.env.DB.prepare(
      `INSERT INTO deployments (
         id, organization_id, batch_id, project_id, revision_id, cloudflare_account_id, target_script_name,
         environment_name, mode, status, idempotency_key, cf_version_id, workers_dev_url, duration_ms,
         initiated_by, created_at, started_at, completed_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, 'production', 'update-existing', 'Success', ?, 'ver-2e-001', ?, 412, ?, ?, ?, ?, ?)`
    )
      .bind(
        depId,
        orgA.user.organizationId,
        batchId,
        proj.id,
        revisionId,
        accountId,
        proj.slug,
        `idem-${crypto.randomUUID()}`,
        `https://${proj.slug}.acme-edge.workers.dev`,
        orgA.user.id,
        now,
        now,
        now,
        now
      )
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO deployment_versions (
         id, organization_id, project_id, revision_id, deployment_id, cloudflare_account_id, script_name,
         cf_version_id, r2_snapshot_key, config_snapshot_json, is_active, created_by, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, 'ver-2e-001', 'snap/key', '{}', 1, ?, ?)`
    )
      .bind(
        crypto.randomUUID(),
        orgA.user.organizationId,
        proj.id,
        revisionId,
        depId,
        accountId,
        proj.slug,
        orgA.user.id,
        now
      )
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO domain_mappings (
         id, organization_id, cloudflare_account_id, cf_zone_id, zone_name, hostname,
         destination_type, project_id, target_script_name, route_pattern, status,
         last_verified_at, created_at, updated_at
       ) VALUES (?, ?, ?, 'zone-1', 'acme.dev', 'billing.acme.dev', 'clareos_app', ?, ?, 'billing.acme.dev/*', 'active', ?, ?, ?)`
    )
      .bind(crypto.randomUUID(), orgA.user.organizationId, accountId, proj.id, proj.slug, now, now, now)
      .run();

    const listRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/sites-apps', {
        headers: { Cookie: `wm_session=${orgA.sessionToken}` },
      }),
      ctx.env
    );
    expect(listRes.status).toBe(200);
    const listData = (await listRes.json()) as {
      apps: Array<{
        id: string;
        name: string;
        git: { connected: boolean; repoFullName: string };
        cloudflare: { primaryAccountId: string; accounts: Array<{ scriptName: string }> };
        deployment: { status: string; cfVersionId: string };
        routing: { status: string; primaryUrl: string };
        health: { status: string };
      }>;
      summary: { totalApps: number; deployedApps: number; notCheckedApps: number };
    };

    expect(listData.summary.totalApps).toBe(1);
    expect(listData.summary.deployedApps).toBe(1);
    expect(listData.summary.notCheckedApps).toBe(1);

    const app = listData.apps[0];
    expect(app.name).toBe('Billing Portal');
    expect(app.git.connected).toBe(true);
    expect(app.git.repoFullName).toBe('acme/billing-worker');
    expect(app.cloudflare.primaryAccountId).toBe(accountId);
    expect(app.deployment.status).toBe('Success');
    expect(app.deployment.cfVersionId).toBe('ver-2e-001');
    expect(app.routing.status).toBe('active_custom_domain');
    expect(app.routing.primaryUrl).toBe('https://billing.acme.dev/');
    expect(app.health.status).toBe('not_run');

    // Inspect Readiness Engine directly — must have all 8 pillars, factual statuses, and NO numeric scores
    const readinessRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${proj.id}/readiness`, {
        headers: { Cookie: `wm_session=${orgA.sessionToken}` },
      }),
      ctx.env
    );
    expect(readinessRes.status).toBe(200);
    const readinessJson = (await readinessRes.json()) as {
      readiness: {
        overallStatus: string;
        items: Array<{ pillar: string; status: string; summary: string }>;
      };
    };
    expect(readinessJson.readiness.items).toHaveLength(8);
    expect(JSON.stringify(readinessJson)).not.toMatch(/readinessScore|healthScore|numericScore/i);

    const securityPillar = readinessJson.readiness.items.find((i) => i.pillar === 'security');
    expect(securityPillar?.status).toBe('verification_unavailable');
    const healthPillar = readinessJson.readiness.items.find((i) => i.pillar === 'monitoring_health');
    expect(healthPillar?.status).toBe('needs_attention');

    // Tenant isolation: Org B cannot inspect Org A project overview, readiness, health, or activity
    for (const suffix of ['', '/readiness', '/health', '/activity', '/onboarding']) {
      const forbiddenRes = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/sites-apps/${proj.id}${suffix}`, {
          headers: { Cookie: `wm_session=${orgB.sessionToken}` },
        }),
        ctx.env
      );
      expect(forbiddenRes.status).toBe(404);
    }
  });

  it('persists resumable guided onboarding drafts, rejects skipping required steps, auto-detects completed steps, and connects unlinked Workers', async () => {
    const cfAcctId = 'bb'.repeat(16);
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.endsWith('/user/tokens/verify')) {
        return Response.json({ success: true, result: { id: 'tok-1', status: 'active' } });
      }
      if (url.endsWith(`/accounts/${cfAcctId}`)) {
        return Response.json({ success: true, result: { id: cfAcctId, name: 'Adopted Edge Account' } });
      }
      if (url.endsWith(`/accounts/${cfAcctId}/workers/subdomain`)) {
        return Response.json({ success: true, result: { subdomain: 'adopted-edge' } });
      }
      return Response.json({ success: true, result: [] });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env);
    const accountId = await seedVerifiedAccount(ctx, admin, cfAcctId);

    // 1. Save a standalone paused draft before project creation
    const draftSaveRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/sites-apps/onboarding/states', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          appName: 'Marketing Site',
          status: 'paused',
          currentStep: 2,
          skippedSteps: ['git_repository'],
          stepData: { description: 'Draft saved for later' },
        }),
      }),
      ctx.env
    );
    expect(draftSaveRes.status).toBe(200);
    const draftJson = (await draftSaveRes.json()) as {
      state: { id: string; status: string; currentStep: number; skippedSteps: string[] };
    };
    expect(draftJson.state.status).toBe('paused');
    expect(draftJson.state.currentStep).toBe(2);
    expect(draftJson.state.skippedSteps).toEqual(['git_repository']);

    // 2. Reject skipping required steps
    const invalidSkipRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/sites-apps/onboarding/states', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          id: draftJson.state.id,
          appName: 'Marketing Site',
          status: 'in_progress',
          currentStep: 3,
          skippedSteps: ['cloudflare_account'],
        }),
      }),
      ctx.env
    );
    expect(invalidSkipRes.status).toBe(400);

    // 3. Seed an unlinked Worker in account_worker_inventory and adopt it
    const now = new Date().toISOString();
    const invId = crypto.randomUUID();
    await ctx.env.DB.prepare(
      `INSERT INTO account_worker_inventory (
         id, organization_id, cloudflare_account_id, script_name, workers_dev_enabled,
         workers_dev_url, compatibility_date, last_synced_at, created_at, updated_at
       ) VALUES (?, ?, ?, 'legacy-checkout-worker', 1, 'https://legacy-checkout-worker.adopted-edge.workers.dev', '2026-01-15', ?, ?, ?)`
    )
      .bind(invId, admin.user.organizationId, accountId, now, now, now)
      .run();

    const preConnectList = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/sites-apps', {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(preConnectList.status).toBe(200);
    const preConnectJson = (await preConnectList.json()) as {
      unlinkedWorkers: Array<{ inventoryId: string; scriptName: string }>;
      onboardingDrafts: Array<{ id: string }>;
    };
    expect(preConnectJson.unlinkedWorkers.map((w) => w.scriptName)).toContain('legacy-checkout-worker');
    expect(preConnectJson.onboardingDrafts.map((d) => d.id)).toContain(draftJson.state.id);

    const connectRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/sites-apps/connect-worker', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ inventoryId: invId }),
      }),
      ctx.env
    );
    expect(connectRes.status).toBe(201);
    const connectJson = (await connectRes.json()) as { projectId: string; projectSlug: string };
    expect(connectJson.projectSlug).toBe('legacy-checkout-worker');

    // Onboarding state for this existing Worker auto-detects completed steps (App created, Cloudflare account selected, Config inspected, Domain workers.dev URL)
    const onboardingRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${connectJson.projectId}/onboarding`, {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(onboardingRes.status).toBe(200);
    const onboardingJson = (await onboardingRes.json()) as {
      onboarding: {
        steps: Array<{ key: string; status: string }>;
        suggestedNextStep: number;
      };
    };
    const byKey = new Map(onboardingJson.onboarding.steps.map((s) => [s.key, s.status]));
    expect(byKey.get('create_connect_app')).toBe('completed');
    expect(byKey.get('cloudflare_account')).toBe('completed');
    expect(byKey.get('inspect_config')).toBe('completed');
    expect(byKey.get('domain_routing')).toBe('completed');
    expect(onboardingJson.onboarding.suggestedNextStep).toBeGreaterThanOrEqual(2);

    // Delete standalone draft
    const delDraftRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/onboarding/states/${draftJson.state.id}`, {
        method: 'DELETE',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
        },
      }),
      ctx.env
    );
    expect(delDraftRes.status).toBe(200);
  });

  it('distinguishes not_run, succeeded, failed, and unavailable health checks and blocks SSRF targets fail-closed', async () => {
    let probeMode: 'ok' | 'bad_gateway' | 'network_down' = 'ok';

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.startsWith('https://storefront.example.workers.dev')) {
        if (probeMode === 'ok') {
          return new Response('healthy', { status: 200 });
        }
        if (probeMode === 'bad_gateway') {
          return new Response('origin error', { status: 502 });
        }
        throw new TypeError('fetch failed: DNS/network unreachable');
      }
      return Response.json({ success: false, errors: [{ message: `Unexpected URL: ${url}` }] }, { status: 404 });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env);
    const proj = await createProject(ctx, admin, 'Health Probe App');

    // 1. Initial health is not_run
    const initialRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${proj.id}/health`, {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(initialRes.status).toBe(200);
    const initialJson = (await initialRes.json()) as {
      healthSummary: { status: string; latestCheck: unknown };
    };
    expect(initialJson.healthSummary.status).toBe('not_run');
    expect(initialJson.healthSummary.latestCheck).toBeNull();

    // 2. Reject SSRF private/loopback IP fail-closed
    const ssrfRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${proj.id}/health-check`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ targetUrl: 'http://127.0.0.1:8787/health' }),
      }),
      ctx.env
    );
    expect(ssrfRes.status).toBe(400);

    // 3. Succeeded check (HTTP 200)
    probeMode = 'ok';
    const okCheckRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${proj.id}/health-check`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ targetUrl: 'https://storefront.example.workers.dev/' }),
      }),
      ctx.env
    );
    expect(okCheckRes.status).toBe(200);
    const okJson = (await okCheckRes.json()) as {
      check: { checkStatus: string; httpStatus: number; responseTimeMs: number; sslStatus: string };
      healthSummary: { status: string; lastSuccessfulCheck: { httpStatus: number } };
    };
    expect(okJson.check.checkStatus).toBe('succeeded');
    expect(okJson.check.httpStatus).toBe(200);
    expect(okJson.check.responseTimeMs).toBeGreaterThanOrEqual(1);
    expect(okJson.check.sslStatus).toBe('active');
    expect(okJson.healthSummary.status).toBe('succeeded');
    expect(okJson.healthSummary.lastSuccessfulCheck?.httpStatus).toBe(200);

    // 4. Failed check (HTTP 502) keeps lastSuccessfulCheck and adds recentFailures
    probeMode = 'bad_gateway';
    const failCheckRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${proj.id}/health-check`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ targetUrl: 'https://storefront.example.workers.dev/' }),
      }),
      ctx.env
    );
    expect(failCheckRes.status).toBe(200);
    const failJson = (await failCheckRes.json()) as {
      check: { checkStatus: string; httpStatus: number };
      healthSummary: {
        status: string;
        lastSuccessfulCheck: { httpStatus: number } | null;
        recentFailures: Array<{ httpStatus: number }>;
      };
    };
    expect(failJson.check.checkStatus).toBe('failed');
    expect(failJson.check.httpStatus).toBe(502);
    expect(failJson.healthSummary.status).toBe('failed');
    expect(failJson.healthSummary.lastSuccessfulCheck?.httpStatus).toBe(200);
    expect(failJson.healthSummary.recentFailures).toHaveLength(1);

    // 5. Network failure -> unavailable
    probeMode = 'network_down';
    const unavailRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${proj.id}/health-check`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ targetUrl: 'https://storefront.example.workers.dev/' }),
      }),
      ctx.env
    );
    expect(unavailRes.status).toBe(200);
    const unavailJson = (await unavailRes.json()) as {
      check: { checkStatus: string };
      healthSummary: { status: string };
    };
    expect(unavailJson.check.checkStatus).toBe('unavailable');
    expect(unavailJson.healthSummary.status).toBe('unavailable');
  });

  it('enforces RBAC on activity audit logs and blocks unverified/viewer write mutations', async () => {
    const ctx = createTestEnv(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.startsWith('https://ok.example.workers.dev/')) {
        return new Response('ok', { status: 200 });
      }
      return Response.json({ success: true, result: [] });
    });
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env);
    const proj = await createProject(ctx, admin, 'RBAC App');

    // Run a health check so audit logs & health checks exist
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${proj.id}/health-check`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ targetUrl: 'https://ok.example.workers.dev/' }),
      }),
      ctx.env
    );

    const viewer = await createOrgMember(ctx, admin.user.organizationId, 'viewer', { verified: true });
    const unverifiedDev = await createOrgMember(ctx, admin.user.organizationId, 'developer', { verified: false });

    // Admin has audit.read -> auditIncluded = true and sees audit category events
    const adminActivityRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${proj.id}/activity`, {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(adminActivityRes.status).toBe(200);
    const adminActivity = (await adminActivityRes.json()) as {
      auditIncluded: boolean;
      events: Array<{ category: string }>;
    };
    expect(adminActivity.auditIncluded).toBe(true);
    expect(adminActivity.events.some((e) => e.category === 'audit')).toBe(true);
    expect(adminActivity.events.some((e) => e.category === 'health')).toBe(true);

    // Viewer lacks audit.read -> auditIncluded = false and zero audit events leaked
    const viewerActivityRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${proj.id}/activity`, {
        headers: { Cookie: `wm_session=${viewer.sessionToken}` },
      }),
      ctx.env
    );
    expect(viewerActivityRes.status).toBe(200);
    const viewerActivity = (await viewerActivityRes.json()) as {
      auditIncluded: boolean;
      events: Array<{ category: string }>;
    };
    expect(viewerActivity.auditIncluded).toBe(false);
    expect(viewerActivity.events.some((e) => e.category === 'audit')).toBe(false);

    // Viewer cannot mutate onboarding or run health checks (403)
    const viewerWriteRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/sites-apps/onboarding/states', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${viewer.sessionToken}`,
          'X-CSRF-Token': viewer.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ appName: 'Forbidden Draft', status: 'paused', currentStep: 1 }),
      }),
      ctx.env
    );
    expect(viewerWriteRes.status).toBe(403);

    const viewerHealthCheckRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${proj.id}/health-check`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${viewer.sessionToken}`,
          'X-CSRF-Token': viewer.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ targetUrl: 'https://ok.example.workers.dev/' }),
      }),
      ctx.env
    );
    expect(viewerHealthCheckRes.status).toBe(403);

    // Unverified developer is blocked on sensitive writes when email verification policy is enforced (403)
    ctx.env.REQUIRE_EMAIL_VERIFICATION = 'true';
    const unverifiedHealthRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${proj.id}/health-check`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${unverifiedDev.sessionToken}`,
          'X-CSRF-Token': unverifiedDev.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ targetUrl: 'https://ok.example.workers.dev/' }),
      }),
      ctx.env
    );
    expect(unverifiedHealthRes.status).toBe(403);
  });
});
