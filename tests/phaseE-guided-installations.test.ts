import { afterEach, describe, expect, it } from 'vitest';
import {
  CURATOR_CHECKLIST_DEFINITIONS,
  provisionCatalogCurator,
} from '../src/worker/services/catalog-curator-service';
import { upsertDiscoveredCatalogEntry } from '../src/worker/services/catalog-discovery-service';
import { evaluateCatalogRepository } from '../src/worker/services/catalog-evaluation-service';
import { processDeploymentJob } from '../src/worker/services/deployment-engine';
import { provisionMissingResources } from '../src/worker/services/wrangler-config';
import { hashPasswordArgon2id, redactKnownSecrets, redactKnownSecretsInValue } from '../src/worker/crypto';
import type { Role } from '../src/worker/types';
import type {
  CatalogChecklistItemSubmission,
  InstallationDetailResponse,
  SiteAppSummary,
  TemplateListResponse,
} from '../src/types/api';
import { createTestEnv, extractSessionCookie, registerTestUser } from './test-harness';

interface MockRepoSpec {
  commitSha: string;
  files: Record<string, string>;
}

interface PhaseEMockState {
  cfAccountId: string;
  workersDevSubdomain: string;
  repos: Record<string, MockRepoSpec>;
  scripts: Map<string, { id: string; uploads: number }>;
  d1s: Array<{ uuid: string; name: string; version: string }>;
  kvs: Array<{ id: string; title: string }>;
  r2s: Array<{ name: string; creation_date: string }>;
  queues: Array<{ queue_id: string; queue_name: string }>;
  deletedD1Ids: string[];
  failWorkerUpload?: boolean;
  healthHttpStatus: number;
}

describe('Phase E — Guided Application Installation & Deployment Experience', () => {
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

  async function drainQueue(ctx: ReturnType<typeof createTestEnv>) {
    while (ctx.queue.messages.length > 0) {
      const next = ctx.queue.messages.shift()!;
      await processDeploymentJob(ctx.env, next.body);
    }
  }

  function buildPassingChecklist(): CatalogChecklistItemSubmission[] {
    return CURATOR_CHECKLIST_DEFINITIONS.map((def) => ({
      key: def.key,
      title: def.title,
      status: 'passed',
      notes: `Verified ${def.key} against pinned commit.`,
    }));
  }

  function createPhaseEHarness(overrides?: Partial<PhaseEMockState>) {
    const cfAccountId = overrides?.cfAccountId || 'ee'.repeat(16);
    const commitSha = 'eeee1111eeee1111eeee1111eeee1111eeee1111';
    const state: PhaseEMockState = {
      cfAccountId,
      workersDevSubdomain: overrides?.workersDevSubdomain || 'clareos-phase-e',
      repos: overrides?.repos || {
        'cloudflare/d1-api-starter': {
          commitSha,
          files: {
            'wrangler.toml': [
              'name = "d1-api-starter"',
              'main = "src/index.ts"',
              'compatibility_date = "2026-01-01"',
              '[[d1_databases]]',
              'binding = "DB"',
              'database_name = "starter-db"',
              '[vars]',
              'LOG_LEVEL = "info"',
            ].join('\n'),
            'package.json': JSON.stringify({
              name: 'd1-api-starter',
              license: 'MIT',
              scripts: { lint: 'tsc --noEmit' },
            }),
            '.dev.vars.example': 'API_AUTH_SECRET=<your_secret>\n',
            LICENSE: 'MIT License\nPermission is hereby granted...',
            'src/index.ts': 'export default { async fetch() { return new Response("ok"); } };',
          },
        },
      },
      scripts: overrides?.scripts || new Map([['existing-prod-app', { id: 'existing-prod-app', uploads: 1 }]]),
      d1s: overrides?.d1s || [
        { uuid: '11111111-1111-1111-1111-111111111111', name: 'shared-existing-db', version: 'production' },
      ],
      kvs: overrides?.kvs || [{ id: '22222222222222222222222222222222', title: 'shared-kv' }],
      r2s: overrides?.r2s || [],
      queues: overrides?.queues || [],
      deletedD1Ids: [],
      failWorkerUpload: overrides?.failWorkerUpload ?? false,
      healthHttpStatus: overrides?.healthHttpStatus ?? 200,
    };

    let counter = 1;
    const nextId = (prefix: string) => `${prefix}-${counter++}`;
    const cfJson = (result: unknown, status = 200) =>
      new Response(JSON.stringify({ success: true, errors: [], messages: [], result }), {
        status,
        headers: { 'Content-Type': 'application/json' },
      });
    const cfError = (message: string, status = 400) =>
      new Response(
        JSON.stringify({ success: false, errors: [{ code: 10000, message }], messages: [], result: null }),
        { status, headers: { 'Content-Type': 'application/json' } }
      );

    const fetchImpl: typeof fetch = async (input, init) => {
      const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const url = new URL(urlStr);
      const method = (init?.method || 'GET').toUpperCase();

      if (url.hostname === 'api.github.com') {
        const commitMatch = url.pathname.match(/^\/repos\/([^/]+\/[^/]+)\/commits\/(.+)$/);
        if (commitMatch) {
          const spec = state.repos[commitMatch[1]];
          if (!spec) return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
          return new Response(JSON.stringify({ sha: spec.commitSha }), {
            status: 200,
            headers: { 'Content-Type': 'application/json', 'x-ratelimit-remaining': '50' },
          });
        }
        const treeMatch = url.pathname.match(/^\/repos\/([^/]+\/[^/]+)\/git\/trees\/(.+)$/);
        if (treeMatch) {
          const spec = state.repos[treeMatch[1]];
          if (!spec) return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
          return new Response(
            JSON.stringify({
              sha: spec.commitSha,
              truncated: false,
              tree: Object.keys(spec.files).map((p) => ({
                path: p,
                type: 'blob',
                size: Buffer.byteLength(spec.files[p], 'utf8'),
              })),
            }),
            { status: 200, headers: { 'Content-Type': 'application/json', 'x-ratelimit-remaining': '50' } }
          );
        }
        const contentMatch = url.pathname.match(/^\/repos\/([^/]+\/[^/]+)\/contents\/(.+)$/);
        if (contentMatch) {
          const spec = state.repos[contentMatch[1]];
          const filePath = decodeURIComponent(contentMatch[2]);
          if (!spec || spec.files[filePath] === undefined) {
            return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
          }
          const content = spec.files[filePath];
          return new Response(
            JSON.stringify({
              type: 'file',
              path: filePath,
              size: Buffer.byteLength(content, 'utf8'),
              encoding: 'base64',
              content: Buffer.from(content, 'utf8').toString('base64'),
            }),
            { status: 200, headers: { 'Content-Type': 'application/json', 'x-ratelimit-remaining': '50' } }
          );
        }
        return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
      }

      if (url.hostname === 'api.cloudflare.com') {
        const apiPath = url.pathname.replace(/^\/client\/v4/, '');
        if (apiPath === '/user/tokens/verify') return cfJson({ id: 'tok-e', status: 'active' });
        const accGetMatch = apiPath.match(/^\/accounts\/([^/]+)$/);
        if (accGetMatch && method === 'GET') {
          return cfJson({ id: accGetMatch[1], name: 'Phase E CF Account', settings: {} });
        }
        if (/^\/accounts\/[^/]+\/workers\/subdomain$/.test(apiPath) && method === 'GET') {
          return cfJson({ subdomain: state.workersDevSubdomain });
        }
        if (/^\/accounts\/[^/]+\/workers\/scripts$/.test(apiPath) && method === 'GET') {
          return cfJson(
            Array.from(state.scripts.values()).map((s) => ({
              id: s.id,
              etag: `etag-${s.id}`,
              created_on: '2026-01-01T00:00:00.000Z',
              modified_on: '2026-01-01T00:00:00.000Z',
            }))
          );
        }
        const scriptMatch = apiPath.match(/^\/accounts\/[^/]+\/workers\/scripts\/([^/]+)$/);
        if (scriptMatch) {
          const name = decodeURIComponent(scriptMatch[1]);
          if (method === 'GET') {
            const s = state.scripts.get(name);
            if (!s) return cfError('Script not found', 404);
            return cfJson({ id: s.id, etag: `etag-${s.id}` });
          }
          if (method === 'PUT') {
            if (state.failWorkerUpload) {
              return cfError('Simulated Cloudflare Worker upload failure', 500);
            }
            const prev = state.scripts.get(name) || { id: name, uploads: 0 };
            prev.uploads++;
            state.scripts.set(name, prev);
            return cfJson({ id: name, etag: `etag-${name}` });
          }
        }
        const scriptSecretMatch = apiPath.match(/^\/accounts\/[^/]+\/workers\/scripts\/([^/]+)\/secrets$/);
        if (scriptSecretMatch && method === 'PUT') {
          return cfJson({ name: 'secret', type: 'secret_text' });
        }
        const scriptVersionsMatch = apiPath.match(/^\/accounts\/[^/]+\/workers\/scripts\/([^/]+)\/versions$/);
        if (scriptVersionsMatch && method === 'GET') {
          return cfJson({ items: [{ id: '11111111-aaaa-bbbb-cccc-000000000001' }] });
        }
        const scriptDepsMatch = apiPath.match(/^\/accounts\/[^/]+\/workers\/scripts\/([^/]+)\/deployments$/);
        if (scriptDepsMatch && method === 'GET') {
          return cfJson({ deployments: [] });
        }
        const scriptSubMatch = apiPath.match(/^\/accounts\/[^/]+\/workers\/scripts\/([^/]+)\/subdomain$/);
        if (scriptSubMatch) {
          return cfJson({ enabled: true });
        }
        if (apiPath === `/accounts/${state.cfAccountId}/d1/database`) {
          if (method === 'GET') return cfJson(state.d1s);
          if (method === 'POST') {
            const body = JSON.parse(String(init?.body || '{}')) as { name: string };
            const created = {
              uuid: `dddddddd-0000-0000-0000-${String(state.d1s.length + 1).padStart(12, '0')}`,
              name: body.name,
              version: 'production',
            };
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
            const body = JSON.parse(String(init?.body || '{}')) as { title: string };
            const created = { id: nextId('kv-id'), title: body.title };
            state.kvs.push(created);
            return cfJson(created);
          }
        }
        if (apiPath === `/accounts/${state.cfAccountId}/r2/buckets`) {
          if (method === 'GET') return cfJson({ buckets: state.r2s });
          if (method === 'POST') {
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

      // Live Worker HTTP health probe mock (workers.dev)
      if (url.hostname.endsWith('.workers.dev')) {
        return new Response('ok', {
          status: state.healthHttpStatus,
          headers: { 'Content-Type': 'text/plain' },
        });
      }

      return new Response('Not found', { status: 404 });
    };

    const ctx = createTestEnv(fetchImpl);
    cleanups.push(ctx.cleanup);
    return { ctx, state, commitSha };
  }

  async function verifyEmailAndConnectAccount(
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
          accountName: 'Phase E CF Account',
          cfAccountId,
          apiToken: 'cfat_phase_e_test_token_1234567890',
        }),
      }),
      ctx.env
    );
    expect(res.status).toBe(201);
    return ((await res.json()) as { account: { id: string } }).account.id;
  }

  async function seedAndPromotePlatformTemplate(
    ctx: ReturnType<typeof createTestEnv>,
    curator: Awaited<ReturnType<typeof registerTestUser>>,
    commitSha: string
  ) {
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1, email_verified_at = ? WHERE id = ?`)
      .bind(new Date().toISOString(), curator.user.id)
      .run();

    await provisionCatalogCurator(ctx.env, {
      userId: curator.user.id,
      provisionedBy: 'platform-cli',
    });

    const repo = await upsertDiscoveredCatalogEntry(ctx.env, {
      sourceKey: 'github:org:cloudflare',
      repoFullName: 'cloudflare/d1-api-starter',
      isOfficialCloudflare: true,
      latestCommitSha: commitSha,
      licenseSpdx: 'MIT',
      licenseName: 'MIT License',
    });

    const evalRun = await evaluateCatalogRepository(ctx.env, repo.id);
    expect(evalRun.repositoryCommitSha).toBe(commitSha);

    const verRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/catalog/curator/repositories/${repo.id}/verification`, {
        method: 'POST',
        headers: authHeaders(curator.sessionToken, curator.csrfToken),
        body: JSON.stringify({
          decision: 'approved',
          evaluationRunId: evalRun.id,
          expectedCommitSha: commitSha,
          checklist: buildPassingChecklist(),
          publicSummary: 'Curator verified clean Worker + D1 starter.',
          privateNotes: 'INTERNAL_CURATOR_NOTE_PRIVATE',
        }),
      }),
      ctx.env
    );
    expect(verRes.status).toBe(201);
    const verJson = (await verRes.json()) as { verification: { id: string } };

    const draftRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/repositories/${repo.id}/promotion-candidates`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            templateName: 'Curated D1 Starter',
            templateDescription: 'Verified D1 API blueprint.',
          }),
        }
      ),
      ctx.env
    );
    expect(draftRes.status).toBe(201);
    const draftJson = (await draftRes.json()) as { candidate: { id: string } };

    const publishRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/promotion-candidates/${draftJson.candidate.id}/review`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            action: 'publish',
            publicReviewSummary: 'Verified and promoted for guided installation.',
          }),
        }
      ),
      ctx.env
    );
    expect(publishRes.status).toBe(200);
    const publishJson = (await publishRes.json()) as {
      candidate: { publishedTemplateId: string; publishedTemplateVersionId: string };
    };

    return {
      repoId: repo.id,
      verificationId: verJson.verification.id,
      templateId: publishJson.candidate.publishedTemplateId,
      versionId: publishJson.candidate.publishedTemplateVersionId,
    };
  }

  async function createOrgMember(
    ctx: ReturnType<typeof createTestEnv>,
    organizationId: string,
    role: Role,
    customPermissions?: Record<string, boolean>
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
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        crypto.randomUUID(),
        organizationId,
        userId,
        role,
        JSON.stringify(customPermissions || {}),
        now,
        now
      )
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
    const loginData = (await loginRes.json()) as { csrfToken: string };
    const sessionToken = extractSessionCookie(loginRes);
    expect(sessionToken).toBeTruthy();
    return { userId, email, sessionToken: sessionToken!, csrfToken: loginData.csrfToken };
  }

  it('completes end-to-end guided installation for a verified platform template, preserves progress across refresh, encrypts secrets without leakage, and retains provenance after source archival', async () => {
    const { ctx, state, commitSha } = createPhaseEHarness();
    const curator = await registerTestUser(ctx.app, ctx.env, {
      email: 'curator-e@example.com',
      password: 'CuratorPassword123!',
      fullName: 'Curator User',
      organizationName: 'Platform Curator Org',
    });
    const promoted = await seedAndPromotePlatformTemplate(ctx, curator, commitSha);

    const tenant = await registerTestUser(ctx.app, ctx.env, {
      email: 'tenant-e@example.com',
      password: 'TenantPassword123!',
      fullName: 'Tenant Admin',
      organizationName: 'Tenant Org E',
    });
    const accountId = await verifyEmailAndConnectAccount(ctx, tenant, state.cfAccountId);

    // 1. Verify /api/templates returns Phase E installability metadata & provenance
    const listTplRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/templates', {
        headers: { Cookie: `wm_session=${tenant.sessionToken}` },
      }),
      ctx.env
    );
    expect(listTplRes.status).toBe(200);
    const tplData = (await listTplRes.json()) as TemplateListResponse;
    const platTpl = tplData.platformCatalog.find((t) => t.id === promoted.templateId);
    expect(platTpl).toBeDefined();
    expect(platTpl?.installability?.installable).toBe(true);
    expect(platTpl?.installability?.curatorStatus).toBe('verified');
    expect(platTpl?.installability?.deploymentReadiness).toBe('ready_direct');
    expect(platTpl?.installability?.verifiedCommitSha).toBe(commitSha);
    expect(platTpl?.installability?.requiredCloudflareServices.some((s) => s.id === 'd1')).toBe(true);

    // 2. Start guided installation — must NOT provision any CF resources yet
    const d1CountBefore = state.d1s.length;
    const startRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(tenant.sessionToken, tenant.csrfToken),
        body: JSON.stringify({
          templateId: promoted.templateId,
          versionId: promoted.versionId,
          cloudflareAccountId: accountId,
          appName: 'Tenant Orders API',
          environmentName: 'production',
        }),
      }),
      ctx.env
    );
    expect(startRes.status).toBe(201);
    const started = (await startRes.json()) as InstallationDetailResponse;
    const instId = started.installation.id;
    expect(started.installation.lifecycleStatus).toBe('draft');
    expect(started.installation.provenance.pinnedCommitSha).toBe(commitSha);
    expect(state.d1s.length).toBe(d1CountBefore);

    // 3. Configure steps 2-5 and stage an encrypted secret
    const superSecretValue = 'super_secret_bearer_token_phase_e_999';
    const patchRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/config`, {
        method: 'PATCH',
        headers: authHeaders(tenant.sessionToken, tenant.csrfToken),
        body: JSON.stringify({
          currentStep: 5,
          cloudflareAccountId: accountId,
          appName: 'Tenant Orders API',
          targetScriptName: 'tenant-orders-api',
          envVars: { LOG_LEVEL: 'warn' },
          secrets: { API_AUTH_SECRET: superSecretValue },
          provisionResources: true,
          deployNow: true,
          skipHealthCheck: false,
        }),
      }),
      ctx.env
    );
    expect(patchRes.status).toBe(200);
    const patchBodyText = await patchRes.text();
    expect(patchBodyText).not.toContain(superSecretValue);
    const patched = JSON.parse(patchBodyText) as InstallationDetailResponse;
    expect(patched.installation.currentStep).toBe(5);
    expect(patched.installation.secretsStatus.find((s) => s.name === 'API_AUTH_SECRET')?.provided).toBe(true);

    // Confirm secret is encrypted in DB
    const stagedRow = await ctx.env.DB.prepare(
      `SELECT encrypted_value, value_iv FROM application_installation_secrets WHERE installation_id = ? AND secret_name = 'API_AUTH_SECRET'`
    )
      .bind(instId)
      .first<{ encrypted_value: string; value_iv: string }>();
    expect(stagedRow).toBeTruthy();
    expect(stagedRow!.encrypted_value).not.toContain(superSecretValue);
    expect(stagedRow!.value_iv.length).toBeGreaterThan(8);
    expect(state.d1s.length).toBe(d1CountBefore); // still dry-run!

    // 4. Simulate browser refresh via GET /api/installations/:id
    const resumeRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}`, {
        headers: { Cookie: `wm_session=${tenant.sessionToken}` },
      }),
      ctx.env
    );
    expect(resumeRes.status).toBe(200);
    const resumeText = await resumeRes.text();
    expect(resumeText).not.toContain(superSecretValue);
    expect(resumeText).not.toContain(stagedRow!.encrypted_value);
    const resumed = JSON.parse(resumeText) as InstallationDetailResponse;
    expect(resumed.installation.currentStep).toBe(5);
    expect(resumed.installation.config.envVars.LOG_LEVEL).toBe('warn');

    // 5. Prepare Review (Step 6) — ensure no pricing/cost estimates & valid confirmationDigest
    const reviewRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/review`, {
        method: 'POST',
        headers: authHeaders(tenant.sessionToken, tenant.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(reviewRes.status).toBe(200);
    const reviewBodyText = await reviewRes.text();
    expect(reviewBodyText).not.toMatch(/\$\d+/); // zero invented price estimates
    const reviewed = JSON.parse(reviewBodyText) as InstallationDetailResponse;
    expect(reviewed.installation.lifecycleStatus).toBe('awaiting_confirmation');
    expect(reviewed.installation.reviewSummary?.canExecute).toBe(true);
    const digest = reviewed.installation.reviewSummary!.confirmationDigest;
    expect(digest.length).toBeGreaterThanOrEqual(16);

    // Reject bad confirmation digest cleanly
    const badExec = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/execute`, {
        method: 'POST',
        headers: authHeaders(tenant.sessionToken, tenant.csrfToken),
        body: JSON.stringify({
          confirm: true,
          confirmationDigest: 'wrong-digest-0000000000000000',
          idempotencyKey: 'exec-bad-1',
        }),
      }),
      ctx.env
    );
    expect(badExec.status).toBe(409);

    // 6. Execute with valid confirmation digest
    const execRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/execute`, {
        method: 'POST',
        headers: authHeaders(tenant.sessionToken, tenant.csrfToken),
        body: JSON.stringify({
          confirm: true,
          confirmationDigest: digest,
          idempotencyKey: 'exec-happy-1',
        }),
      }),
      ctx.env
    );
    expect(execRes.status).toBe(200);
    const execJson = (await execRes.json()) as {
      idempotentReplay: boolean;
      detail: InstallationDetailResponse;
    };
    expect(execJson.idempotentReplay).toBe(false);
    expect(execJson.detail.installation.lifecycleStatus).toBe('deploying');
    expect(execJson.detail.installation.projectId).toBeTruthy();
    expect(execJson.detail.installation.deploymentId).toBeTruthy();
    expect(state.d1s.length).toBe(d1CountBefore + 1);

    // Drain Cloudflare Deploy Queue and poll installation status (mirrors frontend poller)
    await drainQueue(ctx);
    const pollRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}`, {
        headers: { Cookie: `wm_session=${tenant.sessionToken}` },
      }),
      ctx.env
    );
    expect(pollRes.status).toBe(200);
    const polledDetail = (await pollRes.json()) as InstallationDetailResponse;
    expect(polledDetail.installation.lifecycleStatus).toBe('installed');
    expect(polledDetail.installation.deploymentUrl).toContain('tenant-orders-api');
    expect(polledDetail.liveHealthCheck?.checkStatus).toBe('succeeded');
    expect(polledDetail.liveHealthCheck?.httpStatus).toBe(200);
    expect(state.scripts.get('tenant-orders-api')?.uploads).toBe(1);

    // 7. Re-executing same idempotencyKey replays without creating duplicate CF deployments
    const replayRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/execute`, {
        method: 'POST',
        headers: authHeaders(tenant.sessionToken, tenant.csrfToken),
        body: JSON.stringify({
          confirm: true,
          confirmationDigest: digest,
          idempotencyKey: 'exec-happy-1',
        }),
      }),
      ctx.env
    );
    expect(replayRes.status).toBe(200);
    const replayJson = (await replayRes.json()) as { idempotentReplay: boolean };
    expect(replayJson.idempotentReplay).toBe(true);
    expect(state.scripts.get('tenant-orders-api')?.uploads).toBe(1);

    // 8. Delete source catalog_repositories & archive template — installed app MUST retain provenance
    await ctx.env.DB.prepare(
      `UPDATE application_templates SET status = 'archived', archived_at = ? WHERE id = ?`
    )
      .bind(new Date().toISOString(), promoted.templateId)
      .run();
    await ctx.env.DB.prepare(`DELETE FROM catalog_repositories WHERE id = ?`).bind(promoted.repoId).run();

    const sitesRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/sites-apps', {
        headers: { Cookie: `wm_session=${tenant.sessionToken}` },
      }),
      ctx.env
    );
    expect(sitesRes.status).toBe(200);
    const sitesData = (await sitesRes.json()) as { apps: SiteAppSummary[] };
    const installedApp = sitesData.apps.find((a) => a.id === execJson.detail.installation.projectId);
    expect(installedApp).toBeDefined();
    expect(installedApp?.installation?.lifecycleStatus).toBe('installed');
    expect(installedApp?.provenance?.catalogRepoFullName).toBe('cloudflare/d1-api-starter');
    expect(installedApp?.provenance?.pinnedCommitSha).toBe(commitSha);
    expect(installedApp?.provenance?.templateName).toBe('Curated D1 Starter');

    // Verify audit logs and events never leaked secret value
    const eventsRes = await ctx.env.DB.prepare(
      `SELECT summary, details_json FROM application_installation_events WHERE installation_id = ?`
    )
      .bind(instId)
      .all<{ summary: string; details_json: string }>();
    const auditRes = await ctx.env.DB.prepare(
      `SELECT details_json FROM audit_logs WHERE organization_id = ?`
    )
      .bind(tenant.user.organizationId)
      .all<{ details_json: string }>();
    expect(JSON.stringify(eventsRes.results)).not.toContain(superSecretValue);
    expect(JSON.stringify(auditRes.results)).not.toContain(superSecretValue);
  });

  it('blocks unpublished/revoked/tampered templates and enforces mid-install revocation before execution', async () => {
    const { ctx, state, commitSha } = createPhaseEHarness();
    const curator = await registerTestUser(ctx.app, ctx.env, {
      email: 'curator-trust@example.com',
      password: 'CuratorPassword123!',
      fullName: 'Curator Trust',
      organizationName: 'Platform Curator Org 2',
    });
    const promoted = await seedAndPromotePlatformTemplate(ctx, curator, commitSha);

    const tenant = await registerTestUser(ctx.app, ctx.env, {
      email: 'tenant-trust@example.com',
      password: 'TenantPassword123!',
      fullName: 'Tenant Trust',
      organizationName: 'Tenant Trust Org',
    });
    const accountId = await verifyEmailAndConnectAccount(ctx, tenant, state.cfAccountId);

    // Start valid installation and prepare review
    const startRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(tenant.sessionToken, tenant.csrfToken),
        body: JSON.stringify({
          templateId: promoted.templateId,
          versionId: promoted.versionId,
          cloudflareAccountId: accountId,
          appName: 'Trust Gate App',
        }),
      }),
      ctx.env
    );
    expect(startRes.status).toBe(201);
    const instId = ((await startRes.json()) as InstallationDetailResponse).installation.id;

    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/config`, {
        method: 'PATCH',
        headers: authHeaders(tenant.sessionToken, tenant.csrfToken),
        body: JSON.stringify({
          secrets: { API_AUTH_SECRET: 'token-trust-gate-value-123' },
        }),
      }),
      ctx.env
    );

    const reviewRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/review`, {
        method: 'POST',
        headers: authHeaders(tenant.sessionToken, tenant.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    const digest = ((await reviewRes.json()) as InstallationDetailResponse).installation.reviewSummary!
      .confirmationDigest;

    // Curator revokes repository verification mid-flight!
    const revokeRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/catalog/curator/verifications/${promoted.verificationId}/revoke`,
        {
          method: 'POST',
          headers: authHeaders(curator.sessionToken, curator.csrfToken),
          body: JSON.stringify({
            reason: 'Security advisory discovered in upstream dependency.',
            repositoryId: promoted.repoId,
          }),
        }
      ),
      ctx.env
    );
    expect(revokeRes.status).toBe(201);

    // Execution must be blocked cleanly (409 TEMPLATE_TRUST_FAILED) with zero side effects
    const projectsBefore = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM worker_projects WHERE organization_id = ?`
    )
      .bind(tenant.user.organizationId)
      .first<{ cnt: number }>();

    const execBlocked = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/execute`, {
        method: 'POST',
        headers: authHeaders(tenant.sessionToken, tenant.csrfToken),
        body: JSON.stringify({
          confirm: true,
          confirmationDigest: digest,
          idempotencyKey: 'exec-revoked-1',
        }),
      }),
      ctx.env
    );
    expect(execBlocked.status).toBe(409);
    const errBody = (await execBlocked.json()) as { code: string; error: string };
    expect(errBody.code).toBe('TEMPLATE_TRUST_FAILED');

    const projectsAfter = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM worker_projects WHERE organization_id = ?`
    )
      .bind(tenant.user.organizationId)
      .first<{ cnt: number }>();
    expect(projectsAfter?.cnt).toBe(projectsBefore?.cnt);

    // Starting a new installation on revoked template must also fail
    const startBlocked = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(tenant.sessionToken, tenant.csrfToken),
        body: JSON.stringify({
          templateId: promoted.templateId,
          cloudflareAccountId: accountId,
          appName: 'Should Fail',
        }),
      }),
      ctx.env
    );
    expect(startBlocked.status).toBe(409);

    // Also reject archived & unpublished organization templates
    const dupRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/templates/tpl-builtin-stateless-microservice/duplicate`, {
        method: 'POST',
        headers: authHeaders(tenant.sessionToken, tenant.csrfToken),
        body: JSON.stringify({ name: 'Org Archived Copy' }),
      }),
      ctx.env
    );
    expect(dupRes.status).toBe(201);
    const dupJson = (await dupRes.json()) as { template: { id: string } };
    const archRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/templates/${dupJson.template.id}/archive`, {
        method: 'POST',
        headers: authHeaders(tenant.sessionToken, tenant.csrfToken),
        body: JSON.stringify({ archived: true }),
      }),
      ctx.env
    );
    expect(archRes.status).toBe(200);
    const archivedStart = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(tenant.sessionToken, tenant.csrfToken),
        body: JSON.stringify({
          templateId: dupJson.template.id,
          cloudflareAccountId: accountId,
          appName: 'Archived App',
        }),
      }),
      ctx.env
    );
    expect(archivedStart.status).toBe(409);
  });

  it('enforces tenant isolation, RBAC secret permissions, deferMissingSecrets, resource collision approval, build blockers, partial verification recovery, concurrency locks, and secret-scrubbing cancellation', async () => {
    const { ctx, state } = createPhaseEHarness({ healthHttpStatus: 503 });
    const owner = await registerTestUser(ctx.app, ctx.env, {
      email: 'owner-e@example.com',
      password: 'OwnerPassword123!',
      fullName: 'Owner E',
      organizationName: 'Owner Org E',
    });
    const accountId = await verifyEmailAndConnectAccount(ctx, owner, state.cfAccountId);

    const viewer = await createOrgMember(ctx, owner.user.organizationId, 'viewer');
    const operator = await createOrgMember(ctx, owner.user.organizationId, 'operator', {
      'projects.write': true,
    });

    const otherTenant = await registerTestUser(ctx.app, ctx.env, {
      email: 'other-e@example.com',
      password: 'OtherPassword123!',
      fullName: 'Other Tenant',
      organizationName: 'Other Org E',
    });
    await verifyEmailAndConnectAccount(ctx, otherTenant, 'ff'.repeat(16));

    // Built-in REST API + D1 template starts cleanly
    const startRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({
          templateId: 'tpl-builtin-rest-api-d1',
          cloudflareAccountId: accountId,
          appName: 'Collision Test API',
        }),
      }),
      ctx.env
    );
    expect(startRes.status).toBe(201);
    const instId = ((await startRes.json()) as InstallationDetailResponse).installation.id;

    // Cross-org isolation: otherTenant cannot read or mutate
    const crossGet = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}`, {
        headers: { Cookie: `wm_session=${otherTenant.sessionToken}` },
      }),
      ctx.env
    );
    expect(crossGet.status).toBe(404);

    // Viewer gets 403 on write operations
    const viewerStart = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(viewer.sessionToken, viewer.csrfToken),
        body: JSON.stringify({ templateId: 'tpl-builtin-rest-api-d1', cloudflareAccountId: accountId }),
      }),
      ctx.env
    );
    expect(viewerStart.status).toBe(403);

    // Operator lacks projects.secrets permission -> 403 when attempting to stage secrets
    const opSecretAttempt = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/config`, {
        method: 'PATCH',
        headers: authHeaders(operator.sessionToken, operator.csrfToken),
        body: JSON.stringify({ secrets: { API_BEARER_SECRET: 'nope-no-perm' } }),
      }),
      ctx.env
    );
    expect(opSecretAttempt.status).toBe(403);

    // Operator CAN set deferMissingSecrets without touching secrets
    const opDeferRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/config`, {
        method: 'PATCH',
        headers: authHeaders(operator.sessionToken, operator.csrfToken),
        body: JSON.stringify({ deferMissingSecrets: true, deployNow: false }),
      }),
      ctx.env
    );
    expect(opDeferRes.status).toBe(200);

    // Resource collision: point DB desiredName at 'shared-existing-db' without approval -> review blocked!
    const collisionPatch = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/config`, {
        method: 'PATCH',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({
          targetScriptName: 'collision-api',
          deferMissingSecrets: false,
          deployNow: true,
          resourceOverrides: {
            DB: {
              action: 'create_new',
              desiredName: 'shared-existing-db',
              approvedUseExisting: false,
            },
          },
          secrets: { API_BEARER_SECRET: 'owner-secret-value-777' },
        }),
      }),
      ctx.env
    );
    expect(collisionPatch.status).toBe(200);
    const collisionData = (await collisionPatch.json()) as InstallationDetailResponse;
    const dbPlan = collisionData.installation.resourcePlan.find((r) => r.bindingName === 'DB');
    expect(dbPlan?.collisionDetected).toBe(true);
    expect(dbPlan?.requiresExplicitApproval).toBe(true);

    const blockedReview = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/review`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    const blockedReviewData = (await blockedReview.json()) as InstallationDetailResponse;
    expect(blockedReviewData.installation.reviewSummary?.canExecute).toBe(false);

    // Approve reusing 'shared-existing-db'
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/config`, {
        method: 'PATCH',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({
          resourceOverrides: {
            DB: {
              action: 'use_existing',
              selectedResourceId: '11111111-1111-1111-1111-111111111111',
              approvedUseExisting: true,
            },
          },
        }),
      }),
      ctx.env
    );

    const readyReview = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/review`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    const readyReviewData = (await readyReview.json()) as InstallationDetailResponse;
    expect(readyReviewData.installation.reviewSummary?.canExecute).toBe(true);
    const digest = readyReviewData.installation.reviewSummary!.confirmationDigest;

    // Active execution lock conflict returns 409 INSTALLATION_IN_PROGRESS
    await ctx.env.DB.prepare(
      `UPDATE application_installations SET active_operation_lock = 'lock-busy', active_lock_expires_at = ? WHERE id = ?`
    )
      .bind(new Date(Date.now() + 60_000).toISOString(), instId)
      .run();
    const lockConflictRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/execute`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ confirm: true, confirmationDigest: digest }),
      }),
      ctx.env
    );
    expect(lockConflictRes.status).toBe(409);
    expect(((await lockConflictRes.json()) as { code: string }).code).toBe('INSTALLATION_IN_PROGRESS');

    await ctx.env.DB.prepare(
      `UPDATE application_installations SET active_operation_lock = NULL, active_lock_expires_at = NULL WHERE id = ?`
    )
      .bind(instId)
      .run();

    // Execute when workers.dev health check returns HTTP 503 -> MUST finish as 'partially_installed', NOT 'installed'
    const partialExec = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/execute`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ confirm: true, confirmationDigest: digest, idempotencyKey: 'exec-partial-1' }),
      }),
      ctx.env
    );
    expect(partialExec.status).toBe(200);
    await drainQueue(ctx);
    const partialPollRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}`, {
        headers: { Cookie: `wm_session=${owner.sessionToken}` },
      }),
      ctx.env
    );
    const partialDetail = (await partialPollRes.json()) as InstallationDetailResponse;
    expect(partialDetail.installation.lifecycleStatus).toBe('partially_installed');
    expect(partialDetail.liveHealthCheck?.httpStatus).toBe(503);

    // Fix upstream health check endpoint to 200 and call /verify -> promotes cleanly to 'installed'
    state.healthHttpStatus = 200;
    const verifyRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/verify`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(verifyRes.status).toBe(200);
    const verifiedJson = (await verifyRes.json()) as InstallationDetailResponse;
    expect(verifiedJson.installation.lifecycleStatus).toBe('installed');
    expect(verifiedJson.liveHealthCheck?.checkStatus).toBe('succeeded');

    // Test retry recovery after simulated Worker upload failure
    state.failWorkerUpload = true;
    const retryTargetStart = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({
          templateId: 'tpl-builtin-stateless-microservice',
          cloudflareAccountId: accountId,
          appName: 'Retry Recover App',
        }),
      }),
      ctx.env
    );
    expect(retryTargetStart.status).toBe(201);
    const retryInstId = ((await retryTargetStart.json()) as InstallationDetailResponse).installation.id;
    const retryRev = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${retryInstId}/review`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    const retryDigest = ((await retryRev.json()) as InstallationDetailResponse).installation.reviewSummary!
      .confirmationDigest;

    const failedExec = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${retryInstId}/execute`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ confirm: true, confirmationDigest: retryDigest, idempotencyKey: 'exec-fail-once' }),
      }),
      ctx.env
    );
    expect(failedExec.status).toBe(200);
    await drainQueue(ctx);
    const failedPoll = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${retryInstId}`, {
        headers: { Cookie: `wm_session=${owner.sessionToken}` },
      }),
      ctx.env
    );
    const failedDetail = (await failedPoll.json()) as InstallationDetailResponse;
    expect(failedDetail.installation.lifecycleStatus).toBe('partially_installed');
    const createdProjId = failedDetail.installation.projectId;
    expect(createdProjId).toBeTruthy();

    // Fix Worker upload and retry safely without duplicating project
    state.failWorkerUpload = false;
    const retried = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${retryInstId}/retry`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ idempotencyKey: 'retry-success-1' }),
      }),
      ctx.env
    );
    expect(retried.status).toBe(200);
    await drainQueue(ctx);
    const retriedPoll = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${retryInstId}`, {
        headers: { Cookie: `wm_session=${owner.sessionToken}` },
      }),
      ctx.env
    );
    const retriedDetail = (await retriedPoll.json()) as InstallationDetailResponse;
    expect(retriedDetail.installation.lifecycleStatus).toBe('installed');
    expect(retriedDetail.installation.projectId).toBe(createdProjId);

    // Test Build Blocker on organization template requiring external build without runner
    const createBuildTpl = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/templates', {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({
          name: 'Build Required Org App',
          description: 'Needs build runner',
          blueprint: {
            category: 'full-stack',
            applicationType: 'worker-api',
            compatibility: {
              runtime: 'cloudflare-workers',
              framework: 'Vite + Worker',
              minCompatibilityDate: '2025-01-01',
              previewCompatible: false,
            },
            runtime: {
              mainModule: 'dist/worker.js',
              compatibilityDate: '2026-01-01',
              compatibilityFlags: [],
              observabilityEnabled: true,
            },
            wrangler: {
              format: 'toml',
              build: { command: 'npm run build' },
              preservedUnknown: {},
            },
            resources: [],
            envVars: [],
            secretDeclarations: [],
            routing: { mode: 'workers_dev', supportsWorkersDev: true },
            deploymentSettings: {
              defaultEnvironment: 'production',
              deployMode: 'create-new',
              autoCreateInitialRevision: true,
            },
            gitReference: null,
            parameters: [],
            starterFiles: [
              { filePath: 'package.json', contentText: JSON.stringify({ name: 'x', scripts: { build: 'vite build' } }) },
              { filePath: 'src/index.ts', contentText: 'export default { fetch() { return new Response("ok"); } };' },
            ],
            setupInstructions: 'Requires external Vite build output before Worker deployment.',
          },
        }),
      }),
      ctx.env
    );
    expect(createBuildTpl.status).toBe(201);
    const buildTplId = ((await createBuildTpl.json()) as { template: { id: string } }).template.id;

    const buildInstStart = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ templateId: buildTplId, cloudflareAccountId: accountId, appName: 'Build Blocked App' }),
      }),
      ctx.env
    );
    const buildInstId = ((await buildInstStart.json()) as InstallationDetailResponse).installation.id;
    const buildReview = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${buildInstId}/review`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    const buildReviewData = (await buildReview.json()) as InstallationDetailResponse;
    expect(buildReviewData.installation.reviewSummary?.canExecute).toBe(false);
    expect(buildReviewData.installation.buildPlan?.readiness).toBe('blocked');
    expect(buildReviewData.installation.buildPlan?.requiresExternalBuild).toBe(true);
    expect(buildReviewData.installation.buildPlan?.runnerConfigured).toBe(false);

    // Test cancellation scrubs staged encrypted secrets without deleting shared Cloudflare resources
    const cancelStart = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ templateId: 'tpl-builtin-rest-api-d1', cloudflareAccountId: accountId, appName: 'Cancel App' }),
      }),
      ctx.env
    );
    const cancelInstId = ((await cancelStart.json()) as InstallationDetailResponse).installation.id;
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${cancelInstId}/config`, {
        method: 'PATCH',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ secrets: { API_BEARER_SECRET: 'scrub-me-on-cancel' } }),
      }),
      ctx.env
    );
    const cancelRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${cancelInstId}/cancel`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ reason: 'Changed my mind' }),
      }),
      ctx.env
    );
    expect(cancelRes.status).toBe(200);
    const cancelledData = (await cancelRes.json()) as InstallationDetailResponse;
    expect(cancelledData.installation.lifecycleStatus).toBe('cancelled');
    const leftoverSecrets = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM application_installation_secrets WHERE installation_id = ?`
    )
      .bind(cancelInstId)
      .first<{ cnt: number }>();
    expect(leftoverSecrets?.cnt).toBe(0);
    expect(state.deletedD1Ids).toEqual([]);
  });

  it('enforces 0037 database lifecycle triggers, cross-org relational guards, terminal evidence checks, and append-only events while allowing parent cascade deletes', async () => {
    const { ctx, state } = createPhaseEHarness();
    const tenant = await registerTestUser(ctx.app, ctx.env, { email: 'db-guard@example.com', fullName: 'DB Guard', organizationName: 'Org One' });
    const otherTenant = await registerTestUser(ctx.app, ctx.env, { email: 'other-org@example.com', fullName: 'Other Org', organizationName: 'Org Two' });
    const accountId = await verifyEmailAndConnectAccount(ctx, tenant, state.cfAccountId);
    const otherAccountId = await verifyEmailAndConnectAccount(ctx, otherTenant, 'aa'.repeat(16));

    // Create a project in Org Two
    const now = new Date().toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO worker_projects (id, organization_id, name, slug, description, main_module, compatibility_date, created_by, created_at, updated_at)
       VALUES (?, ?, 'Other Proj', 'other-proj', '', 'src/index.ts', '2026-01-01', ?, ?, ?)`
    )
      .bind('proj-other-org', otherTenant.user.organizationId, otherTenant.user.id, now, now)
      .run();

    // 1. Direct INSERT referencing cross-org project_id or cross-org account fails at DB trigger level
    await expect(
      ctx.env.DB.prepare(
        `INSERT INTO application_installations (
          id, organization_id, template_source_type, template_name, template_slug,
          project_mode, project_id, cloudflare_account_id, lifecycle_status, created_at, updated_at
        ) VALUES ('bad-proj', ?, 'builtin', 'Starter', 'starter', 'existing', 'proj-other-org', ?, 'draft', ?, ?)`
      )
        .bind(tenant.user.organizationId, accountId, now, now)
        .run()
    ).rejects.toThrow(/project_id must belong to the same organization/i);

    await expect(
      ctx.env.DB.prepare(
        `INSERT INTO application_installations (
          id, organization_id, template_source_type, template_name, template_slug,
          project_mode, cloudflare_account_id, lifecycle_status, created_at, updated_at
        ) VALUES ('bad-acct', ?, 'builtin', 'Starter', 'starter', 'create_new', ?, 'draft', ?, ?)`
      )
        .bind(tenant.user.organizationId, otherAccountId, now, now)
        .run()
    ).rejects.toThrow(/cloudflare_account_id must belong to the same organization/i);

    // 2. Direct INSERT in 'installed' state is blocked
    await expect(
      ctx.env.DB.prepare(
        `INSERT INTO application_installations (
          id, organization_id, template_source_type, template_name, template_slug,
          project_mode, cloudflare_account_id, lifecycle_status, created_at, updated_at
        ) VALUES ('bad-installed', ?, 'builtin', 'Starter', 'starter', 'create_new', ?, 'installed', ?, ?)`
      )
        .bind(tenant.user.organizationId, accountId, now, now)
        .run()
    ).rejects.toThrow(/cannot be inserted directly in installed state/i);

    // Start valid installation
    const startRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(tenant.sessionToken, tenant.csrfToken),
        body: JSON.stringify({
          templateId: 'tpl-builtin-stateless-microservice',
          cloudflareAccountId: accountId,
          appName: 'Trigger Guard App',
        }),
      }),
      ctx.env
    );
    expect(startRes.status).toBe(201);
    const instId = ((await startRes.json()) as InstallationDetailResponse).installation.id;

    // 3. Invalid lifecycle jump draft -> installed is blocked
    await expect(
      ctx.env.DB.prepare(
        `UPDATE application_installations SET lifecycle_status = 'installed', completed_at = ? WHERE id = ?`
      )
        .bind(now, instId)
        .run()
    ).rejects.toThrow(/Invalid installation lifecycle transition/i);

    // 4. Advance to 'verifying', then attempt marking 'installed' without deployment_id / health_check_id -> blocked!
    await ctx.env.DB.prepare(`UPDATE application_installations SET lifecycle_status = 'building' WHERE id = ?`).bind(instId).run();
    await ctx.env.DB.prepare(`UPDATE application_installations SET lifecycle_status = 'deploying' WHERE id = ?`).bind(instId).run();
    await ctx.env.DB.prepare(`UPDATE application_installations SET lifecycle_status = 'verifying' WHERE id = ?`).bind(instId).run();
    await expect(
      ctx.env.DB.prepare(`UPDATE application_installations SET lifecycle_status = 'installed', completed_at = ? WHERE id = ?`)
        .bind(now, instId)
        .run()
    ).rejects.toThrow(/without a successful deployment and succeeded health check/i);

    // 5. Append-only event table blocks UPDATE/DELETE while installation exists
    const ev = await ctx.env.DB.prepare(
      `SELECT id FROM application_installation_events WHERE installation_id = ? LIMIT 1`
    )
      .bind(instId)
      .first<{ id: string }>();
    expect(ev).toBeTruthy();

    await expect(
      ctx.env.DB.prepare(`UPDATE application_installation_events SET summary = 'tampered' WHERE id = ?`)
        .bind(ev!.id)
        .run()
    ).rejects.toThrow(/append-only/i);

    await expect(
      ctx.env.DB.prepare(`DELETE FROM application_installation_events WHERE id = ?`).bind(ev!.id).run()
    ).rejects.toThrow(/cannot be deleted while the installation exists/i);

    // 6. Parent installation DELETE cascades cleanly to events without trigger deadlock
    const delRes = await ctx.env.DB.prepare(`DELETE FROM application_installations WHERE id = ?`).bind(instId).run();
    expect(delRes.success).toBe(true);
    const evLeft = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM application_installation_events WHERE installation_id = ?`
    )
      .bind(instId)
      .first<{ cnt: number }>();
    expect(evLeft?.cnt).toBe(0);
  });

  it('recovers idempotently from partial provisioning failure, lost-response resource creation, unowned R2 collisions, and Cloudflare account switching', async () => {
    const { ctx, state } = createPhaseEHarness();
    const tenant = await registerTestUser(ctx.app, ctx.env, { email: 'prov-idem@example.com', fullName: 'Prov Operator' });
    const accountA = await verifyEmailAndConnectAccount(ctx, tenant, state.cfAccountId);

    // Connect second Cloudflare account B
    const acctBRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: authHeaders(tenant.sessionToken, tenant.csrfToken),
        body: JSON.stringify({
          accountName: 'Secondary CF Account B',
          cfAccountId: 'bb'.repeat(16),
          apiToken: 'cfat_second_account_token_1234567890',
        }),
      }),
      ctx.env
    );
    expect(acctBRes.status).toBe(201);
    const accountB = ((await acctBRes.json()) as { account: { id: string } }).account.id;

    // Create org template needing D1 + KV + R2
    const tplRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/templates', {
        method: 'POST',
        headers: authHeaders(tenant.sessionToken, tenant.csrfToken),
        body: JSON.stringify({
          name: 'Multi Storage App',
          description: 'D1 + KV + R2',
          blueprint: {
            category: 'full-stack',
            applicationType: 'worker-api',
            compatibility: { runtime: 'cloudflare-workers', framework: 'Hono', minCompatibilityDate: '2025-01-01', previewCompatible: true },
            runtime: { mainModule: 'src/index.ts', compatibilityDate: '2026-01-01', compatibilityFlags: [], observabilityEnabled: true },
            wrangler: { format: 'toml', preservedUnknown: {} },
            resources: [
              { bindingName: 'DB', bindingType: 'd1', defaultNameTemplate: '{{slug}}-db', description: 'Primary D1', required: true },
              { bindingName: 'CACHE', bindingType: 'kv_namespace', defaultNameTemplate: '{{slug}}-kv', description: 'KV Cache', required: true },
              { bindingName: 'ASSETS', bindingType: 'r2_bucket', defaultNameTemplate: '{{slug}}-assets', description: 'R2 Assets', required: true },
            ],
            envVars: [],
            secretDeclarations: [],
            routing: { mode: 'workers_dev', supportsWorkersDev: true },
            deploymentSettings: { defaultEnvironment: 'production', deployMode: 'create-new', autoCreateInitialRevision: true },
            gitReference: null,
            parameters: [{ key: 'app_name', label: 'App Name', type: 'string', required: true, target: 'app_name' }],
            starterFiles: [{ filePath: 'src/index.ts', contentText: 'export default { fetch() { return new Response("ok"); } };' }],
            setupInstructions: '',
          },
        }),
      }),
      ctx.env
    );
    expect(tplRes.status).toBe(201);
    const tplId = ((await tplRes.json()) as { template: { id: string } }).template.id;

    // Case 1: D1 succeeds then KV fails -> Retry finishes without duplicating D1
    const origFetch = ctx.env.DB; // ensure DB intact
    expect(origFetch).toBeTruthy();

    // Simulate KV create failure by replacing global/harness fetch temporarily via a custom harness for Case 1 + Case 2
    let failKvCreate = true;
    let dropNextD1Response = false;
    let injectR2RaceBucket: string | null = null;
    let r2ListCallsForRace = 0;
    const acctBResources = {
      d1s: [] as Array<{ uuid: string; name: string; version: string }>,
      kvs: [] as Array<{ id: string; title: string }>,
      r2s: [] as Array<{ name: string; creation_date: string }>,
    };
    const customCtx = createTestEnv(async (input, init) => {
      const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const u = new URL(urlStr);
      const method = (init?.method || 'GET').toUpperCase();
      if (u.hostname === 'api.cloudflare.com') {
        const apiPath = u.pathname.replace(/^\/client\/v4/, '');
        if (apiPath === '/user/tokens/verify') {
          return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok', status: 'active' } }), { status: 200 });
        }
        if (apiPath.startsWith(`/accounts/${'cc'.repeat(16)}/d1/database`) && method === 'POST') {
          const body = JSON.parse(String(init?.body || '{}')) as { name: string };
          const created = { uuid: `d1-lost-${state.d1s.length + 1}`, name: body.name, version: 'production' };
          state.d1s.push(created);
          if (dropNextD1Response) {
            dropNextD1Response = false;
            throw new Error('Simulated TCP reset after Cloudflare D1 creation');
          }
          return new Response(JSON.stringify({ success: true, errors: [], result: created }), { status: 200 });
        }
        if (apiPath === `/accounts/${'cc'.repeat(16)}/d1/database` && method === 'GET') {
          return new Response(JSON.stringify({ success: true, errors: [], result: state.d1s }), { status: 200 });
        }
        if (apiPath === `/accounts/${'cc'.repeat(16)}/storage/kv/namespaces`) {
          if (method === 'GET') return new Response(JSON.stringify({ success: true, errors: [], result: state.kvs }), { status: 200 });
          if (method === 'POST') {
            if (failKvCreate) {
              return new Response(JSON.stringify({ success: false, errors: [{ code: 10000, message: 'Transient KV API failure' }] }), { status: 500 });
            }
            const body = JSON.parse(String(init?.body || '{}')) as { title: string };
            const created = { id: `kv-created-${state.kvs.length + 1}`, title: body.title };
            state.kvs.push(created);
            return new Response(JSON.stringify({ success: true, errors: [], result: created }), { status: 200 });
          }
        }
        if (apiPath === `/accounts/${'cc'.repeat(16)}/r2/buckets`) {
          if (method === 'GET') {
            if (injectR2RaceBucket) {
              r2ListCallsForRace++;
              if (r2ListCallsForRace >= 2) {
                state.r2s.push({ name: injectR2RaceBucket, creation_date: new Date().toISOString() });
                injectR2RaceBucket = null;
              }
            }
            return new Response(JSON.stringify({ success: true, errors: [], result: { buckets: state.r2s } }), { status: 200 });
          }
          if (method === 'POST') {
            const body = JSON.parse(String(init?.body || '{}')) as { name: string };
            const created = { name: body.name, creation_date: new Date().toISOString() };
            state.r2s.push(created);
            return new Response(JSON.stringify({ success: true, errors: [], result: created }), { status: 200 });
          }
        }
        if (apiPath === `/accounts/${'dd'.repeat(16)}/d1/database`) {
          if (method === 'GET') return new Response(JSON.stringify({ success: true, errors: [], result: acctBResources.d1s }), { status: 200 });
          if (method === 'POST') {
            const body = JSON.parse(String(init?.body || '{}')) as { name: string };
            const created = { uuid: `acctb-d1-${acctBResources.d1s.length + 1}`, name: body.name, version: 'production' };
            acctBResources.d1s.push(created);
            return new Response(JSON.stringify({ success: true, errors: [], result: created }), { status: 200 });
          }
        }
        if (apiPath === `/accounts/${'dd'.repeat(16)}/storage/kv/namespaces`) {
          if (method === 'GET') return new Response(JSON.stringify({ success: true, errors: [], result: acctBResources.kvs }), { status: 200 });
          if (method === 'POST') {
            const body = JSON.parse(String(init?.body || '{}')) as { title: string };
            const created = { id: `acctb-kv-${acctBResources.kvs.length + 1}`, title: body.title };
            acctBResources.kvs.push(created);
            return new Response(JSON.stringify({ success: true, errors: [], result: created }), { status: 200 });
          }
        }
        if (apiPath === `/accounts/${'dd'.repeat(16)}/r2/buckets`) {
          if (method === 'GET') return new Response(JSON.stringify({ success: true, errors: [], result: { buckets: acctBResources.r2s } }), { status: 200 });
          if (method === 'POST') {
            const body = JSON.parse(String(init?.body || '{}')) as { name: string };
            const created = { name: body.name, creation_date: new Date().toISOString() };
            acctBResources.r2s.push(created);
            return new Response(JSON.stringify({ success: true, errors: [], result: created }), { status: 200 });
          }
        }
        if (/^\/accounts\/[^/]+$/.test(apiPath)) {
          const reqAccountId = apiPath.split('/')[2];
          return new Response(JSON.stringify({ success: true, errors: [], result: { id: reqAccountId, name: 'CF' } }), { status: 200 });
        }
        if (/^\/accounts\/[^/]+\/workers\/subdomain$/.test(apiPath)) return new Response(JSON.stringify({ success: true, errors: [], result: { subdomain: 'phase-e-closeout' } }), { status: 200 });
        if (/^\/accounts\/[^/]+\/workers\/scripts$/.test(apiPath)) return new Response(JSON.stringify({ success: true, errors: [], result: [] }), { status: 200 });
        if (/^\/accounts\/[^/]+\/queues$/.test(apiPath)) return new Response(JSON.stringify({ success: true, errors: [], result: [] }), { status: 200 });
        if (/^\/accounts\/[^/]+\/workers\/scripts\/[^/]+$/.test(apiPath)) {
          return method === 'GET'
            ? new Response(JSON.stringify({ success: false, errors: [{ code: 10000, message: 'not found' }] }), { status: 404 })
            : new Response(JSON.stringify({ success: true, errors: [], result: { id: 'script' } }), { status: 200 });
        }
        if (/^\/accounts\/[^/]+\/workers\/scripts\/[^/]+\/versions$/.test(apiPath)) {
          return new Response(JSON.stringify({ success: true, errors: [], result: { items: [{ id: 'ver-1' }] } }), { status: 200 });
        }
        if (/\/deployments$|\/subdomain$/.test(apiPath)) {
          return new Response(JSON.stringify({ success: true, errors: [], result: { deployments: [], enabled: true } }), { status: 200 });
        }
      }
      if (u.hostname.endsWith('.workers.dev')) {
        return new Response('ok', { status: 200 });
      }
      return new Response('not found', { status: 404 });
    });
    cleanups.push(customCtx.cleanup);

    const user2 = await registerTestUser(customCtx.app, customCtx.env, { email: 'custom-prov@example.com', fullName: 'Custom Prov' });
    const accC = await verifyEmailAndConnectAccount(customCtx, user2, 'cc'.repeat(16));
    const accDRes = await customCtx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: authHeaders(user2.sessionToken, user2.csrfToken),
        body: JSON.stringify({ accountName: 'Account D', cfAccountId: 'dd'.repeat(16), apiToken: 'cfat_d_token_12345678901234' }),
      }),
      customCtx.env
    );
    expect(accDRes.status).toBe(201);
    const accD = ((await accDRes.json()) as { account: { id: string } }).account.id;

    // Create the multi-storage org template in customCtx
    const tpl2Res = await customCtx.app.fetch(
      new Request('https://test.worker-manager.local/api/templates', {
        method: 'POST',
        headers: authHeaders(user2.sessionToken, user2.csrfToken),
        body: JSON.stringify({
          name: 'Idempotent Multi Storage',
          description: 'D1 + KV + R2',
          blueprint: {
            category: 'full-stack',
            applicationType: 'worker-api',
            compatibility: { runtime: 'cloudflare-workers', framework: 'Hono', minCompatibilityDate: '2025-01-01', previewCompatible: true },
            runtime: { mainModule: 'src/index.ts', compatibilityDate: '2026-01-01', compatibilityFlags: [], observabilityEnabled: true },
            wrangler: { format: 'toml', preservedUnknown: {} },
            resources: [
              { bindingName: 'AA_DB', bindingType: 'd1', defaultNameTemplate: '{{slug}}-db', description: 'D1', required: true },
              { bindingName: 'CACHE', bindingType: 'kv_namespace', defaultNameTemplate: '{{slug}}-kv', description: 'KV', required: true },
              { bindingName: 'ZZ_ASSETS', bindingType: 'r2_bucket', defaultNameTemplate: '{{slug}}-assets', description: 'R2', required: true },
            ],
            envVars: [],
            secretDeclarations: [],
            routing: { mode: 'workers_dev', supportsWorkersDev: true },
            deploymentSettings: { defaultEnvironment: 'production', deployMode: 'create-new', autoCreateInitialRevision: true },
            gitReference: null,
            parameters: [],
            starterFiles: [{ filePath: 'src/index.ts', contentText: 'export default { fetch() { return new Response("ok"); } };' }],
            setupInstructions: '',
          },
        }),
      }),
      customCtx.env
    );
    const tpl2Id = ((await tpl2Res.json()) as { template: { id: string } }).template.id;

    // 1. Start install with lost D1 response -> fails cleanly saving pendingResource -> retry reconciles D1, fails KV -> retry finishes all 3 with only ONE D1!
    const startLostRes = await customCtx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(user2.sessionToken, user2.csrfToken),
        body: JSON.stringify({ templateId: tpl2Id, cloudflareAccountId: accC, appName: 'Lost Resp App' }),
      }),
      customCtx.env
    );
    const lostInstId = ((await startLostRes.json()) as InstallationDetailResponse).installation.id;
    const revLost = await customCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${lostInstId}/review`, {
        method: 'POST',
        headers: authHeaders(user2.sessionToken, user2.csrfToken),
        body: JSON.stringify({}),
      }),
      customCtx.env
    );
    const lostDigest = ((await revLost.json()) as InstallationDetailResponse).installation.reviewSummary!.confirmationDigest;

    dropNextD1Response = true;
    const d1InitialCount = state.d1s.length;
    const execLost = await customCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${lostInstId}/execute`, {
        method: 'POST',
        headers: authHeaders(user2.sessionToken, user2.csrfToken),
        body: JSON.stringify({ confirm: true, confirmationDigest: lostDigest, idempotencyKey: 'lost-resp-1' }),
      }),
      customCtx.env
    );
    expect(execLost.status).toBe(200);
    const lostAfterExec = (await execLost.json()) as { detail: InstallationDetailResponse };
    expect(lostAfterExec.detail.installation.lifecycleStatus).toBe('partially_installed');
    expect(lostAfterExec.detail.installation.lastErrorMessage).toMatch(/Simulated TCP reset/i);
    expect(state.d1s.length).toBe(d1InitialCount + 1); // D1 was created on CF before TCP reset

    // Retry while KV still fails -> reconciles the lost-response D1 (NO second D1 created!) and fails on KV
    const retryKvFail = await customCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${lostInstId}/retry`, {
        method: 'POST',
        headers: authHeaders(user2.sessionToken, user2.csrfToken),
        body: JSON.stringify({ idempotencyKey: 'lost-resp-retry-kv-fail' }),
      }),
      customCtx.env
    );
    expect(retryKvFail.status).toBe(200);
    expect(state.d1s.length).toBe(d1InitialCount + 1); // CRITICAL: still exactly 1 new D1!

    // Now fix KV and retry -> completes installation reusing same D1 without duplicate
    failKvCreate = false;
    const retrySuccess = await customCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${lostInstId}/retry`, {
        method: 'POST',
        headers: authHeaders(user2.sessionToken, user2.csrfToken),
        body: JSON.stringify({ idempotencyKey: 'lost-resp-retry-ok' }),
      }),
      customCtx.env
    );
    expect(retrySuccess.status).toBe(200);
    await drainQueue(customCtx);
    const finalLost = (await (
      await customCtx.app.fetch(
        new Request(`https://test.worker-manager.local/api/installations/${lostInstId}`, {
          headers: { Cookie: `wm_session=${user2.sessionToken}` },
        }),
        customCtx.env
      )
    ).json()) as InstallationDetailResponse;
    expect(finalLost.installation.lifecycleStatus).toBe('installed');
    expect(state.d1s.length).toBe(d1InitialCount + 1);

    // 2. Unowned pre-existing R2 bucket created on CF right before execution MUST NOT be silently adopted under create_new
    const startR2Race = await customCtx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(user2.sessionToken, user2.csrfToken),
        body: JSON.stringify({ templateId: tpl2Id, cloudflareAccountId: accC, appName: 'R2 Race App' }),
      }),
      customCtx.env
    );
    const raceInstId = ((await startR2Race.json()) as InstallationDetailResponse).installation.id;
    const revRace = await customCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${raceInstId}/review`, {
        method: 'POST',
        headers: authHeaders(user2.sessionToken, user2.csrfToken),
        body: JSON.stringify({}),
      }),
      customCtx.env
    );
    const raceDigest = ((await revRace.json()) as InstallationDetailResponse).installation.reviewSummary!.confirmationDigest;

    // Simulate TOCTOU race: external project creates R2 bucket with exact desired name AFTER livePlans check, right before provisionMissingResources!
    r2ListCallsForRace = 0;
    injectR2RaceBucket = 'r2-race-app-assets';
    const raceExec = await customCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${raceInstId}/execute`, {
        method: 'POST',
        headers: authHeaders(user2.sessionToken, user2.csrfToken),
        body: JSON.stringify({ confirm: true, confirmationDigest: raceDigest, idempotencyKey: 'r2-race-exec' }),
      }),
      customCtx.env
    );
    expect(raceExec.status).toBe(200);
    const raceResult = (await raceExec.json()) as { detail: InstallationDetailResponse };
    expect(raceResult.detail.installation.lifecycleStatus).toBe('partially_installed');
    expect(raceResult.detail.installation.lastErrorCode).toBe('PROVISIONING_FAILED');
    expect(raceResult.detail.installation.lastErrorMessage).toMatch(/collision|already exists/i);

    // 3. Switch Cloudflare account to Account D after partial failure -> provisions fresh resources on Account D!
    const switchAcctRes = await customCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${raceInstId}/config`, {
        method: 'PATCH',
        headers: authHeaders(user2.sessionToken, user2.csrfToken),
        body: JSON.stringify({ cloudflareAccountId: accD }),
      }),
      customCtx.env
    );
    expect(switchAcctRes.status).toBe(200);
    const switchedRetry = await customCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${raceInstId}/retry`, {
        method: 'POST',
        headers: authHeaders(user2.sessionToken, user2.csrfToken),
        body: JSON.stringify({ idempotencyKey: 'retry-after-acct-switch' }),
      }),
      customCtx.env
    );
    expect(switchedRetry.status).toBe(200);
    await drainQueue(customCtx);
    const switchedPoll = (await (
      await customCtx.app.fetch(
        new Request(`https://test.worker-manager.local/api/installations/${raceInstId}`, {
          headers: { Cookie: `wm_session=${user2.sessionToken}` },
        }),
        customCtx.env
      )
    ).json()) as InstallationDetailResponse;
    expect(
      switchedPoll.installation.lifecycleStatus,
      `${switchedPoll.installation.lastErrorCode}: ${switchedPoll.installation.lastErrorMessage}`
    ).toBe('installed');
    expect(acctBResources.r2s.some((b) => b.name === 'r2-race-app-assets')).toBe(true);
    expect(accountA).toBeTruthy();
    expect(accountB).toBeTruthy();
    expect(tplId).toBeTruthy();
  });

  it('prevents cross-installation idempotency conflicts, duplicate deployment batches while queued/running, skips duplicate deploy when deployment already succeeded, and handles queued vs in-flight cancellation safely', async () => {
    const { ctx, state } = createPhaseEHarness();
    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'dep-idem@example.com', fullName: 'Deploy Idem' });
    const accountId = await verifyEmailAndConnectAccount(ctx, owner, state.cfAccountId);

    const startA = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({
          templateId: 'tpl-builtin-stateless-microservice',
          cloudflareAccountId: accountId,
          appName: 'Dep Idem A',
        }),
      }),
      ctx.env
    );
    const instAId = ((await startA.json()) as InstallationDetailResponse).installation.id;
    const revA = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instAId}/review`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    const digestA = ((await revA.json()) as InstallationDetailResponse).installation.reviewSummary!.confirmationDigest;

    // Execute A (leaves deployment Queued until drainQueue)
    const execA = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instAId}/execute`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ confirm: true, confirmationDigest: digestA, idempotencyKey: 'shared-idem-key-1' }),
      }),
      ctx.env
    );
    const execAText = await execA.clone().text();
    expect(execA.status, execAText).toBe(200);
    const execAData = (await execA.json()) as { detail: InstallationDetailResponse };
    expect(execAData.detail.installation.lifecycleStatus).toBe('deploying');

    // Calling /execute with DIFFERENT idempotencyKey or calling /retry while Queued returns 409 DEPLOYMENT_IN_PROGRESS with 0 duplicate batches
    const dupExecA = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instAId}/execute`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ confirm: true, confirmationDigest: digestA, idempotencyKey: 'different-key-while-queued' }),
      }),
      ctx.env
    );
    expect(dupExecA.status).toBe(409);
    expect(((await dupExecA.json()) as { code: string }).code).toBe('DEPLOYMENT_IN_PROGRESS');

    const retryWhileQueued = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instAId}/retry`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ idempotencyKey: 'retry-while-queued' }),
      }),
      ctx.env
    );
    expect(retryWhileQueued.status).toBe(409);

    const batchesA = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM deployment_batches WHERE project_id = ?`
    )
      .bind(execAData.detail.installation.projectId)
      .first<{ cnt: number }>();
    expect(batchesA?.cnt).toBe(1);

    // Cross-installation reuse of 'shared-idem-key-1' MUST return 409 IDEMPOTENCY_KEY_CONFLICT (not 500)
    const startB = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({
          templateId: 'tpl-builtin-stateless-microservice',
          cloudflareAccountId: accountId,
          appName: 'Dep Idem B',
        }),
      }),
      ctx.env
    );
    const instBId = ((await startB.json()) as InstallationDetailResponse).installation.id;
    const revB = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instBId}/review`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    const digestB = ((await revB.json()) as InstallationDetailResponse).installation.reviewSummary!.confirmationDigest;

    const collisionExecB = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instBId}/execute`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ confirm: true, confirmationDigest: digestB, idempotencyKey: 'shared-idem-key-1' }),
      }),
      ctx.env
    );
    expect(collisionExecB.status).toBe(409);
    expect(((await collisionExecB.json()) as { code: string }).code).toBe('IDEMPOTENCY_KEY_CONFLICT');

    // Simulate active 'Running' upload -> cancel MUST be rejected with 409 DEPLOYMENT_ACTIVE_IN_FLIGHT
    await ctx.env.DB.prepare(`UPDATE deployments SET status = 'Running' WHERE id = ?`)
      .bind(execAData.detail.installation.deploymentId)
      .run();
    const cancelWhileRunning = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instAId}/cancel`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ reason: 'Try mid-upload cancel' }),
      }),
      ctx.env
    );
    expect(cancelWhileRunning.status).toBe(409);
    expect(((await cancelWhileRunning.json()) as { code: string }).code).toBe('DEPLOYMENT_ACTIVE_IN_FLIGHT');

    // Restore Queued status -> cancel MUST succeed and cancel BOTH deployment job and installation
    await ctx.env.DB.prepare(`UPDATE deployments SET status = 'Queued', queue_status = 'queued' WHERE id = ?`)
      .bind(execAData.detail.installation.deploymentId)
      .run();
    const cancelWhileQueued = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instAId}/cancel`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ reason: 'Cancel before worker starts' }),
      }),
      ctx.env
    );
    expect(cancelWhileQueued.status).toBe(200);
    const depAfterCancel = await ctx.env.DB.prepare(`SELECT status FROM deployments WHERE id = ?`)
      .bind(execAData.detail.installation.deploymentId)
      .first<{ status: string }>();
    expect(depAfterCancel?.status).toBe('Cancelled');

    // Now test B: deployment succeeds while health check fails (503) -> calling /retry after health recovers MUST NOT create a 2nd deployment batch!
    state.healthHttpStatus = 503;
    const execB = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instBId}/execute`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ confirm: true, confirmationDigest: digestB, idempotencyKey: 'exec-b-ok' }),
      }),
      ctx.env
    );
    expect(execB.status).toBe(200);
    await drainQueue(ctx);
    const pollB1 = (await (
      await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/installations/${instBId}`, {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        ctx.env
      )
    ).json()) as InstallationDetailResponse;
    expect(pollB1.installation.lifecycleStatus).toBe('partially_installed');

    state.healthHttpStatus = 200;
    const retryB = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instBId}/retry`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ idempotencyKey: 'retry-b-verify-only' }),
      }),
      ctx.env
    );
    expect(retryB.status).toBe(200);
    const retryBData = (await retryB.json()) as { detail: InstallationDetailResponse };
    expect(retryBData.detail.installation.lifecycleStatus).toBe('installed');

    const batchesB = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM deployment_batches WHERE project_id = ?`
    )
      .bind(pollB1.installation.projectId)
      .first<{ cnt: number }>();
    expect(batchesB?.cnt).toBe(1);
  });

  it('prevents viewer GET requests from mutating state or probing health, and enforces mid-install RBAC, agency delegation, and connected account revalidation', async () => {
    const { ctx, state } = createPhaseEHarness();
    const owner = await registerTestUser(ctx.app, ctx.env, { email: 'rbac-closeout@example.com', fullName: 'RBAC Owner' });
    const accountId = await verifyEmailAndConnectAccount(ctx, owner, state.cfAccountId);

    // Seed viewer user in same org
    const viewer = await createOrgMember(ctx, owner.user.organizationId, 'viewer');

    const startRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({
          templateId: 'tpl-builtin-stateless-microservice',
          cloudflareAccountId: accountId,
          appName: 'Viewer Safe App',
        }),
      }),
      ctx.env
    );
    const instId = ((await startRes.json()) as InstallationDetailResponse).installation.id;
    const revRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/review`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    const digest = ((await revRes.json()) as InstallationDetailResponse).installation.reviewSummary!.confirmationDigest;

    // Execute -> deploys async -> drain queue -> deployment is Success, installation still 'deploying'
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/execute`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ confirm: true, confirmationDigest: digest, idempotencyKey: 'viewer-exec-1' }),
      }),
      ctx.env
    );
    await drainQueue(ctx);

    // Count health checks created in DB before viewer GETs
    const hcBefore = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM application_health_checks WHERE organization_id = ?`
    )
      .bind(owner.user.organizationId)
      .first<{ cnt: number }>();

    // Viewer calls GET /api/installations and GET /api/installations/:id -> MUST NOT promote or run health checks!
    const viewerList = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        headers: { Cookie: `wm_session=${viewer.sessionToken}` },
      }),
      ctx.env
    );
    expect(viewerList.status).toBe(200);

    const viewerGet = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}`, {
        headers: { Cookie: `wm_session=${viewer.sessionToken}` },
      }),
      ctx.env
    );
    expect(viewerGet.status).toBe(200);
    const viewerDetail = (await viewerGet.json()) as InstallationDetailResponse;
    expect(viewerDetail.installation.lifecycleStatus).toBe('deploying');

    const hcAfterViewer = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM application_health_checks WHERE organization_id = ?`
    )
      .bind(owner.user.organizationId)
      .first<{ cnt: number }>();
    expect(hcAfterViewer?.cnt).toBe(hcBefore?.cnt);

    // Operator/Admin GET triggers auto-verification cleanly once authorized caller polls
    const ownerGet = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}`, {
        headers: { Cookie: `wm_session=${owner.sessionToken}` },
      }),
      ctx.env
    );
    expect(ownerGet.status).toBe(200);
    expect(((await ownerGet.json()) as InstallationDetailResponse).installation.lifecycleStatus).toBe('installed');

    // Disconnecting Cloudflare account mid-install blocks execution (409 ACCOUNT_NOT_CONNECTED)
    const startDisc = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({
          templateId: 'tpl-builtin-stateless-microservice',
          cloudflareAccountId: accountId,
          appName: 'Disconnected Account App',
        }),
      }),
      ctx.env
    );
    const discId = ((await startDisc.json()) as InstallationDetailResponse).installation.id;
    const discRev = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${discId}/review`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    const discDigest = ((await discRev.json()) as InstallationDetailResponse).installation.reviewSummary!.confirmationDigest;

    await ctx.env.DB.prepare(`UPDATE cloudflare_accounts SET status = 'disconnected' WHERE id = ?`)
      .bind(accountId)
      .run();

    const discExec = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${discId}/execute`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ confirm: true, confirmationDigest: discDigest, idempotencyKey: 'disc-acct-1' }),
      }),
      ctx.env
    );
    expect(discExec.status).toBe(409);
    const discBody = (await discExec.json()) as { code: string; error: string };
    expect(discBody.code).toBe('EXECUTION_BLOCKED');
    expect(discBody.error).toMatch(/connected|disconnected|account/i);

    // Operator with projects.write but without resources.write / projects.secrets is blocked at execution time on REST API template
    await ctx.env.DB.prepare(`UPDATE cloudflare_accounts SET status = 'connected' WHERE id = ?`).bind(accountId).run();
    const startSecret = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({
          templateId: 'tpl-builtin-rest-api-d1',
          cloudflareAccountId: accountId,
          appName: 'Mid Role Downgrade App',
        }),
      }),
      ctx.env
    );
    const secInstId = ((await startSecret.json()) as InstallationDetailResponse).installation.id;
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${secInstId}/config`, {
        method: 'PATCH',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ secrets: { API_BEARER_SECRET: 'secret-val-123' } }),
      }),
      ctx.env
    );
    const secRev = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${secInstId}/review`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    const secDigest = ((await secRev.json()) as InstallationDetailResponse).installation.reviewSummary!.confirmationDigest;

    // Downgrade owner's org membership role to 'operator' with only projects.write (lacks resources.write and projects.secrets) before /execute
    await ctx.env.DB.prepare(
      `UPDATE organization_members SET role = 'operator', custom_permissions_json = ? WHERE user_id = ? AND organization_id = ?`
    )
      .bind(JSON.stringify({ 'projects.write': true }), owner.user.id, owner.user.organizationId)
      .run();
    const opExecBlocked = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${secInstId}/execute`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ confirm: true, confirmationDigest: secDigest, idempotencyKey: 'downgrade-exec' }),
      }),
      ctx.env
    );
    expect(opExecBlocked.status).toBe(403);
    expect(((await opExecBlocked.json()) as { code: string }).code).toBe('RESOURCE_PERMISSION_DENIED');
  });

  it('supports lost-response /retry idempotency replay, expired-lock crash recovery, failed external build retry, retry digest transitions, existing-project binding preservation, SSRF blocking, and agency delegation enforcement', async () => {
    const { ctx, state } = createPhaseEHarness();
    const owner = await registerTestUser(ctx.app, ctx.env, {
      email: 'audit-reg@example.com',
      fullName: 'Audit Owner',
      organizationName: 'Audit Org',
    });
    const accountId = await verifyEmailAndConnectAccount(ctx, owner, state.cfAccountId);

    // 1. Preserve pre-existing bindings when installing into an existing project (projectMode: 'existing')
    const existingProjRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({
          name: 'Preexisting Customer App',
          slug: 'preexisting-customer-app',
          description: 'Customer managed bindings',
        }),
      }),
      ctx.env
    );
    expect(existingProjRes.status).toBe(201);
    const existingProjId = ((await existingProjRes.json()) as { project: { id: string } }).project.id;

    const nowIso = new Date().toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO worker_bindings (
        id, organization_id, project_id, environment_name, cloudflare_account_id,
        binding_type, binding_name, plain_value, metadata_json, requires_remote_approval,
        approved_at, created_at, updated_at
      ) VALUES (?, ?, ?, 'production', ?, 'plain_text', 'LEGACY_CUSTOM_VAR', 'keep-me', '{}', 0, ?, ?, ?)`
    )
      .bind(crypto.randomUUID(), owner.user.organizationId, existingProjId, accountId, nowIso, nowIso, nowIso)
      .run();

    const startExist = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({
          templateId: 'tpl-builtin-stateless-microservice',
          projectMode: 'existing',
          projectId: existingProjId,
          cloudflareAccountId: accountId,
          appName: 'Preexisting Customer App',
        }),
      }),
      ctx.env
    );
    expect(startExist.status).toBe(201);
    const existInstId = ((await startExist.json()) as InstallationDetailResponse).installation.id;
    const revExist = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${existInstId}/review`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    const existDigest = ((await revExist.json()) as InstallationDetailResponse).installation.reviewSummary!.confirmationDigest;

    // Seed script name matching project slug so update-existing mode succeeds cleanly
    state.scripts.set('preexisting-customer-app', { id: 'preexisting-customer-app', uploads: 1 });
    const execExist = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${existInstId}/execute`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ confirm: true, confirmationDigest: existDigest, idempotencyKey: 'exec-existing-preserve' }),
      }),
      ctx.env
    );
    expect(execExist.status).toBe(200);
    await drainQueue(ctx);

    const legacyBinding = await ctx.env.DB.prepare(
      `SELECT plain_value FROM worker_bindings WHERE organization_id = ? AND project_id = ? AND binding_name = 'LEGACY_CUSTOM_VAR'`
    )
      .bind(owner.user.organizationId, existingProjId)
      .first<{ plain_value: string }>();
    expect(legacyBinding?.plain_value).toBe('keep-me');

    // Also test SSRF blocking on /verify before installation auto-completes via GET
    const ssrfProbeCallsBefore = state.scripts.size;
    const ssrfVerify = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${existInstId}/verify`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ targetUrl: 'http://169.254.169.254/latest/meta-data/' }),
      }),
      ctx.env
    );
    expect(ssrfVerify.status).toBe(200);
    const ssrfDetail = (await ssrfVerify.json()) as InstallationDetailResponse;
    expect(ssrfDetail.installation.lifecycleStatus).toBe('partially_installed');
    expect(ssrfDetail.installation.lastErrorCode).toBe('VERIFICATION_UNAVAILABLE');
    expect(ssrfDetail.installation.lastErrorMessage).toMatch(/https|private|loopback|metadata|blocked|ssrf/i);
    expect(state.scripts.size).toBe(ssrfProbeCallsBefore);

    // 2. Defer missing secret -> execute with deployNow: false -> provide secret -> /retry passing preRetryDigest succeeds + /retry replay returns idempotentReplay: true
    const startDefer = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({
          templateId: 'tpl-builtin-rest-api-d1',
          cloudflareAccountId: accountId,
          appName: 'Defer Retry Replay App',
        }),
      }),
      ctx.env
    );
    const deferInstId = ((await startDefer.json()) as InstallationDetailResponse).installation.id;
    const cfgDefer = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${deferInstId}/config`, {
        method: 'PATCH',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ deferMissingSecrets: true, deployNow: false, currentStep: 6, markAwaitingConfirmation: true }),
      }),
      ctx.env
    );
    expect(cfgDefer.status).toBe(200);
    const deferDigest = ((await cfgDefer.json()) as InstallationDetailResponse).installation.reviewSummary!.confirmationDigest;

    const execDefer = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${deferInstId}/execute`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ confirm: true, confirmationDigest: deferDigest, idempotencyKey: 'exec-defer-1' }),
      }),
      ctx.env
    );
    expect(execDefer.status).toBe(200);
    expect(((await execDefer.json()) as { detail: InstallationDetailResponse }).detail.installation.lifecycleStatus).toBe(
      'partially_installed'
    );

    // Supply secret while deployNow is still false in config (UI then clicks Retry passing the session's stored confirmationDigest)
    const addSecretCfg = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${deferInstId}/config`, {
        method: 'PATCH',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ secrets: { API_BEARER_SECRET: 'super-retry-secret-999' } }),
      }),
      ctx.env
    );
    expect(addSecretCfg.status).toBe(200);
    const preRetryDigest = ((await addSecretCfg.json()) as InstallationDetailResponse).installation.confirmationDigest!;

    // Arbitrary stale digest MUST still be rejected cleanly
    const badDigestRetry = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${deferInstId}/retry`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ confirmationDigest: 'arbitrary-invalid-digest-00000000', idempotencyKey: 'bad-dig-retry' }),
      }),
      ctx.env
    );
    expect(badDigestRetry.status).toBe(409);
    expect(((await badDigestRetry.json()) as { code: string }).code).toBe('CONFIRMATION_DIGEST_MISMATCH');

    // Valid UI retry passing preRetryDigest succeeds even though retry flips deployNow false -> true
    const validRetry = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${deferInstId}/retry`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ confirmationDigest: preRetryDigest, idempotencyKey: 'retry-lost-resp-key-1' }),
      }),
      ctx.env
    );
    expect(validRetry.status).toBe(200);
    const validRetryJson = (await validRetry.json()) as {
      idempotentReplay: boolean;
      detail: InstallationDetailResponse;
    };
    expect(validRetryJson.idempotentReplay).toBe(false);
    expect(validRetryJson.detail.installation.lifecycleStatus).toBe('deploying');

    // Lost HTTP response replay of exact same /retry idempotencyKey MUST return idempotentReplay: true and 0 extra batches
    const replayRetry = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${deferInstId}/retry`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ confirmationDigest: preRetryDigest, idempotencyKey: 'retry-lost-resp-key-1' }),
      }),
      ctx.env
    );
    expect(replayRetry.status).toBe(200);
    expect(((await replayRetry.json()) as { idempotentReplay: boolean }).idempotentReplay).toBe(true);
    const deferBatches = await ctx.env.DB.prepare(`SELECT COUNT(*) AS cnt FROM deployment_batches WHERE project_id = ?`)
      .bind(validRetryJson.detail.installation.projectId)
      .first<{ cnt: number }>();
    expect(deferBatches?.cnt).toBe(1);

    // 3. Expired-lock crash recovery: simulate Worker isolate dying during 'provisioning' (with expired lock)
    const startCrash = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({
          templateId: 'tpl-builtin-stateless-microservice',
          cloudflareAccountId: accountId,
          appName: 'Crash Recovery App',
        }),
      }),
      ctx.env
    );
    const crashInstId = ((await startCrash.json()) as InstallationDetailResponse).installation.id;
    const expiredAt = new Date(Date.now() - 300_000).toISOString();
    await ctx.env.DB.prepare(
      `UPDATE application_installations
       SET lifecycle_status = 'provisioning', active_operation_lock = 'dead-isolate-lock', active_lock_expires_at = ?
       WHERE id = ? AND organization_id = ?`
    )
      .bind(expiredAt, crashInstId, owner.user.organizationId)
      .run();

    // Reconfiguring and retrying an interrupted expired-lock session recovers smoothly instead of 409 lockup
    const recoverPatch = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${crashInstId}/config`, {
        method: 'PATCH',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ appName: 'Recovered App', currentStep: 6, markAwaitingConfirmation: true }),
      }),
      ctx.env
    );
    expect(recoverPatch.status).toBe(200);
    const recoverRetry = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${crashInstId}/retry`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ idempotencyKey: 'recover-after-crash' }),
      }),
      ctx.env
    );
    expect(recoverRetry.status).toBe(200);
    await drainQueue(ctx);
    const recoveredDetail = (await (
      await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/installations/${crashInstId}`, {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        ctx.env
      )
    ).json()) as InstallationDetailResponse;
    expect(recoveredDetail.installation.lifecycleStatus).toBe('installed');

    // 4. Retry after external build runner failure re-runs build instead of skipping
    let buildWebhookCalls = 0;
    let failBuildWebhook = true;
    const buildCtx = createTestEnv(async (input, init) => {
      const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const url = new URL(urlStr);
      if (url.hostname === 'runner.example.com') {
        buildWebhookCalls++;
        if (failBuildWebhook) {
          return new Response('Runner transient failure', { status: 500 });
        }
        return new Response(JSON.stringify({ runId: `ext-run-${buildWebhookCalls}`, status: 'queued' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.hostname === 'api.cloudflare.com') {
        const p = url.pathname.replace(/^\/client\/v4/, '');
        if (p === '/user/tokens/verify') {
          return new Response(JSON.stringify({ success: true, result: { id: 't', status: 'active' } }), { status: 200 });
        }
        if (/^\/accounts\/[^/]+$/.test(p)) {
          return new Response(JSON.stringify({ success: true, result: { id: state.cfAccountId, name: 'Acc' } }), {
            status: 200,
          });
        }
        if (/^\/accounts\/[^/]+\/workers\/subdomain$/.test(p)) {
          return new Response(JSON.stringify({ success: true, result: { subdomain: 'build-sub' } }), { status: 200 });
        }
        if (/^\/accounts\/[^/]+\/workers\/scripts/.test(p)) {
          if (init?.method === 'PUT') {
            return new Response(JSON.stringify({ success: true, result: { id: 'ext-build-app' } }), { status: 200 });
          }
          return new Response(JSON.stringify({ success: true, result: [] }), { status: 200 });
        }
      }
      if (url.hostname.endsWith('.workers.dev')) {
        return new Response('ok', { status: 200 });
      }
      return new Response('Not found', { status: 404 });
    });
    cleanups.push(buildCtx.cleanup);

    const buildOwner = await registerTestUser(buildCtx.app, buildCtx.env, {
      email: 'build-retry@example.com',
      fullName: 'Build Owner',
    });
    const buildAcctId = await verifyEmailAndConnectAccount(buildCtx, buildOwner, state.cfAccountId);
    const buildProjRes = await buildCtx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: authHeaders(buildOwner.sessionToken, buildOwner.csrfToken),
        body: JSON.stringify({ name: 'Ext Build Target', slug: 'ext-build-app', description: 'Ext build' }),
      }),
      buildCtx.env
    );
    const buildProjId = ((await buildProjRes.json()) as { project: { id: string } }).project.id;

    // Seed external webhook build runner on the target project + a published custom template requiring build
    const runnerCfgRes = await buildCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/wrangler/projects/${buildProjId}/builds/runner`, {
        method: 'PUT',
        headers: authHeaders(buildOwner.sessionToken, buildOwner.csrfToken),
        body: JSON.stringify({
          runnerType: 'external_webhook',
          webhookUrl: 'https://runner.example.com/build',
          authToken: 'webhook-shared-secret-123',
        }),
      }),
      buildCtx.env
    );
    expect(runnerCfgRes.status).toBe(200);

    const extTplId = crypto.randomUUID();
    const extVerId = crypto.randomUUID();
    const extNow = new Date().toISOString();
    const extBlueprint = {
      category: 'web-app',
      applicationType: 'worker-site',
      compatibility: { runtime: 'cloudflare-workers', framework: 'Vite', minCompatibilityDate: '2025-01-01', previewCompatible: true },
      runtime: { mainModule: 'dist/index.js', compatibilityDate: '2026-01-01', compatibilityFlags: [], observabilityEnabled: true },
      wrangler: { format: 'toml', build: { command: 'npm run build' }, preservedUnknown: {} },
      resources: [],
      envVars: [],
      secretDeclarations: [],
      routing: { mode: 'workers_dev', supportsWorkersDev: true },
      deploymentSettings: { defaultEnvironment: 'production', deployMode: 'update-existing', autoCreateInitialRevision: true },
      gitReference: null,
      parameters: [],
      starterFiles: [
        { filePath: 'package.json', contentText: JSON.stringify({ name: 'ext-app', scripts: { build: 'vite build' }, dependencies: { vite: '5.0.0' } }) },
        { filePath: 'dist/index.js', contentText: 'export default { fetch() { return new Response("built"); } };' },
      ],
      setupInstructions: '',
    };
    const extChecksum = Array.from(
      new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(extBlueprint))))
    )
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    await buildCtx.env.DB.prepare(
      `INSERT INTO application_templates (id, organization_id, source_type, slug, name, description, category, application_type, status, latest_version_number, latest_version_id, preview_compatible, created_by, created_at, updated_at)
       VALUES (?, ?, 'organization', 'ext-build-tpl', 'External Build App', 'Needs runner', 'web-app', 'worker-site', 'published', 1, ?, 1, ?, ?, ?)`
    )
      .bind(extTplId, buildOwner.user.organizationId, extVerId, buildOwner.user.id, extNow, extNow)
      .run();
    await buildCtx.env.DB.prepare(
      `INSERT INTO application_template_versions (id, template_id, organization_id, version_number, changelog, compatibility_requirements_json, blueprint_json, validation_json, checksum_sha256, is_published, published_by, published_at, created_at)
       VALUES (?, ?, ?, 1, 'v1', ?, ?, ?, ?, 1, ?, ?, ?)`
    )
      .bind(
        extVerId,
        extTplId,
        buildOwner.user.organizationId,
        JSON.stringify(extBlueprint.compatibility),
        JSON.stringify(extBlueprint),
        JSON.stringify({ valid: true, errors: [], warnings: [], preservedUnknownKeys: [], checkedAt: extNow }),
        extChecksum,
        buildOwner.user.id,
        extNow,
        extNow
      )
      .run();

    // Update starter files on buildProjId so inspectProjectBuildManifest sees package.json + build command
    await buildCtx.env.DB.prepare(
      `INSERT INTO project_files (id, organization_id, project_id, file_path, content_type, size_bytes, checksum_sha256, content_text, r2_key, created_at, updated_at)
       VALUES (?, ?, ?, 'package.json', 'application/json', 60, 'chk1', ?, 'k1', ?, ?),
              (?, ?, ?, 'dist/index.js', 'application/javascript', 50, 'chk2', ?, 'k2', ?, ?)`
    )
      .bind(
        crypto.randomUUID(),
        buildOwner.user.organizationId,
        buildProjId,
        extBlueprint.starterFiles[0].contentText,
        extNow,
        extNow,
        crypto.randomUUID(),
        buildOwner.user.organizationId,
        buildProjId,
        extBlueprint.starterFiles[1].contentText,
        extNow,
        extNow
      )
      .run();

    const startExt = await buildCtx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(buildOwner.sessionToken, buildOwner.csrfToken),
        body: JSON.stringify({
          templateId: extTplId,
          projectMode: 'existing',
          projectId: buildProjId,
          cloudflareAccountId: buildAcctId,
        }),
      }),
      buildCtx.env
    );
    const extInstId = ((await startExt.json()) as InstallationDetailResponse).installation.id;
    const revExt = await buildCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${extInstId}/review`, {
        method: 'POST',
        headers: authHeaders(buildOwner.sessionToken, buildOwner.csrfToken),
        body: JSON.stringify({}),
      }),
      buildCtx.env
    );
    const extDigest = ((await revExt.json()) as InstallationDetailResponse).installation.reviewSummary!.confirmationDigest;

    // First execute fails at external build runner -> partially_installed (BUILD_FAILED)
    const execBuildFail = await buildCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${extInstId}/execute`, {
        method: 'POST',
        headers: authHeaders(buildOwner.sessionToken, buildOwner.csrfToken),
        body: JSON.stringify({ confirm: true, confirmationDigest: extDigest, idempotencyKey: 'ext-exec-fail' }),
      }),
      buildCtx.env
    );
    expect(execBuildFail.status).toBe(200);
    const buildFailJson = (await execBuildFail.json()) as { detail: InstallationDetailResponse };
    expect(buildFailJson.detail.installation.lifecycleStatus).toBe('partially_installed');
    expect(buildFailJson.detail.installation.lastErrorCode).toBe('BUILD_FAILED');
    expect(buildWebhookCalls).toBe(1);

    // Fix webhook runner and call /retry -> MUST execute a SECOND build run rather than skipping buildStep!
    failBuildWebhook = false;
    const execBuildRetry = await buildCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${extInstId}/retry`, {
        method: 'POST',
        headers: authHeaders(buildOwner.sessionToken, buildOwner.csrfToken),
        body: JSON.stringify({ idempotencyKey: 'ext-retry-ok' }),
      }),
      buildCtx.env
    );
    expect(execBuildRetry.status).toBe(200);
    expect(buildWebhookCalls).toBe(2);

    // 5. Agency delegation enforcement: an agency user granted only 'monitoring' delegated level cannot call installation mutations
    const agencyOwner = await registerTestUser(ctx.app, ctx.env, {
      email: 'agency-admin@example.com',
      fullName: 'Agency Admin',
      organizationName: 'Agency Co',
    });
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1, email_verified_at = ? WHERE id = ?`)
      .bind(nowIso, agencyOwner.user.id)
      .run();
    const profRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/profile', {
        method: 'POST',
        headers: authHeaders(agencyOwner.sessionToken, agencyOwner.csrfToken),
        body: JSON.stringify({
          agencyName: 'Agency Partner Workspace',
          contactEmail: agencyOwner.user.email,
          description: 'Delegated ops',
        }),
      }),
      ctx.env
    );
    expect(profRes.status).toBe(201);

    const ownerOrgRow = await ctx.env.DB.prepare(`SELECT slug FROM organizations WHERE id = ?`)
      .bind(owner.user.organizationId)
      .first<{ slug: string }>();
    const inviteAgencyRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/invitations', {
        method: 'POST',
        headers: authHeaders(agencyOwner.sessionToken, agencyOwner.csrfToken),
        body: JSON.stringify({
          targetIdentifier: ownerOrgRow!.slug,
          requestedLevels: ['monitoring', 'deployments'],
          notifyEmail: owner.user.email,
          message: 'Delegated audit test',
        }),
      }),
      ctx.env
    );
    expect(inviteAgencyRes.status).toBe(201);
    const invId = ((await inviteAgencyRes.json()) as { invitation: { id: string } }).invitation.id;

    // Owner accepts granting ONLY 'monitoring' level initially
    const acceptMonRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/agency/invitations/${invId}/accept`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ grantedLevels: ['monitoring'] }),
      }),
      ctx.env
    );
    expect(acceptMonRes.status).toBe(200);

    // Activate delegated context -> monitoring-only agency operator CANNOT start installations (403)
    const switchCtx = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/agency/context/switch', {
        method: 'POST',
        headers: authHeaders(agencyOwner.sessionToken, agencyOwner.csrfToken),
        body: JSON.stringify({ clientOrganizationId: owner.user.organizationId }),
      }),
      ctx.env
    );
    expect(switchCtx.status).toBe(200);

    const delegatedDeniedStart = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(agencyOwner.sessionToken, agencyOwner.csrfToken),
        body: JSON.stringify({
          templateId: 'tpl-builtin-stateless-microservice',
          cloudflareAccountId: accountId,
        }),
      }),
      ctx.env
    );
    expect(delegatedDeniedStart.status).toBe(403);
  });

  it('prevents stale-lock split-brain in execution and provisioning, blocks retry state mutations on revoked templates, and scrubs custom secrets from errors', async () => {
    const nowIso = new Date().toISOString();

    // 1. Mid-flight installation lock loss (stale/evicted lock) + concurrent config/cancel/retry/verify lock checks
    let d1PauseResolve: (() => void) | null = null;
    let pausedOnce = false;
    let d1CreateCalls = 0;

    const lockState: {
      cfAccountId: string;
      workersDevSubdomain: string;
      failSecretErrorWithCustomValue?: string;
    } = {
      cfAccountId: 'ff'.repeat(16),
      workersDevSubdomain: 'lock-audit',
    };

    const lockFetch: typeof fetch = async (input, init) => {
      const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const url = new URL(urlStr);
      const method = (init?.method || 'GET').toUpperCase();
      const cfJson = (result: unknown, status = 200) =>
        new Response(JSON.stringify({ success: true, errors: [], messages: [], result }), {
          status,
          headers: { 'Content-Type': 'application/json' },
        });

      if (url.hostname === 'api.cloudflare.com') {
        const p = url.pathname.replace(/^\/client\/v4/, '');
        if (p === '/user/tokens/verify') return cfJson({ id: 'tok-lock', status: 'active' });
        if (p === `/accounts/${lockState.cfAccountId}` && method === 'GET') {
          return cfJson({ id: lockState.cfAccountId, name: 'Lock Account', settings: {} });
        }
        if (p === `/accounts/${lockState.cfAccountId}/workers/subdomain`) {
          return cfJson({ subdomain: lockState.workersDevSubdomain });
        }
        if (p === `/accounts/${lockState.cfAccountId}/workers/scripts` && method === 'GET') {
          return cfJson([]);
        }
        if (/^\/accounts\/[^/]+\/workers\/scripts\/[^/]+$/.test(p)) {
          if (method === 'GET') {
            return new Response(JSON.stringify({ success: false, errors: [{ code: 10000, message: 'Not found' }] }), { status: 404 });
          }
          return cfJson({ id: 'worker-app', etag: 'etag-1' });
        }
        if (/^\/accounts\/[^/]+\/workers\/scripts\/[^/]+\/secrets$/.test(p) && method === 'PUT') {
          if (lockState.failSecretErrorWithCustomValue) {
            return new Response(
              JSON.stringify({
                success: false,
                errors: [{ code: 10011, message: `Secret value ${lockState.failSecretErrorWithCustomValue} is invalid` }],
                result: null,
              }),
              { status: 400, headers: { 'Content-Type': 'application/json' } }
            );
          }
          return cfJson({ name: 'API_KEY', type: 'secret_text' });
        }
        if (/^\/accounts\/[^/]+\/workers\/scripts\/[^/]+\/versions$/.test(p)) {
          return cfJson({ items: [{ id: 'ver-lock-1' }] });
        }
        if (/^\/accounts\/[^/]+\/workers\/scripts\/[^/]+\/deployments$/.test(p)) {
          return cfJson({ deployments: [] });
        }
        if (/^\/accounts\/[^/]+\/workers\/scripts\/[^/]+\/subdomain$/.test(p)) {
          return cfJson({ enabled: true });
        }
        if (p === `/accounts/${lockState.cfAccountId}/d1/database`) {
          if (method === 'GET') return cfJson([]);
          if (method === 'POST') {
            d1CreateCalls++;
            if (!pausedOnce) {
              pausedOnce = true;
              await new Promise<void>((resolve) => {
                d1PauseResolve = resolve;
              });
            }
            const body = JSON.parse(String(init?.body || '{}')) as { name: string };
            return cfJson({ uuid: `dddddddd-1111-2222-3333-${String(d1CreateCalls).padStart(12, '0')}`, name: body.name, version: 'production' });
          }
        }
        if (/^\/accounts\/[^/]+\/d1\/database\/[^/]+$/.test(p) && method === 'GET') {
          return cfJson({ uuid: p.split('/').pop(), name: 'lock-db', version: 'production' });
        }
        if (p === `/accounts/${lockState.cfAccountId}/storage/kv/namespaces`) {
          if (method === 'GET') return cfJson([]);
          if (method === 'POST') {
            const body = JSON.parse(String(init?.body || '{}')) as { title: string };
            return cfJson({ id: `kv-${Date.now()}`, title: body.title });
          }
        }
        if (p === `/accounts/${lockState.cfAccountId}/r2/buckets` && method === 'GET') {
          return cfJson({ buckets: [] });
        }
        if (p === `/accounts/${lockState.cfAccountId}/queues` && method === 'GET') {
          return cfJson([]);
        }
      }
      if (url.hostname.endsWith('.workers.dev')) {
        return new Response('ok', { status: 200 });
      }
      return new Response('Not found', { status: 404 });
    };

    const lockCtx = createTestEnv(lockFetch);
    cleanups.push(lockCtx.cleanup);

    const owner = await registerTestUser(lockCtx.app, lockCtx.env, {
      email: 'lock-owner@example.com',
      fullName: 'Lock Owner',
    });
    const accountId = await verifyEmailAndConnectAccount(lockCtx, owner, lockState.cfAccountId);

    // Seed a published D1+KV template that provisions a D1 resource
    const tplId = crypto.randomUUID();
    const verId = crypto.randomUUID();
    const bp = {
      category: 'api',
      applicationType: 'worker-api',
      compatibility: { runtime: 'cloudflare-workers', framework: 'Hono', minCompatibilityDate: '2025-01-01', previewCompatible: true },
      runtime: { mainModule: 'src/index.ts', compatibilityDate: '2026-01-01', compatibilityFlags: [], observabilityEnabled: true },
      wrangler: { format: 'toml', preservedUnknown: {} },
      resources: [{ bindingName: 'DB', bindingType: 'd1', logicalName: 'app-db', required: true, provisionable: true }],
      envVars: [],
      secretDeclarations: [],
      routing: { mode: 'workers_dev', supportsWorkersDev: true },
      deploymentSettings: { defaultEnvironment: 'production', deployMode: 'create-new', autoCreateInitialRevision: true },
      gitReference: null,
      parameters: [],
      starterFiles: [{ filePath: 'src/index.ts', contentText: 'export default { fetch() { return new Response("ok"); } };' }],
      setupInstructions: '',
    };
    const chk = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(bp)))))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    await lockCtx.env.DB.prepare(
      `INSERT INTO application_templates (id, organization_id, source_type, slug, name, description, category, application_type, status, latest_version_number, latest_version_id, preview_compatible, created_by, created_at, updated_at)
       VALUES (?, ?, 'organization', 'lock-d1-tpl', 'Lock D1 Template', 'D1 template', 'api', 'worker-api', 'published', 1, ?, 1, ?, ?, ?)`
    )
      .bind(tplId, owner.user.organizationId, verId, owner.user.id, nowIso, nowIso)
      .run();
    await lockCtx.env.DB.prepare(
      `INSERT INTO application_template_versions (id, template_id, organization_id, version_number, changelog, compatibility_requirements_json, blueprint_json, validation_json, checksum_sha256, is_published, published_by, published_at, created_at)
       VALUES (?, ?, ?, 1, 'v1', ?, ?, ?, ?, 1, ?, ?, ?)`
    )
      .bind(verId, tplId, owner.user.organizationId, JSON.stringify(bp.compatibility), JSON.stringify(bp), JSON.stringify({ valid: true, errors: [], warnings: [], preservedUnknownKeys: [], checkedAt: nowIso }), chk, owner.user.id, nowIso, nowIso)
      .run();

    const startRes = await lockCtx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ templateId: tplId, cloudflareAccountId: accountId, appName: 'Lock Fenced App' }),
      }),
      lockCtx.env
    );
    expect(startRes.status).toBe(201);
    const instId = ((await startRes.json()) as InstallationDetailResponse).installation.id;

    const revRes = await lockCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/review`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({}),
      }),
      lockCtx.env
    );
    const digest = ((await revRes.json()) as InstallationDetailResponse).installation.reviewSummary!.confirmationDigest;

    // Start executeInstallation -> pauses inside Cloudflare D1 create
    const execPromise = lockCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/execute`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ confirm: true, confirmationDigest: digest, idempotencyKey: 'exec-lock-fence-1' }),
      }),
      lockCtx.env
    );

    // Wait briefly until Worker 1 pauses inside POST /d1/database
    for (let i = 0; i < 40 && !d1PauseResolve; i++) {
      await new Promise((r) => setTimeout(r, 15));
    }
    expect(d1PauseResolve).not.toBeNull();

    // While Worker 1 holds the operation lock, concurrent /config, /cancel, /retry MUST return 409
    const [concCfg, concCancel, concRetry] = await Promise.all([
      lockCtx.app.fetch(
        new Request(`https://test.worker-manager.local/api/installations/${instId}/config`, {
          method: 'PATCH',
          headers: authHeaders(owner.sessionToken, owner.csrfToken),
          body: JSON.stringify({ appName: 'Concurrent Mutation' }),
        }),
        lockCtx.env
      ),
      lockCtx.app.fetch(
        new Request(`https://test.worker-manager.local/api/installations/${instId}/cancel`, {
          method: 'POST',
          headers: authHeaders(owner.sessionToken, owner.csrfToken),
          body: JSON.stringify({ reason: 'Concurrent cancel' }),
        }),
        lockCtx.env
      ),
      lockCtx.app.fetch(
        new Request(`https://test.worker-manager.local/api/installations/${instId}/retry`, {
          method: 'POST',
          headers: authHeaders(owner.sessionToken, owner.csrfToken),
          body: JSON.stringify({ idempotencyKey: 'conc-retry' }),
        }),
        lockCtx.env
      ),
    ]);
    expect(concCfg.status).toBe(409);
    expect(concCancel.status).toBe(409);
    expect(concRetry.status).toBe(409);

    // Simulate lock preemption by a new lock owner while Worker 1 was stalled
    await lockCtx.env.DB.prepare(
      `UPDATE application_installations
       SET active_operation_lock = 'preempted-new-owner-lock',
           active_lock_expires_at = ?
       WHERE id = ? AND organization_id = ?`
    )
      .bind(new Date(Date.now() + 120_000).toISOString(), instId, owner.user.organizationId)
      .run();

    // Resume stalled Worker 1 -> MUST detect lost lock and abort with 409 INSTALLATION_LOCK_LOST without deploying
    d1PauseResolve!();
    const stalledExecRes = await execPromise;
    expect(stalledExecRes.status).toBe(409);
    expect(((await stalledExecRes.json()) as { code: string }).code).toBe('INSTALLATION_LOCK_LOST');

    const postLossBatches = await lockCtx.env.DB.prepare(`SELECT COUNT(*) AS cnt FROM deployment_batches WHERE organization_id = ?`)
      .bind(owner.user.organizationId)
      .first<{ cnt: number }>();
    expect(postLossBatches?.cnt).toBe(0);

    const rowAfterLoss = await lockCtx.env.DB.prepare(
      `SELECT active_operation_lock, lifecycle_status FROM application_installations WHERE id = ?`
    )
      .bind(instId)
      .first<{ active_operation_lock: string | null; lifecycle_status: string }>();
    expect(rowAfterLoss?.active_operation_lock).toBe('preempted-new-owner-lock');
    expect(rowAfterLoss?.lifecycle_status).toBe('provisioning');

    // Clear mock lock cleanly
    await lockCtx.env.DB.prepare(
      `UPDATE application_installations SET active_operation_lock = NULL, active_lock_expires_at = NULL WHERE id = ?`
    )
      .bind(instId)
      .run();

    // 2. Concurrent stale provisioning claim CAS test in provisionMissingResources
    const staleProjId = crypto.randomUUID();
    await lockCtx.env.DB.prepare(
      `INSERT INTO worker_projects (id, organization_id, name, slug, description, main_module, compatibility_date, compatibility_flags_json, observability_enabled, created_by, created_at, updated_at)
       VALUES (?, ?, 'Stale Prov', 'stale-prov', 'test', 'src/index.ts', '2026-01-01', '[]', 1, ?, ?, ?)`
    )
      .bind(staleProjId, owner.user.organizationId, owner.user.id, nowIso, nowIso)
      .run();
    await lockCtx.env.DB.prepare(
      `INSERT INTO worker_bindings (id, organization_id, project_id, environment_name, cloudflare_account_id, binding_type, binding_name, metadata_json, approved_at, created_at, updated_at)
       VALUES (?, ?, ?, 'production', ?, 'd1', 'DB', '{"database_name":"cas-db"}', ?, ?, ?)`
    )
      .bind(crypto.randomUUID(), owner.user.organizationId, staleProjId, accountId, nowIso, nowIso, nowIso)
      .run();
    const staleRunId = crypto.randomUUID();
    const expiredCreatedAt = new Date(Date.now() - 180_000).toISOString();
    await lockCtx.env.DB.prepare(
      `INSERT INTO deployment_provisioning_runs (id, organization_id, project_id, cloudflare_account_id, environment_name, plan_json, results_json, status, idempotency_key, created_by, created_at)
       VALUES (?, ?, ?, ?, 'production', '{}', ?, 'running', 'stale-prov-cas-key', ?, ?)`
    )
      .bind(
        staleRunId,
        owner.user.organizationId,
        staleProjId,
        accountId,
        JSON.stringify({ leaseOwner: 'crashed-worker-0', created: [], existingLinked: [] }),
        owner.user.id,
        expiredCreatedAt
      )
      .run();

    d1CreateCalls = 0;
    const [casA, casB] = await Promise.allSettled([
      provisionMissingResources(lockCtx.env, {
        organizationId: owner.user.organizationId,
        userId: owner.user.id,
        cloudflareAccountId: accountId,
        projectId: staleProjId,
        environmentName: 'production',
        idempotencyKey: 'stale-prov-cas-key',
      }),
      provisionMissingResources(lockCtx.env, {
        organizationId: owner.user.organizationId,
        userId: owner.user.id,
        cloudflareAccountId: accountId,
        projectId: staleProjId,
        environmentName: 'production',
        idempotencyKey: 'stale-prov-cas-key',
      }),
    ]);
    const fulfilledCount = [casA, casB].filter((r) => r.status === 'fulfilled').length;
    const rejectedCount = [casA, casB].filter((r) => r.status === 'rejected').length;
    expect(fulfilledCount).toBe(1);
    expect(rejectedCount).toBe(1);
    expect(d1CreateCalls).toBe(1);

    // 3. retryInstallation must NOT flip deployNow = true if template is suspended/revoked
    const secTplId = crypto.randomUUID();
    const secVerId = crypto.randomUUID();
    const secBp = {
      ...bp,
      resources: [],
      secretDeclarations: [
        { name: 'WEBHOOK_SECRET', description: 'Webhook key', required: true, placeholderHint: 'Enter webhook key' },
      ],
    };
    const secChk = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(secBp)))))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    await lockCtx.env.DB.prepare(
      `INSERT INTO application_templates (id, organization_id, source_type, slug, name, description, category, application_type, status, latest_version_number, latest_version_id, preview_compatible, created_by, created_at, updated_at)
       VALUES (?, ?, 'organization', 'lock-sec-tpl', 'Lock Secret Template', 'Secret template', 'api', 'worker-api', 'published', 1, ?, 1, ?, ?, ?)`
    )
      .bind(secTplId, owner.user.organizationId, secVerId, owner.user.id, nowIso, nowIso)
      .run();
    await lockCtx.env.DB.prepare(
      `INSERT INTO application_template_versions (id, template_id, organization_id, version_number, changelog, compatibility_requirements_json, blueprint_json, validation_json, checksum_sha256, is_published, published_by, published_at, created_at)
       VALUES (?, ?, ?, 1, 'v1', ?, ?, ?, ?, 1, ?, ?, ?)`
    )
      .bind(secVerId, secTplId, owner.user.organizationId, JSON.stringify(secBp.compatibility), JSON.stringify(secBp), JSON.stringify({ valid: true, errors: [], warnings: [], preservedUnknownKeys: [], checkedAt: nowIso }), secChk, owner.user.id, nowIso, nowIso)
      .run();

    const deferStartRes = await lockCtx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({
          templateId: secTplId,
          cloudflareAccountId: accountId,
          appName: 'Revoke Retry Test',
        }),
      }),
      lockCtx.env
    );
    expect(deferStartRes.status).toBe(201);
    const deferInstId = ((await deferStartRes.json()) as InstallationDetailResponse).installation.id;
    const customSecretPlaintext = 'custom_unprefixed_webhook_key_99887766';
    await lockCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${deferInstId}/config`, {
        method: 'PATCH',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({
          secrets: { WEBHOOK_SECRET: customSecretPlaintext },
          deployNow: false,
          currentStep: 6,
          markAwaitingConfirmation: true,
        }),
      }),
      lockCtx.env
    );
    const deferRev = await lockCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${deferInstId}/review`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({}),
      }),
      lockCtx.env
    );
    const deferDigest = ((await deferRev.json()) as InstallationDetailResponse).installation.reviewSummary!.confirmationDigest;
    const execStageRes = await lockCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${deferInstId}/execute`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ confirm: true, confirmationDigest: deferDigest, idempotencyKey: 'stage-before-revoke' }),
      }),
      lockCtx.env
    );
    expect(execStageRes.status).toBe(200);

    // Suspend the template version and try /retry -> MUST reject 409 AND keep deployNow = false
    await lockCtx.env.DB.prepare(`UPDATE application_templates SET status = 'archived' WHERE id = ?`).bind(secTplId).run();
    const deniedRetry = await lockCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${deferInstId}/retry`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ idempotencyKey: 'denied-revoked-retry' }),
      }),
      lockCtx.env
    );
    expect(deniedRetry.status).toBe(409);
    const instAfterDeniedRetry = await lockCtx.env.DB.prepare(
      `SELECT config_json FROM application_installations WHERE id = ?`
    )
      .bind(deferInstId)
      .first<{ config_json: string }>();
    expect((JSON.parse(instAfterDeniedRetry!.config_json) as { deployNow: boolean }).deployNow).toBe(false);

    // Restore template, flip deployNow = true, trigger custom-secret error during putWorkerSecret -> ensure NO plaintext leak anywhere
    await lockCtx.env.DB.prepare(`UPDATE application_templates SET status = 'published' WHERE id = ?`).bind(secTplId).run();
    lockState.failSecretErrorWithCustomValue = customSecretPlaintext;

    const retryLeakCheck = await lockCtx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${deferInstId}/retry`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ idempotencyKey: 'custom-secret-leak-check' }),
      }),
      lockCtx.env
    );
    expect(retryLeakCheck.status).toBe(200);
    expect(JSON.stringify(lockCtx.queue.messages)).not.toContain(customSecretPlaintext);
    await drainQueue(lockCtx);

    const detailAfterFail = await (
      await lockCtx.app.fetch(
        new Request(`https://test.worker-manager.local/api/installations/${deferInstId}`, {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        lockCtx.env
      )
    ).text();
    expect(detailAfterFail).not.toContain(customSecretPlaintext);
    expect(detailAfterFail).toContain('[REDACTED]');

    const allEventsText = JSON.stringify(
      (
        await lockCtx.env.DB.prepare(`SELECT summary, details_json FROM application_installation_events WHERE organization_id = ?`)
          .bind(owner.user.organizationId)
          .all()
      ).results
    );
    const allAuditsText = JSON.stringify(
      (
        await lockCtx.env.DB.prepare(`SELECT details_json FROM audit_logs WHERE organization_id = ?`)
          .bind(owner.user.organizationId)
          .all()
      ).results
    );
    const allDepsText = JSON.stringify(
      (
        await lockCtx.env.DB.prepare(`SELECT error_message, logs_json FROM deployments WHERE organization_id = ?`)
          .bind(owner.user.organizationId)
          .all()
      ).results
    );
    expect(allEventsText).not.toContain(customSecretPlaintext);
    expect(allAuditsText).not.toContain(customSecretPlaintext);
    expect(allDepsText).not.toContain(customSecretPlaintext);
  });

  it('redacts 1-, 2-, and 3-character secrets, special characters, overlapping values, and repeats without corrupting unrelated text', () => {
    const specialRegexSecret = '^$.*+?()[]{}|\\';
    const input = [
      'Error 400 at 2026-12-01T21:49:02Z for project_id=proj_1:',
      'short values "q", $!, $!$!, z9x, z9x;',
      'overlapping ab abc abcd abcdef value=cdef;',
      'partial a$b$c;',
      `special=${specialRegexSecret} repeat=${specialRegexSecret};`,
      'existing=[REDACTED] [REDACTED_API_KEY];',
      'url=https://my-app.workers.dev/status failed!',
    ].join(' ');

    const knownSecrets = [
      'q',
      '$!',
      'z9x',
      'ab',
      'abc',
      'abcd',
      'cdef',
      'a$b',
      'b$c',
      specialRegexSecret,
      '[',
      ']',
      'RED',
      'API',
      'id',
    ];

    const scrubbed = redactKnownSecrets(input, knownSecrets);

    expect(scrubbed).not.toContain('"q"');
    expect(scrubbed).not.toContain('$!');
    expect(scrubbed).not.toContain('z9x');
    expect(scrubbed).not.toContain(' ab ');
    expect(scrubbed).not.toContain(' abc ');
    expect(scrubbed).not.toContain('abcd');
    expect(scrubbed).not.toContain('cdef');
    expect(scrubbed).not.toContain('a$b');
    expect(scrubbed).not.toContain('b$c');
    expect(scrubbed).not.toContain(specialRegexSecret);

    // Must preserve unrelated application identifiers, URLs, timestamps, HTTP codes, words, and existing placeholders
    expect(scrubbed).toContain('Error 400 at 2026-12-01T21:49:02Z');
    expect(scrubbed).toContain('project_id=proj_1');
    expect(scrubbed).toContain('existing=[REDACTED] [REDACTED_API_KEY]');
    expect(scrubbed).toContain('url=https://my-app.workers.dev/status failed!');

    // JSON property keys must remain intact while matching values are redacted
    const structured = redactKnownSecretsInValue(
      {
        id: 'id',
        error: 'Cloudflare failed for "q" and $! ($!) with z9x',
        nested: [{ token: 'z9x', url: 'https://my-app.workers.dev/id-check' }],
      },
      knownSecrets
    ) as {
      id: string;
      error: string;
      nested: Array<{ token: string; url: string }>;
    };

    expect(structured.id).toBe('[REDACTED]');
    expect(structured.error).toBe('Cloudflare failed for "[REDACTED]" and [REDACTED] ([REDACTED]) with [REDACTED]');
    expect(structured.nested[0].token).toBe('[REDACTED]');
    expect(structured.nested[0].url).toBe('https://my-app.workers.dev/[REDACTED]-check');

    // JSON text string scrubbing must preserve JSON property keys like "id":
    const jsonStringScrubbed = redactKnownSecrets('{"id":"id","status":"failed","url":"https://my-app.workers.dev"}', ['id']);
    expect(jsonStringScrubbed).toBe('{"id":"[REDACTED]","status":"failed","url":"https://my-app.workers.dev"}');
  });

  it('prevents 1-, 2-, and 3-character secret leakage across Phase E API responses, events, audits, deployments, DLQ, and queues while preserving encryption and recovery', async () => {
    const nowIso = new Date().toISOString();
    const s1 = 'q';
    const s2 = '$!';
    const s3 = 'z9x';

    const state = {
      cfAccountId: 'bb'.repeat(16),
      workersDevSubdomain: 'short-secret-e2e',
      failSecretPut: true,
      uploadedSecrets: new Map<string, string>(),
    };

    const mockFetch: typeof fetch = async (input, init) => {
      const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const url = new URL(urlStr);
      const method = (init?.method || 'GET').toUpperCase();
      const cfJson = (result: unknown, status = 200) =>
        new Response(JSON.stringify({ success: true, errors: [], messages: [], result }), {
          status,
          headers: { 'Content-Type': 'application/json' },
        });

      if (url.hostname === 'api.cloudflare.com') {
        const p = url.pathname.replace(/^\/client\/v4/, '');
        if (p === '/user/tokens/verify') return cfJson({ id: 'tok-short-sec', status: 'active' });
        if (p === `/accounts/${state.cfAccountId}` && method === 'GET') {
          return cfJson({ id: state.cfAccountId, name: 'Short Secret Account', settings: {} });
        }
        if (p === `/accounts/${state.cfAccountId}/workers/subdomain`) {
          return cfJson({ subdomain: state.workersDevSubdomain });
        }
        if (p === `/accounts/${state.cfAccountId}/workers/scripts` && method === 'GET') {
          return cfJson([]);
        }
        if (/^\/accounts\/[^/]+\/workers\/scripts\/[^/]+$/.test(p)) {
          if (method === 'GET') {
            return new Response(JSON.stringify({ success: false, errors: [{ code: 10000, message: 'Not found' }] }), {
              status: 404,
            });
          }
          return cfJson({ id: 'short-secret-app', etag: 'etag-short-1' });
        }
        if (/^\/accounts\/[^/]+\/workers\/scripts\/[^/]+\/secrets$/.test(p) && method === 'PUT') {
          const body = JSON.parse(String(init?.body || '{}')) as { name: string; text: string };
          if (state.failSecretPut) {
            return new Response(
              JSON.stringify({
                success: false,
                errors: [
                  {
                    code: 10011,
                    message: `Invalid secret on project_id at https://short-secret-app.${state.workersDevSubdomain}.workers.dev: "q" ($!) z9x; repeated q, $!, $!$!, z9x`,
                  },
                ],
                result: null,
              }),
              { status: 400, headers: { 'Content-Type': 'application/json' } }
            );
          }
          state.uploadedSecrets.set(body.name, body.text);
          return cfJson({ name: body.name, type: 'secret_text' });
        }
        if (/^\/accounts\/[^/]+\/workers\/scripts\/[^/]+\/versions$/.test(p)) {
          return cfJson({ items: [{ id: 'ver-short-1' }] });
        }
        if (/^\/accounts\/[^/]+\/workers\/scripts\/[^/]+\/deployments$/.test(p)) {
          return cfJson({ deployments: [] });
        }
        if (/^\/accounts\/[^/]+\/workers\/scripts\/[^/]+\/subdomain$/.test(p)) {
          return cfJson({ enabled: true });
        }
      }
      if (url.hostname.endsWith('.workers.dev')) {
        return new Response('ok', { status: 200 });
      }
      return new Response('Not found', { status: 404 });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);

    const owner = await registerTestUser(ctx.app, ctx.env, {
      email: 'short-secret-owner@example.com',
      fullName: 'Short Secret Owner',
    });
    const cfConnId = await verifyEmailAndConnectAccount(ctx, owner, state.cfAccountId);

    const tplId = crypto.randomUUID();
    const verId = crypto.randomUUID();
    const bp = {
      category: 'api',
      applicationType: 'worker-api',
      compatibility: { runtime: 'cloudflare-workers', framework: 'Hono', minCompatibilityDate: '2025-01-01', previewCompatible: true },
      runtime: { mainModule: 'src/index.ts', compatibilityDate: '2026-01-01', compatibilityFlags: [], observabilityEnabled: true },
      wrangler: { format: 'toml', preservedUnknown: {} },
      resources: [],
      envVars: [
        { name: 'LOG_LEVEL', description: 'Log level', required: false, defaultValue: 'info' },
      ],
      secretDeclarations: [
        { name: 'ONE_CHAR_KEY', description: '1-char key', required: true, placeholderHint: 'enter 1-char' },
        { name: 'TWO_CHAR_KEY', description: '2-char key', required: true, placeholderHint: 'enter 2-char' },
        { name: 'THREE_CHAR_KEY', description: '3-char key', required: true, placeholderHint: 'enter 3-char' },
      ],
      routing: { mode: 'workers_dev', supportsWorkersDev: true },
      deploymentSettings: { defaultEnvironment: 'production', deployMode: 'create-new', autoCreateInitialRevision: true },
      gitReference: null,
      parameters: [],
      starterFiles: [{ filePath: 'src/index.ts', contentText: 'export default { fetch() { return new Response("ok"); } };' }],
      setupInstructions: '',
    };
    const chk = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(bp)))))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');

    await ctx.env.DB.prepare(
      `INSERT INTO application_templates (id, organization_id, source_type, slug, name, description, category, application_type, status, latest_version_number, latest_version_id, preview_compatible, created_by, created_at, updated_at)
       VALUES (?, ?, 'organization', 'short-sec-tpl', 'Short Secret Template', 'Short secret e2e template', 'api', 'worker-api', 'published', 1, ?, 1, ?, ?, ?)`
    )
      .bind(tplId, owner.user.organizationId, verId, owner.user.id, nowIso, nowIso)
      .run();
    await ctx.env.DB.prepare(
      `INSERT INTO application_template_versions (id, template_id, organization_id, version_number, changelog, compatibility_requirements_json, blueprint_json, validation_json, checksum_sha256, is_published, published_by, published_at, created_at)
       VALUES (?, ?, ?, 1, 'v1', ?, ?, ?, ?, 1, ?, ?, ?)`
    )
      .bind(
        verId,
        tplId,
        owner.user.organizationId,
        JSON.stringify(bp.compatibility),
        JSON.stringify(bp),
        JSON.stringify({ valid: true, errors: [], warnings: [], preservedUnknownKeys: [], checkedAt: nowIso }),
        chk,
        owner.user.id,
        nowIso,
        nowIso
      )
      .run();

    const startRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/installations', {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({
          templateId: tplId,
          cloudflareAccountId: cfConnId,
          appName: 'Short Secret App',
          scriptName: 'short-secret-app',
        }),
      }),
      ctx.env
    );
    expect(startRes.status).toBe(201);
    const instId = ((await startRes.json()) as InstallationDetailResponse).installation.id;

    const configRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/config`, {
        method: 'PATCH',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({
          secrets: {
            ONE_CHAR_KEY: s1,
            TWO_CHAR_KEY: s2,
            THREE_CHAR_KEY: s3,
          },
          deployNow: true,
          currentStep: 6,
          markAwaitingConfirmation: true,
        }),
      }),
      ctx.env
    );
    expect(configRes.status).toBe(200);
    const configBodyText = await configRes.text();
    expect(configBodyText).not.toContain(`"${s1}"`);
    expect(configBodyText).not.toContain(s2);
    expect(configBodyText).not.toContain(s3);

    const revRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/review`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(revRes.status).toBe(200);
    const digest = ((await revRes.json()) as InstallationDetailResponse).installation.reviewSummary!.confirmationDigest;

    const execRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/execute`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({
          confirm: true,
          confirmationDigest: digest,
          idempotencyKey: 'short-secret-exec-1',
        }),
      }),
      ctx.env
    );
    expect(execRes.status).toBe(200);

    // Queue message itself must not leak any secret
    const queuedPayloadText = JSON.stringify(ctx.queue.messages);
    expect(queuedPayloadText).not.toContain(`"${s1}"`);
    expect(queuedPayloadText).not.toContain(s2);
    expect(queuedPayloadText).not.toContain(s3);

    await drainQueue(ctx);

    const detailRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}`, {
        headers: { Cookie: `wm_session=${owner.sessionToken}` },
      }),
      ctx.env
    );
    expect(detailRes.status).toBe(200);
    const detailText = await detailRes.text();
    const detail = JSON.parse(detailText) as InstallationDetailResponse;
    expect(detail.installation.lifecycleStatus).toBe('partially_installed');
    expect(detail.installation.lastErrorMessage).toBeTruthy();

    // Ensure 1-, 2-, and 3-char secrets did NOT leak into API response, and unrelated text was NOT corrupted
    expect(detailText).not.toContain(`\\"${s1}\\"`);
    expect(detailText).not.toContain(` ${s1},`);
    expect(detailText).not.toContain(s2);
    expect(detailText).not.toContain(s3);
    expect(detail.installation.lastErrorMessage!).not.toContain(`"${s1}"`);
    expect(detail.installation.lastErrorMessage!).not.toContain(` ${s1},`);
    expect(detail.installation.lastErrorMessage!).not.toContain(s2);
    expect(detail.installation.lastErrorMessage!).not.toContain(s3);
    expect(detail.installation.lastErrorMessage!).toContain('[REDACTED]');
    expect(detail.installation.lastErrorMessage!).toContain('project_id');
    expect(detail.installation.lastErrorMessage!).toContain(`https://short-secret-app.${state.workersDevSubdomain}.workers.dev`);

    const sitesText = await (
      await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/sites', {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        ctx.env
      )
    ).text();
    expect(sitesText).not.toContain(s2);
    expect(sitesText).not.toContain(s3);

    const eventsText = JSON.stringify(
      (
        await ctx.env.DB.prepare(
          `SELECT summary, details_json FROM application_installation_events WHERE organization_id = ?`
        )
          .bind(owner.user.organizationId)
          .all()
      ).results
    );
    const auditsText = JSON.stringify(
      (
        await ctx.env.DB.prepare(`SELECT details_json FROM audit_logs WHERE organization_id = ?`)
          .bind(owner.user.organizationId)
          .all()
      ).results
    );
    const depsText = JSON.stringify(
      (
        await ctx.env.DB.prepare(
          `SELECT error_message, logs_json FROM deployments WHERE organization_id = ?`
        )
          .bind(owner.user.organizationId)
          .all()
      ).results
    );
    const attemptsText = JSON.stringify(
      (
        await ctx.env.DB.prepare(
          `SELECT error_message FROM deployment_attempts WHERE organization_id = ?`
        )
          .bind(owner.user.organizationId)
          .all()
      ).results
    );
    const dlqText = JSON.stringify(
      (
        await ctx.env.DB.prepare(
          `SELECT error_message, payload_json FROM deployment_dlq WHERE organization_id = ?`
        )
          .bind(owner.user.organizationId)
          .all()
      ).results
    );
    const alertsText = JSON.stringify(
      (
        await ctx.env.DB.prepare(
          `SELECT title, payload_json, error_message FROM alert_deliveries WHERE organization_id = ?`
        )
          .bind(owner.user.organizationId)
          .all()
      ).results
    );
    const installationsText = JSON.stringify(
      (
        await ctx.env.DB.prepare(
          `SELECT last_error_message, step_results_json, config_json FROM application_installations WHERE organization_id = ?`
        )
          .bind(owner.user.organizationId)
          .all()
      ).results
    );

    for (const persisted of [eventsText, auditsText, depsText, attemptsText, dlqText, alertsText, installationsText]) {
      expect(persisted).not.toContain(`"${s1}"`);
      expect(persisted).not.toContain(`\\"${s1}\\"`);
      expect(persisted).not.toContain(` ${s1},`);
      expect(persisted).not.toContain(s2);
      expect(persisted).not.toContain(s3);
    }
    expect(depsText).toContain('[REDACTED]');
    expect(attemptsText).toContain('[REDACTED]');
    expect(dlqText).toContain('[REDACTED]');
    expect(eventsText).toContain('[REDACTED]');
    expect(installationsText).toContain('[REDACTED]');

    // Staged installation secrets must still remain encrypted cleanly for recovery
    state.failSecretPut = false;
    const retryRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/installations/${instId}/retry`, {
        method: 'POST',
        headers: authHeaders(owner.sessionToken, owner.csrfToken),
        body: JSON.stringify({ idempotencyKey: 'short-secret-retry-1' }),
      }),
      ctx.env
    );
    expect(retryRes.status).toBe(200);
    await drainQueue(ctx);

    const recovered = (await (
      await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/installations/${instId}`, {
          headers: { Cookie: `wm_session=${owner.sessionToken}` },
        }),
        ctx.env
      )
    ).json()) as InstallationDetailResponse;

    expect(recovered.installation.lifecycleStatus).toBe('installed');
    expect(state.uploadedSecrets.get('ONE_CHAR_KEY')).toBe(s1);
    expect(state.uploadedSecrets.get('TWO_CHAR_KEY')).toBe(s2);
    expect(state.uploadedSecrets.get('THREE_CHAR_KEY')).toBe(s3);
  });
});

