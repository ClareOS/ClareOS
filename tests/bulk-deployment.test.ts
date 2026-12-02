import { afterEach, describe, expect, it } from 'vitest';
import { LocalD1Database } from '../src/runtime/d1-sqlite';
import { ensureD1SchemaBootstrapped, REQUIRED_MIGRATIONS } from '../src/worker/d1-bootstrap';
import { ensureAutoEncryptionKey, getEncryptionKey } from '../src/worker/security';
import { processDeploymentJob } from '../src/worker/services/deployment-engine';
import { createTestEnv, registerTestUser } from './test-harness';

describe('Bulk Deployment Engine, Partial Failures, Retries, Idempotency & Rollback', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  function createCloudflareMock(behavior?: {
    failAccountIds?: Set<string>;
    transientFailuresByAccount?: Map<string, number>;
    existingScriptsByAccount?: Map<string, Set<string>>;
  }) {
    const attemptsSeen = new Map<string, number>();

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();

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

      if (url.endsWith('/workers/scripts')) {
        const existing = Array.from(behavior?.existingScriptsByAccount?.get(cfAccountId) || []);
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: existing.map((id) => ({ id, etag: `etag-${id}` })),
          })
        );
      }

      if (url.includes('/workers/scripts/') && init?.method === 'PUT' && !url.endsWith('/secrets')) {
        const seen = (attemptsSeen.get(cfAccountId) || 0) + 1;
        attemptsSeen.set(cfAccountId, seen);

        if (behavior?.failAccountIds?.has(cfAccountId)) {
          return new Response(
            JSON.stringify({ success: false, errors: [{ code: 10001, message: 'Script quota exceeded on Account A' }] }),
            { status: 400 }
          );
        }

        const transientLimit = behavior?.transientFailuresByAccount?.get(cfAccountId) || 0;
        if (seen <= transientLimit) {
          return new Response(
            JSON.stringify({ success: false, errors: [{ code: 50000, message: 'Upstream Cloudflare 503' }] }),
            { status: 503 }
          );
        }

        return new Response(
          JSON.stringify({ success: true, errors: [], result: { id: 'deployed-script', etag: `etag-v${seen}` } }),
          { status: 200, headers: { 'cf-ray': '8a1234567890-SJC' } }
        );
      }

      if (url.endsWith('/versions')) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { items: [{ id: `ver-${cfAccountId.slice(0, 6)}` }] } })
        );
      }

      if (url.endsWith('/deployments')) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { deployments: [{ id: `dep-${cfAccountId.slice(0, 6)}` }] } })
        );
      }

      if (url.endsWith('/settings')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: {} }));
      }

      return new Response(JSON.stringify({ success: true, errors: [], result: {} }));
    };

    return mockFetch;
  }

  async function connectMockAccount(
    app: ReturnType<typeof createTestEnv>['app'],
    env: ReturnType<typeof createTestEnv>['env'],
    sessionToken: string,
    name: string,
    cfAccountId: string
  ) {
    const res = await app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: { Authorization: `Bearer ${sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          accountName: name,
          cfAccountId,
          apiToken: 'valid-cf-token-123456789012345',
        }),
      }),
      env
    );
    const body = (await res.json()) as { account: { id: string } };
    return body.account.id;
  }

  it('deploys to 3 accounts independently with partial failure isolation, retries, idempotency, and rollback', async () => {
    const cfAcctA = 'a'.repeat(32);
    const cfAcctB = 'b'.repeat(32);
    const cfAcctC = 'c'.repeat(32);

    const mockFetch = createCloudflareMock({
      failAccountIds: new Set([cfAcctA]), // Account A permanently fails
      transientFailuresByAccount: new Map([[cfAcctB, 1]]), // Account B fails once (503) then succeeds on retry!
    });

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);

    const user = await registerTestUser(ctx.app, ctx.env);
    const acctAId = await connectMockAccount(ctx.app, ctx.env, user.sessionToken, 'Account A', cfAcctA);
    const acctBId = await connectMockAccount(ctx.app, ctx.env, user.sessionToken, 'Account B', cfAcctB);
    const acctCId = await connectMockAccount(ctx.app, ctx.env, user.sessionToken, 'Account C', cfAcctC);

    // Create project
    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'multi-edge-api' }),
      }),
      ctx.env
    );
    const proj = (await projRes.json()) as { id: string };

    // Launch bulk deployment with idempotency key
    const deployReqBody = JSON.stringify({
      projectId: proj.id,
      environmentName: 'production',
      mode: 'create-new',
      batchIdempotencyKey: 'batch-key-123',
      targets: [
        { cloudflareAccountId: acctAId, targetScriptName: 'edge-api-a' },
        { cloudflareAccountId: acctBId, targetScriptName: 'edge-api-b' },
        { cloudflareAccountId: acctCId, targetScriptName: 'edge-api-c' },
      ],
    });

    const deployRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: deployReqBody,
      }),
      ctx.env
    );
    expect(deployRes.status).toBe(202);
    const deployBody = (await deployRes.json()) as { batchId: string; deploymentIds: string[]; revisionId: string };
    expect(deployBody.deploymentIds).toHaveLength(3);

    // Idempotent duplicate request returns existing batch without duplicating jobs
    const dupRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: deployReqBody,
      }),
      ctx.env
    );
    const dupBody = (await dupRes.json()) as { batchId: string; idempotentReplay: boolean };
    expect(dupBody.idempotentReplay).toBe(true);
    expect(dupBody.batchId).toBe(deployBody.batchId);

    // Drain queue consumer messages (including the retry message enqueued for Account B)
    let cursor = 0;
    while (cursor < ctx.queue.messages.length) {
      const msg = ctx.queue.messages[cursor++];
      await processDeploymentJob(ctx.env, msg.body);
    }

    // Verify per-account isolated outcomes
    const listRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/deployments?batchId=${deployBody.batchId}`, {
        headers: { Authorization: `Bearer ${user.sessionToken}` },
      }),
      ctx.env
    );
    const listJson = (await listRes.json()) as {
      deployments: Array<{ target_script_name: string; status: string; attempt_count: number }>;
      batches: Array<{ id: string; status: string; succeeded_jobs: number; failed_jobs: number }>;
    };

    const byScript = new Map(listJson.deployments.map((d) => [d.target_script_name, d]));
    expect(byScript.get('edge-api-a')?.status).toBe('Failed');
    expect(byScript.get('edge-api-b')?.status).toBe('Success');
    expect(byScript.get('edge-api-b')?.attempt_count).toBe(2); // 503 retried and succeeded!
    expect(byScript.get('edge-api-c')?.status).toBe('Success');

    const batch = listJson.batches.find((b) => b.id === deployBody.batchId)!;
    expect(batch.status).toBe('Partial');
    expect(batch.succeeded_jobs).toBe(2);
    expect(batch.failed_jobs).toBe(1);

    // Re-running processDeploymentJob on Account C is idempotent (stays Success without re-uploading)
    const jobC = await ctx.env.DB.prepare(
      `SELECT id FROM deployments WHERE batch_id = ? AND target_script_name = 'edge-api-c'`
    )
      .bind(deployBody.batchId)
      .first<{ id: string }>();
    const replay = await processDeploymentJob(ctx.env, {
      type: 'deploy_worker',
      deploymentId: jobC!.id,
      organizationId: user.user.organizationId,
      attempt: 1,
    });
    expect(replay.finalStatus).toBe('Success');

    // Rollback Account C to preserved R2 revision snapshot
    const rbRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${proj.id}/rollback`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          revisionId: deployBody.revisionId,
          environmentName: 'production',
          targets: [{ cloudflareAccountId: acctCId, targetScriptName: 'edge-api-c' }],
        }),
      }),
      ctx.env
    );
    expect(rbRes.status).toBe(202);
    const rbJson = (await rbRes.json()) as { batchId: string; deploymentIds: string[] };
    await processDeploymentJob(ctx.env, {
      type: 'deploy_worker',
      deploymentId: rbJson.deploymentIds[0],
      organizationId: user.user.organizationId,
      attempt: 1,
    });
    const rbJob = await ctx.env.DB.prepare(`SELECT status FROM deployments WHERE id = ?`)
      .bind(rbJson.deploymentIds[0])
      .first<{ status: string }>();
    expect(rbJob?.status).toBe('Success');
  });

  it('prevents overwriting existing script in create-new mode and supports queued cancellation', async () => {
    const cfAcctA = 'd'.repeat(32);
    const mockFetch = createCloudflareMock({
      existingScriptsByAccount: new Map([[cfAcctA, new Set(['already-exists'])]]),
    });

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);

    const user = await registerTestUser(ctx.app, ctx.env);
    const acctId = await connectMockAccount(ctx.app, ctx.env, user.sessionToken, 'Existing Acct', cfAcctA);

    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'conflict-proj' }),
      }),
      ctx.env
    );
    const proj = (await projRes.json()) as { id: string };

    // 1. create-new fails when script already exists
    const dep1 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          projectId: proj.id,
          mode: 'create-new',
          targets: [{ cloudflareAccountId: acctId, targetScriptName: 'already-exists' }],
        }),
      }),
      ctx.env
    );
    const dep1Body = (await dep1.json()) as { deploymentIds: string[] };
    const result1 = await processDeploymentJob(ctx.env, {
      type: 'deploy_worker',
      deploymentId: dep1Body.deploymentIds[0],
      organizationId: user.user.organizationId,
      attempt: 1,
    });
    expect(result1.finalStatus).toBe('Failed');

    // 2. Queued job can be cancelled before execution
    const dep2 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          projectId: proj.id,
          mode: 'update-existing',
          targets: [{ cloudflareAccountId: acctId, targetScriptName: 'already-exists' }],
        }),
      }),
      ctx.env
    );
    const dep2Body = (await dep2.json()) as { deploymentIds: string[] };
    const cancelRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/deployments/${dep2Body.deploymentIds[0]}/cancel`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}` },
      }),
      ctx.env
    );
    expect(cancelRes.status).toBe(200);

    // Even if queue delivers cancelled message later, it stays Cancelled
    const afterCancel = await processDeploymentJob(ctx.env, {
      type: 'deploy_worker',
      deploymentId: dep2Body.deploymentIds[0],
      organizationId: user.user.organizationId,
      attempt: 1,
    });
    expect(afterCancel.finalStatus).toBe('Cancelled');
  });

  it('auto-bootstraps blank D1 database idempotently for one-click deploy', async () => {
    const freshDb = new LocalD1Database(':memory:');
    await ensureD1SchemaBootstrapped(freshDb);
    await ensureD1SchemaBootstrapped(freshDb); // Idempotent second call

    const tables = await freshDb
      .prepare(`SELECT name FROM sqlite_master WHERE type = 'table'`)
      .all<{ name: string }>();
    const tableSet = new Set(tables.results.map((t) => t.name));

    expect(tableSet.has('users')).toBe(true);
    expect(tableSet.has('cloudflare_accounts')).toBe(true);
    expect(tableSet.has('worker_projects')).toBe(true);
    expect(tableSet.has('deployments')).toBe(true);
    expect(tableSet.has('worker_proxy_mappings')).toBe(true);
    expect(tableSet.has('worker_proxy_operations')).toBe(true);
    expect(tableSet.has('_wm_source_blobs')).toBe(true);
    expect(tableSet.has('cloudflare_oauth_connections')).toBe(true);
    expect(tableSet.has('cloudflare_access_configs')).toBe(true);

    const migrations = await freshDb
      .prepare(`SELECT name FROM _wm_migrations ORDER BY name ASC`)
      .all<{ name: string }>();
    expect(migrations.results.map((m) => m.name)).toEqual([...REQUIRED_MIGRATIONS]);
  });

  it('generates and persists durable fallback encryption key in APP_KV when ENCRYPTION_KEY is unset', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const prevKey = ctx.env.ENCRYPTION_KEY;
    const prevGlobalKey = globalThis.__wmFallbackEncKey;
    const prevGlobalLoaded = globalThis.__wmAutoEncKeyLoaded;

    try {
      ctx.env.ENCRYPTION_KEY = undefined;
      globalThis.__wmFallbackEncKey = undefined;
      globalThis.__wmAutoEncKeyLoaded = undefined;

      await ensureAutoEncryptionKey(ctx.env);
      const firstKey = getEncryptionKey(ctx.env);
      expect(firstKey.length).toBeGreaterThanOrEqual(32);

      // Simulate fresh Worker isolate boot reading from the same APP_KV namespace
      globalThis.__wmFallbackEncKey = undefined;
      globalThis.__wmAutoEncKeyLoaded = undefined;
      await ensureAutoEncryptionKey(ctx.env);
      const reloadedKey = getEncryptionKey(ctx.env);

      expect(reloadedKey).toBe(firstKey);
    } finally {
      ctx.env.ENCRYPTION_KEY = prevKey;
      globalThis.__wmFallbackEncKey = prevGlobalKey;
      globalThis.__wmAutoEncKeyLoaded = prevGlobalLoaded;
    }
  });

  it('executes deployments via waitUntil/inline fallback when DEPLOY_QUEUE is omitted', async () => {
    const cfAcct = 'e'.repeat(32);
    const mockFetch = createCloudflareMock();
    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);

    const backgroundTasks: Promise<unknown>[] = [];
    ctx.env.DEPLOY_QUEUE = undefined;
    ctx.env.waitUntil = (promise) => {
      backgroundTasks.push(promise);
    };

    const user = await registerTestUser(ctx.app, ctx.env);
    const acctId = await connectMockAccount(ctx.app, ctx.env, user.sessionToken, 'Queue-Free Acct', cfAcct);

    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'one-click-worker' }),
      }),
      ctx.env
    );
    const proj = (await projRes.json()) as { id: string };

    const deployRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          projectId: proj.id,
          mode: 'create-new',
          targets: [{ cloudflareAccountId: acctId, targetScriptName: 'one-click-edge' }],
        }),
      }),
      ctx.env
    );
    expect(deployRes.status).toBe(202);
    const deployBody = (await deployRes.json()) as { deploymentIds: string[] };

    await Promise.all(backgroundTasks);

    const jobRow = await ctx.env.DB.prepare(`SELECT status FROM deployments WHERE id = ?`)
      .bind(deployBody.deploymentIds[0])
      .first<{ status: string }>();
    expect(jobRow?.status).toBe('Success');
  });

  it('validates all requirements via /api/deployments/preflight and executes /api/deployments/one-click', async () => {
    const cfAcct = 'f'.repeat(32);
    const mockFetch = createCloudflareMock();
    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);

    const user = await registerTestUser(ctx.app, ctx.env);
    const acctId = await connectMockAccount(ctx.app, ctx.env, user.sessionToken, 'OneClick Primary', cfAcct);

    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'preflight-edge-app' }),
      }),
      ctx.env
    );
    expect(projRes.status).toBe(201);
    const proj = (await projRes.json()) as { id: string; slug: string };

    // Add an environment variable and a KV binding awaiting remote approval
    const bindRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${proj.id}/bindings`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          environmentName: 'production',
          bindingType: 'kv_namespace',
          bindingName: 'APP_KV',
          resourceId: 'kv-ns-001',
          approved: true,
        }),
      }),
      ctx.env
    );
    expect(bindRes.status).toBe(201);

    await ctx.env.DB.prepare(
      `UPDATE worker_bindings SET approved_at = NULL WHERE project_id = ? AND binding_name = 'APP_KV'`
    )
      .bind(proj.id)
      .run();

    const preflightRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments/preflight', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ projectId: proj.id, environmentName: 'production' }),
      }),
      ctx.env
    );
    expect(preflightRes.status).toBe(200);
    const preflightBody = (await preflightRes.json()) as {
      ready: boolean;
      canAutoApproveBindings: boolean;
      summary: { readyTargets: number };
      targets: Array<{ cloudflareAccountId: string; resolvedMode: string; ready: boolean }>;
    };
    expect(preflightBody.ready).toBe(true);
    expect(preflightBody.canAutoApproveBindings).toBe(true);
    expect(preflightBody.summary.readyTargets).toBe(1);
    expect(preflightBody.targets[0].cloudflareAccountId).toBe(acctId);
    expect(preflightBody.targets[0].resolvedMode).toBe('create-new');

    const oneClickRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments/one-click', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          projectId: proj.id,
          environmentName: 'production',
          approvePendingBindings: true,
        }),
      }),
      ctx.env
    );
    expect(oneClickRes.status).toBe(202);
    const oneClickBody = (await oneClickRes.json()) as {
      batchId: string;
      deploymentIds: string[];
      preflight: { canAutoApproveBindings: boolean };
    };
    expect(oneClickBody.deploymentIds.length).toBe(1);
    expect(oneClickBody.preflight.canAutoApproveBindings).toBe(false);

    const readinessRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments/platform-readiness', {
        headers: { Authorization: `Bearer ${user.sessionToken}` },
      }),
      ctx.env
    );
    expect(readinessRes.status).toBe(200);
    const readiness = (await readinessRes.json()) as {
      ready: boolean;
      deployCommand: string;
      preflightCommand: string;
    };
    expect(readiness.ready).toBe(true);
    expect(readiness.deployCommand).toBe('npm run deploy');
    expect(readiness.preflightCommand).toBe('npm run deploy:check');
  });
});
