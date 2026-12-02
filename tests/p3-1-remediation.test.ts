import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { LocalD1Database } from '../src/runtime/d1-sqlite';
import { LocalKVNamespace } from '../src/runtime/kv-local';
import {
  resolveOrInitializeLocalEncryptionKey,
  resolveOrInitializeLocalSessionSecret,
} from '../src/runtime/local-secrets';
import { LocalQueue } from '../src/runtime/queue-local';
import { LocalR2Bucket } from '../src/runtime/r2-local';
import { encryptSecret, generateUuid } from '../src/worker/crypto';
import { getEncryptionKey } from '../src/worker/security';
import { createWorkerApp, handleQueueBatch } from '../src/worker/index';
import {
  createDeploymentBatch,
  processDeploymentJob,
  recoverSelfHostedDeploymentState,
} from '../src/worker/services/deployment-engine';
import type { DeployQueueMessage, WorkerEnv } from '../src/worker/types';
import {
  fetchRemoteCloudflareInventory,
  parseWranglerKvNamespaceListOutput,
} from '../scripts/cloudflare-deploy';
import { extractSessionCookie } from './test-harness';

function createPersistentTestEnv(
  dir: string,
  options?: {
    fetchImpl?: typeof fetch;
    nowFn?: () => number;
    reclaimOrphanedLocks?: boolean;
  }
) {
  const dbPath = path.join(dir, 'worker-manager.db');
  const kvPath = path.join(dir, 'local-kv.db');
  const queuePath = path.join(dir, 'local-queue.db');
  const nowFn = options?.nowFn ?? (() => Date.now());

  const db = new LocalD1Database(dbPath);
  db.applyMigrations(path.resolve(process.cwd(), 'migrations'));
  const kv = new LocalKVNamespace({ dbPath: kvPath, nowFn });
  const queue = new LocalQueue({
    dbPath: queuePath,
    maxDeliveryAttempts: 3,
    reclaimOrphanedLocks: options?.reclaimOrphanedLocks ?? true,
    nowFn,
    resolvePersistedJobAvailability: async (job) => {
      const row = await db
        .prepare(`SELECT status, lease_expires_at FROM deployments WHERE id = ? AND organization_id = ?`)
        .bind(job.deploymentId, job.organizationId)
        .first<{ status: string; lease_expires_at: string | null }>();
      if (!row || row.status === 'Success' || row.status === 'Cancelled' || row.status === 'Failed') {
        return { action: 'drop' };
      }
      if ((row.status === 'Validating' || row.status === 'Running') && row.lease_expires_at) {
        const leaseExpiresMs = Date.parse(row.lease_expires_at);
        if (Number.isFinite(leaseExpiresMs) && leaseExpiresMs > nowFn()) {
          return { action: 'defer', availableAtMs: leaseExpiresMs + 250 };
        }
      }
      return { action: 'ready' };
    },
  });
  const bucket = new LocalR2Bucket(path.join(dir, 'r2'));
  const app = createWorkerApp();

  const env: WorkerEnv = {
    DB: db,
    SOURCE_BUCKET: bucket,
    APP_KV: kv,
    DEPLOY_QUEUE: queue,
    APP_URL: 'https://p31.example.com',
    SESSION_SECRET: 'p31-session-secret-0123456789abcdef0123456789abcdef',
    ENCRYPTION_KEY: 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=',
    ENCRYPTION_KEY_VERSION: 'v1',
    DEPLOY_MAX_RETRIES: '3',
    fetchImpl: options?.fetchImpl,
  };

  return {
    app,
    env,
    db,
    kv,
    queue,
    bucket,
    dbPath,
    kvPath,
    queuePath,
    closeAll: async () => {
      await queue.shutdown({ drainTimeoutMs: 2000 }).catch(() => undefined);
      await kv.close().catch(() => undefined);
      await db.close().catch(() => undefined);
    },
  };
}

async function seedDeploymentFixture(ctx: ReturnType<typeof createPersistentTestEnv>, options?: {
  secrets?: Array<{ name: string; value: string }>;
}) {
  const regRes = await ctx.app.request(
    '/api/auth/register',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: `admin-${generateUuid().slice(0, 8)}@example.com`,
        password: 'P31StrongPassword!123',
        fullName: 'P3.1 Admin',
        organizationName: 'P3.1 Org',
      }),
    },
    ctx.env
  );
  expect(regRes.status).toBe(201);
  const sessionToken = extractSessionCookie(regRes);
  const regJson = (await regRes.json()) as {
    user: { id: string; organizationId: string };
    csrfToken: string;
  };

  const nowIso = new Date().toISOString();
  const cfAcctUuid = generateUuid();
  const cfAcctId = '0123456789abcdef0123456789abcdef';
  const encToken = await encryptSecret(
    'cf_test_api_token_p31_supersecret',
    getEncryptionKey(ctx.env),
    ctx.env.ENCRYPTION_KEY_VERSION || 'v1'
  );

  await ctx.db
    .prepare(
      `INSERT INTO cloudflare_accounts (
        id, organization_id, account_name, cf_account_id, auth_type,
        encrypted_api_token, api_token_iv, key_version, status, created_by, created_at, updated_at
      ) VALUES (?, ?, 'P3.1 Account', ?, 'api_token', ?, ?, ?, 'connected', ?, ?, ?)`
    )
    .bind(
      cfAcctUuid,
      regJson.user.organizationId,
      cfAcctId,
      encToken.ciphertext,
      encToken.iv,
      encToken.keyVersion,
      regJson.user.id,
      nowIso,
      nowIso
    )
    .run();

  const createProjRes = await ctx.app.request(
    '/api/projects',
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: `wm_session=${encodeURIComponent(sessionToken)}`,
        'X-CSRF-Token': regJson.csrfToken,
      },
      body: JSON.stringify({
        name: 'P3.1 Worker',
        slug: 'p31-worker',
        description: 'P3.1 remediation test worker',
        compatibilityDate: '2025-01-01',
        files: [
          {
            filePath: 'src/index.ts',
            contentText: 'export default { fetch() { return new Response("ok"); } };',
            contentType: 'application/javascript+module',
            isEntryPoint: true,
          },
        ],
      }),
    },
    ctx.env
  );
  expect(createProjRes.status).toBe(201);
  const projJson = (await createProjRes.json()) as { project: { id: string } };

  for (const sec of options?.secrets ?? []) {
    const encSec = await encryptSecret(
      sec.value,
      getEncryptionKey(ctx.env),
      ctx.env.ENCRYPTION_KEY_VERSION || 'v1'
    );
    await ctx.db
      .prepare(
        `INSERT INTO worker_bindings (
          id, organization_id, project_id, environment_name, binding_name, binding_type,
          encrypted_value, value_iv, key_version, created_at, updated_at
        ) VALUES (?, ?, ?, 'production', ?, 'secret_text', ?, ?, ?, ?, ?)`
      )
      .bind(
        generateUuid(),
        regJson.user.organizationId,
        projJson.project.id,
        sec.name,
        encSec.ciphertext,
        encSec.iv,
        encSec.keyVersion,
        nowIso,
        nowIso
      )
      .run();
  }

  const createRevRes = await ctx.app.request(
    `/api/projects/${projJson.project.id}/revisions`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: `wm_session=${encodeURIComponent(sessionToken)}`,
        'X-CSRF-Token': regJson.csrfToken,
      },
      body: JSON.stringify({ message: 'Initial P3.1 snapshot' }),
    },
    ctx.env
  );
  expect(createRevRes.status).toBe(201);
  const revJson = (await createRevRes.json()) as {
    revisionId?: string;
    revision?: { id: string };
    id?: string;
  };
  const revRow = await ctx.db
    .prepare(`SELECT id FROM project_revisions WHERE project_id = ? ORDER BY revision_number DESC LIMIT 1`)
    .bind(projJson.project.id)
    .first<{ id: string }>();
  const revisionId = revJson.revisionId ?? revJson.revision?.id ?? revJson.id ?? revRow!.id;
  expect(revisionId).toBeTruthy();

  return {
    organizationId: regJson.user.organizationId,
    userId: regJson.user.id,
    projectId: projJson.project.id,
    revisionId,
    cloudflareAccountId: cfAcctUuid,
    cfAccountId: cfAcctId,
  };
}

function createMockCloudflareFetch(options?: {
  onUpload?: (signal?: AbortSignal) => Promise<void> | void;
  onPutSecret?: (secretName: string, signal?: AbortSignal) => Promise<void> | void;
  cfAccountId?: string;
}): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const method = (init?.method || 'GET').toUpperCase();
    const signal = init?.signal ?? undefined;

    const jsonOk = (result: unknown) =>
      new Response(JSON.stringify({ success: true, errors: [], messages: [], result }), {
        status: 200,
        headers: { 'Content-Type': 'application/json', 'cf-ray': 'ray-p31' },
      });

    if (url.includes('/workers/scripts') && method === 'GET' && !url.includes('/versions') && !url.includes('/deployments') && !url.includes('/subdomain')) {
      return jsonOk([]);
    }
    if (url.includes('/workers/scripts/') && method === 'PUT' && !url.endsWith('/secrets')) {
      if (options?.onUpload) {
        await options.onUpload(signal);
      }
      return jsonOk({ id: 'p31-worker', etag: 'etag-p31-1' });
    }
    if (url.endsWith('/secrets') && method === 'PUT') {
      let secretName = 'unknown';
      try {
        const body = JSON.parse(String(init?.body || '{}')) as { name?: string };
        secretName = body.name || 'unknown';
      } catch {
        // ignore
      }
      if (options?.onPutSecret) {
        await options.onPutSecret(secretName, signal);
      }
      return jsonOk({ name: secretName, type: 'secret_text' });
    }
    if (url.endsWith('/versions')) {
      return jsonOk({ items: [{ id: 'ver-p31-1', number: 1 }] });
    }
    if (url.endsWith('/deployments')) {
      return jsonOk({ deployments: [{ id: 'cf-dep-p31-1' }] });
    }
    if (url.endsWith('/workers/subdomain')) {
      return jsonOk({ subdomain: 'p31-tenant' });
    }
    if (url.endsWith('/subdomain')) {
      return jsonOk({ enabled: false });
    }
    return jsonOk({});
  }) as typeof fetch;
}

describe('ClareOS P3.1 Production Readiness Remediation', () => {
  const cleanups: Array<() => Promise<void> | void> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()?.();
    }
  });

  // ---------------------------------------------------------------------------
  // P0.1 — Deployment Recovery Race
  // ---------------------------------------------------------------------------
  it('P0.1: preserves persisted queue jobs across immediate restart while D1 lease is active, defers instead of deleting, and completes once lease expires', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-p31-race-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

    let nowMs = Date.now();
    const boot1 = createPersistentTestEnv(tmpDir, { nowFn: () => nowMs });
    const fixture = await seedDeploymentFixture(boot1);

    // Pause DEPLOY_QUEUE so we control queue rows explicitly
    const savedQueue = boot1.env.DEPLOY_QUEUE;
    boot1.env.DEPLOY_QUEUE = undefined;
    boot1.env.ALLOW_NON_DURABLE_QUEUE = 'true';

    // Insert a batch & deployment directly in Running state with an active D1 lease expiring in 10s
    const batchId = generateUuid();
    const depId = generateUuid();
    nowMs = Date.now();
    const activeLeaseExpiresIso = new Date(nowMs + 10_000).toISOString();
    const nowIso = new Date(nowMs).toISOString();

    await boot1.db
      .prepare(
        `INSERT INTO deployment_batches (
          id, organization_id, project_id, revision_id, environment_name,
          mode, total_jobs, succeeded_jobs, failed_jobs, cancelled_jobs,
          status, initiated_by, started_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, 'production', 'create-new', 1, 0, 0, 0, 'Running', ?, ?, ?, ?)`
      )
      .bind(batchId, fixture.organizationId, fixture.projectId, fixture.revisionId, fixture.userId, nowIso, nowIso, nowIso)
      .run();

    await boot1.db
      .prepare(
        `INSERT INTO deployments (
          id, organization_id, batch_id, project_id, revision_id,
          cloudflare_account_id, target_script_name, environment_name, mode,
          status, queue_status, idempotency_key, attempt_count, max_attempts,
          lease_owner, lease_expires_at, logs_json, initiated_by, queued_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'p31-worker', 'production', 'create-new',
          'Running', 'processing', ?, 1, 3, 'worker-crashed-pid', ?, '[]', ?, ?, ?, ?)`
      )
      .bind(
        depId,
        fixture.organizationId,
        batchId,
        fixture.projectId,
        fixture.revisionId,
        fixture.cloudflareAccountId,
        `idem-${depId}`,
        activeLeaseExpiresIso,
        fixture.userId,
        nowIso,
        nowIso,
        nowIso
      )
      .run();

    // Simulate a persisted LocalQueue row left in 'processing' status when process #1 crashed immediately
    boot1.env.DEPLOY_QUEUE = savedQueue;
    await boot1.queue.send({
      type: 'deploy_worker',
      deploymentId: depId,
      organizationId: fixture.organizationId,
      attempt: 1,
    });
    const queueRaw1 = new DatabaseSync(boot1.queuePath);
    queueRaw1
      .prepare(`UPDATE local_queue_jobs SET status = 'processing', locked_by = 'lq-crashed', locked_until = ? WHERE deployment_id = ?`)
      .run(nowMs + 120_000, depId);
    queueRaw1.close();
    await boot1.closeAll();

    // Runtime active-lease deferral test: even if handleQueueBatch runs BEFORE lease expires,
    // LocalQueue defers the job instead of deleting or burning retry attempts.
    const runtimeDeferredQueue = new LocalQueue({
      dbPath: boot1.queuePath,
      maxDeliveryAttempts: 3,
      reclaimOrphanedLocks: true,
      nowFn: () => nowMs,
    });
    const dbDuringActive = new LocalD1Database(boot1.dbPath);
    const kvDuringActive = new LocalKVNamespace({ dbPath: boot1.kvPath, nowFn: () => nowMs });
    const envDuringActive: WorkerEnv = {
      ...boot1.env,
      DB: dbDuringActive,
      APP_KV: kvDuringActive,
      DEPLOY_QUEUE: runtimeDeferredQueue,
      fetchImpl: createMockCloudflareFetch(),
    };

    let consumerRuns = 0;
    runtimeDeferredQueue.setConsumer(
      async (messages, controls) => {
        consumerRuns += 1;
        await handleQueueBatch(
          {
            messages: messages.map((body) => ({
              body,
              ack: () => controls.ack(body),
              retry: (opts) => controls.retry(body, opts),
              defer: (opts) => controls.defer(body, opts),
            })),
          },
          envDuringActive
        );
      },
      { autoRecover: false }
    );

    // Trigger recovery without resolver to test runtime active-lease deferral guard in handleQueueBatch
    await recoverSelfHostedDeploymentState(envDuringActive);
    await runtimeDeferredQueue.recoverPersistedJobs();
    await new Promise((r) => setTimeout(r, 40));

    expect(consumerRuns).toBe(1);
    expect(runtimeDeferredQueue.getMetrics().pendingCount).toBe(1);
    expect(runtimeDeferredQueue.getMetrics().deadLetterCount).toBe(0);
    expect(runtimeDeferredQueue.getMetrics().retriedCount).toBe(0);

    // Check attempt was NOT incremented in local_queue_jobs or deployments
    const depStillRunning = await dbDuringActive
      .prepare(`SELECT status, attempt_count, lease_owner FROM deployments WHERE id = ?`)
      .bind(depId)
      .first<{ status: string; attempt_count: number; lease_owner: string }>();
    expect(depStillRunning).toEqual({ status: 'Running', attempt_count: 1, lease_owner: 'worker-crashed-pid' });

    await runtimeDeferredQueue.shutdown();
    await kvDuringActive.close();
    await dbDuringActive.close();

    // Now test full deterministic boot order while D1 lease is STILL active (boot2 with resolver):
    const boot2 = createPersistentTestEnv(tmpDir, {
      nowFn: () => nowMs,
      fetchImpl: createMockCloudflareFetch(),
    });
    let boot2Executions = 0;
    boot2.queue.setConsumer(
      async (messages, controls) => {
        boot2Executions += 1;
        await handleQueueBatch(
          {
            messages: messages.map((body) => ({
              body,
              ack: () => controls.ack(body),
              retry: (opts) => controls.retry(body, opts),
              defer: (opts) => controls.defer(body, opts),
            })),
          },
          boot2.env
        );
      },
      { autoRecover: false }
    );

    // Concurrent calls to recoverSelfHostedDeploymentState + recoverPersistedJobs must be safe & idempotent
    await Promise.all([
      recoverSelfHostedDeploymentState(boot2.env),
      recoverSelfHostedDeploymentState(boot2.env),
    ]);
    await Promise.all([boot2.queue.recoverPersistedJobs(), boot2.queue.recoverPersistedJobs()]);
    await new Promise((r) => setTimeout(r, 40));

    // Because D1 lease is still unexpired (+500ms), LocalQueue deferred it without dispatching prematurely!
    expect(boot2Executions).toBe(0);
    expect(boot2.queue.getMetrics().pendingCount).toBe(1);

    // Advance simulated clock past active lease expiry and force DB lease into past
    nowMs += 15_000;
    await boot2.db
      .prepare(`UPDATE deployments SET lease_expires_at = ? WHERE id = ?`)
      .bind(new Date(Date.now() - 1000).toISOString(), depId)
      .run();

    await recoverSelfHostedDeploymentState(boot2.env);
    await boot2.queue.recoverPersistedJobs();
    await new Promise((r) => setTimeout(r, 120));

    expect(boot2Executions).toBe(1);
    const completed = await boot2.db
      .prepare(`SELECT status, queue_status, attempt_count FROM deployments WHERE id = ?`)
      .bind(depId)
      .first<{ status: string; queue_status: string; attempt_count: number }>();
    expect(completed).toEqual({ status: 'Success', queue_status: 'completed', attempt_count: 2 });
    expect(boot2.queue.getMetrics().pendingCount).toBe(0);

    await boot2.closeAll();
  });

  // ---------------------------------------------------------------------------
  // P0.2 — Deployment Lease Heartbeat
  // ---------------------------------------------------------------------------
  it('P0.2: renews lease via heartbeat during long uploads & secret pushes, blocks premature reclaim, and stops cleanly', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-p31-hb-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

    let seenUploads = 0;
    const seenSecrets: string[] = [];
    let leaseDuringUpload: string | null = null;
    let leaseAfterUpload: string | null = null;
    let concurrentOutcome: Awaited<ReturnType<typeof processDeploymentJob>> | null = null;

    const ctx = createPersistentTestEnv(tmpDir);
    cleanups.push(() => ctx.closeAll());

    const fixture = await seedDeploymentFixture(ctx, {
      secrets: [
        { name: 'SEC_ONE', value: 'secret-one-val' },
        { name: 'SEC_TWO', value: 'secret-two-val' },
        { name: 'SEC_THREE', value: 'secret-three-val' },
      ],
    });

    // Capture enqueue synchronously without auto-running a consumer in the background
    ctx.env.DEPLOY_QUEUE = {
      send: async () => undefined,
    };

    // Create deployment row cleanly via createDeploymentBatch without auto-running
    const batch = await createDeploymentBatch(
      ctx.env,
      {
        organizationId: fixture.organizationId,
        userId: fixture.userId,
        projectId: fixture.projectId,
        environmentName: 'production',
        mode: 'create-new',
        targets: [{ cloudflareAccountId: fixture.cloudflareAccountId, targetScriptName: 'p31-worker' }],
      }
    );
    const depId = batch.deploymentIds[0];

    // Configure long upload (~280ms > 180ms lease) + slow sequential secrets (~120ms total)
    const testEnv: WorkerEnv = {
      ...ctx.env,
      fetchImpl: createMockCloudflareFetch({
        onUpload: async () => {
          seenUploads += 1;
          const rowStart = await ctx.db
            .prepare(`SELECT lease_expires_at FROM deployments WHERE id = ?`)
            .bind(depId)
            .first<{ lease_expires_at: string }>();
          leaseDuringUpload = rowStart?.lease_expires_at ?? null;

          // Sleep past the initial 180ms lease while heartbeat (40ms) keeps extending lease_expires_at
          await new Promise((r) => setTimeout(r, 260));

          // Attempt concurrent reclaim while active heartbeat is running -> MUST be fenced out!
          concurrentOutcome = await processDeploymentJob(testEnv, {
            type: 'deploy_worker',
            deploymentId: depId,
            organizationId: fixture.organizationId,
            attempt: 2,
          });

          const rowEnd = await ctx.db
            .prepare(`SELECT lease_expires_at FROM deployments WHERE id = ?`)
            .bind(depId)
            .first<{ lease_expires_at: string }>();
          leaseAfterUpload = rowEnd?.lease_expires_at ?? null;
        },
        onPutSecret: async (name) => {
          seenSecrets.push(name);
          await new Promise((r) => setTimeout(r, 70));
        },
      }),
    };

    const result = await processDeploymentJob(
      testEnv,
      { type: 'deploy_worker', deploymentId: depId, organizationId: fixture.organizationId, attempt: 1 },
      { leaseDurationMs: 180, leaseHeartbeatIntervalMs: 40 }
    );

    expect(result.finalStatus).toBe('Success');
    expect(seenUploads).toBe(1);
    expect(seenSecrets).toEqual(['SEC_ONE', 'SEC_TWO', 'SEC_THREE']);
    expect(leaseDuringUpload).toBeTruthy();
    expect(leaseAfterUpload).toBeTruthy();
    expect(Date.parse(leaseAfterUpload!)).toBeGreaterThan(Date.parse(leaseDuringUpload!));
    expect(concurrentOutcome?.leaseActiveHeld).toBe(true);
    expect(concurrentOutcome?.finalStatus).toBe('Running');

    const finalRow = await ctx.db
      .prepare(`SELECT status, lease_owner, lease_expires_at FROM deployments WHERE id = ?`)
      .bind(depId)
      .first<{ status: string; lease_owner: string | null; lease_expires_at: string | null }>();
    expect(finalRow).toEqual({ status: 'Success', lease_owner: null, lease_expires_at: null });
  });

  it('P0.2: aborts cleanly without overwriting DB state if lease ownership is lost mid-upload', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-p31-lost-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

    const ctx = createPersistentTestEnv(tmpDir);
    cleanups.push(() => ctx.closeAll());
    const fixture = await seedDeploymentFixture(ctx);

    ctx.env.DEPLOY_QUEUE = {
      send: async () => undefined,
    };

    const batch = await createDeploymentBatch(
      ctx.env,
      {
        organizationId: fixture.organizationId,
        userId: fixture.userId,
        projectId: fixture.projectId,
        environmentName: 'production',
        mode: 'create-new',
        targets: [{ cloudflareAccountId: fixture.cloudflareAccountId, targetScriptName: 'p31-worker' }],
      }
    );
    const depId = batch.deploymentIds[0];

    let uploadSignalAborted = false;
    let secretPutCalled = false;

    const testEnv: WorkerEnv = {
      ...ctx.env,
      fetchImpl: createMockCloudflareFetch({
        onUpload: async (signal) => {
          // Simulate another worker stealing ownership / cancellation mid-upload
          await ctx.db
            .prepare(`UPDATE deployments SET lease_owner = 'worker-new-owner', status = 'Running' WHERE id = ?`)
            .bind(depId)
            .run();
          // Wait long enough for 40ms heartbeat to detect changes === 0 and abort the signal
          await new Promise<void>((resolve) => {
            if (signal?.aborted) {
              uploadSignalAborted = true;
              resolve();
              return;
            }
            const t = setTimeout(resolve, 400);
            signal?.addEventListener(
              'abort',
              () => {
                uploadSignalAborted = true;
                clearTimeout(t);
                resolve();
              },
              { once: true }
            );
          });
        },
        onPutSecret: async () => {
          secretPutCalled = true;
        },
      }),
    };

    const result = await processDeploymentJob(
      testEnv,
      { type: 'deploy_worker', deploymentId: depId, organizationId: fixture.organizationId, attempt: 1 },
      { leaseDurationMs: 180, leaseHeartbeatIntervalMs: 35 }
    );

    expect(uploadSignalAborted).toBe(true);
    expect(secretPutCalled).toBe(false);
    expect(result.leaseLost).toBe(true);
    expect(result.finalStatus).toBe('Running');

    // Ownership of the new owner must NOT be overwritten with 'Failed' or 'Success'
    const rowAfter = await ctx.db
      .prepare(`SELECT status, lease_owner FROM deployments WHERE id = ?`)
      .bind(depId)
      .first<{ status: string; lease_owner: string | null }>();
    expect(rowAfter).toEqual({ status: 'Running', lease_owner: 'worker-new-owner' });

    const dlqCount = await ctx.db
      .prepare(`SELECT COUNT(*) AS cnt FROM deployment_dlq WHERE deployment_id = ?`)
      .bind(depId)
      .first<{ cnt: number }>();
    expect(Number(dlqCount?.cnt ?? 0)).toBe(0);
  });

  // ---------------------------------------------------------------------------
  // P1.1 — Secure Local SQLite Files (0700 / 0600 on POSIX)
  // ---------------------------------------------------------------------------
  it('P1.1: enforces 0700 on data directories and 0600 on newly created and pre-existing SQLite/WAL/SHM/key files on POSIX', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-p31-perms-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    const dataDir = path.join(tmpDir, 'data');

    // Pre-create permissive directory and pre-existing permissive DB + WAL + SHM files
    fs.mkdirSync(dataDir, { recursive: true, mode: 0o755 });
    if (process.platform !== 'win32') {
      fs.chmodSync(dataDir, 0o755);
    }
    const existingDbPath = path.join(dataDir, 'worker-manager.db');
    const preDb = new DatabaseSync(existingDbPath);
    preDb.exec('PRAGMA journal_mode = WAL; CREATE TABLE IF NOT EXISTS sample (id TEXT PRIMARY KEY); INSERT INTO sample VALUES (\'keep-me\');');
    if (process.platform !== 'win32') {
      for (const f of [existingDbPath, `${existingDbPath}-wal`, `${existingDbPath}-shm`]) {
        if (fs.existsSync(f)) fs.chmodSync(f, 0o644);
      }
    }
    preDb.close();

    const db = new LocalD1Database(existingDbPath);
    const kv = new LocalKVNamespace(path.join(dataDir, 'local-kv.db'));
    const queue = new LocalQueue({ dbPath: path.join(dataDir, 'local-queue.db') });
    new LocalR2Bucket(path.join(dataDir, 'r2'));
    const enc = resolveOrInitializeLocalEncryptionKey({ dataDir, strictProduction: true });
    const sec = resolveOrInitializeLocalSessionSecret({ dataDir });

    await kv.put('perm_test', 'v');
    await queue.send({ type: 'deploy_worker', deploymentId: 'd1', organizationId: 'o1', attempt: 1 });

    // Existing DB content was preserved intact
    const preserved = await db.prepare(`SELECT id FROM sample WHERE id = 'keep-me'`).first<{ id: string }>();
    expect(preserved?.id).toBe('keep-me');

    if (process.platform !== 'win32') {
      expect(fs.statSync(dataDir).mode & 0o777).toBe(0o700);
      expect(fs.statSync(path.join(dataDir, 'r2')).mode & 0o777).toBe(0o700);

      for (const file of [
        existingDbPath,
        `${existingDbPath}-wal`,
        `${existingDbPath}-shm`,
        path.join(dataDir, 'local-kv.db'),
        path.join(dataDir, 'local-kv.db-wal'),
        path.join(dataDir, 'local-kv.db-shm'),
        path.join(dataDir, 'local-queue.db'),
        path.join(dataDir, 'local-queue.db-wal'),
        path.join(dataDir, 'local-queue.db-shm'),
        enc.filePath!,
        sec.filePath!,
      ]) {
        if (fs.existsSync(file)) {
          expect(fs.statSync(file).mode & 0o777).toBe(0o600);
        }
      }
    }

    await queue.shutdown();
    await kv.close();
    await db.close();
  });

  // ---------------------------------------------------------------------------
  // P1.2 — Harden LocalD1Database Concurrency
  // ---------------------------------------------------------------------------
  it('P1.2: configures busy_timeout=5000 & synchronous=NORMAL and serializes concurrent writes & batches without deadlocking reads', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-p31-d1-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    const dbPath = path.join(tmpDir, 'd1.db');

    const db = new LocalD1Database(dbPath);
    cleanups.push(() => db.close());

    const busy = await db.prepare('PRAGMA busy_timeout;').first<{ timeout: number }>();
    const sync = await db.prepare('PRAGMA synchronous;').first<{ synchronous: number }>();
    const fk = await db.prepare('PRAGMA foreign_keys;').first<{ foreign_keys: number }>();
    expect(Number(busy?.timeout)).toBe(5000);
    expect(Number(sync?.synchronous)).toBe(1); // NORMAL = 1
    expect(Number(fk?.foreign_keys)).toBe(1);

    await db.exec(
      `CREATE TABLE counter (id TEXT PRIMARY KEY, val INTEGER NOT NULL);
       INSERT INTO counter (id, val) VALUES ('c1', 0);`
    );

    const ops: Array<Promise<unknown>> = [];
    for (let i = 0; i < 15; i++) {
      ops.push(db.prepare(`UPDATE counter SET val = val + 1 WHERE id = 'c1'`).run());
      ops.push(
        db.batch([
          db.prepare(`UPDATE counter SET val = val + 1 WHERE id = 'c1'`),
          db.prepare(`SELECT val FROM counter WHERE id = 'c1'`),
        ])
      );
      ops.push(db.prepare(`UPDATE counter SET val = val + 1 WHERE id = 'c1' RETURNING val`).first());
      ops.push(db.prepare(`SELECT val FROM counter WHERE id = 'c1'`).all());
    }

    await Promise.all(ops);
    const final = await db.prepare(`SELECT val FROM counter WHERE id = 'c1'`).first<{ val: number }>();
    expect(final?.val).toBe(45);
  });

  // ---------------------------------------------------------------------------
  // P1.3 — WAL Shutdown & Backup Consistency
  // ---------------------------------------------------------------------------
  it('P1.3: checkpoints WAL on clean shutdown across D1/KV/Queue and surfaces errors if checkpoint/close fails', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-p31-wal-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

    const dbPath = path.join(tmpDir, 'd1.db');
    const kvPath = path.join(tmpDir, 'kv.db');
    const queuePath = path.join(tmpDir, 'queue.db');

    const db = new LocalD1Database(dbPath);
    const kv = new LocalKVNamespace(kvPath);
    const queue = new LocalQueue({ dbPath: queuePath });

    await db.exec(`CREATE TABLE notes (id TEXT PRIMARY KEY, body TEXT NOT NULL);`);
    await db.prepare(`INSERT INTO notes (id, body) VALUES (?, ?)`).bind('n1', 'persisted-after-checkpoint').run();
    await kv.put('k1', 'v1');
    await queue.send({ type: 'deploy_worker', deploymentId: 'dep-wal', organizationId: 'org-wal', attempt: 1 });

    // Clean shutdown checkpoints & closes all 3 DBs
    await queue.shutdown();
    await kv.close();
    await db.close();

    // Even if only the main .db files are copied (no -wal/-shm), every record must be readable cleanly
    const copyDir = path.join(tmpDir, 'copied');
    fs.mkdirSync(copyDir, { recursive: true });
    fs.copyFileSync(dbPath, path.join(copyDir, 'd1.db'));
    fs.copyFileSync(kvPath, path.join(copyDir, 'kv.db'));
    fs.copyFileSync(queuePath, path.join(copyDir, 'queue.db'));

    const d1Copy = new LocalD1Database(path.join(copyDir, 'd1.db'));
    const kvCopy = new LocalKVNamespace(path.join(copyDir, 'kv.db'));
    const qCopy = new LocalQueue({ dbPath: path.join(copyDir, 'queue.db') });

    const note = await d1Copy.prepare(`SELECT body FROM notes WHERE id = 'n1'`).first<{ body: string }>();
    expect(note?.body).toBe('persisted-after-checkpoint');
    expect(await kvCopy.get('k1')).toBe('v1');
    expect(qCopy.getMetrics().pendingCount).toBe(1);

    await qCopy.shutdown();
    await kvCopy.close();
    await d1Copy.close();

    // Verify checkpoint failure surfaces loudly and does NOT delete active -wal prematurely
    const busyDbPath = path.join(tmpDir, 'busy.db');
    const busyDb = new LocalD1Database(busyDbPath);
    await busyDb.exec(`CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (1);`);
    // Open a second connection holding an active snapshot read lock so TRUNCATE returns busy=1
    const blocker = new DatabaseSync(busyDbPath);
    blocker.exec('BEGIN; SELECT * FROM t;');
    await busyDb.prepare(`INSERT INTO t VALUES (2)`).run();

    await expect(busyDb.close()).rejects.toThrow(/WAL checkpoint incomplete/i);
    // Clean up blocker
    blocker.exec('COMMIT;');
    blocker.close();
  });

  // ---------------------------------------------------------------------------
  // P1.4 — Fix Cloudflare KV Inventory CLI Compatibility
  // ---------------------------------------------------------------------------
  it('P1.4: invokes `wrangler kv namespace list` without `--json` and fails closed on empty/malformed/unauthenticated output', () => {
    const capturedCommands: string[][] = [];

    // 1. Valid non-empty KV JSON array & D1 JSON array
    const valid = fetchRemoteCloudflareInventory({
      runCli: (_cmd, args) => {
        capturedCommands.push(args);
        if (args.includes('d1')) {
          return {
            status: 0,
            stdout: JSON.stringify([{ uuid: 'd1-uuid-1', name: 'clareos-db' }]),
            stderr: '',
          };
        }
        return {
          status: 0,
          stdout: JSON.stringify([
            { id: 'kv-ns-1', title: 'clareos-app-kv' },
            { id: 'kv-ns-2', title: 'clareos-app-kv-staging' },
          ]),
          stderr: '',
        };
      },
    });
    expect(capturedCommands).toEqual([
      ['--no-install', 'wrangler', 'd1', 'list', '--json'],
      ['--no-install', 'wrangler', 'kv', 'namespace', 'list'],
    ]);
    expect(capturedCommands[1]).not.toContain('--json');
    expect(valid.kvNamespaces).toEqual([
      { id: 'kv-ns-1', title: 'clareos-app-kv' },
      { id: 'kv-ns-2', title: 'clareos-app-kv-staging' },
    ]);

    // 2. Valid empty KV JSON array []
    const emptyValid = fetchRemoteCloudflareInventory({
      runCli: (_cmd, args) => ({
        status: 0,
        stdout: '[]',
        stderr: '',
      }),
    });
    expect(emptyValid.kvNamespaces).toEqual([]);

    // 3. Malformed / empty / non-array KV output -> fail-closed error (never returns [])
    expect(() =>
      fetchRemoteCloudflareInventory({
        runCli: (_cmd, args) =>
          args.includes('d1')
            ? { status: 0, stdout: '[]', stderr: '' }
            : { status: 0, stdout: 'not valid json', stderr: '' },
      })
    ).toThrow(/malformed|non-JSON/i);

    expect(() => parseWranglerKvNamespaceListOutput('')).toThrow(/empty output/i);
    expect(() => parseWranglerKvNamespaceListOutput('{"error":true}')).toThrow(/non-array JSON/i);
    expect(() => parseWranglerKvNamespaceListOutput('[{"title":"missing-id"}]')).toThrow(/malformed namespace record/i);

    // 4. Unauthenticated error
    expect(() =>
      fetchRemoteCloudflareInventory({
        runCli: (_cmd, args) =>
          args.includes('d1')
            ? { status: 0, stdout: '[]', stderr: '' }
            : { status: 1, stdout: '', stderr: 'ERROR: You must run `wrangler login` or set CLOUDFLARE_API_TOKEN.' },
      })
    ).toThrow(/Failed to query Cloudflare KV namespaces/i);
  });

  // ---------------------------------------------------------------------------
  // P2 — Atomic LocalQueue.sendBatch()
  // ---------------------------------------------------------------------------
  it('P2: persists LocalQueue.sendBatch() atomically and rolls back the entire batch if any message is invalid', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-p31-batch-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    const queuePath = path.join(tmpDir, 'queue.db');

    const q1 = new LocalQueue({ dbPath: queuePath });
    cleanups.push(() => q1.shutdown());

    // Batch with valid first item + invalid second item -> zero items persisted
    await expect(
      q1.sendBatch([
        { body: { type: 'deploy_worker', deploymentId: 'ok-1', organizationId: 'org-1', attempt: 1 } },
        { body: { type: 'deploy_worker', deploymentId: '', organizationId: 'org-1', attempt: 1 } },
      ])
    ).rejects.toThrow(/Invalid DeployQueueMessage/i);
    expect(q1.getMetrics().pendingCount).toBe(0);

    // Valid multi-item batch -> persisted across shutdown/restart
    await q1.sendBatch([
      { body: { type: 'deploy_worker', deploymentId: 'b-1', organizationId: 'org-1', attempt: 1 } },
      { body: { type: 'deploy_worker', deploymentId: 'b-2', organizationId: 'org-1', attempt: 1 }, delaySeconds: 30 },
    ]);
    expect(q1.getMetrics().pendingCount).toBe(2);
    await q1.shutdown();

    const q2 = new LocalQueue({ dbPath: queuePath });
    cleanups.push(() => q2.shutdown());
    expect(q2.getMetrics().pendingCount).toBe(2);
  });
});
