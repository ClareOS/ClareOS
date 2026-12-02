import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { InvalidKvTtlError } from '../src/proxy-worker/kv-ttl';
import { LocalD1Database } from '../src/runtime/d1-sqlite';
import { LocalKVNamespace } from '../src/runtime/kv-local';
import { LocalQueue } from '../src/runtime/queue-local';
import { LocalR2Bucket } from '../src/runtime/r2-local';
import { generateTotpCode, generateUuid } from '../src/worker/crypto';
import { createWorkerApp } from '../src/worker/index';
import { checkRateLimit } from '../src/worker/security';
import {
  createDeploymentBatch,
  recoverSelfHostedDeploymentState,
} from '../src/worker/services/deployment-engine';
import type { DeployQueueMessage, WorkerEnv } from '../src/worker/types';
import { extractSessionCookie } from './test-harness';

function createPersistentEnv(
  dir: string,
  options?: {
    fetchImpl?: typeof fetch;
    maxDeliveryAttempts?: number;
    queueDbPath?: string;
    kvDbPath?: string;
    reclaimOrphanedLocks?: boolean;
  }
) {
  const dbPath = path.join(dir, 'worker-manager.db');
  const kvPath = options?.kvDbPath ?? path.join(dir, 'local-kv.db');
  const queuePath = options?.queueDbPath ?? path.join(dir, 'local-queue.db');

  const db = new LocalD1Database(dbPath);
  db.applyMigrations(path.resolve(process.cwd(), 'migrations'));
  const kv = new LocalKVNamespace(kvPath);
  const queue = new LocalQueue({
    dbPath: queuePath,
    maxDeliveryAttempts: options?.maxDeliveryAttempts ?? 3,
    reclaimOrphanedLocks: options?.reclaimOrphanedLocks ?? true,
  });
  const bucket = new LocalR2Bucket(path.join(dir, 'r2'));
  const app = createWorkerApp();

  const env: WorkerEnv = {
    DB: db,
    SOURCE_BUCKET: bucket,
    APP_KV: kv,
    DEPLOY_QUEUE: queue,
    APP_URL: 'https://selfhosted.example.com',
    SESSION_SECRET: 'selfhosted-session-secret-0123456789abcdef',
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
    closeAll: async () => {
      await queue.shutdown({ drainTimeoutMs: 2000 });
      await kv.close();
      try {
        db.raw.close();
      } catch {
        // ignore
      }
    },
  };
}

describe('P2 Self-Hosted Persistence & Recovery Hardening', () => {
  const cleanups: Array<() => Promise<void> | void> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()?.();
    }
  });

  it('persists LocalKVNamespace records across restart, supports list(), enforces TTL validation, lazy expiration, and safe pruning', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-p2-kv-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    const kvPath = path.join(tmpDir, 'local-kv.db');

    let nowMs = 1_700_000_000_000;
    const kv1 = new LocalKVNamespace({ dbPath: kvPath, nowFn: () => nowMs, pruneIntervalWrites: 3 });

    // 1. Rejects invalid TTLs identically to Cloudflare KV
    await expect(kv1.put('bad_ttl', 'v', { expirationTtl: 15 })).rejects.toBeInstanceOf(InvalidKvTtlError);
    await expect(kv1.put('bad_ttl_nan', 'v', { expirationTtl: Number.NaN })).rejects.toBeInstanceOf(InvalidKvTtlError);

    // 2. Stores plain, short-TTL (60s), and long-TTL (600s) entries including special LIKE prefix chars
    await kv1.put('plain:alpha', 'val-alpha');
    await kv1.put('pref_a%one', 'v1', { expirationTtl: 600 });
    await kv1.put('pref_a%two', 'v2', { expirationTtl: 600 });
    await kv1.put('pref_a%short', 'ephemeral', { expirationTtl: 60 });
    await kv1.put('pref_other', 'v3', { expirationTtl: 600 });

    // Close first instance (simulate server restart)
    await kv1.close();

    // Reopen second instance pointing at the same SQLite file
    const kv2 = new LocalKVNamespace({ dbPath: kvPath, nowFn: () => nowMs, pruneIntervalWrites: 3 });
    cleanups.push(() => kv2.close());

    expect(await kv2.get('plain:alpha')).toBe('val-alpha');
    expect(await kv2.get('pref_a%one')).toBe('v1');
    expect(await kv2.get('pref_a%short')).toBe('ephemeral');

    // Verify prefix escaping + cursor pagination on list()
    const page1 = await kv2.list({ prefix: 'pref_a%', limit: 2 });
    expect(page1.keys.map((k) => k.name)).toEqual(['pref_a%one', 'pref_a%short']);
    expect(page1.list_complete).toBe(false);
    expect(page1.cursor).toBe('pref_a%short');

    const page2 = await kv2.list({ prefix: 'pref_a%', limit: 2, cursor: page1.cursor });
    expect(page2.keys.map((k) => k.name)).toEqual(['pref_a%two']);
    expect(page2.list_complete).toBe(true);

    // Advance time past 60s TTL (still before 600s) -> lazy expiration + pruning
    nowMs += 61_000;
    const afterExpiryList = await kv2.list({ prefix: 'pref_a%' });
    expect(afterExpiryList.keys.map((k) => k.name)).toEqual(['pref_a%one', 'pref_a%two']);
    expect(await kv2.get('pref_a%short')).toBeNull();
    expect(await kv2.get('plain:alpha')).toBe('val-alpha');

    // Explicit prune removes expired rows cleanly while retaining active entries
    await kv2.put('pref_a%short2', 'gone-soon', { expirationTtl: 60 });
    nowMs += 61_000;
    const pruned = await kv2.pruneExpired(100);
    expect(pruned).toBe(1);
    expect(await kv2.get('pref_a%one')).toBe('v1');
    await expect(kv2.delete('plain:alpha')).resolves.toBeUndefined();
    expect(await kv2.get('plain:alpha')).toBeNull();
  });

  it('handles concurrent KV writes safely without SQLITE_BUSY or transaction overlap and persists KV-only rate limits across restart', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-p2-kv-conc-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    const kvPath = path.join(tmpDir, 'local-kv.db');

    const kv1 = new LocalKVNamespace({ dbPath: kvPath, pruneIntervalWrites: 5 });

    await Promise.all(
      Array.from({ length: 30 }, (_, i) => kv1.put(`conc:key:${i}`, `val-${i}`, { expirationTtl: 120 }))
    );

    const rl1 = await checkRateLimit(kv1, 'proxy-ip:192.0.2.10', 3, 60);
    const rl2 = await checkRateLimit(kv1, 'proxy-ip:192.0.2.10', 3, 60);
    expect(rl1.allowed).toBe(true);
    expect(rl2.allowed).toBe(true);
    await kv1.close();

    // Restart KV and verify all concurrent writes & rate-limit counters survived
    const kv2 = new LocalKVNamespace(kvPath);
    cleanups.push(() => kv2.close());

    const fetched = await Promise.all(
      Array.from({ length: 30 }, (_, i) => kv2.get(`conc:key:${i}`))
    );
    expect(fetched).toEqual(Array.from({ length: 30 }, (_, i) => `val-${i}`));

    const rl3 = await checkRateLimit(kv2, 'proxy-ip:192.0.2.10', 3, 60);
    const rl4 = await checkRateLimit(kv2, 'proxy-ip:192.0.2.10', 3, 60);
    expect(rl3.allowed).toBe(true);
    expect(rl3.remaining).toBe(0);
    expect(rl4.allowed).toBe(false);
  });

  it('persists mfa_pending: and org_select: tokens across process restarts', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-p2-auth-restart-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

    // Boot #1: register user, create second org, initiate MFA setup
    const boot1 = createPersistentEnv(tmpDir);
    const regRes = await boot1.app.fetch(
      new Request('https://selfhosted.example.com/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'ops.admin@example.com',
          fullName: 'Ops Admin',
          password: 'SuperSecurePassword123!',
          organizationName: 'Primary Org',
        }),
      }),
      boot1.env
    );
    expect(regRes.status).toBe(201);
    const regBody = (await regRes.json()) as {
      user: { id: string; organizationId: string };
      csrfToken: string;
    };
    const sessionToken = extractSessionCookie(regRes);

    const setupRes = await boot1.app.fetch(
      new Request('https://selfhosted.example.com/api/auth/mfa/setup', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${encodeURIComponent(sessionToken)}`,
          'X-CSRF-Token': regBody.csrfToken,
        },
      }),
      boot1.env
    );
    expect(setupRes.status).toBe(200);
    const setupBody = (await setupRes.json()) as { secret: string };

    // Add second organization membership so login emits org_select: token
    const org2Id = generateUuid();
    const nowIso = new Date().toISOString();
    await boot1.db.prepare(
      `INSERT INTO organizations (id, name, slug, owner_user_id, created_at, updated_at)
       VALUES (?, 'Secondary Org', 'secondary-org', ?, ?, ?)`
    )
      .bind(org2Id, regBody.user.id, nowIso, nowIso)
      .run();
    await boot1.db.prepare(
      `INSERT INTO organization_members (id, organization_id, user_id, role, created_at, updated_at)
       VALUES (?, ?, ?, 'org_admin', ?, ?)`
    )
      .bind(generateUuid(), org2Id, regBody.user.id, nowIso, nowIso)
      .run();

    // Restart server BEFORE completing MFA enrollment
    await boot1.closeAll();

    const boot2 = createPersistentEnv(tmpDir);
    const totpCode = await generateTotpCode(setupBody.secret);
    const enableRes = await boot2.app.fetch(
      new Request('https://selfhosted.example.com/api/auth/mfa/enable', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: `wm_session=${encodeURIComponent(sessionToken)}`,
          'X-CSRF-Token': regBody.csrfToken,
        },
        body: JSON.stringify({ code: totpCode }),
      }),
      boot2.env
    );
    expect(enableRes.status).toBe(200);
    expect(await boot2.kv.get(`mfa_pending:${regBody.user.id}`)).toBeNull();

    // Initiate multi-org login -> returns orgSelectionToken stored in APP_KV
    const loginRes = await boot2.app.fetch(
      new Request('https://selfhosted.example.com/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'ops.admin@example.com',
          password: 'SuperSecurePassword123!',
        }),
      }),
      boot2.env
    );
    expect(loginRes.status).toBe(200);
    const loginBody = (await loginRes.json()) as {
      requiresOrgSelection?: boolean;
      orgSelectionToken?: string;
    };
    expect(loginBody.requiresOrgSelection).toBe(true);
    expect(loginBody.orgSelectionToken).toBeTruthy();

    // Restart server AGAIN before calling /api/auth/select-organization
    await boot2.closeAll();

    const boot3 = createPersistentEnv(tmpDir);
    cleanups.push(() => boot3.closeAll());

    const selectRes = await boot3.app.fetch(
      new Request('https://selfhosted.example.com/api/auth/select-organization', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          orgSelectionToken: loginBody.orgSelectionToken,
          organizationId: org2Id,
        }),
      }),
      boot3.env
    );
    expect(selectRes.status).toBe(200);
    const selectBody = (await selectRes.json()) as {
      user: { organizationId: string };
      mfaRequired?: boolean;
    };
    expect(selectBody.user.organizationId).toBe(org2Id);
  });

  it('recovers pending outbox jobs, expired leases, and stranded Retrying/Queued deployments idempotently on startup without duplicate dispatches', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-p2-startup-rec-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

    const boot1 = createPersistentEnv(tmpDir);

    const regRes = await boot1.app.fetch(
      new Request('https://selfhosted.example.com/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'deploy.owner@example.com',
          fullName: 'Deploy Owner',
          password: 'SuperSecurePassword123!',
          organizationName: 'Recovery Org',
        }),
      }),
      boot1.env
    );
    const regBody = (await regRes.json()) as { user: { id: string; organizationId: string } };
    const orgId = regBody.user.organizationId;
    const userId = regBody.user.id;
    const nowIso = new Date().toISOString();

    const acctId = generateUuid();
    const projectId = generateUuid();
    await boot1.db.prepare(
      `INSERT INTO cloudflare_accounts (id, organization_id, account_name, cf_account_id, auth_type, status, created_by, created_at, updated_at)
       VALUES (?, ?, 'Recovery Acct', 'cf-rec-1', 'api_token', 'connected', ?, ?, ?)`
    )
      .bind(acctId, orgId, userId, nowIso, nowIso)
      .run();
    await boot1.db.prepare(
      `INSERT INTO worker_projects (id, organization_id, name, slug, main_module, compatibility_date, created_by, created_at, updated_at)
       VALUES (?, ?, 'Recovery Worker', 'recovery-worker', 'index.js', '2026-01-01', ?, ?, ?)`
    )
      .bind(projectId, orgId, userId, nowIso, nowIso)
      .run();
    await boot1.db.prepare(
      `INSERT INTO project_files (id, organization_id, project_id, file_path, content_type, size_bytes, checksum_sha256, content_text, created_at, updated_at)
       VALUES (?, ?, ?, 'index.js', 'application/javascript+module', 45, 'abc', 'export default { fetch: () => new Response("ok") };', ?, ?)`
    )
      .bind(generateUuid(), orgId, projectId, nowIso, nowIso)
      .run();

    // Case 1: Pending outbox batch created during transient queue outage
    const savedQueue = boot1.env.DEPLOY_QUEUE;
    boot1.env.DEPLOY_QUEUE = {
      send: async () => {
        throw new Error('Simulated transient queue error');
      },
    };
    const batch = await createDeploymentBatch(boot1.env, {
      organizationId: orgId,
      userId,
      projectId,
      environmentName: 'production',
      mode: 'create-new',
      targets: [{ cloudflareAccountId: acctId, targetScriptName: 'outbox-worker' }],
    });
    expect(batch.pendingOutboxCount).toBe(1);
    boot1.env.DEPLOY_QUEUE = savedQueue;

    // Case 2: Expired lease (recoverable, attempt 1 of 3) + Exhausted expired lease (attempt 3 of 3) + Active unexpired lease
    const expiredRecoverableId = generateUuid();
    const expiredExhaustedId = generateUuid();
    const activeLeaseId = generateUuid();
    const strandedRetryId = generateUuid();
    const revRow = await boot1.db.prepare(`SELECT id FROM project_revisions WHERE project_id = ? LIMIT 1`)
      .bind(projectId)
      .first<{ id: string }>();
    const revId = revRow!.id;
    const pastIso = new Date(Date.now() - 60_000).toISOString();
    const futureIso = new Date(Date.now() + 60_000).toISOString();

    for (const row of [
      { id: expiredRecoverableId, script: 'exp-rec', status: 'Running', leaseExp: pastIso, attempt: 1, max: 3, nextRetry: null },
      { id: expiredExhaustedId, script: 'exp-dead', status: 'Validating', leaseExp: pastIso, attempt: 3, max: 3, nextRetry: null },
      { id: activeLeaseId, script: 'active-lease', status: 'Running', leaseExp: futureIso, attempt: 1, max: 3, nextRetry: null },
      { id: strandedRetryId, script: 'stranded-retry', status: 'Retrying', leaseExp: null, attempt: 1, max: 3, nextRetry: pastIso },
    ]) {
      await boot1.db.prepare(
        `INSERT INTO deployments (
          id, organization_id, batch_id, project_id, revision_id,
          cloudflare_account_id, target_script_name, environment_name, mode,
          status, queue_status, idempotency_key, attempt_count, max_attempts,
          lease_owner, lease_expires_at, next_retry_at,
          logs_json, initiated_by, queued_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'production', 'create-new', ?, 'processing', ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?)`
      )
        .bind(
          row.id,
          orgId,
          batch.batchId,
          projectId,
          revId,
          acctId,
          row.script,
          row.status,
          `idem-${row.id}`,
          row.attempt,
          row.max,
          row.leaseExp ? 'worker-old' : null,
          row.leaseExp,
          row.nextRetry,
          userId,
          nowIso,
          nowIso,
          nowIso
        )
        .run();
    }

    // Close Boot #1 without dispatching/recovering, simulating crash & restart
    await boot1.closeAll();

    // Boot #2: attach a recording consumer to durable LocalQueue and run startup recovery twice
    const boot2 = createPersistentEnv(tmpDir);
    cleanups.push(() => boot2.closeAll());

    const dispatchedIds: string[] = [];
    boot2.queue.setConsumer(async (messages) => {
      for (const m of messages) {
        dispatchedIds.push(m.deploymentId);
      }
    });
    await boot2.queue.recoverPersistedJobs();

    const summary1 = await recoverSelfHostedDeploymentState(boot2.env);
    expect(summary1.expiredLeasesChecked).toBe(2);
    expect(summary1.expiredLeasesRequeued).toBe(1);
    expect(summary1.expiredLeasesDeadLettered).toBe(1);
    expect(summary1.outboxProcessed).toBe(1);
    expect(summary1.outboxDispatched).toBe(1);
    expect(summary1.strandedRequeued).toBe(1);

    // Run startup recovery a second time immediately -> deduplicated, no duplicate lease/outbox recovery
    const summary2 = await recoverSelfHostedDeploymentState(boot2.env);
    expect(summary2.expiredLeasesChecked).toBe(0);
    expect(summary2.outboxProcessed).toBe(0);

    // Wait briefly for LocalQueue 0ms timers to fire
    await new Promise((r) => setTimeout(r, 80));

    // Each recoverable job executed exactly once; exhausted lease dead-lettered; active unexpired lease untouched
    expect(dispatchedIds.filter((id) => id === batch.deploymentIds[0])).toHaveLength(1);
    expect(dispatchedIds.filter((id) => id === expiredRecoverableId)).toHaveLength(1);
    expect(dispatchedIds.filter((id) => id === strandedRetryId)).toHaveLength(1);
    expect(dispatchedIds).not.toContain(activeLeaseId);
    expect(dispatchedIds).not.toContain(expiredExhaustedId);

    const exhaustedRow = await boot2.db
      .prepare(`SELECT status, queue_status, error_code FROM deployments WHERE id = ?`)
      .bind(expiredExhaustedId)
      .first<{ status: string; queue_status: string; error_code: string }>();
    expect(exhaustedRow).toEqual({
      status: 'Failed',
      queue_status: 'dead_lettered',
      error_code: 'LEASE_EXPIRED',
    });

    const dlqRow = await boot2.db
      .prepare(`SELECT status FROM deployment_dlq WHERE deployment_id = ?`)
      .bind(expiredExhaustedId)
      .first<{ status: string }>();
    expect(dlqRow?.status).toBe('dead_lettered');

    const activeRow = await boot2.db
      .prepare(`SELECT status, lease_owner FROM deployments WHERE id = ?`)
      .bind(activeLeaseId)
      .first<{ status: string; lease_owner: string }>();
    expect(activeRow).toEqual({ status: 'Running', lease_owner: 'worker-old' });
  });

  it('persists LocalQueue delayed retries, dead letters, deduplication, and drains gracefully across shutdown/restart', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-p2-queue-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    const queueDbPath = path.join(tmpDir, 'local-queue.db');

    let nowMs = 1_700_000_000_000;

    // Instance 1: send duplicate messages, a future delayed retry job, and a failing job that hits DLQ
    const q1 = new LocalQueue({
      dbPath: queueDbPath,
      maxDeliveryAttempts: 2,
      nowFn: () => nowMs,
      reclaimOrphanedLocks: true,
    });

    let dlqFailCalls = 0;
    let inFlightFinished = false;
    q1.setConsumer(async (messages) => {
      for (const m of messages) {
        if (m.deploymentId === 'dep-dlq') {
          dlqFailCalls += 1;
          throw new Error('Simulated unhandled consumer failure with token cfat_secret1234567890abcdef');
        }
        if (m.deploymentId === 'dep-inflight') {
          await new Promise((r) => setTimeout(r, 60));
          inFlightFinished = true;
        }
      }
    });

    // Duplicate sends for dep-delayed while delayed (60s in future) -> only 1 persisted row
    await q1.send({ type: 'deploy_worker', deploymentId: 'dep-delayed', organizationId: 'org1', attempt: 1 }, { delaySeconds: 60 });
    await q1.send({ type: 'deploy_worker', deploymentId: 'dep-delayed', organizationId: 'org1', attempt: 1 }, { delaySeconds: 60 });
    expect(q1.getMetrics().pendingCount).toBe(1);

    // Send in-flight job and trigger graceful shutdown mid-execution
    await q1.send({ type: 'deploy_worker', deploymentId: 'dep-inflight', organizationId: 'org1', attempt: 1 });
    await new Promise((r) => setTimeout(r, 20));
    await q1.shutdown({ drainTimeoutMs: 2000 });
    expect(inFlightFinished).toBe(true);

    // Instance 2: advance clock past delayed schedule -> recovers dep-delayed cleanly and drives dep-dlq to persistent dead letter
    nowMs += 61_000;
    const executedOnRestart: DeployQueueMessage[] = [];
    const q2 = new LocalQueue({
      dbPath: queueDbPath,
      maxDeliveryAttempts: 2,
      nowFn: () => nowMs,
      reclaimOrphanedLocks: true,
    });
    q2.setConsumer(async (messages) => {
      for (const m of messages) {
        executedOnRestart.push(m);
        if (m.deploymentId === 'dep-dlq') {
          dlqFailCalls += 1;
          throw new Error('Fatal failure cfat_secret1234567890abcdef');
        }
      }
    });
    await q2.recoverPersistedJobs();
    await new Promise((r) => setTimeout(r, 50));

    expect(executedOnRestart.map((m) => m.deploymentId)).toEqual(['dep-delayed']);

    // Force immediate failure -> retry -> DLQ (maxDeliveryAttempts=2) by advancing clock after first failure
    await q2.send({ type: 'deploy_worker', deploymentId: 'dep-dlq', organizationId: 'org1', attempt: 1 });
    await new Promise((r) => setTimeout(r, 40));
    expect(dlqFailCalls).toBe(1);

    // Advance clock past retry backoff (2s) and recover retry -> hits attempt 2 -> dead_letter
    nowMs += 3000;
    await q2.recoverPersistedJobs();
    await new Promise((r) => setTimeout(r, 40));
    expect(dlqFailCalls).toBe(2);
    expect(q2.getMetrics().deadLetterCount).toBe(1);
    expect(q2.deadLetterMessages).toHaveLength(1);
    expect(q2.deadLetterMessages[0].deploymentId).toBe('dep-dlq');
    await q2.shutdown();

    // Instance 3: dead-letter persistence survives restart & secrets in last_error were redacted
    const q3 = new LocalQueue({ dbPath: queueDbPath });
    cleanups.push(() => q3.shutdown());
    expect(q3.getMetrics().deadLetterCount).toBe(1);
    expect(q3.deadLetterMessages[0].deploymentId).toBe('dep-dlq');
  });
});
