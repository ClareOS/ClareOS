import { afterEach, describe, expect, it } from 'vitest';
import type { D1DatabaseLike, D1PreparedStatementLike } from '../src/worker/types';
import { createTestEnv, registerTestUser } from './test-harness';

describe('F-04 & F-05: Deployment Idempotency, 409 Conflict & Atomic DB.batch / Transactional Outbox', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  function createCfVerifyFetch(): typeof fetch {
    return async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.endsWith('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok', status: 'active' } }));
      }
      const m = url.match(/\/accounts\/([a-f0-9]{32})$/);
      if (m) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { id: m[1], name: `Acct-${m[1].slice(0, 4)}` } })
        );
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
    };
  }

  async function setupProjectAndAccounts(ctx: ReturnType<typeof createTestEnv>) {
    const user = await registerTestUser(ctx.app, ctx.env);
    const connectAcct = async (name: string, cfAccountId: string) => {
      const res = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/accounts/token', {
          method: 'POST',
          headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ accountName: name, cfAccountId, apiToken: 'valid-cf-token-123456789012345' }),
        }),
        ctx.env
      );
      const data = (await res.json()) as { account: { id: string } };
      return data.account.id;
    };

    const acctA = await connectAcct('Account A', 'a'.repeat(32));
    const acctB = await connectAcct('Account B', 'b'.repeat(32));

    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'atomic-deploy-project' }),
      }),
      ctx.env
    );
    const proj = (await projRes.json()) as { id: string };
    return { user, acctA, acctB, projectId: proj.id };
  }

  it('F-04.1 rejects LIKE wildcard keys, prevents prefix collisions, returns 409 on payload mismatch, and replays reordered identical targets', async () => {
    const ctx = createTestEnv(createCfVerifyFetch());
    cleanups.push(ctx.cleanup);
    const { user, acctA, acctB, projectId } = await setupProjectAndAccounts(ctx);

    // 1. Wildcard / invalid idempotency keys rejected with 400
    for (const badKey of ['%', 'batch_%', 'key with spaces', 'abc$def']) {
      const badRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/deployments', {
          method: 'POST',
          headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            projectId,
            environmentName: 'production',
            mode: 'update-existing',
            batchIdempotencyKey: badKey,
            targets: [{ cloudflareAccountId: acctA, targetScriptName: 'worker-a' }],
          }),
        }),
        ctx.env
      );
      expect(badRes.status).toBe(400);
    }

    // 2. Prefix test: batch-10 must NOT collide with batch-1 (old LIKE 'batch-1:%' edge or reverse)
    const first10Res = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          projectId,
          environmentName: 'production',
          mode: 'update-existing',
          batchIdempotencyKey: 'batch-10',
          targets: [{ cloudflareAccountId: acctA, targetScriptName: 'worker-ten' }],
        }),
      }),
      ctx.env
    );
    expect(first10Res.status).toBe(202);
    const batch10 = (await first10Res.json()) as { batchId: string };

    const first1Res = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          projectId,
          environmentName: 'production',
          mode: 'update-existing',
          batchIdempotencyKey: 'batch-1',
          targets: [
            { cloudflareAccountId: acctA, targetScriptName: 'worker-a' },
            { cloudflareAccountId: acctB, targetScriptName: 'worker-b' },
          ],
        }),
      }),
      ctx.env
    );
    expect(first1Res.status).toBe(202);
    const batch1 = (await first1Res.json()) as { batchId: string; deploymentIds: string[] };
    expect(batch1.batchId).not.toBe(batch10.batchId);

    // 3. Replay with reordered identical targets returns 200 idempotentReplay: true with same batchId
    const replayRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          projectId,
          environmentName: 'production',
          mode: 'update-existing',
          batchIdempotencyKey: 'batch-1',
          targets: [
            { cloudflareAccountId: acctB, targetScriptName: 'worker-b' },
            { cloudflareAccountId: acctA, targetScriptName: 'worker-a' },
          ],
        }),
      }),
      ctx.env
    );
    expect(replayRes.status).toBe(200);
    const replayJson = (await replayRes.json()) as { batchId: string; deploymentIds: string[]; idempotentReplay: boolean };
    expect(replayJson.idempotentReplay).toBe(true);
    expect(replayJson.batchId).toBe(batch1.batchId);
    expect(replayJson.deploymentIds).toEqual(batch1.deploymentIds);

    // 4. Reusing 'batch-1' with DIFFERENT payload returns 409 Conflict
    const conflictRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          projectId,
          environmentName: 'staging',
          mode: 'update-existing',
          batchIdempotencyKey: 'batch-1',
          targets: [
            { cloudflareAccountId: acctA, targetScriptName: 'worker-a' },
            { cloudflareAccountId: acctB, targetScriptName: 'worker-b' },
          ],
        }),
      }),
      ctx.env
    );
    expect(conflictRes.status).toBe(409);

    // 5. Duplicate targets within a single batch rejected cleanly with 400
    const dupTargetRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          projectId,
          environmentName: 'production',
          mode: 'update-existing',
          targets: [
            { cloudflareAccountId: acctA, targetScriptName: 'same-script' },
            { cloudflareAccountId: acctA, targetScriptName: 'same-script' },
          ],
        }),
      }),
      ctx.env
    );
    expect(dupTargetRes.status).toBe(400);
  });

  it('F-04.2 serializes concurrent identical idempotent batch requests into exactly one batch', async () => {
    const ctx = createTestEnv(createCfVerifyFetch());
    cleanups.push(ctx.cleanup);
    const { user, acctA, acctB, projectId } = await setupProjectAndAccounts(ctx);

    const payload = JSON.stringify({
      projectId,
      environmentName: 'production',
      mode: 'create-new',
      batchIdempotencyKey: 'concurrent-key-999',
      targets: [
        { cloudflareAccountId: acctA, targetScriptName: 'edge-one' },
        { cloudflareAccountId: acctB, targetScriptName: 'edge-two' },
      ],
    });

    const responses = await Promise.all(
      Array.from({ length: 5 }).map(() =>
        ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/deployments', {
            method: 'POST',
            headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
            body: payload,
          }),
          ctx.env
        )
      )
    );

    const statuses = responses.map((r) => r.status);
    expect(statuses.every((s) => s === 202 || s === 200)).toBe(true);
    const bodies = await Promise.all(responses.map((r) => r.json() as Promise<{ batchId: string }>));
    const uniqueBatchIds = new Set(bodies.map((b) => b.batchId));
    expect(uniqueBatchIds.size).toBe(1);

    const batchCount = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM deployment_batches WHERE organization_id = ?`
    )
      .bind(user.user.organizationId)
      .first<{ cnt: number }>();
    expect(batchCount?.cnt).toBe(1);
  });

  it('F-05.1 rolls back deployment_batches, deployments, outbox, and orphan revisions atomically if DB.batch fails', async () => {
    const ctx = createTestEnv(createCfVerifyFetch());
    cleanups.push(ctx.cleanup);
    const { user, acctA, acctB, projectId } = await setupProjectAndAccounts(ctx);

    // Wrap DB so batch() runs partial statements inside a transaction that throws midway
    const realDb = ctx.env.DB;
    const faultDb: D1DatabaseLike = {
      prepare: (q: string) => realDb.prepare(q),
      exec: (q: string) => realDb.exec(q),
      batch: async <T = unknown>(stmts: D1PreparedStatementLike[]) => {
        // Inject a failing SQL statement at the end of batch() to verify full D1 transaction rollback
        const failingStmt = realDb.prepare(
          `INSERT INTO deployment_batches (id, organization_id) VALUES ('bad', 'bad')`
        );
        return (await realDb.batch<T>([...stmts, failingStmt])) as T[];
      },
    };
    ctx.env.DB = faultDb;

    const failedRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          projectId,
          environmentName: 'production',
          mode: 'create-new',
          batchIdempotencyKey: 'rollback-on-failure',
          targets: [
            { cloudflareAccountId: acctA, targetScriptName: 'edge-rollback-a' },
            { cloudflareAccountId: acctB, targetScriptName: 'edge-rollback-b' },
          ],
        }),
      }),
      ctx.env
    );
    expect(failedRes.status).toBe(400);

    // Zero partial batches, zero deployments, zero outbox, zero idempotency records, zero orphan revisions!
    const batches = await realDb.prepare(`SELECT COUNT(*) AS cnt FROM deployment_batches`).first<{ cnt: number }>();
    const jobs = await realDb.prepare(`SELECT COUNT(*) AS cnt FROM deployments`).first<{ cnt: number }>();
    const outbox = await realDb.prepare(`SELECT COUNT(*) AS cnt FROM deployment_outbox`).first<{ cnt: number }>();
    const idem = await realDb.prepare(`SELECT COUNT(*) AS cnt FROM deployment_idempotency`).first<{ cnt: number }>();
    const revs = await realDb.prepare(`SELECT COUNT(*) AS cnt FROM project_revisions`).first<{ cnt: number }>();

    expect(batches?.cnt).toBe(0);
    expect(jobs?.cnt).toBe(0);
    expect(outbox?.cnt).toBe(0);
    expect(idem?.cnt).toBe(0);
    expect(revs?.cnt).toBe(0);
  });

  it('F-05.2 recovers pending outbox dispatches after transient DEPLOY_QUEUE outage without creating duplicate batches', async () => {
    const ctx = createTestEnv(createCfVerifyFetch());
    cleanups.push(ctx.cleanup);
    const { user, acctA, acctB, projectId } = await setupProjectAndAccounts(ctx);

    let failQueue = true;
    const realQueue = ctx.queue;
    ctx.env.DEPLOY_QUEUE = {
      send: async (msg, opts) => {
        if (failQueue) {
          throw new Error('Simulated Cloudflare Queues 503 outage');
        }
        return realQueue.send(msg, opts);
      },
    };

    const res = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          projectId,
          environmentName: 'production',
          mode: 'create-new',
          batchIdempotencyKey: 'outbox-recovery-1',
          targets: [
            { cloudflareAccountId: acctA, targetScriptName: 'edge-outbox-a' },
            { cloudflareAccountId: acctB, targetScriptName: 'edge-outbox-b' },
          ],
        }),
      }),
      ctx.env
    );
    expect(res.status).toBe(202);
    const body = (await res.json()) as { batchId: string; pendingOutboxCount?: number };
    expect(body.pendingOutboxCount).toBe(2);
    expect(realQueue.messages).toHaveLength(0);

    const pendingBefore = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM deployment_outbox WHERE batch_id = ? AND status = 'pending'`
    )
      .bind(body.batchId)
      .first<{ cnt: number }>();
    expect(pendingBefore?.cnt).toBe(2);

    // Queue comes back online; operator or scheduled cron recovers outbox
    failQueue = false;
    const recoverRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments/outbox/recover', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}` },
      }),
      ctx.env
    );
    expect(recoverRes.status).toBe(200);
    const recoverJson = (await recoverRes.json()) as { processed: number; dispatched: number; failed: number };
    expect(recoverJson.processed).toBe(2);
    expect(recoverJson.dispatched).toBe(2);
    expect(recoverJson.failed).toBe(0);
    expect(realQueue.messages).toHaveLength(2);

    const pendingAfter = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM deployment_outbox WHERE batch_id = ? AND status = 'dispatched'`
    )
      .bind(body.batchId)
      .first<{ cnt: number }>();
    expect(pendingAfter?.cnt).toBe(2);
  });
});
