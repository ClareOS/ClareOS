import JSZip from 'jszip';
import { afterEach, describe, expect, it } from 'vitest';
import { LocalD1Database } from '../src/runtime/d1-sqlite';
import { encryptSecret, generateUuid, hmacSha256Hex } from '../src/worker/crypto';
import {
  ensureD1SchemaBootstrapped,
  getSchemaMigrationStatus,
  REQUIRED_MIGRATIONS,
} from '../src/worker/d1-bootstrap';
import { handleQueueBatch, handleScheduledSync, runScheduledSyncTasks } from '../src/worker/index';
import {
  evaluateActiveCanaryRollouts,
  evaluateCanaryHealth,
  startCanaryRollout,
  updateCanaryRollout,
} from '../src/worker/services/canary';
import {
  createDeploymentBatch,
  dispatchDeploymentJob,
  getDeploymentQueueHealth,
  runDeploymentPreflight,
} from '../src/worker/services/deployment-engine';
import { createGitTrigger } from '../src/worker/services/git-deploy';
import {
  createProxyMapping,
  getProxyMappingDetails,
  runScheduledProxyHealthChecks,
  testProxyMapping,
} from '../src/worker/services/proxy-service';
import { createTestEnv, registerTestUser } from './test-harness';

describe('ClareOS Phase 1 Reliability & Stabilization Suite', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  async function verifyUserEmail(ctx: ReturnType<typeof createTestEnv>, userId: string) {
    const now = new Date().toISOString();
    await ctx.db
      .prepare(`UPDATE users SET email_verified = 1, email_verified_at = ? WHERE id = ?`)
      .bind(now, userId)
      .run();
  }

  async function insertConnectedAccount(
    ctx: ReturnType<typeof createTestEnv>,
    orgId: string,
    cfAccountId = 'cf-acct-p1-1111',
    name = 'Phase1 Account'
  ) {
    const enc = await encryptSecret('cfut_phase1_mock_token_1234567890', ctx.env.ENCRYPTION_KEY!);
    const accountId = generateUuid();
    const now = new Date().toISOString();
    await ctx.db
      .prepare(
        `INSERT INTO cloudflare_accounts (
          id, organization_id, account_name, cf_account_id, auth_type,
          encrypted_api_token, api_token_iv, key_version, status, workers_dev_subdomain,
          created_at, updated_at
        ) VALUES (?, ?, ?, ?, 'api_token', ?, ?, 'v1', 'connected', 'phase1-sub', ?, ?)`
      )
      .bind(accountId, orgId, name, cfAccountId, enc.ciphertext, enc.iv, now, now)
      .run();
    return accountId;
  }

  async function buildZipBuffer(files: Record<string, string>): Promise<Uint8Array> {
    const zip = new JSZip();
    for (const [p, content] of Object.entries(files)) {
      zip.file(`repo-root-sha/${p}`, content);
    }
    return zip.generateAsync({ type: 'uint8array' });
  }

  it('1B: aligns queue dispatch modes, preflight status, and poison-message handling', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    ctx.env.fetchImpl = async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/workers/scripts/queue-test-worker/versions')) {
        return new Response(
          JSON.stringify({ success: true, result: { id: 'ver-q-1' } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/workers/scripts/queue-test-worker/deployments')) {
        return new Response(
          JSON.stringify({ success: true, result: { id: 'dep-q-1' } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/workers/scripts/queue-test-worker')) {
        return new Response(
          JSON.stringify({ success: true, result: { id: 'queue-test-worker', etag: 'etag-q-1' } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response(JSON.stringify({ success: true, result: [] }), { status: 200 });
    };

    const admin = await registerTestUser(ctx.app, ctx.env);
    await verifyUserEmail(ctx, admin.user.id);
    const accountId = await insertConnectedAccount(ctx, admin.user.organizationId);

    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${admin.sessionToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          name: 'queue-test-worker',
          mainModule: 'index.js',
          initialCode: 'export default { fetch() { return new Response("ok"); } };',
        }),
      }),
      ctx.env
    );
    expect(projRes.status).toBe(201);
    const createdProject = (await projRes.json()) as { id: string };

    // 1. Durable queue bound in production -> pass
    ctx.env.ENVIRONMENT = 'production';
    ctx.env.ALLOW_NON_DURABLE_QUEUE = 'false';
    const durableHealth = await getDeploymentQueueHealth(ctx.env);
    expect(durableHealth.mode).toBe('durable');
    expect(durableHealth.durable).toBe(true);
    const durablePreflight = await runDeploymentPreflight(ctx.env, {
      organizationId: admin.user.organizationId,
      projectId: createdProject.id,
      accountIds: [accountId],
    });
    expect(durablePreflight.checks.find((c) => c.id === 'runtime-queue')?.status).toBe('pass');

    // 2. Unbound DEPLOY_QUEUE + ALLOW_NON_DURABLE_QUEUE=true -> non_durable + preflight warn
    const savedQueue = ctx.env.DEPLOY_QUEUE;
    ctx.env.DEPLOY_QUEUE = undefined;
    ctx.env.ALLOW_NON_DURABLE_QUEUE = 'true';
    const nonDurableHealth = await getDeploymentQueueHealth(ctx.env);
    expect(nonDurableHealth.mode).toBe('non_durable');
    expect(nonDurableHealth.durable).toBe(false);
    const nonDurablePreflight = await runDeploymentPreflight(ctx.env, {
      organizationId: admin.user.organizationId,
      projectId: createdProject.id,
      accountIds: [accountId],
    });
    expect(nonDurablePreflight.checks.find((c) => c.id === 'runtime-queue')?.status).toBe('warn');

    // 3. Unbound DEPLOY_QUEUE + ALLOW_NON_DURABLE_QUEUE=false in production -> misconfigured + preflight fail
    ctx.env.ALLOW_NON_DURABLE_QUEUE = 'false';
    const misconfiguredHealth = await getDeploymentQueueHealth(ctx.env);
    expect(misconfiguredHealth.mode).toBe('misconfigured');
    const misconfiguredPreflight = await runDeploymentPreflight(ctx.env, {
      organizationId: admin.user.organizationId,
      projectId: createdProject.id,
      accountIds: [accountId],
    });
    expect(misconfiguredPreflight.checks.find((c) => c.id === 'runtime-queue')?.status).toBe('fail');
    expect(misconfiguredPreflight.ready).toBe(false);

    // Dispatch fails closed and keeps outbox pending_dispatch
    const batch = await createDeploymentBatch(ctx.env, {
      organizationId: admin.user.organizationId,
      userId: admin.user.id,
      projectId: createdProject.id,
      environmentName: 'production',
      mode: 'create-new',
      targets: [{ cloudflareAccountId: accountId, targetScriptName: 'queue-test-worker' }],
    });
    await expect(
      dispatchDeploymentJob(ctx.env, {
        type: 'deploy_worker',
        deploymentId: batch.deploymentIds[0],
        batchId: batch.batchId,
        organizationId: admin.user.organizationId,
        attempt: 1,
      })
    ).rejects.toThrow(/DEPLOY_QUEUE/i);
    const depRow = await ctx.db
      .prepare(`SELECT queue_status, status FROM deployments WHERE batch_id = ?`)
      .bind(batch.batchId)
      .first<{ queue_status: string; status: string }>();
    expect(depRow?.queue_status).toBe('queued');
    expect(depRow?.status).toBe('Queued');

    const outboxRow = await ctx.db
      .prepare(`SELECT status, last_error FROM deployment_outbox WHERE batch_id = ?`)
      .bind(batch.batchId)
      .first<{ status: string; last_error: string | null }>();
    expect(outboxRow?.status).toBe('pending');

    // 4. handleQueueBatch safely acks poison messages without crashing
    ctx.env.DEPLOY_QUEUE = savedQueue;
    let poisonAcked = false;
    let poisonRetried = false;
    await handleQueueBatch(
      {
        messages: [
          {
            body: { invalid: true } as unknown as never,
            ack: () => {
              poisonAcked = true;
            },
            retry: () => {
              poisonRetried = true;
            },
          },
        ],
      },
      ctx.env
    );
    expect(poisonAcked).toBe(true);
    expect(poisonRetried).toBe(false);
  });

  it('1C: syncs real commit zipball, preserves manual files, decrypts per-trigger token, and aborts cleanly on failure', async () => {
    const alertPayloads: Array<{ eventType: string; title: string; summary: string }> = [];
    const seenAuthHeaders: Array<string | null> = [];
    let zipMode: 'valid' | 'fail_500' = 'valid';

    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    ctx.env.dnsLookup = async () => [{ address: '140.82.121.6', family: 4 }];
    ctx.env.fetchImpl = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === 'https://alerts.example.com/git-hook') {
        const parsed = JSON.parse(String(init?.body || '{}')) as {
          eventType: string;
          title: string;
          summary: string;
        };
        alertPayloads.push(parsed);
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url.startsWith('https://api.github.com/repos/clareos/edge-app/zipball/')) {
        const headers = new Headers(init?.headers);
        seenAuthHeaders.push(headers.get('Authorization'));
        if (zipMode === 'fail_500') {
          return new Response('Upstream GitHub failure', { status: 500 });
        }
        const buf = await buildZipBuffer({
          'index.js': 'export default { fetch() { return new Response("from-commit-sha-2"); } };',
          'helper.js': 'export const VERSION = 2;',
        });
        return new Response(buf, { status: 200 });
      }
      if (url.includes('/workers/scripts/git-sync-worker/versions')) {
        return new Response(JSON.stringify({ success: true, result: { id: 'ver-git-2' } }), { status: 200 });
      }
      if (url.includes('/workers/scripts/git-sync-worker/deployments')) {
        return new Response(JSON.stringify({ success: true, result: { id: 'dep-git-2' } }), { status: 200 });
      }
      if (url.includes('/workers/scripts/git-sync-worker')) {
        return new Response(
          JSON.stringify({ success: true, result: { id: 'git-sync-worker', etag: 'etag-git-2' } }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ success: true, result: [] }), { status: 200 });
    };

    const admin = await registerTestUser(ctx.app, ctx.env);
    await verifyUserEmail(ctx, admin.user.id);
    const accountId = await insertConnectedAccount(ctx, admin.user.organizationId);

    const alertRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/observability/alerts', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${admin.sessionToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          name: 'Git Alerts',
          provider: 'webhook',
          targetUrl: 'https://alerts.example.com/git-hook',
          events: ['git.sync_failed', 'git.deploy_triggered'],
        }),
      }),
      ctx.env
    );
    expect(alertRes.status).toBe(201);

    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${admin.sessionToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          name: 'git-sync-worker',
          mainModule: 'index.js',
          initialCode: 'export default { fetch() { return new Response("initial"); } };',
        }),
      }),
      ctx.env
    );
    expect(projRes.status).toBe(201);
    const { id: projectId } = (await projRes.json()) as { id: string };

    // Add a manual file via project file API
    const manualFileRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${projectId}/files`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${admin.sessionToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          filePath: 'manual-config.json',
          contentText: '{"keep":true}',
          contentType: 'application/json',
        }),
      }),
      ctx.env
    );
    expect(manualFileRes.status).toBe(201);

    const initialProj = await ctx.db
      .prepare(`SELECT current_revision_id FROM worker_projects WHERE id = ?`)
      .bind(projectId)
      .first<{ current_revision_id: string }>();

    // Add a stale git-managed file that should be pruned on next push
    const now = new Date().toISOString();
    await ctx.db
      .prepare(
        `INSERT INTO project_files (id, project_id, organization_id, file_path, content_type, size_bytes, checksum_sha256, content_text, managed_source, created_at, updated_at)
         VALUES (?, ?, ?, 'old-git-file.js', 'application/javascript+module', 25, 'stale', 'export const stale = true;', 'git', ?, ?)`
      )
      .bind(generateUuid(), projectId, admin.user.organizationId, now, now)
      .run();

    const created = await createGitTrigger(ctx.env, {
      organizationId: admin.user.organizationId,
      userId: admin.user.id,
      projectId,
      repoFullName: 'clareos/edge-app',
      branchPattern: 'main',
      targetAccountIds: [accountId],
      githubToken: 'ghp_super_secret_repo_token_123456',
    });
    expect(created.trigger).not.toBeNull();
    const trigger = created.trigger!;

    // Verify encrypted trigger token is never exposed in API list
    const listTriggersRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/git/triggers', {
        headers: { Authorization: `Bearer ${admin.sessionToken}` },
      }),
      ctx.env
    );
    const listTriggersText = await listTriggersRes.text();
    expect(listTriggersText).not.toContain('ghp_super_secret_repo_token_123456');
    const parsedTriggers = JSON.parse(listTriggersText) as {
      triggers: Array<{ githubTokenConfigured: boolean }>;
    };
    expect(parsedTriggers.triggers[0].githubTokenConfigured).toBe(true);

    // 1. Valid push webhook syncs commit zipball, updates index.js + helper.js, prunes old-git-file.js, keeps manual-config.json
    const payload1 = JSON.stringify({
      ref: 'refs/heads/main',
      after: 'commitsha111111',
      repository: { full_name: 'clareos/edge-app' },
      head_commit: { id: 'commitsha111111', message: 'feat: commit 1' },
      pusher: { name: 'dev-user' },
    });
    const sig1 = await hmacSha256Hex(created.webhookSecret, payload1);
    const hook1 = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/webhooks/git/${trigger.webhookToken}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-GitHub-Event': 'push',
          'X-GitHub-Delivery': 'deliv-git-1',
          'X-Hub-Signature-256': `sha256=${sig1}`,
        },
        body: payload1,
      }),
      ctx.env
    );
    expect(hook1.status).toBe(202);
    expect(seenAuthHeaders[0]).toBe('Bearer ghp_super_secret_repo_token_123456');

    const filesAfterSync = await ctx.db
      .prepare(`SELECT file_path, content_text, managed_source FROM project_files WHERE project_id = ?`)
      .bind(projectId)
      .all<{ file_path: string; content_text: string; managed_source: string }>();
    const byPath = new Map(filesAfterSync.results.map((r) => [r.file_path, r]));
    expect(byPath.get('index.js')?.content_text).toContain('from-commit-sha-2');
    expect(byPath.get('index.js')?.managed_source).toBe('git');
    expect(byPath.get('helper.js')?.managed_source).toBe('git');
    expect(byPath.has('old-git-file.js')).toBe(false);
    expect(byPath.get('manual-config.json')?.content_text).toBe('{"keep":true}');
    expect(byPath.get('manual-config.json')?.managed_source).toBe('manual');

    const updatedProject = await ctx.db
      .prepare(`SELECT current_revision_id FROM worker_projects WHERE id = ?`)
      .bind(projectId)
      .first<{ current_revision_id: string }>();
    expect(updatedProject?.current_revision_id).not.toBe(initialProj?.current_revision_id);

    const delivery1 = await ctx.db
      .prepare(`SELECT status, synced_files_count, revision_id FROM git_webhook_deliveries WHERE delivery_id = 'deliv-git-1'`)
      .first<{ status: string; synced_files_count: number; revision_id: string }>();
    expect(delivery1?.status).toBe('triggered');
    expect(delivery1?.synced_files_count).toBe(2);
    expect(delivery1?.revision_id).toBe(updatedProject?.current_revision_id);

    // 2. Zipball failure aborts deployment without corrupting active snapshot & emits git.sync_failed
    zipMode = 'fail_500';
    const payload2 = JSON.stringify({
      ref: 'refs/heads/main',
      after: 'commitsha222222',
      repository: { full_name: 'clareos/edge-app' },
      head_commit: { id: 'commitsha222222', message: 'broken sync' },
      pusher: { name: 'dev-user' },
    });
    const sig2 = await hmacSha256Hex(created.webhookSecret, payload2);
    const hook2 = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/webhooks/git/${trigger.webhookToken}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-GitHub-Event': 'push',
          'X-GitHub-Delivery': 'deliv-git-2',
          'X-Hub-Signature-256': `sha256=${sig2}`,
        },
        body: payload2,
      }),
      ctx.env
    );
    expect(hook2.status).toBe(502);

    const projectAfterFail = await ctx.db
      .prepare(`SELECT current_revision_id FROM worker_projects WHERE id = ?`)
      .bind(projectId)
      .first<{ current_revision_id: string }>();
    expect(projectAfterFail?.current_revision_id).toBe(updatedProject?.current_revision_id);

    const triggerAfterFail = await ctx.db
      .prepare(`SELECT last_sync_status, last_sync_error FROM project_git_triggers WHERE id = ?`)
      .bind(trigger.id)
      .first<{ last_sync_status: string; last_sync_error: string }>();
    expect(triggerAfterFail?.last_sync_status).toBe('failed');
    expect(triggerAfterFail?.last_sync_error).not.toContain('ghp_super_secret_repo_token_123456');

    expect(alertPayloads.some((a) => a.eventType === 'git.sync_failed')).toBe(true);
  });

  it('1D: evaluates active Canary rollouts via scheduler with min-sample guard, analytics outage fail-safe, alert deduplication, locking, and auto-rollback', async () => {
    const alertEvents: Array<{ eventType: string; severity: string }> = [];
    let analyticsRequests = 100;
    let analyticsErrors = 1;
    let analyticsOutage = false;
    const cfDeployCalls: Array<{ versions: Array<{ version_id: string; percentage: number }> }> = [];

    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    ctx.env.dnsLookup = async () => [{ address: '104.21.10.20', family: 4 }];
    ctx.env.fetchImpl = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === 'https://alerts.example.com/canary-hook') {
        const body = JSON.parse(String(init?.body || '{}')) as { eventType: string; severity: string };
        alertEvents.push(body);
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url.includes('/workers/scripts/canary-worker/deployments') && init?.method === 'POST') {
        const parsed = JSON.parse(String(init.body || '{}')) as {
          versions: Array<{ version_id: string; percentage: number }>;
        };
        cfDeployCalls.push(parsed);
        return new Response(
          JSON.stringify({ success: true, result: { id: `cf-dep-${cfDeployCalls.length}` } }),
          { status: 200 }
        );
      }
      if (url.includes('/graphql')) {
        if (analyticsOutage) {
          return new Response('GraphQL analytics unavailable', { status: 503 });
        }
        return new Response(
          JSON.stringify({
            data: {
              viewer: {
                accounts: [
                  {
                    workersInvocationsAdaptive: [
                      {
                        dimensions: { datetimeFiveMinutes: new Date().toISOString() },
                        sum: { requests: analyticsRequests, errors: analyticsErrors, subrequests: 0 },
                        quantiles: { cpuTimeP50: 1, cpuTimeP99: 3 },
                      },
                    ],
                  },
                ],
              },
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response(JSON.stringify({ success: true, result: [] }), { status: 200 });
    };

    const admin = await registerTestUser(ctx.app, ctx.env);
    await verifyUserEmail(ctx, admin.user.id);
    const accountId = await insertConnectedAccount(ctx, admin.user.organizationId);

    const alertRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/observability/alerts', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${admin.sessionToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          name: 'Canary Alerts',
          provider: 'webhook',
          targetUrl: 'https://alerts.example.com/canary-hook',
          events: ['canary.degraded', 'canary.recovered', 'canary.auto_rollback'],
        }),
      }),
      ctx.env
    );
    expect(alertRes.status).toBe(201);

    const rollout = await startCanaryRollout(ctx.env, {
      organizationId: admin.user.organizationId,
      userId: admin.user.id,
      cloudflareAccountId: accountId,
      scriptName: 'canary-worker',
      stableVersionId: 'ver-stable-1111',
      canaryVersionId: 'ver-canary-2222',
      canaryPercentage: 10,
      autoRollbackEnabled: true,
      errorThresholdPercent: 10,
    });

    // 1. Low sample count (5 requests, 100% errors) -> skippedLowSample, NO rollback
    analyticsRequests = 5;
    analyticsErrors = 5;
    const lowSampleRun = await evaluateActiveCanaryRollouts(ctx.env, { cooldownSeconds: 0 });
    expect(lowSampleRun.skippedLowSample).toBe(1);
    expect(lowSampleRun.rolledBack).toBe(0);

    // 2. Analytics outage -> insufficient_data, NO rollback
    analyticsOutage = true;
    const outageRun = await evaluateActiveCanaryRollouts(ctx.env, { cooldownSeconds: 0 });
    expect(outageRun.skippedLowSample).toBe(1);
    expect(outageRun.rolledBack).toBe(0);
    analyticsOutage = false;

    // 3. Degradation threshold (>= 5% and < 10% threshold) -> emits canary.degraded once, deduplicated on second run
    analyticsRequests = 100;
    analyticsErrors = 6;
    const degraded1 = await evaluateActiveCanaryRollouts(ctx.env, { cooldownSeconds: 0 });
    expect(degraded1.degraded).toBe(1);
    expect(alertEvents.filter((e) => e.eventType === 'canary.degraded')).toHaveLength(1);

    const degraded2 = await evaluateActiveCanaryRollouts(ctx.env, { cooldownSeconds: 0 });
    expect(degraded2.degraded).toBe(1);
    expect(alertEvents.filter((e) => e.eventType === 'canary.degraded')).toHaveLength(1);

    // 4. Recovery (< 5%) -> emits canary.recovered once
    analyticsRequests = 100;
    analyticsErrors = 1;
    const recoveredRun = await evaluateActiveCanaryRollouts(ctx.env, { cooldownSeconds: 0 });
    expect(recoveredRun.recovered).toBe(1);
    expect(alertEvents.filter((e) => e.eventType === 'canary.recovered')).toHaveLength(1);

    // 5. Concurrent lock contention -> skips locked rollout
    await ctx.db
      .prepare(`UPDATE worker_canary_rollouts SET evaluation_lock_id = 'other-worker', evaluation_lock_until = ? WHERE id = ?`)
      .bind(new Date(Date.now() + 60_000).toISOString(), rollout.id)
      .run();
    const lockedRun = await evaluateActiveCanaryRollouts(ctx.env, { cooldownSeconds: 0 });
    expect(lockedRun.checked).toBe(0);
    await ctx.db
      .prepare(`UPDATE worker_canary_rollouts SET evaluation_lock_id = NULL, evaluation_lock_until = NULL WHERE id = ?`)
      .bind(rollout.id)
      .run();

    // 6. Threshold breach (15% >= 10%) -> triggers auto-rollback via Cloudflare API + audit log with NULL actor_user_id
    analyticsRequests = 100;
    analyticsErrors = 15;
    const rollbackRun = await evaluateActiveCanaryRollouts(ctx.env, { cooldownSeconds: 0 });
    expect(rollbackRun.rolledBack).toBe(1);
    expect(alertEvents.filter((e) => e.eventType === 'canary.auto_rollback')).toHaveLength(1);

    const finalRollout = await ctx.db
      .prepare(`SELECT status, health_state, canary_percentage, evaluation_lock_id FROM worker_canary_rollouts WHERE id = ?`)
      .bind(rollout.id)
      .first<{ status: string; health_state: string; canary_percentage: number; evaluation_lock_id: string | null }>();
    expect(finalRollout?.status).toBe('rolled_back');
    expect(finalRollout?.health_state).toBe('rolled_back');
    expect(finalRollout?.canary_percentage).toBe(0);
    expect(finalRollout?.evaluation_lock_id).toBeNull();
    expect(cfDeployCalls[cfDeployCalls.length - 1].versions).toEqual([
      { version_id: 'ver-stable-1111', percentage: 100 },
    ]);

    const autoAudit = await ctx.db
      .prepare(`SELECT actor_user_id, action FROM audit_logs WHERE resource_id = ? AND action = 'canary.rollback'`)
      .bind(rollout.id)
      .first<{ actor_user_id: string | null; action: string }>();
    expect(autoAudit?.action).toBe('canary.rollback');
    expect(autoAudit?.actor_user_id).toBeNull();

    const resCheck = await evaluateCanaryHealth(ctx.env, {
      organizationId: admin.user.organizationId,
      rolloutId: rollout.id,
      simulatedErrorRate: 0,
    });
    expect(resCheck.healthState).toBe('healthy');
  });

  it('1E & 1F: performs 3-layer proxy diagnostics, classifies failures accurately, deduplicates alerts, and runs in handleScheduledSync', async () => {
    const alertEvents: Array<{ eventType: string; summary: string; details?: Record<string, unknown> }> = [];
    let dnsMode: 'ok' | 'nxdomain' = 'ok';
    let routeMode: 'present' | 'missing' = 'present';
    let edgeMode: 'ok' | 'tls_error' | 'http_502' = 'ok';
    let originMode: 'ok' | 'timeout' = 'ok';

    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    ctx.env.dnsLookup = async (hostname) => {
      if (hostname === 'api.phase1.example.com' && dnsMode === 'nxdomain') {
        throw new Error('ENOTFOUND api.phase1.example.com');
      }
      return [{ address: '104.21.55.66', family: 4 }];
    };

    ctx.env.fetchImpl = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === 'https://alerts.example.com/proxy-hook') {
        const body = JSON.parse(String(init?.body || '{}')) as {
          eventType: string;
          summary: string;
          details?: Record<string, unknown>;
        };
        alertEvents.push(body);
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url.includes('/zones/zone-p1') && url.endsWith('/workers/routes') && (!init?.method || init.method === 'GET')) {
        return new Response(
          JSON.stringify({
            success: true,
            result:
              routeMode === 'present'
                ? [{ id: 'route-p1', pattern: 'api.phase1.example.com/*', script: 'clareos-proxy' }]
                : [],
          }),
          { status: 200 }
        );
      }
      if (url.includes('/zones/zone-p1') && url.endsWith('/workers/routes') && init?.method === 'POST') {
        return new Response(
          JSON.stringify({ success: true, result: { id: 'route-p1', pattern: 'api.phase1.example.com/*', script: 'clareos-proxy' } }),
          { status: 200 }
        );
      }
      if (url.includes('/zones/zone-p1')) {
        return new Response(
          JSON.stringify({ success: true, result: { id: 'zone-p1', name: 'phase1.example.com', status: 'active' } }),
          { status: 200 }
        );
      }
      if (url.endsWith('/workers/subdomain')) {
        return new Response(
          JSON.stringify({ success: true, result: { subdomain: 'phase1-sub' } }),
          { status: 200 }
        );
      }
      if (url.endsWith('/workers/scripts/target-worker/subdomain')) {
        return new Response(
          JSON.stringify({ success: true, result: { enabled: true } }),
          { status: 200 }
        );
      }
      if (url.includes('/workers/scripts/clareos-proxy') && init?.method === 'PUT') {
        return new Response(JSON.stringify({ success: true, result: { id: 'clareos-proxy', etag: 'proxy-etag-1' } }), { status: 200 });
      }
      if (url.includes('/workers/scripts/')) {
        return new Response(JSON.stringify({ success: true, result: [] }), { status: 200 });
      }
      if (url.startsWith('https://target-worker.phase1-sub.workers.dev')) {
        if (originMode === 'timeout') {
          throw new Error('Request timed out after 8000ms');
        }
        return new Response(JSON.stringify({ ok: true, upstream: 'healthy' }), { status: 200 });
      }
      if (url.startsWith('https://api.phase1.example.com')) {
        if (edgeMode === 'tls_error') {
          throw new Error('TLS handshake failure: certificate has expired');
        }
        if (edgeMode === 'http_502') {
          return new Response('Bad Gateway', { status: 502 });
        }
        return new Response(JSON.stringify({ ok: true, edge: 'healthy' }), { status: 200 });
      }
      return new Response(JSON.stringify({ success: true, result: [] }), { status: 200 });
    };

    const admin = await registerTestUser(ctx.app, ctx.env);
    await verifyUserEmail(ctx, admin.user.id);
    const primaryAcctId = await insertConnectedAccount(ctx, admin.user.organizationId, 'cf-prim-p1', 'Primary P1');
    const secAcctId = await insertConnectedAccount(ctx, admin.user.organizationId, 'cf-sec-p1', 'Secondary P1');

    const alertRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/observability/alerts', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${admin.sessionToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          name: 'Proxy Alerts',
          provider: 'webhook',
          targetUrl: 'https://alerts.example.com/proxy-hook',
          events: ['proxy.unhealthy', 'proxy.recovered'],
        }),
      }),
      ctx.env
    );
    expect(alertRes.status).toBe(201);

    const created = await createProxyMapping(ctx.env, {
      organizationId: admin.user.organizationId,
      userId: admin.user.id,
      primaryCloudflareAccountId: primaryAcctId,
      primaryZoneId: 'zone-p1',
      proxyWorkerScriptName: 'clareos-proxy',
      publicHostname: 'api.phase1.example.com',
      secondaryCloudflareAccountId: secAcctId,
      secondaryWorkerScriptName: 'target-worker',
      healthCheckPath: '/health',
    });

    // 1. Healthy 3-layer test
    const healthyRes = await testProxyMapping(ctx.env, admin.user.organizationId, created.mappingId, {
      testE2EForward: true,
      testPublicEdge: true,
    });
    expect(healthyRes.healthy).toBe(true);
    expect(healthyRes.failureCategory).toBeNull();
    expect(healthyRes.diagnostics.mode).toBe('full_3_layer');
    expect(healthyRes.diagnostics.layers.originProbe.status).toBe('passed');
    expect(healthyRes.diagnostics.layers.internalRouterTest.status).toBe('passed');
    expect(healthyRes.diagnostics.layers.publicEdgeProbe.status).toBe('passed');

    // 2. Public DNS failure must fail overall even though Layer A & Layer B pass!
    dnsMode = 'nxdomain';
    const dnsFailRes = await testProxyMapping(ctx.env, admin.user.organizationId, created.mappingId, {
      testE2EForward: true,
      testPublicEdge: true,
      skipUnhealthyAlert: true,
    });
    expect(dnsFailRes.healthy).toBe(false);
    expect(dnsFailRes.failureCategory).toBe('public_dns_failure');
    expect(dnsFailRes.diagnostics.layers.originProbe.status).toBe('passed');
    expect(dnsFailRes.diagnostics.layers.internalRouterTest.status).toBe('passed');
    expect(dnsFailRes.diagnostics.layers.publicEdgeProbe.status).toBe('failed');
    dnsMode = 'ok';

    // 3. Missing Cloudflare Worker Route failure
    routeMode = 'missing';
    const routeFailRes = await testProxyMapping(ctx.env, admin.user.organizationId, created.mappingId, {
      testE2EForward: true,
      testPublicEdge: true,
      skipUnhealthyAlert: true,
    });
    expect(routeFailRes.healthy).toBe(false);
    expect(routeFailRes.failureCategory).toBe('cloudflare_route_missing');
    routeMode = 'present';

    // 4. TLS failure classification
    edgeMode = 'tls_error';
    const tlsFailRes = await testProxyMapping(ctx.env, admin.user.organizationId, created.mappingId, {
      testE2EForward: true,
      testPublicEdge: true,
      skipUnhealthyAlert: true,
    });
    expect(tlsFailRes.healthy).toBe(false);
    expect(tlsFailRes.failureCategory).toBe('tls_failure');
    edgeMode = 'ok';

    // 5. Scheduled monitoring: alert deduplication + recovery alert + handleScheduledSync integration
    originMode = 'timeout';
    const sched1 = await runScheduledProxyHealthChecks(ctx.env, { cooldownSeconds: 0 });
    expect(sched1.unhealthy).toBe(1);
    expect(sched1.alertsSent).toBe(1);
    expect(alertEvents.filter((e) => e.eventType === 'proxy.unhealthy')).toHaveLength(1);
    expect(alertEvents[0].details?.failureCategory).toBe('origin_timeout');

    // Second unhealthy tick should NOT emit a duplicate proxy.unhealthy alert
    const sched2 = await runScheduledProxyHealthChecks(ctx.env, { cooldownSeconds: 0 });
    expect(sched2.unhealthy).toBe(1);
    expect(sched2.alertsSent).toBe(0);
    expect(alertEvents.filter((e) => e.eventType === 'proxy.unhealthy')).toHaveLength(1);

    // Recover origin and run via handleScheduledSync / runScheduledSyncTasks
    originMode = 'ok';
    await ctx.db
      .prepare(`UPDATE worker_proxy_mappings SET last_health_check_at = '2020-01-01T00:00:00.000Z' WHERE id = ?`)
      .bind(created.mappingId)
      .run();

    const syncSummary = await runScheduledSyncTasks(ctx.env);
    expect(syncSummary.proxyHealthChecks?.healthy).toBe(1);
    expect(syncSummary.proxyHealthChecks?.recovered).toBe(1);
    expect(alertEvents.filter((e) => e.eventType === 'proxy.recovered')).toHaveLength(1);

    // Ensure handleScheduledSync preserves Promise<void> contract
    await expect(handleScheduledSync(ctx.env)).resolves.toBeUndefined();

    const details = await getProxyMappingDetails(ctx.env, admin.user.organizationId, created.mappingId);
    expect(details.mapping.lastHealthDiagnostics?.mode).toBe('full_3_layer');
    expect(details.healthChecks.length).toBeGreaterThanOrEqual(5);
  });

  it('1A (Step 6): bootstraps fresh DBs through 0018, reconciles legacy 0013 cloudflare_access_configs data, and stays idempotent', async () => {
    const fs = await import('node:fs');
    const path = await import('node:path');

    // 1. Fresh DB bootstrap
    const freshDb = new LocalD1Database(':memory:');
    await ensureD1SchemaBootstrapped(freshDb);
    const freshStatus = await getSchemaMigrationStatus(freshDb);
    expect(freshStatus.missing).toEqual([]);
    expect(freshStatus.applied).toEqual([...REQUIRED_MIGRATIONS]);

    // Repeat execution is idempotent
    await expect(ensureD1SchemaBootstrapped(freshDb)).resolves.toBeUndefined();

    // 2. Existing DB that stopped at 0013 (legacy cloudflare_access_configs schema without id/enforce_admin_routes/auto_provision_users)
    const legacyDb = new LocalD1Database(':memory:');
    const migrationsDir = path.resolve(process.cwd(), 'migrations');
    for (const mig of REQUIRED_MIGRATIONS.slice(0, 13)) {
      const sql = fs.readFileSync(path.join(migrationsDir, mig), 'utf8');
      legacyDb.exec(sql);
    }

    const now = new Date().toISOString();
    await legacyDb
      .prepare(
        `INSERT INTO users (id, email, full_name, password_hash, created_at, updated_at) VALUES ('u-legacy', 'legacy@example.com', 'Legacy Admin', 'hash', ?, ?)`
      )
      .bind(now, now)
      .run();
    await legacyDb
      .prepare(
        `INSERT INTO organizations (id, name, slug, owner_user_id, created_at, updated_at) VALUES ('org-legacy', 'Legacy Org', 'legacy-org', 'u-legacy', ?, ?)`
      )
      .bind(now, now)
      .run();
    await legacyDb
      .prepare(
        `INSERT INTO cloudflare_access_configs (organization_id, enabled, team_domain, audience_tag, allowed_idp_ids_json, auto_provision_role, updated_by, updated_at)
         VALUES ('org-legacy', 1, 'legacy-team.cloudflareaccess.com', 'aud-legacy-12345', '["idp-1"]', 'developer', 'u-legacy', ?)`
      )
      .bind(now)
      .run();

    await legacyDb.prepare(`CREATE TABLE IF NOT EXISTS _wm_migrations (name TEXT PRIMARY KEY, applied_at TEXT NOT NULL)`).run();
    for (const name of REQUIRED_MIGRATIONS.slice(0, 13)) {
      await legacyDb.prepare(`INSERT INTO _wm_migrations (name, applied_at) VALUES (?, ?)`).bind(name, now).run();
    }

    // Upgrade existing 0013 database via centralized bootstrap (applies 0014..0018 idempotently)
    await ensureD1SchemaBootstrapped(legacyDb);
    const upgradedStatus = await getSchemaMigrationStatus(legacyDb);
    expect(upgradedStatus.missing).toEqual([]);

    const cols = await legacyDb.prepare(`PRAGMA table_info(cloudflare_access_configs)`).all<{ name: string }>();
    const colNames = cols.results.map((c) => c.name);
    expect(colNames).toEqual(
      expect.arrayContaining([
        'id',
        'organization_id',
        'enabled',
        'team_domain',
        'audience_tag',
        'allowed_idp_ids_json',
        'auto_provision_role',
        'enforce_admin_routes',
        'auto_provision_users',
        'created_by',
        'created_at',
        'updated_by',
        'updated_at',
      ])
    );

    const preservedRow = await legacyDb
      .prepare(
        `SELECT id, organization_id, team_domain, audience_tag, allowed_idp_ids_json, auto_provision_role, enforce_admin_routes, auto_provision_users, created_at, updated_at
         FROM cloudflare_access_configs WHERE organization_id = 'org-legacy'`
      )
      .first<{
        id: string;
        organization_id: string;
        team_domain: string;
        audience_tag: string;
        allowed_idp_ids_json: string;
        auto_provision_role: string;
        enforce_admin_routes: number;
        auto_provision_users: number;
        created_at: string;
        updated_at: string;
      }>();
    expect(preservedRow?.id).toBe('org-legacy');
    expect(preservedRow?.team_domain).toBe('legacy-team.cloudflareaccess.com');
    expect(preservedRow?.audience_tag).toBe('aud-legacy-12345');
    expect(preservedRow?.auto_provision_role).toBe('developer');
    expect(preservedRow?.created_at).toBe(now);

    // Ensure fail-closed behavior when DISABLE_RUNTIME_MIGRATIONS=true on unmigrated DB
    const unmigratedDb = new LocalD1Database(':memory:');
    await expect(ensureD1SchemaBootstrapped(unmigratedDb, { disableRuntimeMutations: true })).rejects.toThrow(
      /DISABLE_RUNTIME_MIGRATIONS=true/
    );
  });

  it('2 (Step 6): rejects invalid webhook HMAC signature, repo mismatch, duplicate delivery replay, and traversal paths', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    ctx.env.dnsLookup = async () => [{ address: '140.82.121.6', family: 4 }];
    ctx.env.fetchImpl = async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.startsWith('https://api.github.com/repos/clareos/sec-app/zipball/')) {
        const zip = new JSZip();
        zip.file('repo-sha/index.js', 'export default { fetch() { return new Response("safe"); } };');
        zip.file('repo-sha/../../etc/passwd', 'root:x:0:0');
        const buf = await zip.generateAsync({ type: 'uint8array' });
        return new Response(buf, { status: 200 });
      }
      if (url.includes('/workers/scripts/')) {
        return new Response(JSON.stringify({ success: true, result: { id: 'sec-worker', etag: 'etag-sec' } }), { status: 200 });
      }
      return new Response(JSON.stringify({ success: true, result: [] }), { status: 200 });
    };

    const admin = await registerTestUser(ctx.app, ctx.env);
    await verifyUserEmail(ctx, admin.user.id);
    const accountId = await insertConnectedAccount(ctx, admin.user.organizationId);

    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'sec-worker',
          mainModule: 'index.js',
          initialCode: 'export default { fetch() { return new Response("init"); } };',
        }),
      }),
      ctx.env
    );
    expect(projRes.status).toBe(201);
    const { id: projectId } = (await projRes.json()) as { id: string };

    const created = await createGitTrigger(ctx.env, {
      organizationId: admin.user.organizationId,
      userId: admin.user.id,
      projectId,
      repoFullName: 'clareos/sec-app',
      branchPattern: 'main',
      targetAccountIds: [accountId],
    });
    const trigger = created.trigger!;

    // 1. Invalid HMAC signature -> 401
    const validPayload = JSON.stringify({
      ref: 'refs/heads/main',
      after: 'sha-sec-1',
      repository: { full_name: 'clareos/sec-app' },
      head_commit: { id: 'sha-sec-1', message: 'sync' },
    });
    const badSigRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/webhooks/git/${trigger.webhookToken}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-GitHub-Event': 'push',
          'X-GitHub-Delivery': 'deliv-bad-sig',
          'X-Hub-Signature-256': 'sha256=0000000000000000000000000000000000000000000000000000000000000000',
        },
        body: validPayload,
      }),
      ctx.env
    );
    expect(badSigRes.status).toBe(401);

    // 2. Repository mismatch -> 403
    const mismatchPayload = JSON.stringify({
      ref: 'refs/heads/main',
      after: 'sha-sec-1',
      repository: { full_name: 'attacker/other-repo' },
    });
    const mismatchSig = await hmacSha256Hex(created.webhookSecret, mismatchPayload);
    const mismatchRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/webhooks/git/${trigger.webhookToken}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-GitHub-Event': 'push',
          'X-GitHub-Delivery': 'deliv-mismatch',
          'X-Hub-Signature-256': `sha256=${mismatchSig}`,
        },
        body: mismatchPayload,
      }),
      ctx.env
    );
    expect(mismatchRes.status).toBe(403);

    // 3. Valid push ignores Zip-Slip traversal entry (`../etc/passwd`), syncs only safe file
    const goodSig = await hmacSha256Hex(created.webhookSecret, validPayload);
    const okRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/webhooks/git/${trigger.webhookToken}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-GitHub-Event': 'push',
          'X-GitHub-Delivery': 'deliv-sec-ok',
          'X-Hub-Signature-256': `sha256=${goodSig}`,
        },
        body: validPayload,
      }),
      ctx.env
    );
    expect(okRes.status).toBe(202);
    const firstBody = (await okRes.json()) as { batchId?: string };

    const files = await ctx.db
      .prepare(`SELECT file_path FROM project_files WHERE project_id = ?`)
      .bind(projectId)
      .all<{ file_path: string }>();
    const paths = files.results.map((r) => r.file_path);
    expect(paths).toContain('index.js');
    expect(paths.some((p) => p.includes('passwd') || p.includes('..'))).toBe(false);

    // 4. Duplicate delivery replay returns 200 duplicateDelivery without creating another batch
    const replayRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/webhooks/git/${trigger.webhookToken}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-GitHub-Event': 'push',
          'X-GitHub-Delivery': 'deliv-sec-ok',
          'X-Hub-Signature-256': `sha256=${goodSig}`,
        },
        body: validPayload,
      }),
      ctx.env
    );
    expect(replayRes.status).toBe(200);
    const replayBody = (await replayRes.json()) as { duplicateDelivery?: boolean; batchId?: string };
    expect(replayBody.duplicateDelivery).toBe(true);
    expect(replayBody.batchId).toBe(firstBody.batchId);
  });

  it('3 (Step 6): skips inactive canary rollouts and rejects concurrent state transition race cleanly', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    ctx.env.fetchImpl = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/workers/scripts/race-canary/deployments') && init?.method === 'POST') {
        return new Response(JSON.stringify({ success: true, result: { id: 'cf-dep-race' } }), { status: 200 });
      }
      if (url.includes('/graphql')) {
        return new Response(
          JSON.stringify({
            data: {
              viewer: {
                accounts: [
                  {
                    workersInvocationsAdaptive: [
                      {
                        dimensions: { datetimeFiveMinutes: new Date().toISOString() },
                        sum: { requests: 100, errors: 50, subrequests: 0 },
                        quantiles: { cpuTimeP50: 1, cpuTimeP99: 2 },
                      },
                    ],
                  },
                ],
              },
            },
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ success: true, result: [] }), { status: 200 });
    };

    const admin = await registerTestUser(ctx.app, ctx.env);
    await verifyUserEmail(ctx, admin.user.id);
    const accountId = await insertConnectedAccount(ctx, admin.user.organizationId);

    const rollout = await startCanaryRollout(ctx.env, {
      organizationId: admin.user.organizationId,
      userId: admin.user.id,
      cloudflareAccountId: accountId,
      scriptName: 'race-canary',
      stableVersionId: 'v-stable',
      canaryVersionId: 'v-canary',
      canaryPercentage: 10,
      autoRollbackEnabled: true,
      errorThresholdPercent: 5,
    });

    // Promote once -> transitions cleanly to 'promoted'
    await updateCanaryRollout(ctx.env, {
      organizationId: admin.user.organizationId,
      userId: admin.user.id,
      rolloutId: rollout.id,
      action: 'promote',
    });

    // Second transition on non-active rollout fails cleanly
    await expect(
      updateCanaryRollout(ctx.env, {
        organizationId: admin.user.organizationId,
        userId: admin.user.id,
        rolloutId: rollout.id,
        action: 'rollback',
      })
    ).rejects.toThrow(/already promoted/i);

    // Scheduler ignores already-promoted rollout even if analytics has errors
    const evalSummary = await evaluateActiveCanaryRollouts(ctx.env, { cooldownSeconds: 0 });
    expect(evalSummary.checked).toBe(0);
    expect(evalSummary.rolledBack).toBe(0);
  });

  it('4 (Step 6): enforces proxy SSRF checks, bounded oldest-first scheduling, lock contention, and failure classification', async () => {
    let originStatus = 200;
    let edgeStatus = 200;

    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    let activeDns: 'public' | 'private' = 'public';
    ctx.env.dnsLookup = async () =>
      activeDns === 'private' ? [{ address: '127.0.0.1', family: 4 }] : [{ address: '104.21.99.1', family: 4 }];

    ctx.env.fetchImpl = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/zones/zone-s6') && url.endsWith('/workers/routes') && (!init?.method || init.method === 'GET')) {
        return new Response(
          JSON.stringify({
            success: true,
            result: [{ id: 'r-1', pattern: 's6-a.example.com/*', script: 'clareos-proxy' }],
          }),
          { status: 200 }
        );
      }
      if (url.includes('/zones/zone-s6') && url.endsWith('/workers/routes') && init?.method === 'POST') {
        return new Response(
          JSON.stringify({ success: true, result: { id: 'r-1', pattern: 's6-a.example.com/*', script: 'clareos-proxy' } }),
          { status: 200 }
        );
      }
      if (url.includes('/zones/zone-s6')) {
        return new Response(JSON.stringify({ success: true, result: { id: 'zone-s6', name: 'example.com', status: 'active' } }), { status: 200 });
      }
      if (url.endsWith('/workers/subdomain')) {
        return new Response(JSON.stringify({ success: true, result: { subdomain: 's6-sub' } }), { status: 200 });
      }
      if (url.endsWith('/workers/scripts/target-a/subdomain') || url.endsWith('/workers/scripts/target-b/subdomain')) {
        return new Response(JSON.stringify({ success: true, result: { enabled: true } }), { status: 200 });
      }
      if (url.includes('/workers/scripts/clareos-proxy') && init?.method === 'PUT') {
        return new Response(JSON.stringify({ success: true, result: { id: 'clareos-proxy', etag: 'etag-s6' } }), { status: 200 });
      }
      if (url.startsWith('https://target-a.s6-sub.workers.dev')) {
        return new Response(originStatus === 500 ? 'boom' : 'ok', { status: originStatus });
      }
      if (url.startsWith('https://target-b.s6-sub.workers.dev')) {
        return new Response('ok', { status: 200 });
      }
      if (url.startsWith('https://s6-a.example.com')) {
        return new Response(edgeStatus === 502 ? 'bad gateway' : 'ok', { status: edgeStatus });
      }
      return new Response(JSON.stringify({ success: true, result: [] }), { status: 200 });
    };

    const admin = await registerTestUser(ctx.app, ctx.env);
    await verifyUserEmail(ctx, admin.user.id);
    const primAcct = await insertConnectedAccount(ctx, admin.user.organizationId, 'cf-prim-s6', 'Prim S6');
    const secAcct = await insertConnectedAccount(ctx, admin.user.organizationId, 'cf-sec-s6', 'Sec S6');

    const mapA = await createProxyMapping(ctx.env, {
      organizationId: admin.user.organizationId,
      userId: admin.user.id,
      primaryCloudflareAccountId: primAcct,
      primaryZoneId: 'zone-s6',
      proxyWorkerScriptName: 'clareos-proxy',
      publicHostname: 's6-a.example.com',
      secondaryCloudflareAccountId: secAcct,
      secondaryWorkerScriptName: 'target-a',
      healthCheckPath: '/health',
    });

    const mapB = await createProxyMapping(ctx.env, {
      organizationId: admin.user.organizationId,
      userId: admin.user.id,
      primaryCloudflareAccountId: primAcct,
      primaryZoneId: 'zone-s6',
      proxyWorkerScriptName: 'clareos-proxy',
      publicHostname: 's6-b.example.com',
      secondaryCloudflareAccountId: secAcct,
      secondaryWorkerScriptName: 'target-b',
      healthCheckPath: '/health',
    });

    // 1. origin_http_5xx classification
    originStatus = 500;
    const orig500Res = await testProxyMapping(ctx.env, admin.user.organizationId, mapA.mappingId, {
      testE2EForward: true,
      testPublicEdge: true,
      skipUnhealthyAlert: true,
    });
    expect(orig500Res.healthy).toBe(false);
    expect(orig500Res.failureCategory).toBe('origin_http_5xx');
    originStatus = 200;

    // 2. public_http_failure classification when Layer A/B pass & DNS/Route pass, but public edge returns 502
    edgeStatus = 502;
    const edge502Res = await testProxyMapping(ctx.env, admin.user.organizationId, mapA.mappingId, {
      testE2EForward: true,
      testPublicEdge: true,
      skipUnhealthyAlert: true,
    });
    expect(edge502Res.healthy).toBe(false);
    expect(edge502Res.failureCategory).toBe('public_http_failure');
    edgeStatus = 200;

    // 3. Private IP DNS resolution blocked by SSRF protection
    activeDns = 'private';
    const ssrfRes = await testProxyMapping(ctx.env, admin.user.organizationId, mapA.mappingId, {
      testE2EForward: true,
      testPublicEdge: true,
      skipUnhealthyAlert: true,
    });
    expect(ssrfRes.healthy).toBe(false);
    activeDns = 'public';

    // 4. Bounded oldest-first batching (`limit: 1`) checks oldest mapping only
    await ctx.db
      .prepare(`UPDATE worker_proxy_mappings SET last_health_check_at = '2020-01-01T00:00:00.000Z' WHERE id = ?`)
      .bind(mapA.mappingId)
      .run();
    await ctx.db
      .prepare(`UPDATE worker_proxy_mappings SET last_health_check_at = '2020-01-02T00:00:00.000Z' WHERE id = ?`)
      .bind(mapB.mappingId)
      .run();
    const boundedRun = await runScheduledProxyHealthChecks(ctx.env, { limit: 1, cooldownSeconds: 0 });
    expect(boundedRun.checked).toBe(1);
    expect(boundedRun.evaluated).toBe(1);

    // 5. Active health check lock skips locked mapping (mapA is in cooldown, mapB is stale & locked)
    await ctx.db
      .prepare(
        `UPDATE worker_proxy_mappings SET last_health_check_at = '2020-01-01T00:00:00.000Z', health_check_lock_id = 'lock-other', health_check_lock_until = ? WHERE id = ?`
      )
      .bind(new Date(Date.now() + 60_000).toISOString(), mapB.mappingId)
      .run();
    const lockedProxyRun = await runScheduledProxyHealthChecks(ctx.env, { limit: 5, cooldownSeconds: 180 });
    expect(lockedProxyRun.checked).toBe(0);
  });
});
