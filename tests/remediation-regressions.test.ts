import fs from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildDeployPlan,
  inspectWranglerConfig,
  parseDeployArgs,
} from '../scripts/cloudflare-deploy';
import { buildCycloneDxSbom } from '../scripts/generate-sbom';
import {
  cancelDeploymentJob,
  processDeploymentJob,
  retryDeploymentJob,
} from '../src/worker/services/deployment-engine';
import { updateProxyMapping } from '../src/worker/services/proxy-service';
import { createTestEnv, registerTestUser } from './test-harness';

describe('Master Remediation Regression Suite', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  function createDeployCfMock(options?: {
    onUpload?: (url: string) => Promise<Response> | Response;
  }): typeof fetch {
    return async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.endsWith('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok', status: 'active' } }));
      }
      const acctMatch = url.match(/\/accounts\/([a-f0-9]{32})$/);
      if (acctMatch) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: { id: acctMatch[1], name: `Account-${acctMatch[1].slice(0, 4)}` },
          })
        );
      }
      if (url.endsWith('/workers/subdomain') && (!init?.method || init.method === 'GET')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { subdomain: 'test-sub' } }));
      }
      if (url.includes('/workers/scripts/') && init?.method === 'PUT' && !url.endsWith('/secrets') && !url.endsWith('/subdomain')) {
        if (options?.onUpload) {
          return await options.onUpload(url);
        }
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { etag: 'etag-ok-1' } }),
          { headers: { 'cf-ray': 'ray-ok-1' } }
        );
      }
      if (url.endsWith('/versions')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { items: [{ id: 'ver-ok-1' }] } }));
      }
      if (url.endsWith('/deployments')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { deployments: [{ id: 'dep-ok-1' }] } }));
      }
      if (url.endsWith('/subdomain')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { enabled: true } }));
      }
      if (url.includes('.workers.dev')) {
        return new Response('ok', { status: 200 });
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
    };
  }

  async function seedProjectAndAccount(ctx: ReturnType<typeof createTestEnv>, cfAccountId = 'a'.repeat(32)) {
    const user = await registerTestUser(ctx.app, ctx.env);
    const acctRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          accountName: 'Target Account',
          cfAccountId,
          apiToken: 'valid-cf-token-123456789012345',
        }),
      }),
      ctx.env
    );
    const acctData = (await acctRes.json()) as { account: { id: string } };

    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'lease-fence-worker' }),
      }),
      ctx.env
    );
    const projData = (await projRes.json()) as { id: string };

    return { user, accountId: acctData.account.id, projectId: projData.id };
  }

  it('aborts stale worker before committing Success, deployment_versions, or inventory when lease is reclaimed mid-upload', async () => {
    let ctx: ReturnType<typeof createTestEnv>;
    const fetchMock = createDeployCfMock({
      onUpload: async () => {
        // Simulate lease expiration + reclamation by another worker while first worker is awaiting CF upload
        await ctx.env.DB.prepare(
          `UPDATE deployments
           SET lease_owner = 'reclaimed-worker-2',
               status = 'Validating',
               lease_expires_at = datetime('now', '+5 minutes')
           WHERE organization_id IS NOT NULL`
        ).run();

        return new Response(
          JSON.stringify({ success: true, errors: [], result: { etag: 'stale-etag' } }),
          { headers: { 'cf-ray': 'stale-ray' } }
        );
      },
    });
    ctx = createTestEnv(fetchMock);
    cleanups.push(ctx.cleanup);

    const { user, accountId, projectId } = await seedProjectAndAccount(ctx);

    const batchRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          projectId,
          environmentName: 'production',
          mode: 'update-existing',
          targets: [{ cloudflareAccountId: accountId, targetScriptName: 'fenced-script' }],
        }),
      }),
      ctx.env
    );
    expect(batchRes.status).toBe(202);
    const batch = (await batchRes.json()) as { deploymentIds: string[] };
    const depId = batch.deploymentIds[0];

    const outcome = await processDeploymentJob(ctx.env, {
      type: 'deploy_worker',
      deploymentId: depId,
      organizationId: user.user.organizationId,
      attempt: 1,
    });

    // Stale worker must NOT overwrite reclaimed lease state to Success
    expect(outcome.finalStatus).toBe('Validating');

    const row = await ctx.env.DB.prepare(
      `SELECT status, lease_owner, cf_version_id FROM deployments WHERE id = ?`
    )
      .bind(depId)
      .first<{ status: string; lease_owner: string | null; cf_version_id: string | null }>();
    expect(row?.status).toBe('Validating');
    expect(row?.lease_owner).toBe('reclaimed-worker-2');
    expect(row?.cf_version_id).toBeNull();

    // Must NOT insert an active deployment_versions record or inventory row from the fenced stale worker
    const versions = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM deployment_versions WHERE deployment_id = ?`
    )
      .bind(depId)
      .first<{ cnt: number }>();
    expect(versions?.cnt).toBe(0);

    const inv = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM account_worker_inventory WHERE cloudflare_account_id = ? AND script_name = 'fenced-script'`
    )
      .bind(accountId)
      .first<{ cnt: number }>();
    expect(inv?.cnt).toBe(0);
  });

  it('aborts stale worker before committing Failed or DLQ when lease is reclaimed during failing CF upload', async () => {
    let ctx: ReturnType<typeof createTestEnv>;
    const fetchMock = createDeployCfMock({
      onUpload: async () => {
        await ctx.env.DB.prepare(
          `UPDATE deployments
           SET lease_owner = 'reclaimed-worker-3',
               status = 'Running',
               lease_expires_at = datetime('now', '+5 minutes')
           WHERE organization_id IS NOT NULL`
        ).run();
        return new Response(
          JSON.stringify({ success: false, errors: [{ code: 10021, message: 'Bad syntax' }] }),
          { status: 400 }
        );
      },
    });
    ctx = createTestEnv(fetchMock);
    cleanups.push(ctx.cleanup);

    const { user, accountId, projectId } = await seedProjectAndAccount(ctx);
    const batchRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          projectId,
          environmentName: 'production',
          mode: 'update-existing',
          targets: [{ cloudflareAccountId: accountId, targetScriptName: 'fenced-fail' }],
        }),
      }),
      ctx.env
    );
    const batch = (await batchRes.json()) as { deploymentIds: string[] };
    const depId = batch.deploymentIds[0];

    const outcome = await processDeploymentJob(ctx.env, {
      type: 'deploy_worker',
      deploymentId: depId,
      organizationId: user.user.organizationId,
      attempt: 1,
    });

    expect(outcome.finalStatus).toBe('Running');
    const dlq = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM deployment_dlq WHERE deployment_id = ?`
    )
      .bind(depId)
      .first<{ cnt: number }>();
    expect(dlq?.cnt).toBe(0);
  });

  it('enforces atomic retry CAS and distinct state messages for cancelDeploymentJob', async () => {
    const ctx = createTestEnv(createDeployCfMock());
    cleanups.push(ctx.cleanup);
    const { user, accountId, projectId } = await seedProjectAndAccount(ctx);

    const batchRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          projectId,
          environmentName: 'production',
          mode: 'update-existing',
          targets: [{ cloudflareAccountId: accountId, targetScriptName: 'cas-script' }],
        }),
      }),
      ctx.env
    );
    const batch = (await batchRes.json()) as { deploymentIds: string[] };
    const depId = batch.deploymentIds[0];

    // Transition to Success and verify cancel error explains rollback instead
    await processDeploymentJob(ctx.env, {
      type: 'deploy_worker',
      deploymentId: depId,
      organizationId: user.user.organizationId,
      attempt: 1,
    });
    await expect(cancelDeploymentJob(ctx.env, user.user.organizationId, depId)).rejects.toThrow(
      /Versions & Rollbacks/i
    );

    // Simulate Running mid-flight cancel message
    await ctx.env.DB.prepare(`UPDATE deployments SET status = 'Running' WHERE id = ?`).bind(depId).run();
    await expect(cancelDeploymentJob(ctx.env, user.user.organizationId, depId)).rejects.toThrow(
      /actively uploading to Cloudflare/i
    );

    // Concurrent retry race on Failed job: only one succeeds, second fails CAS cleanly
    await ctx.env.DB.prepare(`UPDATE deployments SET status = 'Failed' WHERE id = ?`).bind(depId).run();
    const outcomes = await Promise.allSettled([
      retryDeploymentJob(ctx.env, user.user.organizationId, depId),
      retryDeploymentJob(ctx.env, user.user.organizationId, depId),
    ]);
    const fulfilled = outcomes.filter((o) => o.status === 'fulfilled');
    const rejected = outcomes.filter((o) => o.status === 'rejected');
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
  });

  it('fails closed when requireJwt proxy secret decryption fails during sync', async () => {
    const cfAcctA = 'a'.repeat(32);
    const cfAcctB = 'b'.repeat(32);
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.endsWith('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok', status: 'active' } }));
      }
      const m = url.match(/\/accounts\/([a-f0-9]{32})$/);
      if (m) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: m[1], name: 'Acct' } }));
      }
      if (url.endsWith(`/accounts/${cfAcctA}/workers/subdomain`)) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { subdomain: 'gw-sub' } }));
      }
      if (url.endsWith(`/accounts/${cfAcctB}/workers/subdomain`)) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { subdomain: 'sec-sub' } }));
      }
      if (url.endsWith(`/accounts/${cfAcctB}/workers/scripts/upstream-api/subdomain`)) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { enabled: true } }));
      }
      if (url.endsWith('/zones/zone-123/workers/routes') && (!init?.method || init.method === 'GET')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
      }
      if (url.endsWith('/zones/zone-123/workers/routes') && init?.method === 'POST') {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { id: 'route-1', pattern: '*.gw.example.com/*', script: 'clareos-proxy' } })
        );
      }
      if (url.includes('/workers/scripts/clareos-proxy') && init?.method === 'PUT') {
        return new Response(JSON.stringify({ success: true, errors: [], result: { etag: 'proxy-etag' } }));
      }
      if (url.includes('.workers.dev')) {
        return new Response('ok', { status: 200 });
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'zone-123', name: 'example.com' } }));
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    const user = await registerTestUser(ctx.app, ctx.env);

    const acctResA = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ accountName: 'Primary', cfAccountId: cfAcctA, apiToken: 'tok-primary-12345678901234567' }),
      }),
      ctx.env
    );
    const acctResB = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ accountName: 'Secondary', cfAccountId: cfAcctB, apiToken: 'tok-second-12345678901234567' }),
      }),
      ctx.env
    );
    const idA = ((await acctResA.json()) as { account: { id: string } }).account.id;
    const idB = ((await acctResB.json()) as { account: { id: string } }).account.id;

    // Seed a mapping with requireJwt=true and corrupted encrypted ciphertext
    const mappingId = '00000000-0000-4000-8000-000000000999';
    const now = new Date().toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO worker_proxy_mappings (
        id, organization_id, primary_cloudflare_account_id, primary_zone_id, primary_zone_name,
        proxy_worker_script_name, public_hostname, route_pattern, route_id, route_status,
        secondary_cloudflare_account_id, secondary_worker_script_name, upstream_worker_url,
        status, operation_status, health_check_path, header_policy_json, gateway_policy_json,
        jwt_secret_encrypted, jwt_secret_iv, created_at, updated_at
      ) VALUES (?, ?, ?, 'zone-123', 'example.com', 'clareos-proxy', 'api.gw.example.com', '*.gw.example.com/*',
                'route-1', 'active', ?, 'upstream-api', 'https://upstream-api.sec-sub.workers.dev',
                'active', 'Active', '/', '{"addForwardedHost":true}', '{"requireJwt":true}',
                'corrupted-ciphertext-not-valid', 'corrupted-iv', ?, ?)`
    )
      .bind(mappingId, user.user.organizationId, idA, idB, now, now)
      .run();

    await expect(
      updateProxyMapping(ctx.env, user.user.organizationId, mappingId, {
        healthCheckPath: '/healthz',
      })
    ).rejects.toThrow(/Failed to decrypt primary JWT secret/i);
  });

  it('validates Cloudflare deploy lifecycle CLI flags and CycloneDX 1.5 SBOM generation', () => {
    expect(() => parseDeployArgs(['--mode=reset'])).toThrow(/--confirm-reset/);
    const resetOpts = parseDeployArgs(['--mode=reset', '--confirm-reset', '--profile=advanced']);
    expect(resetOpts.mode).toBe('reset');
    expect(resetOpts.profile).toBe('advanced');

    const installPlan = buildDeployPlan(parseDeployArgs(['--mode=install', '--dry-run']));
    expect(installPlan.some((s) => s.id === 'verify-migrations')).toBe(true);
    expect(installPlan.some((s) => s.id === 'deploy-worker' && s.command.includes('--dry-run'))).toBe(true);

    const wranglerCheck = inspectWranglerConfig(path.resolve(process.cwd(), 'wrangler.toml'));
    expect(wranglerCheck.exists).toBe(true);
    expect(wranglerCheck.hasD1).toBe(true);
    expect(wranglerCheck.hasKv).toBe(true);
    expect(wranglerCheck.databaseName).toBe('clareos-db');
    expect(wranglerCheck.r2Enabled).toBe(true);
    expect(wranglerCheck.queuesEnabled).toBe(false);

    const sbom = buildCycloneDxSbom(process.cwd());
    expect(sbom.bomFormat).toBe('CycloneDX');
    expect(sbom.specVersion).toBe('1.5');
    expect(sbom.components.length).toBeGreaterThan(20);
    expect(sbom.components.some((c) => c.name === 'hono' && c.scope === 'required')).toBe(true);
    expect(fs.existsSync(path.resolve(process.cwd(), 'package.json'))).toBe(true);
  });
});
