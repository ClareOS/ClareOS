import JSZip from 'jszip';
import { afterEach, describe, expect, it } from 'vitest';
import { handleProxyRequest } from '../src/proxy-worker/proxy-router';
import { hmacSha256Hex, toBase64Url, verifyHmacSha256Hex } from '../src/worker/crypto';
import { processDeploymentJob } from '../src/worker/services/deployment-engine';
import { createTestEnv, registerTestUser } from './test-harness';

async function signHs256Jwt(payload: Record<string, unknown>, secret: string): Promise<string> {
  const enc = new TextEncoder();
  const headerB64 = toBase64Url(enc.encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
  const payloadB64 = toBase64Url(enc.encode(JSON.stringify(payload)));
  const signingInput = `${headerB64}.${payloadB64}`;
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(signingInput));
  return `${signingInput}.${toBase64Url(new Uint8Array(sig))}`;
}

describe('ClareOS Platform Extensions — Git, Canary, Resources, Gateway Policies, Tail/Analytics, Alerts', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  function createExtensionMockFetch() {
    const cfAcctA = 'a'.repeat(32);
    const cfAcctB = 'b'.repeat(32);
    const zoneId = 'zone-flareos-001';
    const d1List = [{ uuid: 'd1-existing-001', name: 'existing-db', version: 'production', num_tables: 4 }];
    const r2List = [{ name: 'existing-bucket', location: 'wnam' }];
    const kvList = [{ id: 'kv-existing-001', title: 'EXISTING_KV' }];
    const queuesList = [{ queue_id: 'q-existing-001', queue_name: 'existing-queue' }];
    const canaryDeployCalls: Array<{ versions: Array<{ version_id: string; percentage: number }>; message?: string }> = [];
    const receivedAlerts: Array<{ url: string; headers: Record<string, string>; body: string }> = [];
    const tailDeletes: string[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();

      // Outbound Alert Webhooks
      if (url.startsWith('https://alerts.example.com/') || url.startsWith('https://hooks.slack.com/')) {
        const headersObj: Record<string, string> = {};
        new Headers(init?.headers).forEach((v, k) => {
          headersObj[k.toLowerCase()] = v;
        });
        receivedAlerts.push({
          url,
          headers: headersObj,
          body: typeof init?.body === 'string' ? init.body : '',
        });
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }

      // Secondary workers.dev upstream
      if (url.includes('.workers.dev')) {
        return new Response(JSON.stringify({ ok: true, upstream: 'secondary-worker' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      // Cloudflare GraphQL Analytics
      if (url === 'https://api.cloudflare.com/client/v4/graphql') {
        return new Response(
          JSON.stringify({
            data: {
              viewer: {
                accounts: [
                  {
                    workersInvocationsAdaptive: [
                      {
                        sum: { requests: 1250, errors: 5, subrequests: 310 },
                        quantiles: { cpuTimeP50: 420, cpuTimeP99: 1950, durationP50: 800, durationP99: 4200 },
                        dimensions: {
                          datetimeHour: new Date().toISOString(),
                          scriptName: 'api-worker',
                          status: 'success',
                        },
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

      if (url.endsWith('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok', status: 'active' } }));
      }

      const acctMatch = url.match(/\/accounts\/([a-f0-9]{32})/);
      const cfAccountId = acctMatch?.[1] || cfAcctA;

      if (url.match(/\/accounts\/[a-f0-9]{32}$/)) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { id: cfAccountId, name: `Acct-${cfAccountId.slice(0, 4)}` } })
        );
      }

      if (url.endsWith('/workers/subdomain')) {
        const sub = cfAccountId === cfAcctA ? 'primary-gw' : 'secondary-sub';
        return new Response(JSON.stringify({ success: true, errors: [], result: { subdomain: sub } }));
      }

      if (url.match(/\/workers\/scripts\/[^/]+\/subdomain$/)) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { enabled: true } }));
      }

      if (url.endsWith('/workers/scripts')) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: [{ id: 'api-worker', etag: 'etag-1' }],
          })
        );
      }

      if (url.match(/\/workers\/scripts\/[^/]+\/versions$/)) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: {
              items: [
                { id: 'ver-canary-002', number: 2, metadata: { created_on: '2026-11-28T05:00:00Z' } },
                { id: 'ver-stable-001', number: 1, metadata: { created_on: '2026-11-27T05:00:00Z' } },
              ],
            },
          })
        );
      }

      if (url.match(/\/workers\/scripts\/[^/]+\/deployments$/)) {
        if (init?.method === 'POST') {
          const parsed = JSON.parse(String(init.body || '{}')) as {
            versions?: Array<{ version_id: string; percentage: number }>;
            annotations?: Record<string, string>;
          };
          canaryDeployCalls.push({
            versions: parsed.versions || [],
            message: parsed.annotations?.['workers/message'],
          });
          return new Response(
            JSON.stringify({
              success: true,
              errors: [],
              result: { id: `dep-${canaryDeployCalls.length}`, versions: parsed.versions },
            })
          );
        }
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
      }

      if (url.match(/\/workers\/scripts\/[^/]+\/tails$/)) {
        if (init?.method === 'POST') {
          return new Response(
            JSON.stringify({
              success: true,
              errors: [],
              result: {
                id: 'tail-cf-001',
                url: 'wss://tail.developers.workers.dev/tail-cf-001',
                expires_at: new Date(Date.now() + 3600_000).toISOString(),
              },
            })
          );
        }
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
      }

      const tailDelMatch = url.match(/\/workers\/scripts\/[^/]+\/tails\/([^/]+)$/);
      if (tailDelMatch && init?.method === 'DELETE') {
        tailDeletes.push(tailDelMatch[1]);
        return new Response(JSON.stringify({ success: true, errors: [], result: null }));
      }

      // Upload Worker module
      if (url.match(/\/workers\/scripts\/[^/?]+$/) && init?.method === 'PUT') {
        if (url.endsWith('/fail-deploy-worker')) {
          return new Response(
            JSON.stringify({ success: false, errors: [{ code: 10021, message: 'Syntax error in Worker' }] }),
            { status: 400 }
          );
        }
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'uploaded', etag: 'e1' } }));
      }

      // Resources: D1
      if (url.includes('/d1/database')) {
        if (init?.method === 'POST') {
          const body = JSON.parse(String(init.body || '{}')) as { name: string };
          const created = { uuid: `d1-${Date.now()}`, name: body.name, version: 'production', num_tables: 0 };
          d1List.push(created);
          return new Response(JSON.stringify({ success: true, errors: [], result: created }));
        }
        if (init?.method === 'DELETE') {
          return new Response(JSON.stringify({ success: true, errors: [], result: {} }));
        }
        return new Response(JSON.stringify({ success: true, errors: [], result: d1List }));
      }

      // Resources: R2
      if (url.includes('/r2/buckets')) {
        if (init?.method === 'POST') {
          const body = JSON.parse(String(init.body || '{}')) as { name: string; locationHint?: string };
          const created = { name: body.name, location: body.locationHint || 'auto' };
          r2List.push(created);
          return new Response(JSON.stringify({ success: true, errors: [], result: created }));
        }
        if (init?.method === 'DELETE') {
          const bName = url.split('/').pop() || '';
          const idx = r2List.findIndex((b) => b.name === bName);
          if (idx >= 0) r2List.splice(idx, 1);
          return new Response(JSON.stringify({ success: true, errors: [], result: {} }));
        }
        return new Response(JSON.stringify({ success: true, errors: [], result: { buckets: r2List } }));
      }

      // Resources: KV
      if (url.includes('/storage/kv/namespaces')) {
        if (init?.method === 'POST') {
          const body = JSON.parse(String(init.body || '{}')) as { title: string };
          const created = { id: `kv-${Date.now()}`, title: body.title };
          kvList.push(created);
          return new Response(JSON.stringify({ success: true, errors: [], result: created }));
        }
        return new Response(JSON.stringify({ success: true, errors: [], result: kvList }));
      }

      // Resources: Queues
      if (url.includes('/queues')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: queuesList }));
      }

      // Zones & Worker Routes for Proxy
      if (url.includes(`/zones?account.id=${cfAcctA}`)) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: [{ id: zoneId, name: 'example.com', status: 'active' }] })
        );
      }
      if (url.endsWith(`/zones/${zoneId}`)) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { id: zoneId, name: 'example.com', status: 'active' } })
        );
      }
      if (url.endsWith(`/zones/${zoneId}/workers/routes`)) {
        if (init?.method === 'POST') {
          const b = JSON.parse(String(init.body || '{}')) as { pattern: string; script: string };
          return new Response(
            JSON.stringify({ success: true, errors: [], result: { id: 'rt-001', pattern: b.pattern, script: b.script } })
          );
        }
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
      }
      if (url.includes('/workers/domains')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
      }
      if (url.includes('/dns_records')) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: [{ id: 'dns-1', type: 'A', name: 'gw.sub.example.com', content: '192.0.2.1', proxied: true }],
          })
        );
      }

      if (url.startsWith('https://api.github.com/repos/') && url.includes('/zipball/')) {
        const zip = new JSZip();
        zip.file('acme-edge-api-deadbeef/src/index.ts', 'export default { fetch: () => new Response("synced-edge-v2") };');
        const bytes = await zip.generateAsync({ type: 'uint8array' });
        return new Response(bytes.buffer as ArrayBuffer, {
          status: 200,
          headers: { 'Content-Type': 'application/zip' },
        });
      }

      throw new Error(`Unhandled mock URL: ${url}`);
    };

    return {
      cfAcctA,
      cfAcctB,
      zoneId,
      mockFetch,
      canaryDeployCalls,
      receivedAlerts,
      tailDeletes,
    };
  }

  async function setupAccountsAndProject(mock: ReturnType<typeof createExtensionMockFetch>) {
    const t = createTestEnv(mock.mockFetch);
    cleanups.push(t.cleanup);
    const { sessionToken, csrfToken } = await registerTestUser(t.app, t.env);
    const headers = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${sessionToken}`,
      'X-CSRF-Token': csrfToken,
    };

    const acctARes = await t.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          accountName: 'Primary Account A',
          cfAccountId: mock.cfAcctA,
          apiToken: 'cfat_primary_token_1234567890',
        }),
      }),
      t.env
    );
    const acctA = ((await acctARes.json()) as { account: { id: string } }).account;

    const acctBRes = await t.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          accountName: 'Secondary Account B',
          cfAccountId: mock.cfAcctB,
          apiToken: 'cfat_secondary_token_1234567890',
        }),
      }),
      t.env
    );
    const acctB = ((await acctBRes.json()) as { account: { id: string } }).account;

    const projRes = await t.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          name: 'Edge API',
          mainModule: 'src/index.ts',
          initialCode: 'export default { fetch() { return new Response("ok"); } };',
        }),
      }),
      t.env
    );
    const project = (await projRes.json()) as { id: string; slug: string };

    return { ...t, headers, acctAId: acctA.id, acctBId: acctB.id, projectId: project.id, projectSlug: project.slug };
  }

  it('1. Managed Resource Explorer lists, provisions, binds to project, and deletes resources', async () => {
    const mock = createExtensionMockFetch();
    const { app, env, headers, acctAId, projectId } = await setupAccountsAndProject(mock);

    const listRes = await app.fetch(
      new Request(`https://test.worker-manager.local/api/resources?accountId=${acctAId}`, { headers }),
      env
    );
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as { d1: unknown[]; r2: unknown[]; kv: unknown[]; queues: unknown[] };
    expect(listBody.d1).toHaveLength(1);
    expect(listBody.r2).toHaveLength(1);
    expect(listBody.kv).toHaveLength(1);
    expect(listBody.queues).toHaveLength(1);

    const createD1Res = await app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${acctAId}/d1`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ name: 'orders-db', primaryLocationHint: 'wnam' }),
      }),
      env
    );
    expect(createD1Res.status).toBe(201);
    const createdD1 = ((await createD1Res.json()) as { database: { uuid: string; name: string } }).database;

    const bindRes = await app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${acctAId}/bind`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          projectId,
          environmentName: 'production',
          bindingType: 'd1',
          bindingName: 'ORDERS_DB',
          resourceId: createdD1.uuid,
          resourceName: createdD1.name,
        }),
      }),
      env
    );
    expect(bindRes.status).toBe(201);

    const projDetailRes = await app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${projectId}`, { headers }),
      env
    );
    const projDetail = (await projDetailRes.json()) as { bindings: Array<{ binding_name: string; resource_id: string }> };
    expect(projDetail.bindings.some((b) => b.binding_name === 'ORDERS_DB' && b.resource_id === createdD1.uuid)).toBe(
      true
    );

    const delR2Res = await app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${acctAId}/r2/existing-bucket`, {
        method: 'DELETE',
        headers,
      }),
      env
    );
    expect(delR2Res.status).toBe(200);
  });

  it('2. Git-to-Edge Auto-Deploy verifies HMAC-SHA256 signatures, filters branches, and launches deployment batches', async () => {
    const mock = createExtensionMockFetch();
    const { app, env, queue, headers, acctAId, acctBId, projectId } = await setupAccountsAndProject(mock);
    env.dnsLookup = async () => [{ address: '140.82.121.6', family: 4 }];

    const trigRes = await app.fetch(
      new Request('https://test.worker-manager.local/api/git/triggers', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          projectId,
          repoFullName: 'acme/edge-api',
          branchPattern: 'main, release/*',
          environmentName: 'production',
          deployMode: 'update-existing',
          targetAccountIds: [acctAId, acctBId],
        }),
      }),
      env
    );
    expect(trigRes.status).toBe(201);
    const created = (await trigRes.json()) as {
      trigger: { id: string; webhookPath: string };
      webhookSecret: string;
    };
    expect(created.webhookSecret).toBeTruthy();

    // GET triggers must never leak encrypted_webhook_secret
    const listTrigRes = await app.fetch(
      new Request('https://test.worker-manager.local/api/git/triggers', { headers }),
      env
    );
    const listText = await listTrigRes.text();
    expect(listText).not.toContain(created.webhookSecret);
    expect(listText).not.toContain('encrypted_webhook_secret');

    // Invalid signature -> 401
    const badWebhookRes = await app.fetch(
      new Request(`https://test.worker-manager.local${created.trigger.webhookPath}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-GitHub-Event': 'push',
          'X-Hub-Signature-256': 'sha256=' + '0'.repeat(64),
        },
        body: JSON.stringify({ ref: 'refs/heads/main', after: 'abc1234' }),
      }),
      env
    );
    expect(badWebhookRes.status).toBe(401);

    // Non-matching branch with valid HMAC -> ignored (200)
    const ignoredPayload = JSON.stringify({
      ref: 'refs/heads/feature/experiment',
      after: '1112223',
      repository: { full_name: 'acme/edge-api' },
    });
    const ignoredSig = await hmacSha256Hex(created.webhookSecret, ignoredPayload);
    const ignoredRes = await app.fetch(
      new Request(`https://test.worker-manager.local${created.trigger.webhookPath}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-GitHub-Event': 'push',
          'X-Hub-Signature-256': `sha256=${ignoredSig}`,
        },
        body: ignoredPayload,
      }),
      env
    );
    expect(ignoredRes.status).toBe(200);
    expect(((await ignoredRes.json()) as { status: string }).status).toBe('ignored');

    // Matching branch release/v2 with valid HMAC -> 202 batch queued
    const pushPayload = JSON.stringify({
      ref: 'refs/heads/release/v2',
      after: 'deadbeef1234',
      repository: { full_name: 'acme/edge-api' },
      head_commit: { message: 'Ship edge v2' },
      pusher: { name: 'octocat' },
    });
    const validSig = await hmacSha256Hex(created.webhookSecret, pushPayload);
    const okRes = await app.fetch(
      new Request(`https://test.worker-manager.local${created.trigger.webhookPath}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-GitHub-Event': 'push',
          'X-GitHub-Delivery': 'deliv-999',
          'X-Hub-Signature-256': `sha256=${validSig}`,
        },
        body: pushPayload,
      }),
      env
    );
    expect(okRes.status).toBe(202);
    const okBody = (await okRes.json()) as { batchId: string; deploymentIds: string[] };
    expect(okBody.deploymentIds).toHaveLength(2);
    expect(queue.messages).toHaveLength(2);
  });

  it('3. Canary Rollouts manage percentage splits, promotions, and automated health-threshold rollback with alert', async () => {
    const mock = createExtensionMockFetch();
    const { app, env, headers, acctAId } = await setupAccountsAndProject(mock);

    // Register alert webhook for canary.auto_rollback
    await app.fetch(
      new Request('https://test.worker-manager.local/api/observability/alerts', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          name: 'Canary Pager',
          provider: 'webhook',
          targetUrl: 'https://alerts.example.com/hook',
          signingSecret: 'canary-alert-secret-key',
          events: ['canary.auto_rollback'],
        }),
      }),
      env
    );

    const verRes = await app.fetch(
      new Request(`https://test.worker-manager.local/api/canary/versions?accountId=${acctAId}&scriptName=api-worker`, {
        headers,
      }),
      env
    );
    expect(verRes.status).toBe(200);
    const verBody = (await verRes.json()) as { versions: Array<{ versionId: string }> };
    expect(verBody.versions).toHaveLength(2);

    const startRes = await app.fetch(
      new Request('https://test.worker-manager.local/api/canary/rollouts', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          cloudflareAccountId: acctAId,
          scriptName: 'api-worker',
          stableVersionId: 'ver-stable-001',
          canaryVersionId: 'ver-canary-002',
          canaryPercentage: 20,
          autoRollbackEnabled: true,
          errorThresholdPercent: 5,
        }),
      }),
      env
    );
    expect(startRes.status).toBe(201);
    const { id: rolloutId } = (await startRes.json()) as { id: string };
    expect(mock.canaryDeployCalls[0].versions).toEqual([
      { version_id: 'ver-stable-001', percentage: 80 },
      { version_id: 'ver-canary-002', percentage: 20 },
    ]);

    // Adjust split to 50%
    const splitRes = await app.fetch(
      new Request(`https://test.worker-manager.local/api/canary/rollouts/${rolloutId}`, {
        method: 'PATCH',
        headers,
        body: JSON.stringify({ action: 'split', canaryPercentage: 50 }),
      }),
      env
    );
    expect(splitRes.status).toBe(200);

    // Evaluate health with 12% simulated error rate -> auto-rollback to 100% stable + alert webhook
    const evalRes = await app.fetch(
      new Request(`https://test.worker-manager.local/api/canary/rollouts/${rolloutId}/evaluate`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ simulatedErrorRate: 12 }),
      }),
      env
    );
    expect(evalRes.status).toBe(200);
    const evalBody = (await evalRes.json()) as { autoRolledBack: boolean; errorRatePercent: number };
    expect(evalBody.autoRolledBack).toBe(true);
    expect(evalBody.errorRatePercent).toBe(12);
    expect(mock.canaryDeployCalls[mock.canaryDeployCalls.length - 1].versions).toEqual([
      { version_id: 'ver-stable-001', percentage: 100 },
    ]);
    expect(mock.receivedAlerts.some((a) => a.body.includes('Canary Auto-Rollback'))).toBe(true);
  });

  it('4. Edge Gateway Policies enforce IP allowlist, CORS, API Key, HS256 JWT, and rate limiting without leaking secrets', async () => {
    const mock = createExtensionMockFetch();
    const { app, env, headers, acctAId, acctBId } = await setupAccountsAndProject(mock);

    const apiKey = 'fl_live_secret_api_key_999';
    const jwtSecret = 'super-secret-hs256-signing-key-123';

    const createMapRes = await app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          primaryCloudflareAccountId: acctAId,
          primaryZoneId: mock.zoneId,
          proxyWorkerScriptName: 'flareos-proxy',
          publicHostname: 'gw.sub.example.com',
          secondaryCloudflareAccountId: acctBId,
          secondaryWorkerScriptName: 'api-worker',
          gatewayPolicy: {
            rateLimitPerMinute: 2,
            requireApiKey: true,
            apiKey,
            requireJwt: true,
            jwtSecret,
            corsEnabled: true,
            corsAllowOrigin: 'https://app.example.com',
            ipAllowlist: ['203.0.113.0/24'],
          },
          confirmRemoteChanges: true,
        }),
      }),
      env
    );
    expect(createMapRes.status).toBe(201);

    // Ensure GET mappings omits raw API key and JWT secret
    const getMapsRes = await app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', { headers }),
      env
    );
    const getMapsText = await getMapsRes.text();
    expect(getMapsText).not.toContain(apiKey);
    expect(getMapsText).not.toContain(jwtSecret);
    expect(getMapsText).toContain('"jwtConfigured":true');
    expect(getMapsText).toContain('"apiKeyConfigured":true');

    // 1) Disallowed IP -> 403
    const ipFailRes = await handleProxyRequest(
      new Request('https://gw.sub.example.com/hello', {
        headers: { 'cf-connecting-ip': '198.51.100.77' },
      }),
      env
    );
    expect(ipFailRes.status).toBe(403);

    // 2) CORS preflight OPTIONS from allowed IP -> 204 with CORS headers
    const corsPreflightRes = await handleProxyRequest(
      new Request('https://gw.sub.example.com/hello', {
        method: 'OPTIONS',
        headers: { 'cf-connecting-ip': '203.0.113.10' },
      }),
      env
    );
    expect(corsPreflightRes.status).toBe(204);
    expect(corsPreflightRes.headers.get('Access-Control-Allow-Origin')).toBe('https://app.example.com');

    // 3) Missing API key -> 401
    const noKeyRes = await handleProxyRequest(
      new Request('https://gw.sub.example.com/hello', {
        headers: { 'cf-connecting-ip': '203.0.113.10' },
      }),
      env
    );
    expect(noKeyRes.status).toBe(401);

    // 4) Valid API key but missing JWT -> 401
    const noJwtRes = await handleProxyRequest(
      new Request('https://gw.sub.example.com/hello', {
        headers: { 'cf-connecting-ip': '203.0.113.10', 'x-api-key': apiKey },
      }),
      env
    );
    expect(noJwtRes.status).toBe(401);

    // 5) Valid IP + API key + HS256 JWT -> 200 forwarded twice, 3rd rate-limited 429
    const validJwt = await signHs256Jwt(
      { sub: 'user-1', exp: Math.floor(Date.now() / 1000) + 300 },
      jwtSecret
    );

    const ok1 = await handleProxyRequest(
      new Request('https://gw.sub.example.com/hello', {
        headers: {
          'cf-connecting-ip': '203.0.113.10',
          'x-api-key': apiKey,
          authorization: `Bearer ${validJwt}`,
        },
      }),
      env
    );
    expect(ok1.status).toBe(200);
    expect(ok1.headers.get('Access-Control-Allow-Origin')).toBe('https://app.example.com');

    const ok2 = await handleProxyRequest(
      new Request('https://gw.sub.example.com/hello', {
        headers: {
          'cf-connecting-ip': '203.0.113.10',
          'x-api-key': apiKey,
          authorization: `Bearer ${validJwt}`,
        },
      }),
      env
    );
    expect(ok2.status).toBe(200);

    const limited3 = await handleProxyRequest(
      new Request('https://gw.sub.example.com/hello', {
        headers: {
          'cf-connecting-ip': '203.0.113.10',
          'x-api-key': apiKey,
          authorization: `Bearer ${validJwt}`,
        },
      }),
      env
    );
    expect(limited3.status).toBe(429);
  });

  it('5. Observability queries GraphQL Edge Analytics and manages Live Tail sessions', async () => {
    const mock = createExtensionMockFetch();
    const { app, env, headers, acctAId } = await setupAccountsAndProject(mock);

    const anRes = await app.fetch(
      new Request(
        `https://test.worker-manager.local/api/observability/analytics?accountId=${acctAId}&scriptName=api-worker&hours=24`,
        { headers }
      ),
      env
    );
    expect(anRes.status).toBe(200);
    const anBody = (await anRes.json()) as { summary: { requests: number; errors: number; cpuTimeP99Us: number } };
    expect(anBody.summary.requests).toBe(1250);
    expect(anBody.summary.errors).toBe(5);
    expect(anBody.summary.cpuTimeP99Us).toBe(1950);

    const startTailRes = await app.fetch(
      new Request('https://test.worker-manager.local/api/observability/tails', {
        method: 'POST',
        headers,
        body: JSON.stringify({ cloudflareAccountId: acctAId, scriptName: 'api-worker' }),
      }),
      env
    );
    expect(startTailRes.status).toBe(201);
    const tailBody = (await startTailRes.json()) as { session: { id: string; tail_url: string } };
    expect(tailBody.session.tail_url).toContain('wss://');

    const closeTailRes = await app.fetch(
      new Request(`https://test.worker-manager.local/api/observability/tails/${tailBody.session.id}`, {
        method: 'DELETE',
        headers,
      }),
      env
    );
    expect(closeTailRes.status).toBe(200);
    expect(mock.tailDeletes).toContain('tail-cf-001');
  });

  it('6. Alerting Webhooks block SSRF hosts, verify HMAC-SHA256 signatures, and fire on deployment failure', async () => {
    const mock = createExtensionMockFetch();
    const { app, env, queue, headers, acctAId, projectId } = await setupAccountsAndProject(mock);

    // SSRF check: localhost / private IP / non-HTTPS must fail
    for (const badUrl of [
      'http://alerts.example.com/hook',
      'https://127.0.0.1/hook',
      'https://localhost:8080/hook',
      'https://169.254.169.254/latest/meta-data/',
    ]) {
      const badRes = await app.fetch(
        new Request('https://test.worker-manager.local/api/observability/alerts', {
          method: 'POST',
          headers,
          body: JSON.stringify({
            name: 'Blocked Hook',
            provider: 'webhook',
            targetUrl: badUrl,
            events: ['deployment.failed'],
          }),
        }),
        env
      );
      expect(badRes.status).toBe(400);
    }

    const signingSecret = 'webhook-hmac-secret-xyz';
    const hookRes = await app.fetch(
      new Request('https://test.worker-manager.local/api/observability/alerts', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          name: 'Ops Webhook',
          provider: 'webhook',
          targetUrl: 'https://alerts.example.com/events',
          signingSecret,
          events: ['deployment.failed'],
        }),
      }),
      env
    );
    expect(hookRes.status).toBe(201);
    const { id: webhookId } = (await hookRes.json()) as { id: string };

    // Test ping + verify HMAC-SHA256 header
    const testRes = await app.fetch(
      new Request(`https://test.worker-manager.local/api/observability/alerts/${webhookId}/test`, {
        method: 'POST',
        headers,
      }),
      env
    );
    expect(testRes.status).toBe(200);
    expect(mock.receivedAlerts).toHaveLength(1);
    const sigOk = await verifyHmacSha256Hex(
      signingSecret,
      mock.receivedAlerts[0].body,
      mock.receivedAlerts[0].headers['x-clareos-signature-256']
    );
    expect(sigOk).toBe(true);

    // Trigger permanent deployment failure (400 from Cloudflare API) -> should dispatch deployment.failed alert
    const depRes = await app.fetch(
      new Request('https://test.worker-manager.local/api/deployments', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          projectId,
          environmentName: 'production',
          mode: 'update-existing',
          targets: [{ cloudflareAccountId: acctAId, targetScriptName: 'fail-deploy-worker' }],
        }),
      }),
      env
    );
    expect(depRes.status).toBe(202);
    expect(queue.messages).toHaveLength(1);
    await processDeploymentJob(env, queue.messages[0].body);

    expect(mock.receivedAlerts.length).toBeGreaterThanOrEqual(2);
    expect(mock.receivedAlerts.some((a) => a.body.includes('Deployment failed: fail-deploy-worker'))).toBe(true);
  });
});
