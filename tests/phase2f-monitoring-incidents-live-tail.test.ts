import { afterEach, describe, expect, it } from 'vitest';
import { hashPasswordArgon2id } from '../src/worker/crypto';
import { runScheduledApplicationHealthChecks } from '../src/worker/services/monitoring-incidents-service';
import type { Role, WorkerEnv } from '../src/worker/types';
import { createTestEnv, registerTestUser } from './test-harness';

describe('Phase 2F — Scheduled Health Monitoring, Incident Lifecycle, Real Live Tail SSE Proxy, Unified Logs & Error Doctor', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  function authHeaders(sessionToken: string, csrfToken: string): Record<string, string> {
    return {
      Cookie: `wm_session=${sessionToken}`,
      'X-CSRF-Token': csrfToken,
      'Content-Type': 'application/json',
    };
  }

  async function seedVerifiedAccount(
    ctx: ReturnType<typeof createTestEnv>,
    reg: Awaited<ReturnType<typeof registerTestUser>>,
    cfAccountId = 'cc'.repeat(16),
    token = 'cfat_secret_phase2f_token_abcdef123456'
  ): Promise<string> {
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1 WHERE id = ?`).bind(reg.user.id).run();
    const res = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          accountName: `Phase2F-Acct-${cfAccountId.slice(0, 6)}`,
          cfAccountId,
          apiToken: token,
        }),
      }),
      ctx.env
    );
    expect(res.status).toBe(201);
    const body = (await res.json()) as { account: { id: string } };
    return body.account.id;
  }

  async function createProject(
    ctx: ReturnType<typeof createTestEnv>,
    reg: Awaited<ReturnType<typeof registerTestUser>>,
    name = 'Phase 2F App'
  ): Promise<{ id: string; slug: string; name: string }> {
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1 WHERE id = ?`).bind(reg.user.id).run();
    const res = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: authHeaders(reg.sessionToken, reg.csrfToken),
        body: JSON.stringify({
          name,
          description: 'Phase 2F monitored worker application',
          mainModule: 'src/index.ts',
          compatibilityDate: '2026-02-01',
          initialCode: `export default { async fetch() { return new Response('ok'); } };\n`,
        }),
      }),
      ctx.env
    );
    expect(res.status).toBe(201);
    const body = (await res.json()) as { project: { id: string; slug: string; name: string } };
    return body.project;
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
      .bind(userId, email, `Test ${role}`, hashPasswordArgon2id(password), now, now, now)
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
    const match = cookie.match(/wm_session=([^;]+)/);
    const sessionToken = match ? decodeURIComponent(match[1]) : '';
    const body = (await loginRes.json()) as { csrfToken: string };
    return { userId, email, sessionToken, csrfToken: body.csrfToken };
  }

  function createFakeWebSocketFactory() {
    const sockets: Array<{
      url: string;
      protocols?: string | string[];
      listeners: Map<string, Array<(ev: unknown) => void>>;
      closed: boolean;
      emit(type: string, event?: unknown): void;
    }> = [];

    const impl: NonNullable<WorkerEnv['tailWebSocketImpl']> = (url, protocols) => {
      const listeners = new Map<string, Array<(ev: unknown) => void>>();
      const socketState = {
        url,
        protocols,
        listeners,
        closed: false,
        emit(type: string, event?: unknown) {
          for (const cb of listeners.get(type) || []) {
            cb(event);
          }
        },
      };
      sockets.push(socketState);
      return {
        readyState: 1,
        addEventListener(type, listener) {
          const list = listeners.get(type) || [];
          list.push(listener);
          listeners.set(type, list);
        },
        removeEventListener(type, listener) {
          const list = listeners.get(type) || [];
          listeners.set(
            type,
            list.filter((fn) => fn !== listener)
          );
        },
        close() {
          socketState.closed = true;
        },
      };
    };

    return { sockets, impl };
  }

  it('1. Enforces SSRF & DNS/redirect protection, interval bounds, RBAC, and bounded read on website probes', async () => {
    let customSiteMode: 'ok' | 'redirect_ssrf' | 'oversize' | 'substring_miss' = 'ok';
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url === 'https://probe-target.example.com/' || url === 'https://probe-target.example.com') {
        if (customSiteMode === 'redirect_ssrf') {
          return new Response(null, {
            status: 302,
            headers: { Location: 'https://127.0.0.1/admin' },
          });
        }
        if (customSiteMode === 'oversize') {
          const bigChunk = new Uint8Array(120_000).fill(65);
          return new Response(bigChunk, { status: 200 });
        }
        if (customSiteMode === 'substring_miss') {
          return new Response('<html>maintenance page</html>', { status: 200 });
        }
        return new Response('<html>healthy-marker-ok</html>', { status: 200 });
      }
      return new Response('not found', { status: 404 });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);

    let dnsResultIp = '93.184.216.34';
    ctx.env.dnsLookup = async () => [{ address: dnsResultIp, family: 4 }];

    const admin = await registerTestUser(ctx.app, ctx.env);
    const project = await createProject(ctx, admin, 'SSRF Guard App');
    const viewer = await createOrgMember(ctx, admin.user.organizationId, 'viewer');

    // Viewer cannot mutate monitor config
    const viewerPut = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/monitoring/monitors/${project.id}`, {
        method: 'PUT',
        headers: authHeaders(viewer.sessionToken, viewer.csrfToken),
        body: JSON.stringify({
          enabled: true,
          intervalSeconds: 300,
          targetUrl: 'https://probe-target.example.com/',
        }),
      }),
      ctx.env
    );
    expect(viewerPut.status).toBe(403);

    // Interval below 60s or private/non-HTTPS URLs rejected on config save
    const badInterval = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/monitoring/monitors/${project.id}`, {
        method: 'PUT',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({
          enabled: true,
          intervalSeconds: 5,
          targetUrl: 'https://probe-target.example.com/',
        }),
      }),
      ctx.env
    );
    expect(badInterval.status).toBe(400);

    for (const ssrfUrl of [
      'http://127.0.0.1:8787/',
      'https://169.254.169.254/latest/meta-data/',
      'https://localhost/health',
      'https://10.0.0.5/internal',
      'https://[::1]/health',
    ]) {
      const blocked = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/monitoring/monitors/${project.id}`, {
          method: 'PUT',
          headers: authHeaders(admin.sessionToken, admin.csrfToken),
          body: JSON.stringify({
            enabled: true,
            intervalSeconds: 120,
            targetUrl: ssrfUrl,
            sourceType: 'custom_domain',
          }),
        }),
        ctx.env
      );
      expect(blocked.status).toBe(400);
    }

    // Save valid public monitor with expected body substring
    const savedRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/monitoring`, {
        method: 'PUT',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({
          enabled: true,
          intervalSeconds: 120,
          targetUrl: 'https://probe-target.example.com/',
          sourceType: 'custom_domain',
          expectedStatusMin: 200,
          expectedStatusMax: 299,
          expectedBodySubstring: 'healthy-marker-ok',
          failureThreshold: 3,
          recoveryThreshold: 1,
        }),
      }),
      ctx.env
    );
    expect(savedRes.status).toBe(200);
    const savedBody = (await savedRes.json()) as { config: { currentState: string; enabled: boolean } };
    expect(savedBody.config.enabled).toBe(true);
    expect(savedBody.config.currentState).toBe('not_yet_checked');

    // 1) Healthy check succeeds
    const okSweep = await runScheduledApplicationHealthChecks(ctx.env, {
      organizationId: admin.user.organizationId,
      forceDue: true,
    });
    expect(okSweep.executedCount).toBe(1);
    expect(okSweep.healthyCount).toBe(1);

    // 2) Oversized response (>65KB) is truncated safely without OOM
    customSiteMode = 'oversize';
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/monitoring`, {
        method: 'PUT',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({
          enabled: true,
          intervalSeconds: 120,
          targetUrl: 'https://probe-target.example.com/',
          sourceType: 'custom_domain',
          expectedStatusMin: 200,
          expectedStatusMax: 299,
          expectedBodySubstring: null,
        }),
      }),
      ctx.env
    );
    const oversizeSweep = await runScheduledApplicationHealthChecks(ctx.env, {
      organizationId: admin.user.organizationId,
      forceDue: true,
    });
    expect(oversizeSweep.healthyCount).toBe(1);
    const hcRow = await ctx.env.DB.prepare(
      `SELECT response_bytes_read FROM application_health_checks WHERE project_id = ? ORDER BY checked_at DESC, rowid DESC LIMIT 1`
    )
      .bind(project.id)
      .first<{ response_bytes_read: number }>();
    expect(hcRow?.response_bytes_read).toBe(65536);

    // 3) Expected body substring miss marks probe failed
    customSiteMode = 'substring_miss';
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/monitoring/monitors/${project.id}`, {
        method: 'PUT',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({
          enabled: true,
          intervalSeconds: 120,
          targetUrl: 'https://probe-target.example.com/',
          sourceType: 'custom_domain',
          expectedStatusMin: 200,
          expectedStatusMax: 299,
          expectedBodySubstring: 'healthy-marker-ok',
        }),
      }),
      ctx.env
    );
    const missSweep = await runScheduledApplicationHealthChecks(ctx.env, {
      organizationId: admin.user.organizationId,
      forceDue: true,
    });
    expect(missSweep.failedCount).toBe(1);

    // 4) Redirect to loopback blocked on outbound probe
    customSiteMode = 'redirect_ssrf';
    const redirectSweep = await runScheduledApplicationHealthChecks(ctx.env, {
      organizationId: admin.user.organizationId,
      forceDue: true,
    });
    expect(redirectSweep.failedCount).toBe(1);

    // 5) Private DNS answer blocked even on HTTPS domain
    customSiteMode = 'ok';
    dnsResultIp = '10.10.0.25';
    const dnsBlockSweep = await runScheduledApplicationHealthChecks(ctx.env, {
      organizationId: admin.user.organizationId,
      forceDue: true,
    });
    expect(dnsBlockSweep.failedCount).toBe(1);
    const blockedCheck = await ctx.env.DB.prepare(
      `SELECT route_status, error_message FROM application_health_checks WHERE project_id = ? ORDER BY checked_at DESC, rowid DESC LIMIT 1`
    )
      .bind(project.id)
      .first<{ route_status: string; error_message: string }>();
    expect(blockedCheck?.route_status).toBe('blocked');
    expect(blockedCheck?.error_message.toLowerCase()).toContain('disallowed');
  });

  it('2. Runs bounded scheduled sweeps with atomic D1 locks, distinguishes degraded/unavailable states, deduplicates incidents, reports webhook failures honestly, and auto-recovers', async () => {
    let upstreamBehavior: 'healthy' | 'slow' | 'http500' | 'network_outage' = 'http500';
    let webhookStatusToReturn = 500;
    const webhookCalls: Array<{ url: string; body: string }> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url === 'https://hooks.ops.example.com/incidents') {
        webhookCalls.push({ url, body: typeof init?.body === 'string' ? init.body : '' });
        return new Response(JSON.stringify({ ok: webhookStatusToReturn < 400 }), { status: webhookStatusToReturn });
      }
      if (url.startsWith('https://app-alpha.example.com')) {
        if (upstreamBehavior === 'network_outage') {
          throw new Error('ECONNRESET probe runtime network error');
        }
        if (upstreamBehavior === 'slow') {
          await new Promise((r) => setTimeout(r, 125));
          return new Response('ok-slow', { status: 200 });
        }
        if (upstreamBehavior === 'http500') {
          return new Response('Worker threw error', { status: 500 });
        }
        return new Response('ok', { status: 200 });
      }
      if (url.startsWith('https://app-beta.example.com') || url.startsWith('https://app-gamma.example.com')) {
        return new Response('ok', { status: 200 });
      }
      return new Response('not found', { status: 404 });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env);
    const appAlpha = await createProject(ctx, admin, 'Alpha Store');
    const appBeta = await createProject(ctx, admin, 'Beta API');
    const appGamma = await createProject(ctx, admin, 'Gamma Docs');

    // Configure an alert webhook that initially returns HTTP 500
    const hookRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/observability/alerts', {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({
          name: 'Ops Pager Webhook',
          provider: 'webhook',
          targetUrl: 'https://hooks.ops.example.com/incidents',
          signingSecret: 'ops-secret-signing-key',
          events: ['incident.opened', 'incident.acknowledged', 'incident.resolved', 'app.health_failed', 'app.health_recovered'],
        }),
      }),
      ctx.env
    );
    expect(hookRes.status).toBe(201);

    // Enable monitoring on Alpha (failureThreshold = 2, recoveryThreshold = 2, notifyEmail unconfigured provider)
    const cfgAlpha = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/monitoring/monitors/${appAlpha.id}`, {
        method: 'PUT',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({
          enabled: true,
          intervalSeconds: 120,
          targetUrl: 'https://app-alpha.example.com/',
          sourceType: 'custom_domain',
          expectedStatusMin: 200,
          expectedStatusMax: 399,
          latencyDegradedMs: 100,
          failureThreshold: 2,
          recoveryThreshold: 2,
          notifyOnFailure: true,
          notifyOnRecovery: true,
          notifyEmail: 'oncall@example.com',
        }),
      }),
      ctx.env
    );
    expect(cfgAlpha.status).toBe(200);

    // Enable Beta (locked to test atomic skip) and Gamma (per-org cap test)
    const betaPut = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/monitoring/monitors/${appBeta.id}`, {
        method: 'PUT',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({ enabled: true, intervalSeconds: 120, targetUrl: 'https://app-beta.example.com/', sourceType: 'custom_domain' }),
      }),
      ctx.env
    );
    expect(betaPut.status).toBe(200);
    const gammaPut = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/monitoring/monitors/${appGamma.id}`, {
        method: 'PUT',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({ enabled: true, intervalSeconds: 120, targetUrl: 'https://app-gamma.example.com/', sourceType: 'custom_domain' }),
      }),
      ctx.env
    );
    expect(gammaPut.status).toBe(200);

    // Put active atomic lock on Beta
    await ctx.env.DB.prepare(
      `UPDATE application_monitoring_configs SET lock_id = 'other-worker', lock_until = ? WHERE project_id = ?`
    )
      .bind(new Date(Date.now() + 60_000).toISOString(), appBeta.id)
      .run();

    // Probe 1: Alpha fails once (1 < threshold 2) -> NO incident yet! Beta skipped by lock! Gamma healthy!
    const sweep1 = await runScheduledApplicationHealthChecks(ctx.env, {
      organizationId: admin.user.organizationId,
      forceDue: true,
      maxPerOrg: 5,
    });
    expect(sweep1.skippedLockedCount).toBe(1);
    expect(sweep1.failedCount).toBe(1);
    expect(sweep1.healthyCount).toBe(1);
    expect(sweep1.incidentsOpened).toBe(0);

    // Release Beta lock, verify maxPerOrg = 1 bounds sweep
    await ctx.env.DB.prepare(`UPDATE application_monitoring_configs SET lock_id = NULL, lock_until = NULL WHERE project_id = ?`)
      .bind(appBeta.id)
      .run();

    // Probe 2 on Alpha: prioritize Alpha ahead of never-checked Beta; fails twice (>= threshold 2) -> opens 1 incident
    await ctx.env.DB.prepare(`UPDATE application_monitoring_configs SET last_check_at = '1969-01-01T00:00:00.000Z' WHERE project_id = ?`)
      .bind(appAlpha.id)
      .run();
    const sweep2 = await runScheduledApplicationHealthChecks(ctx.env, {
      organizationId: admin.user.organizationId,
      maxPerOrg: 1,
      forceDue: true,
    });
    expect(sweep2.executedCount).toBe(1);
    expect(sweep2.incidentsOpened).toBe(1);

    // Disable Beta and Gamma after verifying lock-skip & maxPerOrg=1 bounds so remaining lifecycle assertions target Alpha
    await ctx.env.DB.prepare(`UPDATE application_monitoring_configs SET enabled = 0 WHERE project_id IN (?, ?)`)
      .bind(appBeta.id, appGamma.id)
      .run();

    // Probe 3 on Alpha: fails a 3rd time -> deduplicates into the SAME incident (failureCount = 3)
    const sweep3 = await runScheduledApplicationHealthChecks(ctx.env, {
      organizationId: admin.user.organizationId,
      maxPerOrg: 1,
      forceDue: true,
    });
    expect(sweep3.incidentsOpened).toBe(0);

    const listRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/monitoring/incidents?projectId=${appAlpha.id}`, {
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
      }),
      ctx.env
    );
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as {
      incidents: Array<{ id: string; failureCount: number; status: string; notificationStatus: { webhooks: { failed: number }; email: { status: string } } }>;
      counts: { open: number };
    };
    expect(listBody.incidents).toHaveLength(1);
    expect(listBody.incidents[0].failureCount).toBe(3);
    expect(listBody.incidents[0].status).toBe('open');
    expect(listBody.incidents[0].notificationStatus.webhooks.failed).toBe(1);
    expect(listBody.incidents[0].notificationStatus.email.status).toBe('not_configured');

    const incidentId = listBody.incidents[0].id;
    const detailRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/monitoring/incidents/${incidentId}`, {
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
      }),
      ctx.env
    );
    expect(detailRes.status).toBe(200);
    const detailBody = (await detailRes.json()) as {
      events: Array<{ eventType: string; message: string }>;
      relatedChecks: Array<{ check_status: string }>;
    };
    expect(detailBody.events.some((e) => e.eventType === 'notification_failed')).toBe(true);
    expect(detailBody.relatedChecks.length).toBeGreaterThanOrEqual(3);

    // Acknowledge & add investigation note
    const ackRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/monitoring/incidents/${incidentId}`, {
        method: 'PATCH',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({ status: 'acknowledged', note: 'Investigating Worker exception' }),
      }),
      ctx.env
    );
    expect(ackRes.status).toBe(200);

    const noteRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/monitoring/incidents/${incidentId}/notes`, {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({ note: 'Checked route bindings; scaling check.' }),
      }),
      ctx.env
    );
    expect(noteRes.status).toBe(201);

    // Network outage (`unavailable`) on probe must NOT increment consecutiveFailures or open new incident
    upstreamBehavior = 'network_outage';
    const unavailSweep = await runScheduledApplicationHealthChecks(ctx.env, {
      organizationId: admin.user.organizationId,
      maxPerOrg: 1,
      forceDue: true,
    });
    expect(unavailSweep.unavailableCount).toBe(1);
    const monList = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/monitoring/monitors', {
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
      }),
      ctx.env
    );
    const monBody = (await monList.json()) as { monitors: Array<{ projectId: string; currentState: string; consecutiveFailures: number }> };
    const alphaMonAfterUnavail = monBody.monitors.find((m) => m.projectId === appAlpha.id)!;
    expect(alphaMonAfterUnavail.currentState).toBe('unavailable');
    expect(alphaMonAfterUnavail.consecutiveFailures).toBe(3);

    // Slow response triggers `degraded` state (distinct from `healthy` and `failed`)
    upstreamBehavior = 'slow';
    const slowSweep = await runScheduledApplicationHealthChecks(ctx.env, {
      organizationId: admin.user.organizationId,
      maxPerOrg: 1,
      forceDue: true,
    });
    expect(slowSweep.degradedCount).toBe(1);

    // Healthy checks x2 (recoveryThreshold = 2) -> auto-resolves incident and delivers recovery webhook
    upstreamBehavior = 'healthy';
    webhookStatusToReturn = 200;
    const rec1 = await runScheduledApplicationHealthChecks(ctx.env, {
      organizationId: admin.user.organizationId,
      maxPerOrg: 1,
      forceDue: true,
    });
    expect(rec1.incidentsResolved).toBe(0); // Only 1 consecutive success so far

    const rec2 = await runScheduledApplicationHealthChecks(ctx.env, {
      organizationId: admin.user.organizationId,
      maxPerOrg: 1,
      forceDue: true,
    });
    expect(rec2.incidentsResolved).toBe(1);

    const postRecoveryDetail = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/monitoring/incidents/${incidentId}`, {
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
      }),
      ctx.env
    );
    const postRecoveryBody = (await postRecoveryDetail.json()) as {
      incident: { status: string; resolvedAt: string | null };
      events: Array<{ eventType: string }>;
    };
    expect(postRecoveryBody.incident.status).toBe('resolved');
    expect(postRecoveryBody.incident.resolvedAt).toBeTruthy();
    expect(postRecoveryBody.events.some((e) => e.eventType === 'recovered')).toBe(true);
    expect(webhookCalls.some((c) => c.body.includes('Recovered:'))).toBe(true);

    // Run-scheduled API endpoint works & reports sweep summary
    const apiSweepRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/monitoring/monitors/run-scheduled', {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({ forceDue: true }),
      }),
      ctx.env
    );
    expect(apiSweepRes.status).toBe(200);
    const apiSweepBody = (await apiSweepRes.json()) as { summary: { executedCount: number } };
    expect(apiSweepBody.summary.executedCount).toBeGreaterThanOrEqual(1);
  });

  it('3. Streams real Cloudflare Worker Live Tail via authenticated WSS-to-SSE proxy with RBAC, tenant isolation, concurrency caps, permission mapping, filtering, and secret redaction (mocked CF API & simulated WSS transport)', async () => {
    let cfTailMode: 'ok' | 'forbidden' | 'missing' = 'ok';
    let tailCounter = 0;
    const cfAccountHex = '11'.repeat(16);

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.endsWith('/user/tokens/verify')) {
        return Response.json({ success: true, result: { id: 'tok-tail', status: 'active' } });
      }
      if (url.endsWith(`/accounts/${cfAccountHex}`)) {
        return Response.json({ success: true, result: { id: cfAccountHex, name: 'Live Tail Acct' } });
      }
      if (url.match(/\/workers\/scripts\/[^/]+\/tails$/) && init?.method === 'POST') {
        if (cfTailMode === 'forbidden') {
          return Response.json(
            { success: false, errors: [{ code: 10000, message: 'Authentication error: Workers Tail permission missing' }] },
            { status: 403 }
          );
        }
        if (cfTailMode === 'missing') {
          return Response.json(
            { success: false, errors: [{ code: 10007, message: 'Script not found' }] },
            { status: 404 }
          );
        }
        tailCounter += 1;
        return Response.json({
          success: true,
          result: {
            id: `cf-tail-${tailCounter}`,
            url: `wss://tail.developers.workers.dev/mock-stream-${tailCounter}`,
            expires_at: new Date(Date.now() + 900_000).toISOString(),
          },
        });
      }
      if (url.match(/\/workers\/scripts\/[^/]+\/tails\//) && init?.method === 'DELETE') {
        return Response.json({ success: true, result: {} });
      }
      return Response.json({ success: true, result: [] });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    const wsFactory = createFakeWebSocketFactory();
    ctx.env.tailWebSocketImpl = wsFactory.impl;

    const orgA = await registerTestUser(ctx.app, ctx.env);
    const orgB = await registerTestUser(ctx.app, ctx.env);
    const acctAId = await seedVerifiedAccount(ctx, orgA, cfAccountHex);
    const projectA = await createProject(ctx, orgA, 'Tail Worker App');

    // Disconnected account rejected with 409
    await ctx.env.DB.prepare(`UPDATE cloudflare_accounts SET status = 'disconnected' WHERE id = ?`).bind(acctAId).run();
    const disconnectedRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/observability/tails', {
        method: 'POST',
        headers: authHeaders(orgA.sessionToken, orgA.csrfToken),
        body: JSON.stringify({ cloudflareAccountId: acctAId, scriptName: projectA.slug }),
      }),
      ctx.env
    );
    expect(disconnectedRes.status).toBe(409);
    await ctx.env.DB.prepare(`UPDATE cloudflare_accounts SET status = 'connected' WHERE id = ?`).bind(acctAId).run();

    // Cloudflare 403 permission error & 404 missing script mapped cleanly
    cfTailMode = 'forbidden';
    const forbidRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/observability/tails', {
        method: 'POST',
        headers: authHeaders(orgA.sessionToken, orgA.csrfToken),
        body: JSON.stringify({ cloudflareAccountId: acctAId, scriptName: projectA.slug }),
      }),
      ctx.env
    );
    expect(forbidRes.status).toBe(403);

    cfTailMode = 'missing';
    const missRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/observability/tails', {
        method: 'POST',
        headers: authHeaders(orgA.sessionToken, orgA.csrfToken),
        body: JSON.stringify({ cloudflareAccountId: acctAId, scriptName: projectA.slug }),
      }),
      ctx.env
    );
    expect(missRes.status).toBe(404);

    // Start valid filtered Live Tail session
    cfTailMode = 'ok';
    const start1 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/observability/tails', {
        method: 'POST',
        headers: authHeaders(orgA.sessionToken, orgA.csrfToken),
        body: JSON.stringify({
          cloudflareAccountId: acctAId,
          scriptName: projectA.slug,
          projectId: projectA.id,
          maxDurationSeconds: 1800,
          filters: { status: 'error', search: 'checkout' },
        }),
      }),
      ctx.env
    );
    expect(start1.status).toBe(201);
    const body1 = (await start1.json()) as {
      session: { id: string; stream_path: string; max_duration_seconds: number };
    };
    expect(body1.session.stream_path).toBe(`/api/observability/tails/${body1.session.id}/stream`);
    expect(body1.session.max_duration_seconds).toBe(1800);

    // Cross-tenant isolation: Org B cannot stream or delete Org A's tail session
    const crossStream = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/observability/tails/${body1.session.id}/stream`, {
        headers: { Cookie: `wm_session=${orgB.sessionToken}` },
      }),
      ctx.env
    );
    expect(crossStream.status).toBe(404);

    // Open SSE stream for session 1 and emit simulated Cloudflare `trace-v1` WSS messages
    const sseResponse = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local${body1.session.stream_path}`, {
        headers: { Cookie: `wm_session=${orgA.sessionToken}` },
      }),
      ctx.env
    );
    expect(sseResponse.status).toBe(200);
    expect(sseResponse.headers.get('content-type')).toContain('text/event-stream');
    expect(wsFactory.sockets).toHaveLength(1);

    const sock = wsFactory.sockets[0];
    sock.emit('open');
    // Filtered out (outcome ok, does not match status='error')
    sock.emit('message', {
      data: JSON.stringify({
        outcome: 'ok',
        eventTimestamp: Date.now(),
        event: { request: { method: 'GET', url: 'https://edge.example.com/health' }, response: { status: 200 } },
        logs: [{ level: 'info', message: ['checkout health ok'], timestamp: Date.now() }],
        exceptions: [],
      }),
    });
    // Passes filter & includes secret token that MUST be redacted before hitting SSE
    sock.emit('message', {
      data: JSON.stringify({
        outcome: 'exception',
        eventTimestamp: Date.now(),
        event: {
          request: { method: 'POST', url: 'https://edge.example.com/checkout?token=cfat_supersecret999' },
          response: { status: 500 },
        },
        logs: [{ level: 'error', message: ['Authorization: Bearer secret_jwt_token_12345 failed on checkout'], timestamp: Date.now() }],
        exceptions: [{ name: 'TypeError', message: 'checkout payment crashed with Bearer live_secret_abc', timestamp: Date.now() }],
      }),
    });

    await new Promise((r) => setTimeout(r, 40));
    sock.emit('close', { code: 1000, reason: 'Done' });

    const sseText = await sseResponse.text();
    expect(sseText).toContain('event: connected');
    expect(sseText).toContain('event: tail');
    expect(sseText).toContain('event: closed');
    expect(sseText).not.toContain('/health');
    expect(sseText).not.toContain('secret_jwt_token_12345');
    expect(sseText).not.toContain('live_secret_abc');
    expect(sseText).not.toContain('cfat_supersecret999');
    expect(sseText).toContain('[REDACTED]');

    // Enforce concurrent active session cap (max 3 per org)
    for (let i = 0; i < 2; i++) {
      const r = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/observability/tails', {
          method: 'POST',
          headers: authHeaders(orgA.sessionToken, orgA.csrfToken),
          body: JSON.stringify({ cloudflareAccountId: acctAId, scriptName: projectA.slug }),
        }),
        ctx.env
      );
      expect(r.status).toBe(201);
    }
    const overCapRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/observability/tails', {
        method: 'POST',
        headers: authHeaders(orgA.sessionToken, orgA.csrfToken),
        body: JSON.stringify({ cloudflareAccountId: acctAId, scriptName: projectA.slug }),
      }),
      ctx.env
    );
    expect(overCapRes.status).toBe(429);

    // Close session 1
    const closeRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/observability/tails/${body1.session.id}`, {
        method: 'DELETE',
        headers: authHeaders(orgA.sessionToken, orgA.csrfToken),
      }),
      ctx.env
    );
    expect(closeRes.status).toBe(200);
  });

  it('4. Aggregates Unified Logs with audit.read gating, runs deterministic Error Doctor, gates security posture on security.manage, and handles unavailable AI advisory gracefully', async () => {
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.endsWith('/user/tokens/verify')) {
        return Response.json({ success: true, result: { id: 'tok-diag', status: 'active' } });
      }
      if (url.match(/\/accounts\/[a-f0-9]{32}$/)) {
        return Response.json({ success: true, result: { id: 'dd'.repeat(16), name: 'Diag Account' } });
      }
      if (url.startsWith('https://diag-app.example.com')) {
        return new Response('Forbidden by edge policy', { status: 403 });
      }
      return Response.json({ success: true, result: [] });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env);
    const viewer = await createOrgMember(ctx, admin.user.organizationId, 'viewer');
    const operator = await createOrgMember(ctx, admin.user.organizationId, 'operator');

    const acctId = await seedVerifiedAccount(ctx, admin, 'dd'.repeat(16));
    const project = await createProject(ctx, admin, 'Diag Storefront');

    // Seed an unlinked D1 binding + failed deployment + Access configuration issue
    const now = new Date().toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO worker_bindings (id, organization_id, project_id, binding_type, binding_name, resource_id, created_at, updated_at)
       VALUES (?, ?, ?, 'd1', 'PRIMARY_DB', NULL, ?, ?)`
    )
      .bind(crypto.randomUUID(), admin.user.organizationId, project.id, now, now)
      .run();

    const revId = crypto.randomUUID();
    const batchId = crypto.randomUUID();
    await ctx.env.DB.prepare(
      `INSERT INTO project_revisions (
        id, organization_id, project_id, revision_number, message, main_module,
        compatibility_date, compatibility_flags_json, manifest_json, r2_snapshot_key, checksum_sha256, created_by, created_at
      ) VALUES (?, ?, ?, 99, 'Diag rev', 'src/index.ts', '2026-02-01', '[]', '{}', 'r2://diag', 'abc', ?, ?)`
    )
      .bind(revId, admin.user.organizationId, project.id, admin.user.id, now)
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO deployment_batches (
        id, organization_id, project_id, revision_id, environment_name, mode, status,
        total_jobs, succeeded_jobs, failed_jobs, cancelled_jobs, initiated_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, 'production', 'update-existing', 'Failed', 1, 0, 1, 0, ?, ?, ?)`
    )
      .bind(batchId, admin.user.organizationId, project.id, revId, admin.user.id, now, now)
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO deployments (
        id, organization_id, batch_id, project_id, revision_id, cloudflare_account_id, target_script_name,
        environment_name, mode, status, idempotency_key, error_code, error_message, cf_version_id, created_at, completed_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'production', 'update-existing', 'Failed', ?, 'CF_BINDING_ERR', 'Missing D1 binding ID', 'ver-123', ?, ?, ?)`
    )
      .bind(
        crypto.randomUUID(),
        admin.user.organizationId,
        batchId,
        project.id,
        revId,
        acctId,
        project.slug,
        `idem-${crypto.randomUUID()}`,
        now,
        now,
        now
      )
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO cloudflare_access_app_states (
        id, organization_id, cloudflare_account_id, cf_app_id, app_name, app_domain,
        verification_status, policy_count, issues_json, last_verified_at, created_at, updated_at
      ) VALUES (?, ?, ?, 'acc-app-1', 'Storefront Admin', 'diag-app.example.com', 'configuration_error', 0, '["No Access policy attached"]', ?, ?, ?)`
    )
      .bind(crypto.randomUUID(), admin.user.organizationId, acctId, now, now, now)
      .run();

    // Configure monitor with threshold = 1 and trigger failing sweep -> opens incident
    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/monitoring/monitors/${project.id}`, {
        method: 'PUT',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
        body: JSON.stringify({
          enabled: true,
          intervalSeconds: 120,
          targetUrl: 'https://diag-app.example.com/',
          sourceType: 'custom_domain',
          failureThreshold: 1,
        }),
      }),
      ctx.env
    );
    const sweep = await runScheduledApplicationHealthChecks(ctx.env, {
      organizationId: admin.user.organizationId,
      forceDue: true,
    });
    expect(sweep.incidentsOpened).toBe(1);

    const incRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/monitoring/incidents?projectId=${project.id}`, {
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
      }),
      ctx.env
    );
    const incBody = (await incRes.json()) as { incidents: Array<{ id: string }> };
    const incidentId = incBody.incidents[0].id;

    // 1) Unified Logs: viewer lacks `audit.read`, admin receives audit entries + deployment version metadata
    const viewerLogsRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/monitoring/logs?projectId=${project.id}`, {
        headers: { Cookie: `wm_session=${viewer.sessionToken}` },
      }),
      ctx.env
    );
    expect(viewerLogsRes.status).toBe(200);
    const viewerLogs = (await viewerLogsRes.json()) as { auditIncluded: boolean; logs: Array<{ source: string; metadata: Record<string, unknown> }> };
    expect(viewerLogs.auditIncluded).toBe(false);
    expect(viewerLogs.logs.some((l) => l.source === 'audit')).toBe(false);
    expect(viewerLogs.logs.some((l) => l.source === 'deployment' && l.metadata.cfVersionId === 'ver-123')).toBe(true);

    const adminLogsRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/monitoring/logs?source=audit`, {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(adminLogsRes.status).toBe(200);
    const adminLogs = (await adminLogsRes.json()) as { auditIncluded: boolean; logs: Array<{ source: string }> };
    expect(adminLogs.auditIncluded).toBe(true);
    expect(adminLogs.logs.length).toBeGreaterThan(0);

    // 2) Error Doctor: operator lacks `security.manage`, admin gets security posture & Access config issues
    const opDiagRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/monitoring/incidents/${incidentId}/diagnose`, {
        headers: { Cookie: `wm_session=${operator.sessionToken}` },
      }),
      ctx.env
    );
    expect(opDiagRes.status).toBe(200);
    const opDiag = (await opDiagRes.json()) as { diagnosis: { securityIncluded: boolean; hypotheses: Array<{ title: string }> } };
    expect(opDiag.diagnosis.securityIncluded).toBe(false);
    expect(opDiag.diagnosis.hypotheses.some((h) => h.title.includes('Missing runtime binding'))).toBe(true);

    const adminDiagRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/sites-apps/${project.id}/diagnose`, {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(adminDiagRes.status).toBe(200);
    const adminDiag = (await adminDiagRes.json()) as {
      diagnosis: {
        securityIncluded: boolean;
        auditIncluded: boolean;
        hypotheses: Array<{ title: string }>;
        recommendedActions: Array<{ targetTab: string }>;
      };
    };
    expect(adminDiag.diagnosis.securityIncluded).toBe(true);
    expect(adminDiag.diagnosis.auditIncluded).toBe(true);
    expect(adminDiag.diagnosis.hypotheses.some((h) => h.title.includes('Cloudflare Access policy'))).toBe(true);
    expect(adminDiag.diagnosis.recommendedActions.some((a) => a.targetTab === 'security_center')).toBe(true);

    // 3) AI Explain: gracefully reports unavailable when GEMINI_API_KEY is absent, and honors org ai_enabled = 0
    delete ctx.env.GEMINI_API_KEY;
    const aiUnavailableRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/monitoring/incidents/${incidentId}/ai-explain`, {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
      }),
      ctx.env
    );
    expect(aiUnavailableRes.status).toBe(200);
    const aiUnavailableBody = (await aiUnavailableRes.json()) as { available: boolean; advisoryOnly: boolean; reason: string };
    expect(aiUnavailableBody.available).toBe(false);
    expect(aiUnavailableBody.advisoryOnly).toBe(true);
    expect(aiUnavailableBody.reason).toContain('GEMINI_API_KEY');

    ctx.env.GEMINI_API_KEY = 'fake-test-key-disabled-org';
    await ctx.env.DB.prepare(`UPDATE organizations SET ai_enabled = 0 WHERE id = ?`).bind(admin.user.organizationId).run();
    const aiDisabledRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/monitoring/incidents/${incidentId}/ai-explain`, {
        method: 'POST',
        headers: authHeaders(admin.sessionToken, admin.csrfToken),
      }),
      ctx.env
    );
    expect(aiDisabledRes.status).toBe(200);
    const aiDisabledBody = (await aiDisabledRes.json()) as { available: boolean; reason: string };
    expect(aiDisabledBody.available).toBe(false);
    expect(aiDisabledBody.reason.toLowerCase()).toContain('disabled');
  });
});
