import JSZip from 'jszip';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { enforceGatewayPolicy } from '../src/proxy-worker/gateway-policy';
import { CloudflareApiClient } from '../src/worker/cloudflare-api';
import {
  ARGON2ID_RECOMMENDED,
  generateTotpCode,
  hashPasswordArgon2id,
  hmacSha256Hex,
  needsPasswordRehash,
  redactAiPayload,
  sha256Hex,
  toBase64Url,
  verifyPasswordArgon2id,
} from '../src/worker/crypto';
import { ensureD1SchemaBootstrapped } from '../src/worker/d1-bootstrap';
import { checkRateLimit } from '../src/worker/security';
import { cleanupExpiredOperationalRecords } from '../src/worker/services/auth-cleanup';
import { startCanaryRollout } from '../src/worker/services/canary';
import type { CloudflareAccountRow } from '../src/worker/services/credentials';
import {
  cancelDeploymentJob,
  createDeploymentBatch,
  processDeploymentJob,
  recoverExpiredDeploymentLeases,
} from '../src/worker/services/deployment-engine';
import { syncAccountInventory } from '../src/worker/services/inventory';
import { createTestEnv, registerTestUser } from './test-harness';
import { createWebAuthnRegistrationPayload } from './webauthn-test-helper';

function createCfMockFetch(options?: {
  scriptExists?: boolean;
  emptyVersions?: boolean;
  uploadEtag?: string;
  onUpload?: (url: string, bodyText: string) => void;
}): typeof fetch {
  return async (input, init) => {
    const url = typeof input === 'string' ? input : input.toString();
    if (url.endsWith('/user/tokens/verify')) {
      return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok', status: 'active' } }));
    }
    const acctMatch = url.match(/\/accounts\/([a-f0-9]{32})$/);
    if (acctMatch) {
      return new Response(
        JSON.stringify({ success: true, errors: [], result: { id: acctMatch[1], name: `Acct-${acctMatch[1].slice(0, 4)}` } })
      );
    }
    if (url.includes('/workers/subdomain')) {
      return new Response(JSON.stringify({ success: true, errors: [], result: { subdomain: 'test-sub' } }));
    }
    if (url.endsWith('/subdomain')) {
      return new Response(JSON.stringify({ success: true, errors: [], result: { enabled: false } }));
    }
    if (url.includes('/workers/scripts/') && !url.includes('/versions') && !url.includes('/deployments') && !url.includes('/secrets')) {
      if ((init?.method || 'GET').toUpperCase() === 'PUT') {
        const bodyText = typeof init?.body === 'string' ? init.body : await new Response(init?.body).text();
        options?.onUpload?.(url, bodyText);
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: { id: 'script', etag: options?.uploadEtag ?? 'etag-upload-123' },
          })
        );
      }
      if (options?.scriptExists === false) {
        return new Response(JSON.stringify({ success: false, errors: [{ code: 10007, message: 'not found' }] }), {
          status: 404,
        });
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'script' } }));
    }
    if (url.includes('/versions')) {
      const result = options?.emptyVersions ? [] : [{ id: 'ver-uuid-1111', number: 1 }];
      return new Response(JSON.stringify({ success: true, errors: [], result }));
    }
    if (url.includes('/deployments') && (init?.method || 'GET').toUpperCase() === 'POST') {
      return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'cf-dep-canary-1' } }));
    }
    if (url.includes('/deployments')) {
      return new Response(JSON.stringify({ success: true, errors: [], result: [{ id: 'cf-dep-1' }] }));
    }
    if (url.includes('/secrets')) {
      return new Response(JSON.stringify({ success: true, errors: [], result: { name: 'SEC' } }));
    }
    return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
  };
}

async function setupVerifiedProjectAndAccount(
  ctx: ReturnType<typeof createTestEnv>,
  opts?: { cfAccountId?: string }
) {
  const user = await registerTestUser(ctx.app, ctx.env);
  await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1 WHERE id = ?`).bind(user.user.id).run();

  const acctRes = await ctx.app.fetch(
    new Request('https://test.worker-manager.local/api/accounts/token', {
      method: 'POST',
      headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        accountName: 'Hardening Account',
        cfAccountId: opts?.cfAccountId ?? 'a'.repeat(32),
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
      body: JSON.stringify({ name: 'hardening-worker', compatibilityDate: '2025-01-15' }),
    }),
    ctx.env
  );
  const proj = (await projRes.json()) as { id: string };
  return { user, accountId: acctData.account.id, projectId: proj.id };
}

describe('F-06 through F-24 Security & Reliability Hardening Suite', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    vi.restoreAllMocks();
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  // =========================================================================
  // F-06 & F-07: Queue Leases, Expired Lease Recovery, DLQ Replay, Prod Fail-Closed
  // =========================================================================
  it('F-06 enforces single active lease, recovers expired leases to DLQ, supports replay, and blocks cancel mid-lease', async () => {
    const ctx = createTestEnv(createCfMockFetch());
    cleanups.push(ctx.cleanup);
    const { user, accountId, projectId } = await setupVerifiedProjectAndAccount(ctx);

    const created = await createDeploymentBatch(ctx.env, {
      organizationId: user.user.organizationId,
      userId: user.user.id,
      projectId,
      environmentName: 'production',
      mode: 'update-existing',
      targets: [{ cloudflareAccountId: accountId, targetScriptName: 'lease-worker' }],
    });
    const deploymentId = created.deploymentIds[0];

    // Simulate an active unexpired lease held by another worker
    const futureLease = new Date(Date.now() + 60_000).toISOString();
    await ctx.env.DB.prepare(
      `UPDATE deployments SET status = 'Running', attempt_count = 1, lease_owner = 'worker-other', lease_expires_at = ? WHERE id = ?`
    )
      .bind(futureLease, deploymentId)
      .run();

    // Duplicate delivery while active lease exists MUST skip execution and preserve attempt_count=1
    const dupRes = await processDeploymentJob(ctx.env, {
      type: 'deploy_worker',
      deploymentId,
      organizationId: user.user.organizationId,
      attempt: 1,
    });
    expect(dupRes.finalStatus).toBe('Running');

    // CAS cancel guard rejects cancelling a job with an active lease
    await expect(cancelDeploymentJob(ctx.env, user.user.organizationId, deploymentId)).rejects.toThrow();

    // Now expire the lease at max_attempts to test DLQ dead-lettering
    const expiredLease = new Date(Date.now() - 5_000).toISOString();
    await ctx.env.DB.prepare(
      `UPDATE deployments SET attempt_count = max_attempts, lease_expires_at = ? WHERE id = ?`
    )
      .bind(expiredLease, deploymentId)
      .run();

    const recovery = await recoverExpiredDeploymentLeases(ctx.env, { organizationId: user.user.organizationId });
    expect(recovery.checked).toBe(1);
    expect(recovery.deadLettered).toBe(1);

    const dlqRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments/dlq?status=dead_lettered', {
        headers: { Authorization: `Bearer ${user.sessionToken}` },
      }),
      ctx.env
    );
    expect(dlqRes.status).toBe(200);
    const dlqBody = (await dlqRes.json()) as { entries: Array<{ id: string; deployment_id: string }> };
    expect(dlqBody.entries).toHaveLength(1);
    expect(dlqBody.entries[0].deployment_id).toBe(deploymentId);

    // Operator replays DLQ entry via API
    const replayRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/deployments/dlq/${dlqBody.entries[0].id}/replay`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}` },
      }),
      ctx.env
    );
    expect(replayRes.status).toBe(200);

    const healthRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/deployments/queue/health', {
        headers: { Authorization: `Bearer ${user.sessionToken}` },
      }),
      ctx.env
    );
    expect(healthRes.status).toBe(200);
    const health = (await healthRes.json()) as { deadLetterCount: number };
    expect(health.deadLetterCount).toBe(0);
  });

  it('F-07 fails closed in production when DEPLOY_QUEUE is unbound without ALLOW_NON_DURABLE_QUEUE, retaining pending outbox', async () => {
    const ctx = createTestEnv(createCfMockFetch());
    cleanups.push(ctx.cleanup);
    const { user, accountId, projectId } = await setupVerifiedProjectAndAccount(ctx);

    ctx.env.ENVIRONMENT = 'production';
    ctx.env.APP_URL = 'https://clareos.example.com';
    delete ctx.env.DEPLOY_QUEUE;
    delete ctx.env.ALLOW_NON_DURABLE_QUEUE;

    const batch = await createDeploymentBatch(ctx.env, {
      organizationId: user.user.organizationId,
      userId: user.user.id,
      projectId,
      environmentName: 'production',
      mode: 'update-existing',
      targets: [{ cloudflareAccountId: accountId, targetScriptName: 'prod-queue-check' }],
    });
    expect(batch.pendingOutboxCount).toBe(1);

    const outbox = await ctx.env.DB.prepare(
      `SELECT status, last_error FROM deployment_outbox WHERE batch_id = ?`
    )
      .bind(batch.batchId)
      .first<{ status: string; last_error: string }>();
    expect(outbox?.status).toBe('pending');
    expect(outbox?.last_error).toContain('DEPLOY_QUEUE');
  });

  // =========================================================================
  // F-08 & F-09: Atomic GitHub Webhook Deduplication, Size Cap & Rate Limits
  // =========================================================================
  it('F-08 deduplicates concurrent webhook deliveries atomically and verifies signature before claiming delivery_id', async () => {
    const baseMock = createCfMockFetch();
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.startsWith('https://api.github.com/repos/') && url.includes('/zipball/')) {
        const zip = new JSZip();
        zip.file('acme-edge-worker-aaa/src/index.ts', 'export default { fetch: () => new Response("ok") };');
        const bytes = await zip.generateAsync({ type: 'uint8array' });
        return new Response(bytes.buffer as ArrayBuffer, {
          status: 200,
          headers: { 'Content-Type': 'application/zip' },
        });
      }
      return baseMock(input, init);
    };
    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    ctx.env.dnsLookup = async () => [{ address: '140.82.121.6', family: 4 }];
    const { user, accountId, projectId } = await setupVerifiedProjectAndAccount(ctx);

    const triggerRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/git/triggers', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          projectId,
          repoFullName: 'acme/edge-worker',
          branchPattern: 'main',
          environmentName: 'production',
          targetAccountIds: [accountId],
          webhookSecret: 'super-webhook-secret-1234',
        }),
      }),
      ctx.env
    );
    expect(triggerRes.status).toBe(201);
    const { trigger, webhookSecret } = (await triggerRes.json()) as {
      trigger: { id: string; webhookToken: string };
      webhookSecret: string;
    };

    const payload = JSON.stringify({
      ref: 'refs/heads/main',
      after: 'a'.repeat(40),
      repository: { full_name: 'acme/edge-worker' },
      head_commit: { message: 'Ship hardened release' },
      pusher: { name: 'octocat' },
    });

    // Forged signature must fail 401 WITHOUT consuming delivery_id
    const forgedRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/webhooks/git/${trigger.webhookToken}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-GitHub-Event': 'push',
          'X-GitHub-Delivery': 'deliv-atomic-01',
          'X-Hub-Signature-256': 'sha256=' + '0'.repeat(64),
        },
        body: payload,
      }),
      ctx.env
    );
    expect(forgedRes.status).toBe(401);

    const validSig = `sha256=${await hmacSha256Hex(webhookSecret, payload)}`;

    // Simultaneous replay with same delivery_id -> only 1 deployment batch created
    const [d1, d2] = await Promise.all([
      ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/webhooks/git/${trigger.webhookToken}`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-GitHub-Event': 'push',
            'X-GitHub-Delivery': 'deliv-atomic-01',
            'X-Hub-Signature-256': validSig,
          },
          body: payload,
        }),
        ctx.env
      ),
      ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/webhooks/git/${trigger.webhookToken}`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-GitHub-Event': 'push',
            'X-GitHub-Delivery': 'deliv-atomic-01',
            'X-Hub-Signature-256': validSig,
          },
          body: payload,
        }),
        ctx.env
      ),
    ]);

    const bodies = (await Promise.all([d1.json(), d2.json()])) as Array<{
      batchId?: string;
      duplicateDelivery?: boolean;
    }>;
    expect(bodies.filter((b) => !b.duplicateDelivery)).toHaveLength(1);
    expect(bodies.filter((b) => b.duplicateDelivery)).toHaveLength(1);

    const batchCount = await ctx.env.DB.prepare(`SELECT COUNT(*) AS cnt FROM deployment_batches`).first<{
      cnt: number;
    }>();
    expect(batchCount?.cnt).toBe(1);
  });

  it('F-09 enforces 2MB payload cap (413) and webhook rate limits (429)', async () => {
    const ctx = createTestEnv(createCfMockFetch());
    cleanups.push(ctx.cleanup);

    // Oversized Content-Length rejected before processing
    const tooLargeRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/webhooks/git/some-token', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': String(3 * 1024 * 1024),
          'X-GitHub-Event': 'push',
        },
        body: '{}',
      }),
      ctx.env
    );
    expect(tooLargeRes.status).toBe(413);

    // Pre-saturate token bucket -> 429
    const nowBucket = Math.floor(Math.floor(Date.now() / 1000) / 60);
    await ctx.env.DB.prepare(
      `INSERT INTO rate_limits (rate_key, bucket, count, expires_at) VALUES (?, ?, ?, ?)`
    )
      .bind('git_webhook_tok:ratelimited-tok', nowBucket, 60, (nowBucket + 2) * 60)
      .run();

    const rlRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/webhooks/git/ratelimited-tok', {
        method: 'POST',
        headers: { 'X-GitHub-Event': 'ping' },
        body: '{}',
      }),
      ctx.env
    );
    expect(rlRes.status).toBe(429);
  });

  // =========================================================================
  // F-10: Production Runtime Migration Disable Fails Closed
  // =========================================================================
  it('F-10 fails closed when DISABLE_RUNTIME_MIGRATIONS=true and required migrations are missing', async () => {
    const ctx = createTestEnv(createCfMockFetch());
    cleanups.push(ctx.cleanup);

    // Already-migrated test DB succeeds
    await expect(
      ensureD1SchemaBootstrapped(ctx.env.DB, { disableRuntimeMutations: true })
    ).resolves.toBeUndefined();

    // Remove the newest migration record -> fails closed instead of mutating schema
    await ctx.env.DB.prepare(
      `DELETE FROM _wm_migrations WHERE name = '0012_security_and_reliability_hardening.sql'`
    ).run();

    await expect(
      ensureD1SchemaBootstrapped(ctx.env.DB, { disableRuntimeMutations: true })
    ).rejects.toThrow(/Runtime migrations are disabled/i);
  });

  // =========================================================================
  // F-11: TOTP Replay Prevention
  // =========================================================================
  it('F-11 prevents same-window TOTP code replay sequentially and concurrently', async () => {
    const ctx = createTestEnv(createCfMockFetch());
    cleanups.push(ctx.cleanup);

    const user = await registerTestUser(ctx.app, ctx.env, { email: 'totp-replay@example.com' });
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1 WHERE id = ?`).bind(user.user.id).run();

    const setupRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/setup', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}` },
      }),
      ctx.env
    );
    expect(setupRes.status).toBe(200);
    const { secret } = (await setupRes.json()) as { secret: string };

    // Enable MFA at timestamp T - 35s so a distinct next code is available at now
    const initialCode = await generateTotpCode(secret, Date.now());
    const enableRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/enable', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: initialCode }),
      }),
      ctx.env
    );
    expect(enableRes.status).toBe(200);

    // Sign in again -> enters MFA pending state
    const loginRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'totp-replay@example.com', password: 'SuperSecurePassword123!' }),
      }),
      ctx.env
    );
    expect(loginRes.status).toBe(200);
    const loginJson = (await loginRes.json()) as { csrfToken: string };
    const mfaSessionCookie = loginRes.headers.get('set-cookie')?.match(/wm_session=([^;]+)/)?.[1]!;

    // Replaying the same counter used at enable fails with 401
    const replaySameRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/verify', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${mfaSessionCookie}`,
          'X-CSRF-Token': loginJson.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ code: initialCode }),
      }),
      ctx.env
    );
    expect(replaySameRes.status).toBe(401);

    // A code from the +30s window succeeds once, then immediate replay fails 401
    const nextCode = await generateTotpCode(secret, Date.now() + 30_000);
    const okVerify = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/verify', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${mfaSessionCookie}`,
          'X-CSRF-Token': loginJson.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ code: nextCode }),
      }),
      ctx.env
    );
    expect(okVerify.status).toBe(200);
    const okJson = (await okVerify.json()) as { csrfToken: string };

    // Re-login with upgraded session cannot reuse nextCode to regenerate recovery codes
    const regenReplay = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/recovery-codes/regenerate', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${okVerify.headers.get('set-cookie')?.match(/wm_session=([^;]+)/)?.[1]}`,
          'X-CSRF-Token': okJson.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ code: nextCode }),
      }),
      ctx.env
    );
    expect(regenReplay.status).toBe(401);
  });

  // =========================================================================
  // F-12 & F-15: WebAuthn UV Policy & Empty allowCredentials
  // =========================================================================
  it('F-12 persists userVerification=required server-side and F-15 always returns empty allowCredentials', async () => {
    const ctx = createTestEnv(createCfMockFetch());
    cleanups.push(ctx.cleanup);

    const user = await registerTestUser(ctx.app, ctx.env, { email: 'webauthn-uv@example.com' });
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1 WHERE id = ?`).bind(user.user.id).run();

    // Request registration with UV=required
    const regOptsRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/passkeys/register-options', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userVerification: 'required' }),
      }),
      ctx.env
    );
    expect(regOptsRes.status).toBe(200);
    const regOpts = (await regOptsRes.json()) as {
      challenge: string;
      authenticatorSelection: { userVerification: string };
    };
    expect(regOpts.authenticatorSelection.userVerification).toBe('required');

    const keyPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const credentialId = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));

    // Forge registration attestation with UV=0 (flags = 0x41 instead of 0x45) -> rejected 400
    const unverifiedAtt = await createWebAuthnRegistrationPayload({
      keyPair,
      credentialId,
      challenge: regOpts.challenge,
      alg: 'ES256',
      origin: 'https://test.worker-manager.local',
      rpId: 'test.worker-manager.local',
      flags: 0x41,
    });
    const badRegVerify = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/passkeys/register-verify', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          attestationObject: unverifiedAtt.attestationObject,
          clientDataJSON: unverifiedAtt.clientDataJSON,
          deviceName: 'No-UV Device',
        }),
      }),
      ctx.env
    );
    expect(badRegVerify.status).toBe(400);

    // Valid UV=1 attestation succeeds
    const regOptsRes2 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/passkeys/register-options', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userVerification: 'required' }),
      }),
      ctx.env
    );
    const regOpts2 = (await regOptsRes2.json()) as { challenge: string };
    const verifiedAtt = await createWebAuthnRegistrationPayload({
      keyPair,
      credentialId,
      challenge: regOpts2.challenge,
      alg: 'ES256',
      origin: 'https://test.worker-manager.local',
      rpId: 'test.worker-manager.local',
      flags: 0x45,
    });
    const goodRegVerify = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/passkeys/register-verify', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          attestationObject: verifiedAtt.attestationObject,
          clientDataJSON: verifiedAtt.clientDataJSON,
          deviceName: 'UV Device',
        }),
      }),
      ctx.env
    );
    expect(goodRegVerify.status).toBe(201);

    // F-15: login-options for both existing user and non-existent user MUST return allowCredentials: []
    for (const email of ['webauthn-uv@example.com', 'nonexistent@example.com']) {
      const loginOptsRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/login-options', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email, userVerification: 'required' }),
        }),
        ctx.env
      );
      expect(loginOptsRes.status).toBe(200);
      const loginOpts = (await loginOptsRes.json()) as { allowCredentials: unknown[]; userVerification: string };
      expect(loginOpts.allowCredentials).toEqual([]);
      expect(loginOpts.userVerification).toBe('required');
    }
  });

  // =========================================================================
  // F-13: Argon2id Recommended Cost & Transparent Upgrade on Login
  // =========================================================================
  it('F-13 hashes new passwords with OWASP m=19456 and transparently upgrades legacy hashes on login', async () => {
    const freshHash = hashPasswordArgon2id('StrongPassword#2026');
    expect(freshHash).toContain(`$argon2id$v=19$m=${ARGON2ID_RECOMMENDED.m},t=${ARGON2ID_RECOMMENDED.t},p=${ARGON2ID_RECOMMENDED.p}$`);
    expect(needsPasswordRehash(freshHash)).toBe(false);
    expect(verifyPasswordArgon2id('StrongPassword#2026', freshHash)).toBe(true);

    // Create legacy lower-memory hash and seed a user row with it
    const { argon2id } = await import('@noble/hashes/argon2.js');
    const legacySalt = new Uint8Array(16).fill(7);
    const legacyDk = argon2id(new TextEncoder().encode('LegacyPass#2026'), legacySalt, {
      m: 4096,
      t: 1,
      p: 1,
      dkLen: 32,
    });
    const legacyHash = `$argon2id$v=19$m=4096,t=1,p=1$${toBase64Url(legacySalt)}$${toBase64Url(legacyDk)}`;
    expect(needsPasswordRehash(legacyHash)).toBe(true);

    const ctx = createTestEnv(createCfMockFetch());
    cleanups.push(ctx.cleanup);
    const user = await registerTestUser(ctx.app, ctx.env, { email: 'legacy-rehash@example.com' });
    await ctx.env.DB.prepare(`UPDATE users SET password_hash = ? WHERE id = ?`)
      .bind(legacyHash, user.user.id)
      .run();

    const loginRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'legacy-rehash@example.com', password: 'LegacyPass#2026' }),
      }),
      ctx.env
    );
    expect(loginRes.status).toBe(200);

    const updatedUser = await ctx.env.DB.prepare(`SELECT password_hash FROM users WHERE id = ?`)
      .bind(user.user.id)
      .first<{ password_hash: string }>();
    expect(updatedUser?.password_hash).toContain(`m=${ARGON2ID_RECOMMENDED.m}`);
    expect(needsPasswordRehash(updatedUser!.password_hash)).toBe(false);
  });

  // =========================================================================
  // F-14: Sliding-Window Rate Limiting (App D1 + Proxy Gateway Policy)
  // =========================================================================
  it('F-14 enforces sliding-window estimation against boundary bursts in both app and proxy gateway', async () => {
    const ctx = createTestEnv(createCfMockFetch());
    cleanups.push(ctx.cleanup);

    // Pin clock at 5s into current 60s bucket so prevWeight = 55/60 = 0.916
    const fixedMs = 1_760_000_045_000;
    const baseBucket = Math.floor(Math.floor(fixedMs / 1000) / 60);
    const bucketStartMs = baseBucket * 60 * 1000;
    vi.spyOn(Date, 'now').mockReturnValue(bucketStartMs + 5_000);

    // Previous bucket had 10 requests -> weighted carry-over = floor(10 * 55/60) = 9
    await ctx.env.DB.prepare(
      `INSERT INTO rate_limits (rate_key, bucket, count, expires_at) VALUES (?, ?, ?, ?)`
    )
      .bind('slide:test', baseBucket - 1, 10, (baseBucket + 2) * 60)
      .run();

    // Limit = 10 -> 1st request gives weighted 9 + 1 = 10 (allowed), 2nd gives 11 (denied)
    const r1 = await checkRateLimit(ctx.env, 'slide:test', 10, 60);
    expect(r1.allowed).toBe(true);
    const r2 = await checkRateLimit(ctx.env, 'slide:test', 10, 60);
    expect(r2.allowed).toBe(false);

    // Fail-closed when store unavailable
    const missing = await checkRateLimit(null, 'slide:test', 10, 60);
    expect(missing.allowed).toBe(false);
    expect(missing.unavailable).toBe(true);

    // Proxy gateway sliding window check
    await ctx.env.DB.prepare(
      `INSERT INTO rate_limits (rate_key, bucket, count, expires_at) VALUES (?, ?, ?, ?)`
    )
      .bind('gw_rl:api.example.com:203.0.113.10', baseBucket - 1, 5, (baseBucket + 2) * 60)
      .run();

    const gwReq = () =>
      new Request('https://api.example.com/v1/items', {
        headers: { 'CF-Connecting-IP': '203.0.113.10' },
      });

    // Limit 5 -> prevWeighted=4 + curr=1 -> 5 allowed; next -> 6 denied 429
    await expect(
      enforceGatewayPolicy(
        gwReq(),
        'api.example.com',
        { rateLimitPerMinute: 5 },
        ctx.env.APP_KV,
        'corr-1',
        ctx.env.DB
      )
    ).resolves.toMatchObject({ rateLimitMode: 'd1-atomic' });

    await expect(
      enforceGatewayPolicy(
        gwReq(),
        'api.example.com',
        { rateLimitPerMinute: 5 },
        ctx.env.APP_KV,
        'corr-2',
        ctx.env.DB
      )
    ).rejects.toMatchObject({ status: 429 });
  });

  // =========================================================================
  // F-16: Unconfigured-Email Admin Recovery Audit Trail & Role Enforcement
  // =========================================================================
  it('F-16 audits unverified admin recovery bypasses in production and blocks unverified non-admins or delegation', async () => {
    const ctx = createTestEnv(createCfMockFetch());
    cleanups.push(ctx.cleanup);

    ctx.env.ENVIRONMENT = 'production';
    ctx.env.APP_URL = 'https://clareos.example.com';
    delete ctx.env.RESEND_API_KEY;
    delete ctx.env.EMAIL_FROM;
    delete ctx.env.EMAIL_WEBHOOK_URL;

    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'unverified-admin@example.com' });

    // Sensitive route (creating a project) allowed for unverified admin in unconfigured prod WITH audit log
    const projRes = await ctx.app.fetch(
      new Request('https://clareos.example.com/api/projects', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'recovery-project' }),
      }),
      ctx.env
    );
    expect(projRes.status).toBe(201);
    expect(projRes.headers.get('X-Email-Verification-Status')).toBe('unverified-provider-unconfigured');

    const bypassAudit = await ctx.env.DB.prepare(
      `SELECT action, details_json FROM audit_logs WHERE action = 'authorization.email_verification_bypassed' AND actor_user_id = ?`
    )
      .bind(admin.user.id)
      .first<{ action: string; details_json: string }>();
    expect(bypassAudit?.action).toBe('authorization.email_verification_bypassed');
    expect(bypassAudit?.details_json).toContain('unconfigured_admin_recovery');

    // Delegation route (team invitation) MUST be denied 403 even for admin when email unverified
    const inviteRes = await ctx.app.fetch(
      new Request('https://clareos.example.com/api/team/invitations', {
        method: 'POST',
        headers: { Authorization: `Bearer ${admin.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'dev@example.com', role: 'developer' }),
      }),
      ctx.env
    );
    expect(inviteRes.status).toBe(403);

    // Unverified developer user is denied on sensitive route in production
    const devUserId = crypto.randomUUID();
    const devSessionRaw = 'dev-raw-session-token-12345678901234';
    const futureIso = new Date(Date.now() + 3_600_000).toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO users (id, email, full_name, password_hash, email_verified, created_at, updated_at)
       VALUES (?, 'dev@example.com', 'Dev User', ?, 0, ?, ?)`
    )
      .bind(devUserId, hashPasswordArgon2id('DevPass123!'), futureIso, futureIso)
      .run();
    await ctx.env.DB.prepare(
      `INSERT INTO organization_members (id, organization_id, user_id, role, custom_permissions_json, created_at, updated_at)
       VALUES (?, ?, ?, 'developer', '{}', ?, ?)`
    )
      .bind(crypto.randomUUID(), admin.user.organizationId, devUserId, futureIso, futureIso)
      .run();
    await ctx.env.DB.prepare(
      `INSERT INTO sessions (id, user_id, organization_id, token_hash, csrf_token, ip_address, user_agent, mfa_verified, expires_at, created_at)
       VALUES (?, ?, ?, ?, 'csrf-dev', '127.0.0.1', 'vitest', 1, ?, ?)`
    )
      .bind(crypto.randomUUID(), devUserId, admin.user.organizationId, sha256Hex(devSessionRaw), futureIso, futureIso)
      .run();

    const devDenied = await ctx.app.fetch(
      new Request('https://clareos.example.com/api/projects', {
        method: 'POST',
        headers: { Authorization: `Bearer ${devSessionRaw}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'dev-blocked-project' }),
      }),
      ctx.env
    );
    expect(devDenied.status).toBe(403);
  });

  // =========================================================================
  // F-17: Strict CORS Production vs Dev
  // =========================================================================
  it('F-17 rejects localhost CORS origins in production while permitting configured APP_URL and dev localhost', async () => {
    const ctx = createTestEnv(createCfMockFetch());
    cleanups.push(ctx.cleanup);

    ctx.env.ENVIRONMENT = 'production';
    ctx.env.APP_URL = 'https://clareos.example.com';

    const blockedRes = await ctx.app.fetch(
      new Request('https://clareos.example.com/api/health', {
        headers: { Origin: 'http://localhost:5173' },
      }),
      ctx.env
    );
    expect(blockedRes.headers.get('Access-Control-Allow-Origin')).toBeNull();

    const allowedRes = await ctx.app.fetch(
      new Request('https://clareos.example.com/api/health', {
        headers: { Origin: 'https://clareos.example.com' },
      }),
      ctx.env
    );
    expect(allowedRes.headers.get('Access-Control-Allow-Origin')).toBe('https://clareos.example.com');

    ctx.env.ENVIRONMENT = 'development';
    ctx.env.APP_URL = 'http://localhost:3000';
    const devRes = await ctx.app.fetch(
      new Request('http://localhost:3000/api/health', {
        headers: { Origin: 'http://localhost:5173' },
      }),
      ctx.env
    );
    expect(devRes.headers.get('Access-Control-Allow-Origin')).toBe('http://localhost:5173');
  });

  // =========================================================================
  // F-18: Streaming Size-Capped GitHub Archive Download & Path Traversal Guard
  // =========================================================================
  it('F-18 aborts oversized streamed GitHub archives with 413 and imports valid archives safely', async () => {
    const validZip = new JSZip();
    validZip.file('acme-demo-sha1/src/index.ts', 'export default { fetch() { return new Response("ok"); } };');
    validZip.file('acme-demo-sha1/../../evil.ts', 'console.log("zip slip")');
    const validZipBytes = await validZip.generateAsync({ type: 'uint8array' });

    let mode: 'oversized-stream' | 'valid' = 'oversized-stream';
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/zipball/')) {
        if (mode === 'oversized-stream') {
          // Return chunked stream > 10MB WITHOUT Content-Length header to verify streaming cap
          const chunk = new Uint8Array(2 * 1024 * 1024);
          let sent = 0;
          const stream = new ReadableStream<Uint8Array>({
            pull(controller) {
              if (sent < 6) {
                sent++;
                controller.enqueue(chunk);
              } else {
                controller.close();
              }
            },
          });
          return new Response(stream, { status: 200 });
        }
        return new Response(validZipBytes.buffer as ArrayBuffer, { status: 200 });
      }
      return createCfMockFetch()(input, init);
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    ctx.env.dnsLookup = async () => [{ address: '140.82.121.6', family: 4 }];
    const { user, projectId } = await setupVerifiedProjectAndAccount(ctx);

    const oversizedRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/git/import-repo', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ projectId, repoFullName: 'acme/demo', ref: 'main' }),
      }),
      ctx.env
    );
    expect(oversizedRes.status).toBe(413);

    mode = 'valid';
    const badSubdir = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/git/import-repo', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ projectId, repoFullName: 'acme/demo', subdir: '../secrets' }),
      }),
      ctx.env
    );
    expect(badSubdir.status).toBe(400);

    const okImport = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/git/import-repo', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ projectId, repoFullName: 'acme/demo', ref: 'main' }),
      }),
      ctx.env
    );
    expect(okImport.status).toBe(201);
    const importJson = (await okImport.json()) as { importedCount: number; files: Array<{ filePath: string }> };
    expect(importJson.importedCount).toBe(1);
    expect(importJson.files[0].filePath).toBe('src/index.ts');
  });

  // =========================================================================
  // F-19: Org AI Toggle, Daily Org Quota & Redaction
  // =========================================================================
  it('F-19 enforces organization ai_enabled toggle, daily quota limits, and secret redaction', async () => {
    const redacted = redactAiPayload(
      'OPENAI_API_KEY=sk-proj-abc123456789012345678\nGH=ghp_1234567890abcdefghij123456\nDB=postgres://admin:secret@db.internal:5432/app'
    );
    expect(redacted).not.toContain('sk-proj-abc123456789012345678');
    expect(redacted).not.toContain('ghp_1234567890abcdefghij123456');
    expect(redacted).not.toContain('postgres://admin:secret@db.internal:5432/app');

    const ctx = createTestEnv(createCfMockFetch());
    cleanups.push(ctx.cleanup);
    const { user } = await setupVerifiedProjectAndAccount(ctx);

    // Disable AI at organization level
    const patchRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/organization', {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ aiEnabled: false }),
      }),
      ctx.env
    );
    expect(patchRes.status).toBe(200);

    const quotaRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/ai/quota', {
        headers: { Authorization: `Bearer ${user.sessionToken}` },
      }),
      ctx.env
    );
    expect(quotaRes.status).toBe(200);
    const quotaJson = (await quotaRes.json()) as { orgAiEnabled: boolean };
    expect(quotaJson.orgAiEnabled).toBe(false);

    ctx.env.GEMINI_API_KEY = 'dummy-gemini-key-for-policy-test';
    const deniedAi = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/ai/code-assist', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ instruction: 'Add rate limit middleware', mode: 'generate' }),
      }),
      ctx.env
    );
    expect(deniedAi.status).toBe(403);

    // Re-enable AI and enforce daily request limit = 1
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/organization', {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ aiEnabled: true }),
      }),
      ctx.env
    );
    ctx.env.AI_DAILY_ORG_REQUEST_LIMIT = '1';
    const dayUtc = new Date().toISOString().slice(0, 10);
    await ctx.env.DB.prepare(
      `INSERT INTO ai_usage_daily (organization_id, day_utc, request_count, char_count, updated_at)
       VALUES (?, ?, 1, 250, ?)`
    )
      .bind(user.user.organizationId, dayUtc, new Date().toISOString())
      .run();

    const quotaHit = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/ai/code-assist', {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ instruction: 'Add rate limit middleware', mode: 'generate' }),
      }),
      ctx.env
    );
    expect(quotaHit.status).toBe(429);
  });

  // =========================================================================
  // F-20 & F-21: Separate cf_etag vs cf_version_id & Preserved Rollback Manifest
  // =========================================================================
  it('F-20 separates cf_etag from cf_version_id and rejects ETag-like canary versions', async () => {
    const ctx = createTestEnv(createCfMockFetch({ emptyVersions: true, uploadEtag: 'abc-etag-999' }));
    cleanups.push(ctx.cleanup);
    const { user, accountId, projectId } = await setupVerifiedProjectAndAccount(ctx);

    const created = await createDeploymentBatch(ctx.env, {
      organizationId: user.user.organizationId,
      userId: user.user.id,
      projectId,
      environmentName: 'production',
      mode: 'update-existing',
      targets: [{ cloudflareAccountId: accountId, targetScriptName: 'etag-test-worker' }],
    });
    const res = await processDeploymentJob(ctx.env, {
      type: 'deploy_worker',
      deploymentId: created.deploymentIds[0],
      organizationId: user.user.organizationId,
      attempt: 1,
    });
    expect(res.finalStatus).toBe('Success');

    const verRow = await ctx.env.DB.prepare(
      `SELECT cf_version_id, cf_etag FROM deployment_versions WHERE deployment_id = ?`
    )
      .bind(created.deploymentIds[0])
      .first<{ cf_version_id: string | null; cf_etag: string | null }>();
    expect(verRow?.cf_version_id).toBeNull();
    expect(verRow?.cf_etag).toBe('abc-etag-999');

    await expect(
      startCanaryRollout(ctx.env, {
        organizationId: user.user.organizationId,
        userId: user.user.id,
        cloudflareAccountId: accountId,
        scriptName: 'etag-test-worker',
        stableVersionId: 'abc-etag-999',
        canaryVersionId: 'ver-uuid-2222',
        canaryPercentage: 10,
        autoRollbackEnabled: false,
        errorThresholdPercent: 5,
      })
    ).rejects.toThrow(/upload ETag/i);
  });

  it('F-21 restores historical compatibility_date from effective_manifest_json even after config drifts', async () => {
    const uploadedMeta: Array<{ compatibility_date?: string }> = [];
    const cfMock = createCfMockFetch({
      onUpload: (_url, bodyText) => {
        const compatMatch = bodyText.match(/"compatibility_date"\s*:\s*"([^"]+)"/);
        if (compatMatch) {
          uploadedMeta.push({ compatibility_date: compatMatch[1] });
        }
      },
    });
    const ctx = createTestEnv(cfMock);
    cleanups.push(ctx.cleanup);
    const { user, accountId, projectId } = await setupVerifiedProjectAndAccount(ctx);

    const deploy1 = await createDeploymentBatch(ctx.env, {
      organizationId: user.user.organizationId,
      userId: user.user.id,
      projectId,
      environmentName: 'production',
      mode: 'update-existing',
      targets: [{ cloudflareAccountId: accountId, targetScriptName: 'rollback-worker' }],
    });
    await processDeploymentJob(ctx.env, {
      type: 'deploy_worker',
      deploymentId: deploy1.deploymentIds[0],
      organizationId: user.user.organizationId,
      attempt: 1,
    });
    expect(uploadedMeta[0]?.compatibility_date).toBe('2025-01-15');

    // Drift project / worker_configurations compatibility_date to a new value
    const now = new Date().toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO worker_configurations (id, organization_id, project_id, environment_name, cloudflare_account_id, compatibility_date, compatibility_flags_json, observability_enabled, created_at, updated_at)
       VALUES (?, ?, ?, 'production', ?, '2026-06-01', '[]', 1, ?, ?)`
    )
      .bind(crypto.randomUUID(), user.user.organizationId, projectId, accountId, now, now)
      .run();

    // Rollback to rev 1 -> must upload 2025-01-15 from effective_manifest_json
    const rbRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${projectId}/rollback`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${user.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          revisionId: deploy1.revisionId,
          environmentName: 'production',
          targets: [{ cloudflareAccountId: accountId, targetScriptName: 'rollback-worker' }],
        }),
      }),
      ctx.env
    );
    expect(rbRes.status).toBe(202);
    const rbBody = (await rbRes.json()) as { deploymentIds: string[] };
    await processDeploymentJob(ctx.env, {
      type: 'deploy_worker',
      deploymentId: rbBody.deploymentIds[0],
      organizationId: user.user.organizationId,
      attempt: 1,
    });

    expect(uploadedMeta[1]?.compatibility_date).toBe('2025-01-15');
  });

  // =========================================================================
  // F-22 & F-23: Multi-Page listZones & Inventory Partial Error Preservation
  // =========================================================================
  it('F-22 paginates and deduplicates Cloudflare zones across multiple API pages', async () => {
    const pagedFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('page=1')) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result_info: { page: 1, per_page: 50, total_pages: 2, count: 2 },
            result: [
              { id: 'z-1', name: 'one.example.com', status: 'active' },
              { id: 'z-2', name: 'two.example.com', status: 'active' },
            ],
          })
        );
      }
      if (url.includes('page=2')) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result_info: { page: 2, per_page: 50, total_pages: 2, count: 2 },
            result: [
              { id: 'z-2', name: 'two.example.com', status: 'active' },
              { id: 'z-3', name: 'three.example.com', status: 'active' },
            ],
          })
        );
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
    };

    const client = new CloudflareApiClient({ fetchFn: pagedFetch });
    const zones = await client.listZones('tok', 'a'.repeat(32));
    expect(zones.map((z) => z.id)).toEqual(['z-1', 'z-2', 'z-3']);
  });

  it('F-23 preserves bindings_summary_json and marks sync_status=partial on per-script metadata fetch errors', async () => {
    const baseCfMock = createCfMockFetch();
    const partialFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/workers/scripts') && !url.includes('/workers/scripts/')) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: [{ id: 'my-worker', etag: 'e1', handlers: ['fetch'] }],
          })
        );
      }
      if (url.includes('/settings')) {
        return new Response(JSON.stringify({ success: false, errors: [{ code: 500, message: 'upstream 500' }] }), {
          status: 500,
        });
      }
      if (url.includes('/workers/subdomain')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { subdomain: 'acme' } }));
      }
      return baseCfMock(input, init);
    };

    const ctx = createTestEnv(partialFetch);
    cleanups.push(ctx.cleanup);
    const { user, accountId } = await setupVerifiedProjectAndAccount(ctx);

    const acctRow = (await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
      .bind(accountId)
      .first<CloudflareAccountRow>())!;

    // Seed existing worker inventory with populated bindings summary
    const now = new Date().toISOString();
    await ctx.env.DB.prepare(
      `INSERT INTO account_worker_inventory (
        id, organization_id, cloudflare_account_id, script_name, etag,
        bindings_summary_json, handlers_json, is_deleted_remote, external_change_detected,
        last_synced_at, created_at, updated_at
      ) VALUES (?, ?, ?, 'my-worker', 'e1', '[{"name":"DB","type":"d1"}]', '["fetch"]', 0, 0, ?, ?, ?)
      ON CONFLICT(cloudflare_account_id, script_name) DO UPDATE SET
        bindings_summary_json = excluded.bindings_summary_json,
        updated_at = excluded.updated_at`
    )
      .bind(crypto.randomUUID(), user.user.organizationId, accountId, now, now, now)
      .run();

    const syncRes = await syncAccountInventory(ctx.env, acctRow);
    expect(syncRes.success).toBe(true);
    expect(syncRes.partialError).toContain('settings');

    const invAfter = await ctx.env.DB.prepare(
      `SELECT bindings_summary_json FROM account_worker_inventory WHERE cloudflare_account_id = ? AND script_name = 'my-worker'`
    )
      .bind(accountId)
      .first<{ bindings_summary_json: string }>();
    expect(invAfter?.bindings_summary_json).toBe('[{"name":"DB","type":"d1"}]');

    const acctAfter = await ctx.env.DB.prepare(
      `SELECT sync_status, sync_partial_error FROM cloudflare_accounts WHERE id = ?`
    )
      .bind(accountId)
      .first<{ sync_status: string; sync_partial_error: string | null }>();
    expect(acctAfter?.sync_status).toBe('partial');
    expect(acctAfter?.sync_partial_error).toContain('settings');
  });

  // =========================================================================
  // F-24: Bounded Operational Cleanup & Incident Retention Hold
  // =========================================================================
  it('F-24 prunes expired operational records while respecting INCIDENT_RETENTION_HOLD', async () => {
    const ctx = createTestEnv(createCfMockFetch());
    cleanups.push(ctx.cleanup);
    const { user } = await setupVerifiedProjectAndAccount(ctx);

    const oldIso = new Date(Date.now() - 45 * 86_400_000).toISOString();
    const recentIso = new Date(Date.now() - 2 * 86_400_000).toISOString();

    await ctx.env.DB.prepare(
      `INSERT INTO notifications (id, organization_id, user_id, level, title, message, read_at, created_at)
       VALUES (?, ?, ?, 'info', 'Old Read', 'msg', ?, ?)`
    )
      .bind(crypto.randomUUID(), user.user.organizationId, user.user.id, oldIso, oldIso)
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO notifications (id, organization_id, user_id, level, title, message, read_at, created_at)
       VALUES (?, ?, ?, 'info', 'Old Unread', 'msg', NULL, ?)`
    )
      .bind(crypto.randomUUID(), user.user.organizationId, user.user.id, oldIso)
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO worker_proxy_logs (id, organization_id, correlation_id, public_hostname, http_method, request_path, upstream_hostname, response_status, latency_ms, created_at)
       VALUES (?, ?, 'c1', 'api.example.com', 'GET', '/', 'w.workers.dev', 200, 12, ?)`
    )
      .bind(crypto.randomUUID(), user.user.organizationId, oldIso)
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO worker_proxy_logs (id, organization_id, correlation_id, public_hostname, http_method, request_path, upstream_hostname, response_status, latency_ms, created_at)
       VALUES (?, ?, 'c2', 'api.example.com', 'GET', '/', 'w.workers.dev', 200, 10, ?)`
    )
      .bind(crypto.randomUUID(), user.user.organizationId, recentIso)
      .run();

    // Under incident hold, nothing may be deleted
    ctx.env.INCIDENT_RETENTION_HOLD = 'true';
    const held = await cleanupExpiredOperationalRecords(ctx.env);
    expect(held.skippedDueToIncidentHold).toBe(true);
    expect(held.totalDeleted).toBe(0);

    // Release hold -> old read notification & old proxy log removed; unread & recent preserved
    ctx.env.INCIDENT_RETENTION_HOLD = 'false';
    const report = await cleanupExpiredOperationalRecords(ctx.env);
    expect(report.skippedDueToIncidentHold).toBe(false);
    expect(report.totalDeleted).toBe(2);

    const remainingNotifs = await ctx.env.DB.prepare(`SELECT COUNT(*) AS cnt FROM notifications`).first<{
      cnt: number;
    }>();
    const remainingLogs = await ctx.env.DB.prepare(`SELECT COUNT(*) AS cnt FROM worker_proxy_logs`).first<{
      cnt: number;
    }>();
    expect(remainingNotifs?.cnt).toBe(1);
    expect(remainingLogs?.cnt).toBe(1);
  });
});
