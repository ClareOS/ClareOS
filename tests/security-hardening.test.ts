import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import JSZip from 'jszip';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildPrimaryProxyDeploymentManifest,
  buildPrimaryProxyWorkerModules,
  buildPrimaryProxyWranglerToml,
} from '../src/proxy-worker/bundle-builder';
import { enforceGatewayPolicy } from '../src/proxy-worker/gateway-policy';
import { resolveProxyTarget } from '../src/proxy-worker/hostname-resolver';
import { isDisallowedIpAddress, validateCorsAllowOrigin, validateUpstreamUrl } from '../src/proxy-worker/proxy-config';
import { sanitizeRequestPathForLog } from '../src/proxy-worker/proxy-logging';
import { handleProxyRequest } from '../src/proxy-worker/proxy-router';
import { resolveAndValidateUpstreamDns } from '../src/proxy-worker/upstream-fetch';
import { LocalKVNamespace } from '../src/runtime/kv-local';
import {
  extractVerifyTokenFromLocation,
  resetEmailVerificationDedupeForTests,
  submitOneClickEmailVerification,
} from '../src/lib/email-verification';
import cloudflareEntry from '../src/worker/cloudflare-entry';
import {
  encryptSecret,
  generateTotpCode,
  redactSecrets,
  sha256Hex,
  toBase64Url,
} from '../src/worker/crypto';
import {
  checkRateLimit,
  decryptSecretWithEnv,
  ensureAutoEncryptionKey,
  getEncryptionKey,
} from '../src/worker/security';
import { validateAlertWebhookUrl } from '../src/worker/services/alerts';
import type { CloudflareAccountRow } from '../src/worker/services/credentials';
import { matchesBranchPattern } from '../src/worker/services/git-deploy';
import { syncPrimaryProxyWorkerDeployment } from '../src/worker/services/proxy-service';
import { isForbiddenArtifactName, validateArtifactTree, validateDistributableSourceTree } from '../vite.config';
import { createTestEnv, extractSessionCookie, registerTestUser } from './test-harness';
import { createWebAuthnRegistrationPayload } from './webauthn-test-helper';

describe('Security Hardening & Regression Suite', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('1. blocks D1 SQL write/stacked/CTE/PRAGMA bypasses by viewer accounts', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'sqladmin@example.com' });
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/team/members', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          email: 'sqlviewer@example.com',
          fullName: 'SQL Viewer',
          password: 'ViewerPassword123!',
          role: 'viewer',
        }),
      }),
      ctx.env
    );

    const viewerLogin = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'sqlviewer@example.com', password: 'ViewerPassword123!' }),
      }),
      ctx.env
    );
    const viewerCookie = extractSessionCookie(viewerLogin);
    const viewerJson = (await viewerLogin.json()) as { csrfToken: string };

    const bypassPayloads = [
      'SELECT 1; DELETE FROM users',
      'WITH deleted AS (DELETE FROM users RETURNING *) SELECT * FROM deleted',
      '/* harmless */ DROP TABLE users',
      '-- select\nUPDATE users SET email_verified = 1',
      'PRAGMA journal_mode = WAL',
      'VACUUM',
    ];

    for (const sql of bypassPayloads) {
      const res = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/resources/00000000-0000-0000-0000-000000000001/d1/db1/query', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${viewerCookie}`,
            'X-CSRF-Token': viewerJson.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ sql }),
        }),
        ctx.env
      );
      expect(res.status, `Payload should be rejected with 403: ${sql}`).toBe(403);
    }
  });

  it('2. blocks R2 traversal, oversized multipart uploads, and hardens R2 download headers', async () => {
    const cfAcctId = 'a1'.repeat(16);
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok1', status: 'active' } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.match(/\/accounts\/[a-f0-9]{32}$/)) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: cfAcctId, name: 'Test CF', type: 'standard' } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes(`/accounts/${cfAcctId}/r2/buckets/my-bucket/objects/`)) {
        return new Response('<script>alert(1)</script>', {
          status: 200,
          headers: { 'Content-Type': 'text/html' },
        });
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'r2admin@example.com' });
    const addAcct = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          accountName: 'R2 CF',
          cfAccountId: cfAcctId,
          apiToken: 'cfat_test_token_1234567890',
        }),
      }),
      ctx.env
    );
    expect(addAcct.status).toBe(201);
    const { account } = (await addAcct.json()) as { account: { id: string } };

    // Path traversal key rejected with 400
    const travRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/resources/${account.id}/r2/my-bucket/object?key=${encodeURIComponent('../etc/passwd')}`,
        { headers: { Cookie: `wm_session=${admin.sessionToken}` } }
      ),
      ctx.env
    );
    expect(travRes.status).toBe(400);

    // Oversized multipart upload (> 10MB) rejected with 413
    const form = new FormData();
    const bigBlob = new File([new Uint8Array(10 * 1024 * 1024 + 32)], 'huge.bin', { type: 'application/octet-stream' });
    form.append('file', bigBlob);
    const bigRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${account.id}/r2/my-bucket/object`, {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
        },
        body: form,
      }),
      ctx.env
    );
    expect(bigRes.status).toBe(413);

    // Valid download gets sandbox CSP, nosniff, and sanitized attachment Content-Disposition
    const dlRes = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/resources/${account.id}/r2/my-bucket/object?key=${encodeURIComponent('folder/report;bad"name.html')}`,
        { headers: { Cookie: `wm_session=${admin.sessionToken}` } }
      ),
      ctx.env
    );
    expect(dlRes.status).toBe(200);
    expect(dlRes.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(dlRes.headers.get('Content-Security-Policy')).toBe('sandbox');
    expect(dlRes.headers.get('Cache-Control')).toBe('no-store');
    expect(dlRes.headers.get('Content-Disposition')).toBe('attachment; filename="report_bad_name.html"');
  });

  it('3. blocks SSRF encodings and enforces gateway hostname ownership & size caps', async () => {
    const ssrfUrls = [
      'https://[::1]/',
      'https://[::ffff:169.254.169.254]/latest/meta-data',
      'https://0x7f000001/',
      'https://2130706433/',
      'https://127.1/',
      'https://0177.0.0.1/',
      'https://metadata.google.internal/',
      'https://10.20.30.40/',
    ];

    for (const url of ssrfUrls) {
      expect(validateUpstreamUrl(url, { allowCustomHttpsOrigin: true }).valid, `Upstream SSRF URL should fail: ${url}`).toBe(false);
      expect(validateAlertWebhookUrl(url).valid, `Webhook SSRF URL should fail: ${url}`).toBe(false);
    }

    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);
    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'ssrfadmin@example.com' });

    for (const badHost of ['[::1]', '0x7f000001', 'metadata.google.internal', '127.0.0.1']) {
      const res = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/_proxy-gateway/health', {
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-Proxy-Target-Host': badHost,
          },
        }),
        ctx.env
      );
      expect(res.status, `Gateway private host ${badHost} must return 400`).toBe(400);
    }

    // Valid public hostname not owned by org must return 404
    const unownedRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/_proxy-gateway/health', {
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-Proxy-Target-Host': 'unowned-host.example.com',
        },
      }),
      ctx.env
    );
    expect(unownedRes.status).toBe(404);
  });

  it('4. rejects CRLF CORS allowOrigin and redacts proxy secrets in audit logs', async () => {
    expect(validateCorsAllowOrigin('*')).toBe('*');
    expect(validateCorsAllowOrigin('https://app.example.com')).toBe('https://app.example.com');
    expect(validateCorsAllowOrigin('https://evil.com\r\nX-Injected: 1')).toBeNull();
    expect(validateCorsAllowOrigin('javascript:alert(1)')).toBeNull();

    const mockFetch: typeof fetch = async () =>
      new Response(JSON.stringify({ success: true, errors: [], result: { id: 'clareos-proxy' } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'proxyredact@example.com' });

    const now = new Date().toISOString();
    const acctId = '11111111-1111-4111-8111-111111111111';
    const mappingId = '22222222-2222-4222-8222-222222222222';
    const encTok = await encryptSecret('cfat_dummy_proxy_token_1234', ctx.env.ENCRYPTION_KEY!, 'v1');
    await ctx.env.DB.prepare(
      `INSERT INTO cloudflare_accounts (id, organization_id, account_name, cf_account_id, auth_type, encrypted_api_token, api_token_iv, key_version, status, created_at, updated_at)
       VALUES (?, ?, 'P1', 'cf-p1', 'api_token', ?, ?, 'v1', 'connected', ?, ?)`
    )
      .bind(acctId, admin.user.organizationId, encTok.ciphertext, encTok.iv, now, now)
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO worker_proxy_mappings (
        id, organization_id, primary_cloudflare_account_id, primary_zone_id, primary_zone_name,
        proxy_worker_script_name, public_hostname, route_pattern, secondary_cloudflare_account_id,
        secondary_worker_script_name, upstream_worker_url, status, created_at, updated_at
      ) VALUES (?, ?, ?, 'z1', 'example.com', 'clareos-proxy', 'api.example.com', 'api.example.com/*', ?, 'up-worker', 'https://up-worker.sub.workers.dev', 'active', ?, ?)`
    )
      .bind(mappingId, admin.user.organizationId, acctId, acctId, now, now)
      .run();

    // Reject CRLF CORS header in PATCH /api/proxy/mappings/:id
    const crlfRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${mappingId}`, {
        method: 'PATCH',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          gatewayPolicy: {
            corsEnabled: true,
            corsAllowOrigin: 'https://evil.com\r\nX-Injected: true',
          },
        }),
      }),
      ctx.env
    );
    expect(crlfRes.status).toBe(400);

    // Valid PATCH with apiKey & jwtSecret must scrub secrets in audit_logs
    const patchRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${mappingId}`, {
        method: 'PATCH',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          gatewayPolicy: {
            requireApiKey: true,
            apiKey: 'secret-api-key-value-9999',
            requireJwt: true,
            jwtSecret: 'super-jwt-hmac-secret-8888',
            corsEnabled: true,
            corsAllowOrigin: 'https://app.example.com',
          },
        }),
      }),
      ctx.env
    );
    expect(patchRes.status).toBe(200);

    const logRow = await ctx.env.DB.prepare(
      `SELECT details_json FROM audit_logs WHERE organization_id = ? AND action = 'proxy.mapping_updated' ORDER BY created_at DESC LIMIT 1`
    )
      .bind(admin.user.organizationId)
      .first<{ details_json: string }>();
    expect(logRow?.details_json).toBeTruthy();
    expect(logRow?.details_json).not.toContain('secret-api-key-value-9999');
    expect(logRow?.details_json).not.toContain('super-jwt-hmac-secret-8888');
    expect(logRow?.details_json).toContain('[REDACTED]');
  });

  it('5. neutralizes formula cells in deployment CSV exports', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);
    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'csvadmin@example.com' });
    const now = new Date().toISOString();
    const acctId = '33333333-3333-4333-8333-333333333333';
    const projId = '44444444-4444-4444-8444-444444444444';
    const revId = '77777777-7777-4777-8777-777777777777';
    const batchId = '55555555-5555-4555-8555-555555555555';

    await ctx.env.DB.prepare(
      `INSERT INTO cloudflare_accounts (id, organization_id, account_name, cf_account_id, auth_type, encrypted_api_token, api_token_iv, key_version, status, created_at, updated_at)
       VALUES (?, ?, '=HYPERLINK("https://evil.example","Click")', 'cf-csv', 'api_token', 'enc', 'iv', 'v1', 'connected', ?, ?)`
    )
      .bind(acctId, admin.user.organizationId, now, now)
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO worker_projects (id, organization_id, name, slug, description, main_module, compatibility_date, compatibility_flags_json, observability_enabled, created_by, created_at, updated_at)
       VALUES (?, ?, '@SUM(1+1)', 'sum-proj', '', 'src/index.ts', '2026-01-01', '[]', 1, ?, ?, ?)`
    )
      .bind(projId, admin.user.organizationId, admin.user.id, now, now)
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO project_revisions (id, organization_id, project_id, revision_number, main_module, compatibility_date, manifest_json, r2_snapshot_key, checksum_sha256, created_by, created_at)
       VALUES (?, ?, ?, 1, 'src/index.ts', '2026-01-01', '{}', 'snap-key', 'abc', ?, ?)`
    )
      .bind(revId, admin.user.organizationId, projId, admin.user.id, now)
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO deployment_batches (id, organization_id, project_id, revision_id, mode, total_jobs, succeeded_jobs, failed_jobs, cancelled_jobs, status, initiated_by, created_at, updated_at)
       VALUES (?, ?, ?, ?, 'update-existing', 1, 0, 1, 0, 'Failed', ?, ?, ?)`
    )
      .bind(batchId, admin.user.organizationId, projId, revId, admin.user.id, now, now)
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO deployments (id, batch_id, organization_id, project_id, revision_id, cloudflare_account_id, target_script_name, environment_name, mode, status, idempotency_key, attempt_count, error_message, created_at, updated_at)
       VALUES ('66666666-6666-4666-8666-666666666666', ?, ?, ?, ?, ?, '=cmd|"/C calc"!A0', 'production', 'update-existing', 'Failed', 'csv-idem-1', 1, '+1+1', ?, ?)`
    )
      .bind(batchId, admin.user.organizationId, projId, revId, acctId, now, now)
      .run();

    const csvRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/deployments/batches/${batchId}/export?format=csv`, {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(csvRes.status).toBe(200);
    expect(csvRes.headers.get('X-Content-Type-Options')).toBe('nosniff');
    const csvText = await csvRes.text();
    expect(csvText).toContain("'@SUM(1+1)");
    expect(csvText).toContain("'=HYPERLINK(");
    expect(csvText).toContain("'=cmd|");
    expect(csvText).toContain("'+1+1");
  });

  it('6. prevents Git repo traversal, webhook body bombs, and ReDoS in branch pattern matching', async () => {
    const t0 = performance.now();
    expect(matchesBranchPattern('aaaaaaaaaaaaaaaaaaaaaaaaab', 'a**a**a**a**a**a**a**a**a**c')).toBe(false);
    expect(performance.now() - t0).toBeLessThan(100);
    expect(matchesBranchPattern('feature/auth/v2', 'main,feature/**')).toBe(true);
    expect(matchesBranchPattern('feature/auth/v2', 'feature/*')).toBe(false);

    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);
    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'gitsec@example.com' });

    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ name: 'git-sec-proj' }),
      }),
      ctx.env
    );
    const proj = (await projRes.json()) as { id: string };

    const badImport = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/git/import-repo', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ projectId: proj.id, repoFullName: '../secret-org' }),
      }),
      ctx.env
    );
    expect(badImport.status).toBe(400);

    const badWebhook = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/webhooks/git/some-token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: 'a'.repeat(2 * 1024 * 1024 + 64),
      }),
      ctx.env
    );
    expect(badWebhook.status).toBe(413);
  });

  it('7. enforces WebAuthn origin/RP-ID strictness, UV for MFA bypass, and sign counter monotonicity', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const user = await registerTestUser(ctx.app, ctx.env, { email: 'webauthn@example.com' });
    const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const credentialId = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));

    const regOptsRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/passkeys/register-options', {
        method: 'POST',
        headers: { Cookie: `wm_session=${user.sessionToken}`, 'X-CSRF-Token': user.csrfToken },
      }),
      ctx.env
    );
    const regOpts = (await regOptsRes.json()) as { challenge: string; rp: { id: string } };

    // Mismatched scheme (http instead of https) rejected
    const badOriginRegPayload = await createWebAuthnRegistrationPayload({
      keyPair: kp,
      alg: 'ES256',
      credentialId,
      challenge: regOpts.challenge,
      rpId: regOpts.rp.id,
      origin: 'http://test.worker-manager.local',
    });
    const badRegRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/passkeys/register-verify', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${user.sessionToken}`,
          'X-CSRF-Token': user.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(badOriginRegPayload),
      }),
      ctx.env
    );
    expect(badRegRes.status).toBe(400);

    // Valid registration
    const goodRegPayload = await createWebAuthnRegistrationPayload({
      keyPair: kp,
      alg: 'ES256',
      credentialId,
      challenge: regOpts.challenge,
      rpId: regOpts.rp.id,
      origin: 'https://test.worker-manager.local',
    });
    const goodRegRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/passkeys/register-verify', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${user.sessionToken}`,
          'X-CSRF-Token': user.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(goodRegPayload),
      }),
      ctx.env
    );
    expect(goodRegRes.status).toBe(201);

    // Sign a login assertion with signCount = 5 and UV = false
    const signAssertion = async (challenge: string, rpId: string, signCount: number, flags = 0x05) => {
      const clientBytes = new TextEncoder().encode(
        JSON.stringify({
          type: 'webauthn.get',
          challenge,
          origin: 'https://test.worker-manager.local',
        })
      );
      const rpHashBytes = new Uint8Array(
        sha256Hex(rpId)
          .match(/.{2}/g)!
          .map((h) => parseInt(h, 16))
      );
      const authData = new Uint8Array(37);
      authData.set(rpHashBytes, 0);
      authData[32] = flags;
      authData[33] = (signCount >>> 24) & 0xff;
      authData[34] = (signCount >>> 16) & 0xff;
      authData[35] = (signCount >>> 8) & 0xff;
      authData[36] = signCount & 0xff;
      const clientHashBuf = new Uint8Array(await crypto.subtle.digest('SHA-256', clientBytes));
      const payloadToSign = new Uint8Array(authData.length + clientHashBuf.length);
      payloadToSign.set(authData, 0);
      payloadToSign.set(clientHashBuf, authData.length);
      const sig = new Uint8Array(
        await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, payloadToSign)
      );
      return {
        clientDataJSON: toBase64Url(clientBytes),
        authenticatorData: toBase64Url(authData),
        signature: toBase64Url(sig),
      };
    };

    // Wrong RP ID rejected even when localhost host header
    const opts1Res = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/passkeys/login-options', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'webauthn@example.com' }),
      }),
      ctx.env
    );
    const opts1 = (await opts1Res.json()) as { challenge: string; rpId: string };
    const wrongRpAssertion = await signAssertion(opts1.challenge, 'evil-rp.example.com', 5);
    const wrongRpRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/passkeys/login-verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Host: 'localhost:3000' },
        body: JSON.stringify({ credentialId, ...wrongRpAssertion }),
      }),
      ctx.env
    );
    expect(wrongRpRes.status).toBe(401);

    // Enable MFA on the user first to test UV=0 does not bypass MFA
    const setupRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/setup', {
        method: 'POST',
        headers: { Cookie: `wm_session=${user.sessionToken}`, 'X-CSRF-Token': user.csrfToken },
      }),
      ctx.env
    );
    const { secret } = (await setupRes.json()) as { secret: string };
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/enable', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${user.sessionToken}`,
          'X-CSRF-Token': user.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ code: await generateTotpCode(secret) }),
      }),
      ctx.env
    );

    // Passkey login with signCount=5 and UP=1, UV=0 -> must still require MFA
    const assertionNoUv = await signAssertion(opts1.challenge, opts1.rpId, 5, 0x01);
    const noUvRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/passkeys/login-verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ credentialId, ...assertionNoUv }),
      }),
      ctx.env
    );
    expect(noUvRes.status).toBe(200);
    const noUvJson = (await noUvRes.json()) as { mfaRequired?: boolean };
    expect(noUvJson.mfaRequired).toBe(true);

    // Next login attempt with cloned signCount=5 (not > stored 5) -> rejected 401
    const opts2Res = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/passkeys/login-options', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'webauthn@example.com' }),
      }),
      ctx.env
    );
    const opts2 = (await opts2Res.json()) as { challenge: string; rpId: string };
    const cloneAssertion = await signAssertion(opts2.challenge, opts2.rpId, 5, 0x05);
    const cloneRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/passkeys/login-verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ credentialId, ...cloneAssertion }),
      }),
      ctx.env
    );
    expect(cloneRes.status).toBe(401);
  });

  it('8. isolates pending MFA setup secret until verified and blocks setup when MFA active', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const user = await registerTestUser(ctx.app, ctx.env, { email: 'mfaiso@example.com' });
    const setupRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/setup', {
        method: 'POST',
        headers: { Cookie: `wm_session=${user.sessionToken}`, 'X-CSRF-Token': user.csrfToken },
      }),
      ctx.env
    );
    expect(setupRes.status).toBe(200);
    const { secret } = (await setupRes.json()) as { secret: string };

    // User row in DB must still have NULL mfa_secret_encrypted until /enable succeeds
    const beforeEnable = await ctx.env.DB.prepare(
      `SELECT mfa_enabled, mfa_secret_encrypted FROM users WHERE id = ?`
    )
      .bind(user.user.id)
      .first<{ mfa_enabled: number; mfa_secret_encrypted: string | null }>();
    expect(beforeEnable?.mfa_enabled).toBe(0);
    expect(beforeEnable?.mfa_secret_encrypted).toBeNull();

    const enableRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/enable', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${user.sessionToken}`,
          'X-CSRF-Token': user.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ code: await generateTotpCode(secret) }),
      }),
      ctx.env
    );
    expect(enableRes.status).toBe(200);

    // Calling /setup while MFA active is blocked
    const reSetupRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/setup', {
        method: 'POST',
        headers: { Cookie: `wm_session=${user.sessionToken}`, 'X-CSRF-Token': user.csrfToken },
      }),
      ctx.env
    );
    expect(reSetupRes.status).toBe(400);
  });

  it('9. enforces Team RBAC guards, session revocation on permission change, activity audit hiding, and OAuth redirect validation', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const superAdmin = await registerTestUser(ctx.app, ctx.env, { email: 'owner@example.com' });

    // Reject foreign OAuth redirectUri
    const badOAuth = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${superAdmin.sessionToken}`,
          'X-CSRF-Token': superAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ redirectUri: 'https://evil.example.com/api/accounts/oauth/callback' }),
      }),
      ctx.env
    );
    expect(badOAuth.status).toBe(400);

    // Add org_admin and developer
    const addOrgAdmin = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/team/members', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${superAdmin.sessionToken}`,
          'X-CSRF-Token': superAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          email: 'orgadmin@example.com',
          fullName: 'Org Admin',
          password: 'OrgAdminPassword123!',
          role: 'org_admin',
        }),
      }),
      ctx.env
    );
    expect(addOrgAdmin.status).toBe(201);
    const orgAdminData = (await addOrgAdmin.json()) as { id: string };

    const addDev = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/team/members', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${superAdmin.sessionToken}`,
          'X-CSRF-Token': superAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          email: 'devmember@example.com',
          fullName: 'Dev Member',
          password: 'DevPassword123!',
          role: 'developer',
        }),
      }),
      ctx.env
    );
    expect(addDev.status).toBe(201);
    const devData = (await addDev.json()) as { id: string };

    const orgAdminLogin = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'orgadmin@example.com', password: 'OrgAdminPassword123!' }),
      }),
      ctx.env
    );
    const orgAdminCookie = extractSessionCookie(orgAdminLogin);
    const orgAdminJson = (await orgAdminLogin.json()) as { csrfToken: string };

    const superMemberRow = await ctx.env.DB.prepare(
      `SELECT id FROM organization_members WHERE organization_id = ? AND user_id = ?`
    )
      .bind(superAdmin.user.organizationId, superAdmin.user.id)
      .first<{ id: string }>();

    // org_admin cannot modify super_admin
    const modSuper = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/team/members/${superMemberRow!.id}`, {
        method: 'PATCH',
        headers: {
          Cookie: `wm_session=${orgAdminCookie}`,
          'X-CSRF-Token': orgAdminJson.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ role: 'viewer' }),
      }),
      ctx.env
    );
    expect(modSuper.status).toBe(403);

    // org_admin cannot delete super_admin
    const delSuper = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/team/members/${superMemberRow!.id}`, {
        method: 'DELETE',
        headers: {
          Cookie: `wm_session=${orgAdminCookie}`,
          'X-CSRF-Token': orgAdminJson.csrfToken,
        },
      }),
      ctx.env
    );
    expect(delSuper.status).toBe(403);

    // org_admin cannot modify own customPermissions
    const modSelf = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/team/members/${orgAdminData.id}`, {
        method: 'PATCH',
        headers: {
          Cookie: `wm_session=${orgAdminCookie}`,
          'X-CSRF-Token': orgAdminJson.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ customPermissions: { 'accounts.read': false } }),
      }),
      ctx.env
    );
    expect(modSelf.status).toBe(400);

    // Developer logs in, then Super Admin downgrades developer -> active session revoked immediately
    const devLogin = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'devmember@example.com', password: 'DevPassword123!' }),
      }),
      ctx.env
    );
    const devCookie = extractSessionCookie(devLogin);

    const downgradeRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/team/members/${devData.id}`, {
        method: 'PATCH',
        headers: {
          Cookie: `wm_session=${superAdmin.sessionToken}`,
          'X-CSRF-Token': superAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ role: 'viewer' }),
      }),
      ctx.env
    );
    expect(downgradeRes.status).toBe(200);

    const devAfterRevoke = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/me', {
        headers: { Cookie: `wm_session=${devCookie}` },
      }),
      ctx.env
    );
    expect(devAfterRevoke.status).toBe(401);

    // Viewer logs in and queries /api/monitoring/activity -> auditLogs must be []
    const viewerLogin = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'devmember@example.com', password: 'DevPassword123!' }),
      }),
      ctx.env
    );
    const viewerCookie = extractSessionCookie(viewerLogin);
    const activityRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/monitoring/activity', {
        headers: { Cookie: `wm_session=${viewerCookie}` },
      }),
      ctx.env
    );
    expect(activityRes.status).toBe(200);
    const activityJson = (await activityRes.json()) as { auditLogs: unknown[] };
    expect(activityJson.auditLogs).toEqual([]);

    // Viewer with revoked team.read customPermission cannot access GET /api/team/members
    const revokeReadRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/team/members/${devData.id}`, {
        method: 'PATCH',
        headers: {
          Cookie: `wm_session=${superAdmin.sessionToken}`,
          'X-CSRF-Token': superAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ customPermissions: { 'team.read': false } }),
      }),
      ctx.env
    );
    expect(revokeReadRes.status).toBe(200);

    const viewerLogin2 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'devmember@example.com', password: 'DevPassword123!' }),
      }),
      ctx.env
    );
    const viewerCookie2 = extractSessionCookie(viewerLogin2);
    const blockedMembersRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/team/members', {
        headers: { Cookie: `wm_session=${viewerCookie2}` },
      }),
      ctx.env
    );
    expect(blockedMembersRes.status).toBe(403);

    // POST /api/team/members must reject attaching an existing user from another org
    const crossOrgUser = await registerTestUser(ctx.app, ctx.env, { email: 'cross-org-target@example.com' });
    const crossOrgAttach = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/team/members', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${superAdmin.sessionToken}`,
          'X-CSRF-Token': superAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          email: crossOrgUser.user.email,
          fullName: 'Cross Org User',
          password: 'IgnoredPassword123!',
          role: 'developer',
        }),
      }),
      ctx.env
    );
    expect(crossOrgAttach.status).toBe(409);

    // Unverified user cannot accept team invitation; verified user with matching inviteToken succeeds
    const inviteRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/team/invitations', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${superAdmin.sessionToken}`,
          'X-CSRF-Token': superAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ email: 'unverified-invitee@example.com', role: 'developer' }),
      }),
      ctx.env
    );
    expect(inviteRes.status).toBe(201);
    const { inviteToken } = (await inviteRes.json()) as { inviteToken: string };

    const invitee = await registerTestUser(ctx.app, ctx.env, { email: 'unverified-invitee@example.com' });
    const acceptBlocked = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/team/invitations/accept', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${invitee.sessionToken}`,
          'X-CSRF-Token': invitee.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ inviteToken }),
      }),
      ctx.env
    );
    expect(acceptBlocked.status).toBe(403);

    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1 WHERE id = ?`).bind(invitee.user.id).run();
    const acceptAllowed = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/team/invitations/accept', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${invitee.sessionToken}`,
          'X-CSRF-Token': invitee.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ inviteToken }),
      }),
      ctx.env
    );
    expect(acceptAllowed.status).toBe(200);
  });

  it('10. keeps proxy JWT secrets out of plaintext KV/bindings, uses secret_text, and fails closed on missing secrets', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'proxysec@example.com' });
    const now = new Date().toISOString();
    const acctId = 'a0a0a0a0-1111-4111-8111-111111111111';
    const mappingId = 'b0b0b0b0-2222-4222-8222-222222222222';
    const jwtSecretPlain = 'ultra-secret-hs256-proxy-key-2026';

    const encTok = await encryptSecret('cfat_proxy_deploy_token_1234', ctx.env.ENCRYPTION_KEY!, 'v1');
    const encJwt = await encryptSecret(jwtSecretPlain, ctx.env.ENCRYPTION_KEY!, 'v1');

    await ctx.env.DB.prepare(
      `INSERT INTO cloudflare_accounts (id, organization_id, account_name, cf_account_id, auth_type, encrypted_api_token, api_token_iv, key_version, status, created_at, updated_at)
       VALUES (?, ?, 'Primary CF', 'cf-primary-1', 'api_token', ?, ?, 'v1', 'connected', ?, ?)`
    )
      .bind(acctId, admin.user.organizationId, encTok.ciphertext, encTok.iv, now, now)
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO worker_proxy_mappings (
        id, organization_id, primary_cloudflare_account_id, primary_zone_id, primary_zone_name,
        proxy_worker_script_name, public_hostname, route_pattern, secondary_cloudflare_account_id,
        secondary_worker_script_name, upstream_worker_url, status, gateway_policy_json,
        jwt_secret_encrypted, jwt_secret_iv, created_at, updated_at
      ) VALUES (?, ?, ?, 'z1', 'example.com', 'clareos-proxy', 'jwt.example.com', '*.example.com/*', ?, 'up-worker', 'https://up-worker.sub.workers.dev', 'active', ?, ?, ?, ?, ?)`
    )
      .bind(
        mappingId,
        admin.user.organizationId,
        acctId,
        acctId,
        JSON.stringify({ requireJwt: true, corsEnabled: true, corsAllowOrigin: 'https://invalid\r\nevil.com' }),
        encJwt.ciphertext,
        encJwt.iv,
        now,
        now
      )
      .run();

    let capturedMetadata: { bindings?: Array<{ type: string; name: string; text?: string }> } | null = null;
    ctx.env.fetchImpl = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/workers/scripts/clareos-proxy')) {
        const form = init?.body as FormData;
        const metaRaw = form.get('metadata');
        if (typeof metaRaw === 'string') {
          capturedMetadata = JSON.parse(metaRaw) as typeof capturedMetadata;
        } else if (metaRaw && typeof (metaRaw as Blob).text === 'function') {
          capturedMetadata = JSON.parse(await (metaRaw as Blob).text()) as typeof capturedMetadata;
        }
        return new Response(JSON.stringify({ success: true, errors: [], result: { etag: 'etag-1' } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const primaryAcctRow = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
      .bind(acctId)
      .first<import('../src/worker/services/credentials').CloudflareAccountRow>();
    expect(primaryAcctRow).toBeTruthy();

    const deployResult = await syncPrimaryProxyWorkerDeployment(ctx.env, admin.user.organizationId, primaryAcctRow!, 'clareos-proxy');
    expect(deployResult.deployed).toBe(true);
    expect(capturedMetadata).toBeTruthy();

    const plainBinding = capturedMetadata!.bindings!.find((b) => b.name === 'PROXY_MAPPINGS_JSON');
    const secretBinding = capturedMetadata!.bindings!.find((b) => b.type === 'secret_text');
    expect(plainBinding?.text).toBeTruthy();
    expect(plainBinding?.text).not.toContain(jwtSecretPlain);
    expect(secretBinding?.name).toMatch(/^PROXY_JWT_SECRET_/);
    expect(secretBinding?.text).toBe(jwtSecretPlain);

    const kvCached = await ctx.env.APP_KV.get('proxy:host:jwt.example.com');
    expect(kvCached).toBeTruthy();
    expect(kvCached).not.toContain(jwtSecretPlain);

    // Resolving via KV cache still enforces HS256 JWT (via bound secret or D1 decryption) and rejects invalid/missing JWT
    const unauthReq = new Request('https://jwt.example.com/data', { headers: { Host: 'jwt.example.com' } });
    const unauthRes = await handleProxyRequest(unauthReq, ctx.env);
    expect(unauthRes.status).toBe(401);

    // Fail closed when requireJwt is true and no secret can be resolved
    await expect(
      enforceGatewayPolicy(
        new Request('https://jwt.example.com/data'),
        'jwt.example.com',
        { requireJwt: true, jwtSecret: null },
        ctx.env.APP_KV,
        'corr-1'
      )
    ).rejects.toMatchObject({ status: 401, category: 'UNAUTHORIZED_JWT' });

    // Fail closed when requireApiKey is true and no key hash is configured
    await expect(
      enforceGatewayPolicy(
        new Request('https://jwt.example.com/data'),
        'jwt.example.com',
        { requireApiKey: true, apiKeyHashSha256: null },
        ctx.env.APP_KV,
        'corr-2'
      )
    ).rejects.toMatchObject({ status: 401, category: 'UNAUTHORIZED_API_KEY' });

    // Invalid corsAllowOrigin does not fail open to '*'
    const corsEval = await enforceGatewayPolicy(
      new Request('https://jwt.example.com/data', { method: 'OPTIONS' }),
      'jwt.example.com',
      { corsEnabled: true, corsAllowOrigin: 'javascript:alert(1)' },
      ctx.env.APP_KV,
      'corr-3'
    );
    expect(corsEval.corsOrigin).toBeUndefined();
    expect(corsEval.preflightResponse?.headers.get('Access-Control-Allow-Origin')).toBeNull();

    // Valid HS256 JWT works seamlessly with secret resolved from KV + D1 / binding
    const header = toBase64Url(new TextEncoder().encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
    const payload = toBase64Url(new TextEncoder().encode(JSON.stringify({ sub: 'svc', exp: Math.floor(Date.now() / 1000) + 300 })));
    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(jwtSecretPlain),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    const mac = await crypto.subtle.sign('HMAC', cryptoKey, new TextEncoder().encode(`${header}.${payload}`));
    const validJwt = `${header}.${payload}.${toBase64Url(new Uint8Array(mac))}`;
    const resolved = await resolveProxyTarget('jwt.example.com', {
      DB: ctx.env.DB,
      APP_KV: ctx.env.APP_KV,
      ENCRYPTION_KEY: ctx.env.ENCRYPTION_KEY,
    });
    expect(resolved.gatewayPolicy.jwtSecret).toBe(jwtSecretPlain);
    expect(validateCorsAllowOrigin('https://evil.com\r\nX-Test: 1')).toBeNull();

    const authedRes = await handleProxyRequest(
      new Request('https://jwt.example.com/data', {
        headers: { Host: 'jwt.example.com', Authorization: `Bearer ${validJwt}` },
      }),
      ctx.env
    );
    expect(authedRes.status).toBe(200);
  });

  it('11. generated standalone proxy bundle enforces KV rate limits, secret_text JWTs, and strict CORS', async () => {
    const bundle = buildPrimaryProxyWorkerModules();
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-proxy-bundle-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

    for (const f of bundle.files) {
      const targetName = f.filePath === 'index.js' ? 'index.mjs' : f.filePath;
      fs.writeFileSync(path.join(tmpDir, targetName), f.content, 'utf8');
    }

    const mod = (await import(/* @vite-ignore */ pathToFileURL(path.join(tmpDir, 'index.mjs')).href)) as {
      default: { fetch: (req: Request, env: Record<string, unknown>) => Promise<Response> };
    };

    const kvMap = new Map<string, string>();
    const fakeKv = {
      get: async (k: string) => kvMap.get(k) ?? null,
      put: async (k: string, v: string) => {
        kvMap.set(k, v);
      },
    };

    const secret = 'bundle-jwt-secret-123456';
    const header = toBase64Url(new TextEncoder().encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
    const payload = toBase64Url(new TextEncoder().encode(JSON.stringify({ sub: 'u1', exp: Math.floor(Date.now() / 1000) + 120 })));
    const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${header}.${payload}`));
    const jwt = `${header}.${payload}.${toBase64Url(new Uint8Array(mac))}`;

    const origFetch = globalThis.fetch;
    globalThis.fetch = async () => new Response(JSON.stringify({ ok: true }), { status: 200 });
    try {
      const proxyEnv = {
        PROXY_KV: fakeKv,
        PROXY_JWT_SECRET_TEST: secret,
        PROXY_MAPPINGS_JSON: JSON.stringify({
          'api.bundle.example.com': {
            upstreamUrl: 'https://up.sub.workers.dev',
            status: 'active',
            gatewayPolicy: {
              requireJwt: true,
              jwtSecretBinding: 'PROXY_JWT_SECRET_TEST',
              rateLimitPerMinute: 2,
              corsEnabled: true,
              corsAllowOrigin: 'ftp://bad.example.com',
            },
          },
        }),
      };

      const preflight = await mod.default.fetch(
        new Request('https://api.bundle.example.com/hello', { method: 'OPTIONS', headers: { Host: 'api.bundle.example.com' } }),
        proxyEnv
      );
      expect(preflight.status).toBe(204);
      expect(preflight.headers.get('Access-Control-Allow-Origin')).toBeNull();

      const unauth = await mod.default.fetch(
        new Request('https://api.bundle.example.com/hello', { headers: { Host: 'api.bundle.example.com' } }),
        proxyEnv
      );
      expect(unauth.status).toBe(401);

      const ok1 = await mod.default.fetch(
        new Request('https://api.bundle.example.com/hello', {
          headers: { Host: 'api.bundle.example.com', Authorization: `Bearer ${jwt}`, 'CF-Connecting-IP': '198.51.100.10' },
        }),
        proxyEnv
      );
      expect(ok1.status).toBe(200);
      expect(ok1.headers.get('X-RateLimit-Remaining')).toBe('1');

      const ok2 = await mod.default.fetch(
        new Request('https://api.bundle.example.com/hello', {
          headers: { Host: 'api.bundle.example.com', Authorization: `Bearer ${jwt}`, 'CF-Connecting-IP': '198.51.100.10' },
        }),
        proxyEnv
      );
      expect(ok2.status).toBe(200);
      expect(ok2.headers.get('X-RateLimit-Remaining')).toBe('0');

      const limited = await mod.default.fetch(
        new Request('https://api.bundle.example.com/hello', {
          headers: { Host: 'api.bundle.example.com', Authorization: `Bearer ${jwt}`, 'CF-Connecting-IP': '198.51.100.10' },
        }),
        proxyEnv
      );
      expect(limited.status).toBe(429);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('12. blocks private, loopback, and invalid DNS record targets on proxied DNS creation', async () => {
    const cfAcctId = 'd4'.repeat(16);
    const zoneId = 'z9'.repeat(16);
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok', status: 'active' } }), { status: 200 });
      }
      if (url.match(/\/accounts\/[a-f0-9]{32}$/)) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: cfAcctId, name: 'DNS CF', type: 'standard' } }), { status: 200 });
      }
      if (url.endsWith(`/zones/${zoneId}`)) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: zoneId, name: 'example.com', status: 'active' } }), { status: 200 });
      }
      if (url.includes(`/zones/${zoneId}/dns_records`)) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'dns-1', type: 'A', name: 'api.example.com', content: '192.0.2.1', proxied: true } }), { status: 200 });
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: [] }), { status: 200 });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'dnssec@example.com' });

    const acctRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ accountName: 'DNS CF', cfAccountId: cfAcctId, apiToken: 'cfat_valid_dns_token_123456' }),
      }),
      ctx.env
    );
    expect(acctRes.status).toBe(201);
    const acctId = ((await acctRes.json()) as { account: { id: string } }).account.id;

    const badPayloads = [
      { hostname: 'api.example.com', type: 'A', content: '127.0.0.1' },
      { hostname: 'api.example.com', type: 'A', content: '10.0.0.5' },
      { hostname: 'api.example.com', type: 'AAAA', content: '::1' },
      { hostname: 'api.example.com', type: 'CNAME', content: 'localhost' },
    ];

    for (const payload of badPayloads) {
      const badRes = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/proxy/accounts/${acctId}/zones/${zoneId}/dns-records`, {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(payload),
        }),
        ctx.env
      );
      expect(badRes.status).toBe(400);
    }

    const okRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/accounts/${acctId}/zones/${zoneId}/dns-records`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ hostname: 'api.example.com', type: 'A', content: '192.0.2.1' }),
      }),
      ctx.env
    );
    expect(okRes.status).toBe(201);
  });

  it('13. rejects malformed or CRLF-injected MIME contentType on project files and R2 JSON uploads', async () => {
    const cfAcctId = 'e5'.repeat(16);
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok', status: 'active' } }), { status: 200 });
      }
      if (url.match(/\/accounts\/[a-f0-9]{32}$/)) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: cfAcctId, name: 'MIME CF', type: 'standard' } }), { status: 200 });
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: {} }), { status: 200 });
    };

    const ctx = createTestEnv(mockFetch);
    cleanups.push(ctx.cleanup);
    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'mimesec@example.com' });

    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ name: 'MIME Project' }),
      }),
      ctx.env
    );
    const { id: projectId } = (await projRes.json()) as { id: string };

    const badFileMime = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${projectId}/files`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          filePath: 'src/helper.ts',
          contentText: 'export const x = 1;',
          contentType: 'application/javascript\r\nX-Injected: evil',
        }),
      }),
      ctx.env
    );
    expect(badFileMime.status).toBe(400);

    const acctRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ accountName: 'MIME CF', cfAccountId: cfAcctId, apiToken: 'cfat_valid_mime_token_123456' }),
      }),
      ctx.env
    );
    expect(acctRes.status).toBe(201);
    const acctId = ((await acctRes.json()) as { account: { id: string } }).account.id;

    const badR2Mime = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${acctId}/r2/my-bucket/object`, {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          key: 'hello.txt',
          content: 'hi',
          contentType: 'invalid-mime-no-slash',
        }),
      }),
      ctx.env
    );
    expect(badR2Mime.status).toBe(400);
  });

  it('14. escapes inline script payloads in OAuth callbacks, rate-limits passkey login options, and blocks unverified SSO auto-linking', async () => {
    const ctx = createTestEnv();
    ctx.env.AUTH_MICROSOFT_CLIENT_ID = 'ms-client-id';
    ctx.env.AUTH_MICROSOFT_CLIENT_SECRET = 'ms-client-secret';
    cleanups.push(ctx.cleanup);

    // OAuth callback inline <script> breakout escaping (Accounts & Social SSO)
    const acctCb = await ctx.app.fetch(
      new Request(
        'https://test.worker-manager.local/api/accounts/oauth/callback?error=access_denied&error_description=%3C%2Fscript%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E'
      ),
      ctx.env
    );
    const acctHtml = await acctCb.text();
    expect(acctHtml).not.toContain('</script><script>alert(1)');
    expect(acctHtml).toContain('\\u0026lt;');

    const ssoCb = await ctx.app.fetch(
      new Request(
        'https://test.worker-manager.local/api/auth/oauth/google/callback?error=access_denied&error_description=%3C%2Fscript%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E'
      ),
      ctx.env
    );
    const ssoHtml = await ssoCb.text();
    expect(ssoHtml).not.toContain('</script><script>alert(1)');
    expect(ssoHtml).toContain('\\u003c');

    // Passkey login-options rate limiting (30/300s -> 31st returns 429)
    for (let i = 0; i < 30; i++) {
      const r = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/login-options', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.77' },
          body: JSON.stringify({ email: 'nobody@example.com' }),
        }),
        ctx.env
      );
      expect(r.status).toBe(200);
    }
    const rlBlocked = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/passkeys/login-options', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.77' },
        body: JSON.stringify({ email: 'nobody@example.com' }),
      }),
      ctx.env
    );
    expect(rlBlocked.status).toBe(429);

    // Block silent Microsoft SSO auto-link onto existing account without verified id_token claim
    await registerTestUser(ctx.app, ctx.env, { email: 'victim-sso@example.com' });
    await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1 WHERE email = ?`).bind('victim-sso@example.com').run();

    ctx.env.fetchImpl = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('login.microsoftonline.com')) {
        return new Response(JSON.stringify({ access_token: 'ms-access-tok' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('graph.microsoft.com')) {
        return new Response(JSON.stringify({ id: 'ms-oid-1', mail: 'victim-sso@example.com', displayName: 'Spoofed' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('{}', { status: 404 });
    };

    const startRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/oauth/microsoft/start', { method: 'POST' }),
      ctx.env
    );
    const { url: authUrl } = (await startRes.json()) as { url: string };
    const state = new URL(authUrl).searchParams.get('state')!;

    const msCbRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/auth/oauth/microsoft/callback?code=code123&state=${encodeURIComponent(state)}`),
      ctx.env
    );
    const msHtml = await msCbRes.text();
    expect(msHtml).toContain('SSO_AUTH_ERROR');
    expect(msHtml).toContain('Cannot auto-link SSO account');
  });

  it('15. fails closed on malformed/missing API key hashes and enforces strict HS256 JWT validation', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const signJwt = async (
      headerObj: Record<string, unknown>,
      payloadObj: unknown,
      secret: string
    ): Promise<string> => {
      const h = toBase64Url(new TextEncoder().encode(JSON.stringify(headerObj)));
      const p = toBase64Url(new TextEncoder().encode(JSON.stringify(payloadObj)));
      if (!secret || headerObj.alg === 'none') {
        return `${h}.${p}.`;
      }
      const key = await crypto.subtle.importKey(
        'raw',
        new TextEncoder().encode(secret),
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign']
      );
      const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${h}.${p}`));
      return `${h}.${p}.${toBase64Url(new Uint8Array(sig))}`;
    };

    // Malformed / non-64-hex / empty API key hash fails closed even with X-API-Key supplied
    for (const badHash of ['', '   ', 'not-a-sha256-hex', 'ab'.repeat(31), 'zz'.repeat(32)]) {
      await expect(
        enforceGatewayPolicy(
          new Request('https://gw.example.com/v1', { headers: { 'X-API-Key': 'any-key' } }),
          'gw.example.com',
          { requireApiKey: true, apiKeyHashSha256: badHash },
          ctx.env.APP_KV,
          'corr-bad-hash'
        )
      ).rejects.toMatchObject({ status: 401, category: 'UNAUTHORIZED_API_KEY' });
    }

    // Valid SHA-256 API key hash succeeds
    const validKey = 'gw-key-secret-value-123';
    const validHash = await sha256Hex(validKey);
    const keyOk = await enforceGatewayPolicy(
      new Request('https://gw.example.com/v1', { headers: { 'X-API-Key': validKey } }),
      'gw.example.com',
      { requireApiKey: true, apiKeyHashSha256: validHash },
      ctx.env.APP_KV,
      'corr-good-hash'
    );
    expect(keyOk.preflightResponse).toBeUndefined();

    // Whitespace-only JWT secret fails closed
    await expect(
      enforceGatewayPolicy(
        new Request('https://gw.example.com/v1', { headers: { Authorization: 'Bearer anything' } }),
        'gw.example.com',
        { requireJwt: true, jwtSecret: '   ' },
        ctx.env.APP_KV,
        'corr-ws-jwt'
      )
    ).rejects.toMatchObject({ status: 401, category: 'UNAUTHORIZED_JWT' });

    const secret = 'strict-jwt-signing-secret-2026';
    const nowSec = Math.floor(Date.now() / 1000);
    const invalidJwts: string[] = [
      'not-a-jwt',
      'a.b',
      'a.b.c.d',
      await signJwt({ alg: 'none', typ: 'JWT' }, { sub: 'u1', exp: nowSec + 300 }, secret),
      await signJwt({ alg: 'RS256', typ: 'JWT' }, { sub: 'u1', exp: nowSec + 300 }, secret),
      await signJwt({ alg: 'HS256', typ: 'JWT', crit: ['x-custom'] }, { sub: 'u1', exp: nowSec + 300 }, secret),
      await signJwt({ alg: 'HS256', typ: 'JWE' }, { sub: 'u1', exp: nowSec + 300 }, secret),
      await signJwt({ alg: 'HS256', typ: 'JWT' }, { sub: 'u1' }, secret), // missing exp
      await signJwt({ alg: 'HS256', typ: 'JWT' }, { sub: 'u1', exp: '9999999999' }, secret), // non-numeric exp
      await signJwt({ alg: 'HS256', typ: 'JWT' }, { sub: 'u1', exp: nowSec - 10 }, secret), // expired
      await signJwt({ alg: 'HS256', typ: 'JWT' }, { sub: 'u1', exp: nowSec + 300, nbf: nowSec + 120 }, secret), // future nbf
      await signJwt({ alg: 'HS256', typ: 'JWT' }, ['unexpected', 'array'], secret), // non-object payload
    ];

    for (const token of invalidJwts) {
      await expect(
        enforceGatewayPolicy(
          new Request('https://gw.example.com/v1', { headers: { Authorization: `Bearer ${token}` } }),
          'gw.example.com',
          { requireJwt: true, jwtSecret: secret },
          ctx.env.APP_KV,
          'corr-bad-jwt'
        )
      ).rejects.toMatchObject({ status: 401, category: 'UNAUTHORIZED_JWT' });
    }

    // Enforces configured issuer & audience
    const wrongIssToken = await signJwt(
      { alg: 'HS256', typ: 'JWT' },
      { sub: 'u1', iss: 'https://wrong.issuer', aud: 'clareos-api', exp: nowSec + 300 },
      secret
    );
    await expect(
      enforceGatewayPolicy(
        new Request('https://gw.example.com/v1', { headers: { Authorization: `Bearer ${wrongIssToken}` } }),
        'gw.example.com',
        { requireJwt: true, jwtSecret: secret, jwtIssuer: 'https://auth.clareos.dev', jwtAudience: 'clareos-api' },
        ctx.env.APP_KV,
        'corr-iss'
      )
    ).rejects.toMatchObject({ status: 401, category: 'UNAUTHORIZED_JWT' });

    const wrongAudToken = await signJwt(
      { alg: 'HS256', typ: 'JWT' },
      { sub: 'u1', iss: 'https://auth.clareos.dev', aud: ['other-svc'], exp: nowSec + 300 },
      secret
    );
    await expect(
      enforceGatewayPolicy(
        new Request('https://gw.example.com/v1', { headers: { Authorization: `Bearer ${wrongAudToken}` } }),
        'gw.example.com',
        { requireJwt: true, jwtSecret: secret, jwtIssuer: 'https://auth.clareos.dev', jwtAudience: 'clareos-api' },
        ctx.env.APP_KV,
        'corr-aud'
      )
    ).rejects.toMatchObject({ status: 401, category: 'UNAUTHORIZED_JWT' });

    const validScopedJwt = await signJwt(
      { alg: 'HS256', typ: 'JWT' },
      { sub: 'u1', iss: 'https://auth.clareos.dev', aud: ['other', 'clareos-api'], iat: nowSec - 5, exp: nowSec + 300 },
      secret
    );
    const scopedOk = await enforceGatewayPolicy(
      new Request('https://gw.example.com/v1', { headers: { Authorization: `Bearer ${validScopedJwt}` } }),
      'gw.example.com',
      { requireJwt: true, jwtSecret: secret, jwtIssuer: 'https://auth.clareos.dev', jwtAudience: 'clareos-api' },
      ctx.env.APP_KV,
      'corr-good-jwt'
    );
    expect(scopedOk.preflightResponse).toBeUndefined();
  });

  it('16. fails closed on missing/failing rate-limit storage and enforces atomic SQLite limits under concurrency', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    // Gateway rate limiting fails closed (503) when both DB and KV are missing
    await expect(
      enforceGatewayPolicy(
        new Request('https://gw.example.com/api', { headers: { 'CF-Connecting-IP': '198.51.100.20' } }),
        'gw.example.com',
        { rateLimitPerMinute: 10 },
        undefined,
        'corr-no-store'
      )
    ).rejects.toMatchObject({ status: 503, category: 'RATE_LIMIT_UNAVAILABLE' });

    // Gateway rate limiting fails closed (503) when KV throws
    const brokenKv = {
      get: async () => {
        throw new Error('KV network timeout to 10.0.0.99 internal cluster');
      },
      put: async () => {
        throw new Error('KV write failed');
      },
      delete: async () => {
        throw new Error('KV delete failed');
      },
    };
    await expect(
      enforceGatewayPolicy(
        new Request('https://gw.example.com/api', { headers: { 'CF-Connecting-IP': '198.51.100.20' } }),
        'gw.example.com',
        { rateLimitPerMinute: 10 },
        brokenKv,
        'corr-broken-kv'
      )
    ).rejects.toMatchObject({ status: 503, category: 'RATE_LIMIT_UNAVAILABLE' });

    // Control-plane checkRateLimit fails closed when storage unavailable or failing
    const noStoreRl = await checkRateLimit(undefined, 'login:1.2.3.4', 5, 60);
    expect(noStoreRl).toEqual({ allowed: false, remaining: 0, unavailable: true });

    const brokenStoreRl = await checkRateLimit({ APP_KV: brokenKv }, 'login:1.2.3.4', 5, 60);
    expect(brokenStoreRl).toEqual({ allowed: false, remaining: 0, unavailable: true });

    // Login endpoint returns clean 503 without exposing internal errors when DB/KV rate limit store fails
    const brokenEnv = {
      ...ctx.env,
      DB: {
        prepare: () => {
          throw new Error('SQLITE_CANTOPEN internal path /var/db/secret.sqlite');
        },
        exec: ctx.env.DB.exec.bind(ctx.env.DB),
      } as unknown as typeof ctx.env.DB,
      APP_KV: brokenKv,
    };
    const login503 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'a@example.com', password: 'Password123!' }),
      }),
      brokenEnv
    );
    expect(login503.status).toBe(503);
    const body503 = await login503.text();
    expect(body503).not.toContain('SQLITE_CANTOPEN');
    expect(body503).not.toContain('/var/db');
    expect(body503).not.toContain('10.0.0.99');

    // Concurrent bursts against atomic SQLite counter strictly cap at limit
    const concurrentControlPlane = await Promise.all(
      Array.from({ length: 10 }, () => checkRateLimit(ctx.env, 'burst:test:key', 3, 60))
    );
    expect(concurrentControlPlane.filter((r) => r.allowed)).toHaveLength(3);
    expect(concurrentControlPlane.filter((r) => !r.allowed)).toHaveLength(7);

    // Gateway policy backed by DB enforces atomic concurrency & boundary limit
    const gwResults = await Promise.all(
      Array.from({ length: 8 }, async () => {
        try {
          await enforceGatewayPolicy(
            new Request('https://gw.example.com/api', { headers: { 'CF-Connecting-IP': '198.51.100.33' } }),
            'gw.example.com',
            { rateLimitPerMinute: 4 },
            ctx.env.APP_KV,
            'corr-burst',
            ctx.env.DB
          );
          return 200;
        } catch (err) {
          return (err as { status: number }).status;
        }
      })
    );
    expect(gwResults.filter((s) => s === 200)).toHaveLength(4);
    expect(gwResults.filter((s) => s === 429)).toHaveLength(4);

    // Auth endpoints like reset-password and verify-email enforce rate limits
    for (let i = 0; i < 10; i++) {
      const r = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/reset-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.44' },
          body: JSON.stringify({ token: 'invalid-tok', newPassword: 'Password123!' }),
        }),
        ctx.env
      );
      expect(r.status).not.toBe(429);
    }
    const resetLimited = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/reset-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.44' },
        body: JSON.stringify({ token: 'invalid-tok', newPassword: 'Password123!' }),
      }),
      ctx.env
    );
    expect(resetLimited.status).toBe(429);
  });

  it('17. redacts sensitive query parameters, credentials, and headers in proxy & error logs', async () => {
    const rawSecrets = [
      'tok-super-secret-111',
      'access-tok-222',
      'api-key-val-333',
      'plain-key-444',
      'app-secret-555',
      'hunter2-password-666',
      'oauth-code-777',
      'hmac-sig-888',
      'auth-val-999',
      'sess-id-000',
      'bearer-hdr-secret-aaa',
      'cookie-session-bbb',
      'x-api-key-ccc',
      'cfat_1234567890abcdef_secret',
    ];

    const sanitizedPath = sanitizeRequestPathForLog(
      '/v1/callback?page=2' +
        `&token=${rawSecrets[0]}` +
        `&access_token=${rawSecrets[1]}` +
        `&api_key=${rawSecrets[2]}` +
        `&key=${rawSecrets[3]}` +
        `&secret=${rawSecrets[4]}` +
        `&password=${rawSecrets[5]}` +
        `&code=${rawSecrets[6]}` +
        `&signature=${rawSecrets[7]}` +
        `&auth=${rawSecrets[8]}` +
        `&session=${rawSecrets[9]}` +
        '#access_token=fragment_secret_should_vanish'
    );
    expect(sanitizedPath).toContain('page=2');
    expect(sanitizedPath).not.toContain('#');
    expect(sanitizedPath).not.toContain('fragment_secret_should_vanish');
    for (const s of rawSecrets) {
      expect(sanitizedPath).not.toContain(s);
    }

    const redactedErr = redactSecrets(
      `Upstream failed Authorization: Bearer ${rawSecrets[10]} Cookie: wm_session=${rawSecrets[11]} X-API-Key: ${rawSecrets[12]} token=${rawSecrets[13]} https://admin:${rawSecrets[5]}@up.example.com/cb?code=${rawSecrets[6]}`
    );
    for (const s of [rawSecrets[5], rawSecrets[6], rawSecrets[10], rawSecrets[11], rawSecrets[12], rawSecrets[13]]) {
      expect(redactedErr).not.toContain(s);
    }

    // End-to-end proxy request persists redacted path in worker_proxy_logs & GET /api/proxy/logs
    const ctx = createTestEnv(async () => new Response(JSON.stringify({ ok: true }), { status: 200 }));
    cleanups.push(ctx.cleanup);
    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'logprivacy@example.com' });
    const now = new Date().toISOString();
    const acctId = 'c1c1c1c1-1111-4111-8111-111111111111';
    const mappingId = 'd1d1d1d1-2222-4222-8222-222222222222';
    const encTok = await encryptSecret('cfat_dummy_log_token_1234', ctx.env.ENCRYPTION_KEY!, 'v1');
    await ctx.env.DB.prepare(
      `INSERT INTO cloudflare_accounts (id, organization_id, account_name, cf_account_id, auth_type, encrypted_api_token, api_token_iv, key_version, status, created_at, updated_at)
       VALUES (?, ?, 'LogCF', 'cf-log-1', 'api_token', ?, ?, 'v1', 'connected', ?, ?)`
    )
      .bind(acctId, admin.user.organizationId, encTok.ciphertext, encTok.iv, now, now)
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO worker_proxy_mappings (
        id, organization_id, primary_cloudflare_account_id, primary_zone_id, primary_zone_name,
        proxy_worker_script_name, public_hostname, route_pattern, secondary_cloudflare_account_id,
        secondary_worker_script_name, upstream_worker_url, status, created_at, updated_at
      ) VALUES (?, ?, ?, 'z1', 'example.com', 'clareos-proxy', 'logs.example.com', 'logs.example.com/*', ?, 'up-log', 'https://up-log.sub.workers.dev', 'active', ?, ?)`
    )
      .bind(mappingId, admin.user.organizationId, acctId, acctId, now, now)
      .run();

    const proxiedRes = await handleProxyRequest(
      new Request(
        `https://logs.example.com/oauth/done?view=compact&token=${rawSecrets[0]}&api_key=${rawSecrets[2]}&code=${rawSecrets[6]}&session=${rawSecrets[9]}`,
        {
          headers: {
            Host: 'logs.example.com',
            Authorization: `Bearer ${rawSecrets[10]}`,
            Cookie: `wm_session=${rawSecrets[11]}`,
            'X-API-Key': rawSecrets[12],
          },
        }
      ),
      ctx.env
    );
    expect(proxiedRes.status).toBe(200);

    const apiLogsRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/logs?mappingId=${mappingId}`, {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(apiLogsRes.status).toBe(200);
    const logsText = await apiLogsRes.text();
    expect(logsText).toContain('/oauth/done');
    expect(logsText).toContain('view=compact');
    expect(logsText).toContain('[REDACTED]');
    for (const s of rawSecrets) {
      expect(logsText).not.toContain(s);
    }
  });

  it('18. blocks DNS rebinding, alternate SSRF URL encodings, custom ports, and unsafe 3xx redirects', async () => {
    const moreSsrfUrls = [
      'http://api.example.com/plain-http',
      'https://user:pass@api.example.com/creds',
      'https://api.example.com:8443/custom-port',
      'https://api.example.com/path#fragment',
      'https://evil.com\\@api.example.com/backslash',
      'https://[::ffff:7f00:1]/',
      'https://[fe80::1]/',
      'https://[fc00::1]/',
      'https://[ff02::1]/',
      'https://0.0.0.0/',
      'https://100.64.0.1/',
      'https://192.0.2.10/',
      'https://224.0.0.1/',
      'https://172.16.5.4/',
      'https://192.168.10.20/',
    ];
    for (const u of moreSsrfUrls) {
      expect(validateUpstreamUrl(u, { allowCustomHttpsOrigin: true }).valid, `Should reject SSRF URL: ${u}`).toBe(false);
    }

    // DNS rebinding pre-flight check blocks internal resolved A/AAAA/mapped records
    for (const badResolvedIp of ['127.0.0.1', '10.0.0.1', '169.254.169.254', '::1', '::ffff:7f00:1', 'fe80::1']) {
      await expect(
        resolveAndValidateUpstreamDns('rebind.sub.workers.dev', {
          dnsLookup: async () => [{ address: badResolvedIp, family: badResolvedIp.includes(':') ? 6 : 4 }],
        })
      ).rejects.toMatchObject({ status: 502, category: 'INVALID_UPSTREAM_URL' });
    }

    // End-to-end handleProxyRequest with DNS rebinding refuses without ever calling upstream fetch
    let upstreamFetchCount = 0;
    const ctx = createTestEnv(async () => {
      upstreamFetchCount += 1;
      return new Response('should not happen', { status: 200 });
    });
    cleanups.push(ctx.cleanup);

    await ctx.env.APP_KV.put(
      'proxy:host:rebind.example.com',
      JSON.stringify({
        mappingId: 'map-rebind-1',
        organizationId: 'org-1',
        publicHostname: 'rebind.example.com',
        routePattern: 'rebind.example.com/*',
        upstreamUrl: 'https://rebind-target.sub.workers.dev',
        status: 'active',
        preserveHostHeader: false,
        stripPrefix: null,
        injectHeaders: {},
        gatewayPolicy: {},
      })
    );

    const rebindRes = await handleProxyRequest(
      new Request('https://rebind.example.com/secret', { headers: { Host: 'rebind.example.com' } }),
      {
        ...ctx.env,
        dnsLookup: async () => [{ address: '169.254.169.254', family: 4 }],
      }
    );
    expect(rebindRes.status).toBe(502);
    expect(upstreamFetchCount).toBe(0);

    // Safe resolved public IP + 302 redirect to metadata endpoint -> redirect: 'manual' and unsafe Location stripped
    let capturedRedirectMode: RequestRedirect | undefined;
    ctx.env.fetchImpl = async (_input, init) => {
      capturedRedirectMode = init?.redirect;
      return new Response(null, {
        status: 302,
        headers: {
          Location: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
          'X-Safe-Header': 'kept',
        },
      });
    };

    const redirRes = await handleProxyRequest(
      new Request('https://rebind.example.com/hop', { headers: { Host: 'rebind.example.com' } }),
      {
        ...ctx.env,
        dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
      }
    );
    expect(capturedRedirectMode).toBe('manual');
    expect(redirRes.status).toBe(302);
    expect(redirRes.headers.get('Location')).toBeNull();
    expect(redirRes.headers.get('X-Safe-Header')).toBe('kept');
  });

  it('19. generated standalone proxy bundle matches fail-closed auth, rate limits, SSRF/redirect guards, and artifact hygiene', async () => {
    const bundle = buildPrimaryProxyWorkerModules();
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-proxy-bundle-sec-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

    for (const f of bundle.files) {
      const targetName = f.filePath === 'index.js' ? 'index.mjs' : f.filePath;
      fs.writeFileSync(path.join(tmpDir, targetName), f.content, 'utf8');
      // Verify generated bundle contains no hardcoded/real secrets or AI Studio artifacts
      expect(f.content).not.toMatch(/cfat_[a-zA-Z0-9_-]{8,}/);
      expect(f.content).not.toContain('Paste_November');
      expect(f.content).not.toContain('.aistudio');
    }

    const mod = (await import(/* @vite-ignore */ pathToFileURL(path.join(tmpDir, 'index.mjs')).href)) as {
      default: { fetch: (req: Request, env: Record<string, unknown>) => Promise<Response> };
    };

    const origFetch = globalThis.fetch;
    let fetchCalls = 0;
    globalThis.fetch = async (_input, init) => {
      fetchCalls += 1;
      expect(init?.redirect).toBe('manual');
      return new Response(null, {
        status: 302,
        headers: { Location: 'http://127.0.0.1:8080/internal-admin' },
      });
    };

    try {
      // Missing KV when rateLimitPerMinute is enabled -> 503 RATE_LIMIT_UNAVAILABLE
      const noKvRes = await mod.default.fetch(
        new Request('https://b.example.com/v1', { headers: { Host: 'b.example.com' } }),
        {
          PROXY_MAPPINGS_JSON: JSON.stringify({
            'b.example.com': {
              upstreamUrl: 'https://up.sub.workers.dev',
              status: 'active',
              gatewayPolicy: { rateLimitPerMinute: 5 },
            },
          }),
        }
      );
      expect(noKvRes.status).toBe(503);

      // Throwing KV -> 503 RATE_LIMIT_UNAVAILABLE
      const failingKvRes = await mod.default.fetch(
        new Request('https://b.example.com/v1', { headers: { Host: 'b.example.com' } }),
        {
          PROXY_KV: {
            get: async () => {
              throw new Error('KV unavailable');
            },
            put: async () => {
              throw new Error('KV unavailable');
            },
          },
          PROXY_MAPPINGS_JSON: JSON.stringify({
            'b.example.com': {
              upstreamUrl: 'https://up.sub.workers.dev',
              status: 'active',
              gatewayPolicy: { rateLimitPerMinute: 5 },
            },
          }),
        }
      );
      expect(failingKvRes.status).toBe(503);

      // Malformed API key hash -> 401 fail-closed
      const badApiKeyHashRes = await mod.default.fetch(
        new Request('https://b.example.com/v1', { headers: { Host: 'b.example.com', 'X-API-Key': 'k1' } }),
        {
          PROXY_MAPPINGS_JSON: JSON.stringify({
            'b.example.com': {
              upstreamUrl: 'https://up.sub.workers.dev',
              status: 'active',
              gatewayPolicy: { requireApiKey: true, apiKeyHashSha256: 'malformed-not-hex' },
            },
          }),
        }
      );
      expect(badApiKeyHashRes.status).toBe(401);

      // Missing JWT secret -> 401 fail-closed
      const missingJwtRes = await mod.default.fetch(
        new Request('https://b.example.com/v1', { headers: { Host: 'b.example.com', Authorization: 'Bearer a.b.c' } }),
        {
          PROXY_MAPPINGS_JSON: JSON.stringify({
            'b.example.com': {
              upstreamUrl: 'https://up.sub.workers.dev',
              status: 'active',
              gatewayPolicy: { requireJwt: true, jwtSecretBinding: 'MISSING_BINDING' },
            },
          }),
        }
      );
      expect(missingJwtRes.status).toBe(401);

      // SSRF upstream in mapping -> blocked 502 before fetch
      const ssrfBundleRes = await mod.default.fetch(
        new Request('https://b.example.com/v1', { headers: { Host: 'b.example.com' } }),
        {
          PROXY_MAPPINGS_JSON: JSON.stringify({
            'b.example.com': {
              upstreamUrl: 'https://169.254.169.254/latest/meta-data',
              status: 'active',
              gatewayPolicy: {},
            },
          }),
        }
      );
      expect(ssrfBundleRes.status).toBe(502);
      expect(fetchCalls).toBe(0);

      // Unsafe 302 redirect Location header stripped
      const redirectBundleRes = await mod.default.fetch(
        new Request('https://b.example.com/v1', { headers: { Host: 'b.example.com' } }),
        {
          PROXY_MAPPINGS_JSON: JSON.stringify({
            'b.example.com': {
              upstreamUrl: 'https://up.sub.workers.dev',
              status: 'active',
              gatewayPolicy: {},
            },
          }),
        }
      );
      expect(redirectBundleRes.status).toBe(302);
      expect(redirectBundleRes.headers.get('Location')).toBeNull();
    } finally {
      globalThis.fetch = origFetch;
    }

    // Public AI Studio asset folder (if used for user-uploaded brand images) must contain only clean image files
    const publicAiStudioPath = path.resolve(process.cwd(), 'public', 'assets', 'aistudio');
    if (fs.existsSync(publicAiStudioPath)) {
      const entries = fs.readdirSync(publicAiStudioPath);
      for (const name of entries) {
        expect(name).toMatch(/\.(?:png|jpe?g|webp|svg|gif|ico)$/i);
        expect(isForbiddenArtifactName(name)).toBe(false);
      }
    }
  });

  it('20. blocks IPv6 tunneling/NAT64 ranges, pre-trim control chars, and malicious GitHub 302 archive redirects', async () => {
    // Disallowed tunneling, benchmarking, NAT64 local-use, and IPv4-translated IPv6 ranges
    expect(isDisallowedIpAddress('2001::1')).toBe(true); // Teredo
    expect(isDisallowedIpAddress('2001:2::1')).toBe(true); // Benchmarking
    expect(isDisallowedIpAddress('2002:7f00:1::')).toBe(true); // 6to4 -> 127.0.0.1
    expect(isDisallowedIpAddress('::ffff:0:127.0.0.1')).toBe(true); // IPv4-translated loopback
    expect(isDisallowedIpAddress('64:ff9b:1::127.0.0.1')).toBe(true); // NAT64 local-use
    expect(isDisallowedIpAddress('64:ff9b::169.254.169.254')).toBe(true); // NAT64 well-known metadata
    expect(isDisallowedIpAddress('2606:4700:4700::1111')).toBe(false); // Public Cloudflare DNS IPv6

    // Pre-trim control chars and whitespace in upstream URLs must fail immediately
    expect(validateUpstreamUrl('\nhttps://a.sub.workers.dev').valid).toBe(false);
    expect(validateUpstreamUrl('https://a.sub.workers.dev\0').valid).toBe(false);
    expect(validateUpstreamUrl(' https://a.sub.workers.dev ').valid).toBe(false);

    // GitHub import-repo route must reject 302 redirects to internal/non-GitHub origins
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);
    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'gitredirect@example.com' });

    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ name: 'Git Redirect Guard' }),
      }),
      ctx.env
    );
    const { id: projectId } = (await projRes.json()) as { id: string };

    let redirectFollowed = false;
    ctx.env.fetchImpl = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.startsWith('https://api.github.com/repos/')) {
        expect(init?.redirect).toBe('manual');
        return new Response(null, {
          status: 302,
          headers: { Location: 'http://169.254.169.254/latest/meta-data/' },
        });
      }
      redirectFollowed = true;
      return new Response('should not reach', { status: 200 });
    };

    const evilRedirectRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/git/import-repo', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ projectId, repoFullName: 'octocat/hello-world', ref: 'main' }),
      }),
      ctx.env
    );
    expect(evilRedirectRes.status).toBe(400);
    expect(redirectFollowed).toBe(false);
  });

  it('21. enforces strict atomic burst limits via RateLimiterDurableObject and prunes expired D1 rate_limits buckets', async () => {
    // Compile generated bundle and extract RateLimiterDurableObject
    const bundle = buildPrimaryProxyWorkerModules();
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-do-bundle-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    for (const f of bundle.files) {
      const mjsName = f.filePath.replace(/\.js$/i, '.mjs');
      const rewritten = f.content.replace(/\.js';/g, ".mjs';");
      fs.writeFileSync(path.join(tmpDir, mjsName), rewritten, 'utf8');
    }
    const mod = (await import(/* @vite-ignore */ pathToFileURL(path.join(tmpDir, 'index.mjs')).href)) as {
      default: { fetch: (req: Request, env: Record<string, unknown>) => Promise<Response> };
      RateLimiterDurableObject: new (state: { storage: { get: (k: string) => Promise<unknown>; put: (k: string, v: unknown) => Promise<void> } }) => {
        fetch: (req: Request) => Promise<Response>;
      };
    };

    const doStore = new Map<string, unknown>();
    const instances = new Map<string, InstanceType<typeof mod.RateLimiterDurableObject>>();
    const rateLimiterDo = {
      idFromName: (name: string) => name,
      get: (id: unknown) => {
        const key = String(id);
        let inst = instances.get(key);
        if (!inst) {
          inst = new mod.RateLimiterDurableObject({
            storage: {
              get: async (k: string) => doStore.get(`${key}:${k}`),
              put: async (k: string, v: unknown) => {
                doStore.set(`${key}:${k}`, v);
              },
            },
          });
          instances.set(key, inst);
        }
        return inst;
      },
    };

    const origFetch = globalThis.fetch;
    globalThis.fetch = async () => new Response('ok', { status: 200 });
    try {
      const env = {
        RATE_LIMITER_DO: rateLimiterDo,
        PROXY_MAPPINGS_JSON: JSON.stringify({
          'do.example.com': {
            upstreamUrl: 'https://up.sub.workers.dev',
            status: 'active',
            gatewayPolicy: { rateLimitPerMinute: 3 },
          },
        }),
      };

      // Concurrent burst of 8 simultaneous requests -> DO strictly permits 3 (200) and blocks 5 (429)
      const burstResults = await Promise.all(
        Array.from({ length: 8 }, () =>
          mod.default.fetch(
            new Request('https://do.example.com/api', {
              headers: { Host: 'do.example.com', 'CF-Connecting-IP': '198.51.100.88' },
            }),
            env
          )
        )
      );
      const allowedCount = burstResults.filter((r) => r.status === 200).length;
      const blockedCount = burstResults.filter((r) => r.status === 429).length;
      expect(allowedCount).toBe(3);
      expect(blockedCount).toBe(5);
    } finally {
      globalThis.fetch = origFetch;
    }

    // D1 rate_limits expired bucket cleanup verification
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);
    const expiredAt = Math.floor(Date.now() / 1000) - 3600;
    await ctx.env.DB.prepare(
      `INSERT INTO rate_limits (rate_key, bucket, count, expires_at) VALUES (?, ?, ?, ?)`
    )
      .bind('stale-rl-key', 1, 5, expiredAt)
      .run();

    const beforeRow = await ctx.env.DB.prepare(`SELECT COUNT(*) AS cnt FROM rate_limits WHERE rate_key = ?`)
      .bind('stale-rl-key')
      .first<{ cnt: number }>();
    expect(beforeRow?.cnt).toBe(1);

    await checkRateLimit(ctx.env, 'fresh-rl-key', 10, 60);

    const afterRow = await ctx.env.DB.prepare(`SELECT COUNT(*) AS cnt FROM rate_limits WHERE rate_key = ?`)
      .bind('stale-rl-key')
      .first<{ cnt: number }>();
    expect(afterRow?.cnt).toBe(0);
  });

  it('22. rejects future-issued JWT iat/negative timestamps, blocks iss/aud weakening on PATCH, and supports zero-downtime JWT secret rotation', async () => {
    const signJwt = async (payload: Record<string, unknown>, secret: string) => {
      const headerB64 = toBase64Url(new TextEncoder().encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
      const payloadB64 = toBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
      const key = await crypto.subtle.importKey(
        'raw',
        new TextEncoder().encode(secret),
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign']
      );
      const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${headerB64}.${payloadB64}`));
      return `${headerB64}.${payloadB64}.${toBase64Url(new Uint8Array(sig))}`;
    };

    const secret1 = 'jwt-secret-rotation-v1-secret';
    const secret2 = 'jwt-secret-rotation-v2-secret';
    const nowSec = Math.floor(Date.now() / 1000);

    // Future-issued iat (> 60s skew) -> rejected 401
    const futureIatJwt = await signJwt({ sub: 'u1', iat: nowSec + 3600, exp: nowSec + 7200 }, secret1);
    await expect(
      enforceGatewayPolicy(
        new Request('https://gw.example.com/v1', { headers: { Authorization: `Bearer ${futureIatJwt}` } }),
        'gw.example.com',
        { requireJwt: true, jwtSecret: secret1 },
        undefined,
        'corr-future-iat'
      )
    ).rejects.toMatchObject({ status: 401 });

    // exp <= iat -> rejected 401
    const invertedJwt = await signJwt({ sub: 'u1', iat: nowSec, exp: nowSec - 10 }, secret1);
    await expect(
      enforceGatewayPolicy(
        new Request('https://gw.example.com/v1', { headers: { Authorization: `Bearer ${invertedJwt}` } }),
        'gw.example.com',
        { requireJwt: true, jwtSecret: secret1 },
        undefined,
        'corr-inverted-jwt'
      )
    ).rejects.toMatchObject({ status: 401 });

    // Negative timestamps -> rejected 401
    const negativeJwt = await signJwt({ sub: 'u1', iat: -5, exp: -1 }, secret1);
    await expect(
      enforceGatewayPolicy(
        new Request('https://gw.example.com/v1', { headers: { Authorization: `Bearer ${negativeJwt}` } }),
        'gw.example.com',
        { requireJwt: true, jwtSecret: secret1 },
        undefined,
        'corr-neg-jwt'
      )
    ).rejects.toMatchObject({ status: 401 });

    // Route-level PATCH anti-weakening + key rotation + clearing previous secret
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);
    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'jwtrotate@example.com' });
    const cfAcctId = 'aa112233445566778899001122334455';

    ctx.env.fetchImpl = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok', status: 'active' } }), { status: 200 });
      }
      if (url.endsWith(`/accounts/${cfAcctId}`)) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: cfAcctId, name: 'Rot CF', type: 'standard' } }), { status: 200 });
      }
      if (url.endsWith('/zones/zone-rot-1')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'zone-rot-1', name: 'example.com' } }), { status: 200 });
      }
      if (url.includes('/workers/routes')) {
        if (init?.method === 'POST' || init?.method === 'PUT') {
          return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'rt-1', pattern: '*.example.com/*', script: 'clareos-proxy' } }), { status: 200 });
        }
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }), { status: 200 });
      }
      if (url.includes('/workers/domains')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }), { status: 200 });
      }
      if (url.includes('/dns_records')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }), { status: 200 });
      }
      if (url.includes('https://up.sub.workers.dev')) {
        return new Response('upstream-ok', { status: 200 });
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: {} }), { status: 200 });
    };

    const acctRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ accountName: 'Rot Acct', cfAccountId: cfAcctId, apiToken: 'cfat_rot_valid_token_9999' }),
      }),
      ctx.env
    );
    expect(acctRes.status).toBe(201);
    const acctId = ((await acctRes.json()) as { account: { id: string } }).account.id;

    const createMap = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          primaryCloudflareAccountId: acctId,
          primaryZoneId: 'zone-rot-1',
          proxyWorkerScriptName: 'clareos-proxy',
          publicHostname: 'rot.example.com',
          secondaryCloudflareAccountId: acctId,
          secondaryWorkerScriptName: 'api',
          upstreamWorkerUrl: 'https://up.sub.workers.dev',
          gatewayPolicy: {
            requireJwt: true,
            jwtSecret: secret1,
            jwtIssuer: 'https://auth.clareos.dev',
            jwtAudience: 'clareos-api',
          },
          confirmRemoteChanges: true,
        }),
      }),
      ctx.env
    );
    expect(createMap.status).toBe(201);
    const { mappingId } = (await createMap.json()) as { mappingId: string };

    // Anti-weakening: cannot erase jwtIssuer or jwtAudience while requireJwt stays true
    const weakenRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${mappingId}`, {
        method: 'PATCH',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          gatewayPolicy: { requireJwt: true, jwtIssuer: '' },
        }),
      }),
      ctx.env
    );
    expect(weakenRes.status).toBe(400);

    // Rotate JWT secret preserving secret1 as previous secret
    const rotateRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${mappingId}`, {
        method: 'PATCH',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          gatewayPolicy: { jwtSecret: secret2, rotateJwtSecret: true },
        }),
      }),
      ctx.env
    );
    expect(rotateRes.status).toBe(200);
    const rotateText = await rotateRes.text();
    expect(rotateText).not.toContain(secret1);
    expect(rotateText).not.toContain(secret2);
    expect(rotateText).toContain('"jwtPreviousConfigured":true');

    const claims = { sub: 'u1', iss: 'https://auth.clareos.dev', aud: 'clareos-api', iat: nowSec, exp: nowSec + 300 };
    const tok1 = await signJwt(claims, secret1);
    const tok2 = await signJwt(claims, secret2);

    const resTok1 = await handleProxyRequest(
      new Request('https://rot.example.com/hello', { headers: { Authorization: `Bearer ${tok1}` } }),
      ctx.env
    );
    const resTok2 = await handleProxyRequest(
      new Request('https://rot.example.com/hello', { headers: { Authorization: `Bearer ${tok2}` } }),
      ctx.env
    );
    expect(resTok1.status).toBe(200);
    expect(resTok2.status).toBe(200);

    // Clear previous secret -> tok1 must immediately be rejected while tok2 stays accepted
    const clearPrevRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${mappingId}`, {
        method: 'PATCH',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ gatewayPolicy: { clearPreviousJwtSecret: true } }),
      }),
      ctx.env
    );
    expect(clearPrevRes.status).toBe(200);

    const expiredOldSecretRes = await handleProxyRequest(
      new Request('https://rot.example.com/hello', { headers: { Authorization: `Bearer ${tok1}` } }),
      ctx.env
    );
    expect(expiredOldSecretRes.status).toBe(401);
  });

  it('23. Vite artifact guard fails builds loudly on nested secrets, keys, sourcemaps, databases, and prompt dumps', () => {
    const cleanRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-assets-ok-'));
    cleanups.push(() => fs.rmSync(cleanRoot, { recursive: true, force: true }));
    fs.mkdirSync(path.join(cleanRoot, 'images'), { recursive: true });
    fs.writeFileSync(path.join(cleanRoot, 'images', 'logo.png'), 'png', 'utf8');
    fs.writeFileSync(path.join(cleanRoot, 'app.js'), 'console.log(1);', 'utf8');
    expect(() => validateArtifactTree(cleanRoot, { label: 'clean-test' })).not.toThrow();

    const forbiddenSamples = [
      'nested/.env.production.local',
      'keys/server.pem',
      'ssh/id_ed25519',
      'db/app.sqlite3',
      'assets/index.js.map',
      'docs/system_prompt.txt',
      'config/service-account.json',
      'aistudio/dump.json',
      'Paste_November_29.txt',
    ];

    for (const relPath of forbiddenSamples) {
      const badDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-assets-bad-'));
      cleanups.push(() => fs.rmSync(badDir, { recursive: true, force: true }));
      const target = path.join(badDir, relPath);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, 'sensitive', 'utf8');
      expect(() => validateArtifactTree(badDir, { label: 'bad-test' })).toThrow(/Build aborted/i);
      // Must fail without silently deleting the file
      expect(fs.existsSync(target)).toBe(true);
    }

    expect(isForbiddenArtifactName('wrangler.toml')).toBe(true);
    expect(isForbiddenArtifactName('main.js.map')).toBe(true);
    expect(isForbiddenArtifactName('favicon.svg')).toBe(false);
  });

  it('24. rejects malformed ZIPs, invalid .wasm/null-byte project uploads, executable R2 keys, and MIME-spoofed R2 uploads', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);
    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'uploads@example.com' });
    const cfAcctId = 'bb112233445566778899001122334455';

    ctx.env.fetchImpl = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok', status: 'active' } }), { status: 200 });
      }
      if (url.endsWith(`/accounts/${cfAcctId}`)) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: cfAcctId, name: 'Up CF', type: 'standard' } }), { status: 200 });
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: {} }), { status: 200 });
    };

    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ name: 'Upload Hardening' }),
      }),
      ctx.env
    );
    const { id: projectId } = (await projRes.json()) as { id: string };

    // 1) Spoofed non-ZIP upload -> 400
    const fakeZipForm = new FormData();
    fakeZipForm.append('archive', new File([new Uint8Array([0x41, 0x42, 0x43, 0x44])], 'evil.zip', { type: 'application/zip' }));
    const fakeZipRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${projectId}/files`, {
        method: 'POST',
        headers: { Cookie: `wm_session=${admin.sessionToken}`, 'X-CSRF-Token': admin.csrfToken },
        body: fakeZipForm,
      }),
      ctx.env
    );
    expect(fakeZipRes.status).toBe(400);

    // 2) ZIP containing fake .wasm without \0asm header -> 400
    const badWasmZip = new JSZip();
    badWasmZip.file('src/module.wasm', new TextEncoder().encode('not-actually-wasm'));
    const badWasmBytes = await badWasmZip.generateAsync({ type: 'uint8array' });
    const badWasmForm = new FormData();
    badWasmForm.append('archive', new File([Uint8Array.from(badWasmBytes)], 'bad-wasm.zip', { type: 'application/zip' }));
    const badWasmRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${projectId}/files`, {
        method: 'POST',
        headers: { Cookie: `wm_session=${admin.sessionToken}`, 'X-CSRF-Token': admin.csrfToken },
        body: badWasmForm,
      }),
      ctx.env
    );
    expect(badWasmRes.status).toBe(400);

    // 3) JSON file upsert with null byte -> 400
    const nulFileRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${projectId}/files`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ filePath: 'src/index.ts', contentText: 'export default {}\0;' }),
      }),
      ctx.env
    );
    expect(nulFileRes.status).toBe(400);

    // Connect CF account for R2 upload tests
    const acctRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ accountName: 'R2 Sec Acct', cfAccountId: cfAcctId, apiToken: 'cfat_r2_sec_valid_9999' }),
      }),
      ctx.env
    );
    expect(acctRes.status).toBe(201);
    const acctId = ((await acctRes.json()) as { account: { id: string } }).account.id;

    // 4) Dangerous executable key (.exe) -> 400
    const exeForm = new FormData();
    exeForm.append('file', new File(['MZ'], 'payload.exe', { type: 'application/octet-stream' }));
    const exeRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${acctId}/r2/my-bucket/object`, {
        method: 'PUT',
        headers: { Cookie: `wm_session=${admin.sessionToken}`, 'X-CSRF-Token': admin.csrfToken },
        body: exeForm,
      }),
      ctx.env
    );
    expect(exeRes.status).toBe(400);

    // 5) MIME-spoofed PNG (HTML/XSS content claiming to be .png / image/png) -> 400
    const spoofPngForm = new FormData();
    spoofPngForm.append('file', new File(['<html><script>alert(1)</script></html>'], 'avatar.png', { type: 'image/png' }));
    const spoofPngRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${acctId}/r2/my-bucket/object`, {
        method: 'PUT',
        headers: { Cookie: `wm_session=${admin.sessionToken}`, 'X-CSRF-Token': admin.csrfToken },
        body: spoofPngForm,
      }),
      ctx.env
    );
    expect(spoofPngRes.status).toBe(400);

    // 6) Invalid bucket name -> 400
    const badBucketRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${acctId}/r2/INVALID_BUCKET/object`, {
        method: 'PUT',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ key: 'notes.txt', contentText: 'ok' }),
      }),
      ctx.env
    );
    expect(badBucketRes.status).toBe(400);

    // 7) Valid PNG magic bytes upload -> 200
    const validPngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00]);
    const validPngForm = new FormData();
    validPngForm.append('file', new File([validPngBytes], 'avatar.png', { type: 'image/png' }));
    const validPngRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/resources/${acctId}/r2/my-bucket/object`, {
        method: 'PUT',
        headers: { Cookie: `wm_session=${admin.sessionToken}`, 'X-CSRF-Token': admin.csrfToken },
        body: validPngForm,
      }),
      ctx.env
    );
    expect(validPngRes.status).toBe(200);
  });

  it('25. enforces fail-closed encryption key bootstrap, cold-start concurrency safety, rotation decryption, and production key requirement', async () => {
    const clearAutoKeyGlobals = () => {
      globalThis.__wmFallbackEncKey = undefined;
      globalThis.__wmFallbackEncKeyStore = undefined;
      globalThis.__wmAutoEncKeyLoaded = false;
    };
    cleanups.push(clearAutoKeyGlobals);

    // 1) Production requires ENCRYPTION_KEY and refuses isolate-local fallback
    clearAutoKeyGlobals();
    const prodCtx = createTestEnv();
    cleanups.push(prodCtx.cleanup);
    const prodMissingEnv = { ...prodCtx.env, ENCRYPTION_KEY: undefined, ENVIRONMENT: 'production' };
    await expect(ensureAutoEncryptionKey(prodMissingEnv)).rejects.toThrow(/must be configured in production/i);
    expect(() => getEncryptionKey(prodMissingEnv)).toThrow(/must be configured in production/i);

    // Non-local HTTPS APP_URL also requires ENCRYPTION_KEY when ENVIRONMENT is unset
    const httpsAppEnv = { ...prodCtx.env, ENCRYPTION_KEY: undefined, ENVIRONMENT: undefined, APP_URL: 'https://clareos.example.com' };
    await expect(ensureAutoEncryptionKey(httpsAppEnv)).rejects.toThrow(/must be configured in production/i);

    // 2) APP_KV read failure fails closed (never falls back to ephemeral isolate key)
    clearAutoKeyGlobals();
    const failingReadEnv = {
      ...prodCtx.env,
      ENCRYPTION_KEY: undefined,
      APP_URL: 'http://localhost:3000',
      APP_KV: {
        get: async () => {
          throw new Error('KV read timeout');
        },
        put: async () => {},
        delete: async () => {},
      },
    };
    await expect(ensureAutoEncryptionKey(failingReadEnv)).rejects.toThrow(/Failed to read durable encryption key/i);
    expect(() => getEncryptionKey(failingReadEnv)).toThrow(/not initialized/i);

    // 3) APP_KV write failure fails closed
    clearAutoKeyGlobals();
    const failingWriteEnv = {
      ...prodCtx.env,
      ENCRYPTION_KEY: undefined,
      APP_URL: 'http://localhost:3000',
      APP_KV: {
        get: async () => null,
        put: async () => {
          throw new Error('KV write quorum failed');
        },
        delete: async () => {},
      },
    };
    await expect(ensureAutoEncryptionKey(failingWriteEnv)).rejects.toThrow(/Failed to persist durable encryption key/i);
    expect(() => getEncryptionKey(failingWriteEnv)).toThrow(/not initialized/i);

    // 4) Simultaneous cold-start initialization + different isolate cold-starts preserve a single consistent key
    clearAutoKeyGlobals();
    const sharedCtx = createTestEnv();
    cleanups.push(sharedCtx.cleanup);
    let kvPutCount = 0;
    const baseKv = new LocalKVNamespace();
    const instrumentedKv = {
      get: async (k: string) => baseKv.get(k),
      put: async (k: string, v: string, opts?: { expirationTtl?: number }) => {
        kvPutCount += 1;
        await baseKv.put(k, v, opts);
      },
      delete: async (k: string) => baseKv.delete(k),
    };
    const devEnv = {
      ...sharedCtx.env,
      ENCRYPTION_KEY: undefined,
      ENVIRONMENT: 'development',
      APP_URL: 'http://localhost:3000',
      APP_KV: instrumentedKv,
    };

    await Promise.all([
      ensureAutoEncryptionKey(devEnv),
      ensureAutoEncryptionKey(devEnv),
      ensureAutoEncryptionKey(devEnv),
    ]);
    expect(kvPutCount).toBe(1);
    const keyIsolate1 = getEncryptionKey(devEnv);
    expect(keyIsolate1.length).toBeGreaterThanOrEqual(32);

    // Encrypt secret in Isolate 1
    const cipherObj = await encryptSecret('cfat_existing_persistent_secret', keyIsolate1, 'v1');

    // Simulate a completely fresh Isolate 2 cold-starting concurrently against same DB + KV
    clearAutoKeyGlobals();
    await ensureAutoEncryptionKey(devEnv);
    const keyIsolate2 = getEncryptionKey(devEnv);
    expect(keyIsolate2).toBe(keyIsolate1);
    expect(await decryptSecretWithEnv(cipherObj.ciphertext, cipherObj.iv, devEnv)).toBe('cfat_existing_persistent_secret');

    // 5) Key rotation via ENCRYPTION_KEY_PREVIOUS decrypts older ciphertexts seamlessly
    const oldKey = 'b2xkLW1hc3Rlci1lbmNyeXB0aW9uLWtleS0zMmJ5dGU=';
    const newKey = 'bmV3LW1hc3Rlci1lbmNyeXB0aW9uLWtleS0zMmJ5dGU=';
    const legacyEnc = await encryptSecret('legacy-api-token-value', oldKey, 'v1');
    const rotatedEnv = {
      ...sharedCtx.env,
      ENVIRONMENT: 'production',
      ENCRYPTION_KEY: newKey,
      ENCRYPTION_KEY_PREVIOUS: oldKey,
    };
    expect(await decryptSecretWithEnv(legacyEnc.ciphertext, legacyEnc.iv, rotatedEnv)).toBe('legacy-api-token-value');
  });

  it('26. expires old Durable Object buckets via rollover and alarm(), fails closed on storage error, and survives DO restart', async () => {
    const bundle = buildPrimaryProxyWorkerModules();
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-do-lifecycle-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    for (const f of bundle.files) {
      const mjsName = f.filePath.replace(/\.js$/i, '.mjs');
      fs.writeFileSync(path.join(tmpDir, mjsName), f.content.replace(/\.js';/g, ".mjs';"), 'utf8');
    }
    const mod = (await import(/* @vite-ignore */ pathToFileURL(path.join(tmpDir, 'index.mjs')).href)) as {
      RateLimiterDurableObject: new (state: {
        storage: {
          get: (k: string) => Promise<unknown>;
          put: (k: string, v: unknown) => Promise<void>;
          list?: (opts?: { prefix?: string }) => Promise<Map<string, unknown>>;
          delete?: (keys: string | string[]) => Promise<number | boolean>;
          getAlarm?: () => Promise<number | null>;
          setAlarm?: (scheduledTime: number) => Promise<void>;
        };
      }) => {
        fetch: (req: Request) => Promise<Response>;
        alarm: () => Promise<void>;
        buckets: Map<string, number>;
      };
    };

    const backing = new Map<string, unknown>();
    let alarmAt: number | null = null;
    let injectStorageFailure = false;

    const storage = {
      get: async (k: string) => {
        if (injectStorageFailure) throw new Error('DO storage read failed');
        return backing.get(k);
      },
      put: async (k: string, v: unknown) => {
        if (injectStorageFailure) throw new Error('DO storage write failed');
        backing.set(k, v);
      },
      list: async (opts?: { prefix?: string }) => {
        if (injectStorageFailure) throw new Error('DO storage list failed');
        const out = new Map<string, unknown>();
        for (const [k, v] of backing.entries()) {
          if (!opts?.prefix || k.startsWith(opts.prefix)) out.set(k, v);
        }
        return out;
      },
      delete: async (keys: string | string[]) => {
        const list = Array.isArray(keys) ? keys : [keys];
        let deleted = 0;
        for (const k of list) {
          if (backing.delete(k)) deleted += 1;
        }
        return deleted;
      },
      getAlarm: async () => alarmAt,
      setAlarm: async (ts: number) => {
        alarmAt = ts;
      },
    };

    // Seed old buckets + an existing active bucket from prior run
    const currentBucket = Math.floor(Date.now() / 60000);
    backing.set('b:100', 5);
    backing.set(`b:${currentBucket - 2}`, 4);
    backing.set(`b:${currentBucket}`, 2);
    backing.set('meta:win_sec', 60);

    // 1) Restart / reinitialization preserves current active bucket count (2 of 3 used)
    const do1 = new mod.RateLimiterDurableObject({ storage });
    const reqInit = () =>
      new Request('https://rate-limiter.internal/check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ key: 'rl-test', limit: 3, windowSeconds: 60 }),
      });

    const r3 = await do1.fetch(reqInit());
    expect(r3.status).toBe(200);
    expect(((await r3.json()) as { count: number; remaining: number }).count).toBe(3);

    const r4 = await do1.fetch(reqInit());
    expect(r4.status).toBe(429);

    // Rollover check already pruned stale buckets while preserving active bucket
    expect(backing.has('b:100')).toBe(false);
    expect(backing.has(`b:${currentBucket - 2}`)).toBe(false);
    expect(backing.get(`b:${currentBucket}`)).toBe(4);
    expect(alarmAt).toBeGreaterThan(Date.now());

    // 2) Storage failure fails closed (503) and does not corrupt in-memory bucket counter
    const countBeforeError = do1.buckets.get(`b:${currentBucket}`);
    injectStorageFailure = true;
    const errRes = await do1.fetch(reqInit());
    expect(errRes.status).toBe(503);
    expect(((await errRes.json()) as { error: string }).error).toBe('RATE_LIMIT_UNAVAILABLE');
    expect(do1.buckets.get(`b:${currentBucket}`)).toBe(countBeforeError);
    injectStorageFailure = false;

    // 3) Alarm handler deletes expired buckets without deleting active bucket
    backing.set(`b:${currentBucket - 1}`, 7);
    await do1.alarm();
    expect(backing.has(`b:${currentBucket - 1}`)).toBe(false);
    expect(backing.get(`b:${currentBucket}`)).toBe(4);

    // 4) Simulate minute rollover using fake Date.now() -> stale bucket deleted and fresh quota granted
    const realNow = Date.now;
    Date.now = () => realNow() + 65_000;
    try {
      const nextBucketRes = await do1.fetch(reqInit());
      expect(nextBucketRes.status).toBe(200);
      expect(((await nextBucketRes.json()) as { count: number }).count).toBe(1);
      expect(backing.has(`b:${currentBucket}`)).toBe(false);
    } finally {
      Date.now = realNow;
    }
  });

  it('27. ships RATE_LIMITER_DO deployment config/migrations, refuses non-atomic KV in strict/prod mode, and marks KV fallback explicitly', async () => {
    // 1) Manifest and Wrangler TOML validation
    const toml = buildPrimaryProxyWranglerToml({ scriptName: 'edge-proxy' });
    expect(toml).toContain('name = "edge-proxy"');
    expect(toml).toContain('name = "RATE_LIMITER_DO"');
    expect(toml).toContain('class_name = "RateLimiterDurableObject"');
    expect(toml).toContain('new_sqlite_classes = ["RateLimiterDurableObject"]');
    expect(toml).toContain('RATE_LIMIT_STRICT = "true"');

    const manifest = buildPrimaryProxyDeploymentManifest('edge-proxy');
    expect(manifest.durableObjectBinding.name).toBe('RATE_LIMITER_DO');
    expect(manifest.migration.new_sqlite_classes).toContain('RateLimiterDurableObject');

    // 2) Authenticated API endpoint /api/proxy/deployment-config
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);
    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'deploycfg@example.com' });
    const cfgRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/deployment-config?scriptName=custom-proxy', {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(cfgRes.status).toBe(200);
    const cfgJson = (await cfgRes.json()) as { scriptName: string; wranglerToml: string };
    expect(cfgJson.scriptName).toBe('custom-proxy');
    expect(cfgJson.wranglerToml).toContain('RATE_LIMITER_DO');

    // 3) Cloudflare upload metadata includes RATE_LIMITER_DO binding & SQLite migration
    const uploadCapture: {
      metadata: {
        bindings?: Array<{ name: string; type: string; class_name?: string }>;
        migrations?: { new_sqlite_classes?: string[] };
      } | null;
    } = { metadata: null };
    const cfAcctId = 'cc112233445566778899001122334455';
    ctx.env.fetchImpl = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok', status: 'active' } }), { status: 200 });
      }
      if (url.endsWith(`/accounts/${cfAcctId}`)) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: cfAcctId, name: 'DO Sync', type: 'standard' } }), { status: 200 });
      }
      if (url.includes(`/accounts/${cfAcctId}/workers/scripts/clareos-proxy`) && init?.method === 'PUT') {
        const fd = init.body as FormData;
        const metaFile = fd.get('metadata');
        if (metaFile && typeof metaFile !== 'string') {
          uploadCapture.metadata = JSON.parse(await metaFile.text());
        }
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'clareos-proxy', etag: 'e1' } }), { status: 200 });
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: {} }), { status: 200 });
    };

    const acctRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ accountName: 'DO Sync Acct', cfAccountId: cfAcctId, apiToken: 'cfat_do_sync_token_99999' }),
      }),
      ctx.env
    );
    expect(acctRes.status).toBe(201);
    const acctId = ((await acctRes.json()) as { account: { id: string } }).account.id;
    const acctRow = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
      .bind(acctId)
      .first<CloudflareAccountRow>();
    expect(acctRow).not.toBeNull();
    await syncPrimaryProxyWorkerDeployment(
      ctx.env,
      admin.user.organizationId,
      acctRow!,
      'clareos-proxy'
    );
    expect(uploadCapture.metadata).not.toBeNull();
    const bindings = uploadCapture.metadata?.bindings || [];
    expect(bindings.some((b) => b.name === 'RATE_LIMITER_DO' && b.type === 'durable_object_namespace' && b.class_name === 'RateLimiterDurableObject')).toBe(true);
    expect(uploadCapture.metadata?.migrations?.new_sqlite_classes).toContain('RateLimiterDurableObject');

    // 4) Non-strict KV fallback explicitly marks non-atomic headers; strict/production mode refuses KV fallback with 503
    const bundle = buildPrimaryProxyWorkerModules();
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-strict-do-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    for (const f of bundle.files) {
      const mjsName = f.filePath.replace(/\.js$/i, '.mjs');
      fs.writeFileSync(path.join(tmpDir, mjsName), f.content.replace(/\.js';/g, ".mjs';"), 'utf8');
    }
    const mod = (await import(/* @vite-ignore */ pathToFileURL(path.join(tmpDir, 'index.mjs')).href)) as {
      default: { fetch: (req: Request, env: Record<string, unknown>) => Promise<Response> };
    };

    const kv = new LocalKVNamespace();
    const mappingsJson = JSON.stringify({
      'kvcheck.example.com': {
        upstreamUrl: 'https://up.sub.workers.dev',
        status: 'active',
        gatewayPolicy: { rateLimitPerMinute: 10 },
      },
    });
    const origFetch = globalThis.fetch;
    globalThis.fetch = async () => new Response('upstream-ok', { status: 200 });
    try {
      const devKvRes = await mod.default.fetch(
        new Request('https://kvcheck.example.com/hello', { headers: { Host: 'kvcheck.example.com', 'CF-Connecting-IP': '203.0.113.5' } }),
        { PROXY_KV: kv, PROXY_MAPPINGS_JSON: mappingsJson }
      );
      expect(devKvRes.status).toBe(200);
      expect(devKvRes.headers.get('X-RateLimit-Mode')).toBe('kv-non-atomic');
      expect(devKvRes.headers.get('X-RateLimit-Warning')).toMatch(/non-atomic/i);

      // Strict / production mode without RATE_LIMITER_DO refuses KV fallback
      const prodRefused = await mod.default.fetch(
        new Request('https://kvcheck.example.com/hello', { headers: { Host: 'kvcheck.example.com', 'CF-Connecting-IP': '203.0.113.5' } }),
        { PROXY_KV: kv, PROXY_MAPPINGS_JSON: mappingsJson, ENVIRONMENT: 'production', RATE_LIMIT_STRICT: 'true' }
      );
      expect(prodRefused.status).toBe(503);
      const errBody = (await prodRefused.json()) as { error: string };
      expect(errBody.error).toBe('RATE_LIMIT_STRICT_DO_REQUIRED');
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('28. requires explicit opt-in for custom HTTPS origins on proxy mapping updates while preserving verified *.workers.dev', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);
    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'customopt@example.com' });
    const cfAcctId = 'dd112233445566778899001122334455';

    ctx.env.fetchImpl = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok', status: 'active' } }), { status: 200 });
      }
      if (url.endsWith(`/accounts/${cfAcctId}`)) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: cfAcctId, name: 'Opt CF', type: 'standard' } }), { status: 200 });
      }
      if (url.endsWith('/zones/zone-opt-1')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'zone-opt-1', name: 'example.com' } }), { status: 200 });
      }
      if (url.includes('/workers/routes')) {
        if (init?.method === 'POST' || init?.method === 'PUT') {
          return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'rt-opt', pattern: '*.example.com/*', script: 'clareos-proxy' } }), { status: 200 });
        }
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }), { status: 200 });
      }
      if (url.includes('/workers/domains') || url.includes('/dns_records')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }), { status: 200 });
      }
      if (url.includes('workers.dev') || url.includes('custom.example.org')) {
        return new Response('ok', { status: 200 });
      }
      return new Response(JSON.stringify({ success: true, errors: [], result: {} }), { status: 200 });
    };

    const acctRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ accountName: 'Opt Acct', cfAccountId: cfAcctId, apiToken: 'cfat_opt_token_12345' }),
      }),
      ctx.env
    );
    const acctId = ((await acctRes.json()) as { account: { id: string } }).account.id;

    const createRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/proxy/mappings', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          primaryCloudflareAccountId: acctId,
          primaryZoneId: 'zone-opt-1',
          proxyWorkerScriptName: 'clareos-proxy',
          publicHostname: 'opt.example.com',
          secondaryCloudflareAccountId: acctId,
          secondaryWorkerScriptName: 'api',
          upstreamWorkerUrl: 'https://api.sub.workers.dev',
          confirmRemoteChanges: true,
        }),
      }),
      ctx.env
    );
    expect(createRes.status).toBe(201);
    const { mappingId } = (await createRes.json()) as { mappingId: string };

    // Omitted allowCustomHttpsOrigin -> rejected for custom non-workers.dev HTTPS URL
    const omittedRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${mappingId}`, {
        method: 'PATCH',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ upstreamWorkerUrl: 'https://custom.example.org/gateway' }),
      }),
      ctx.env
    );
    expect(omittedRes.status).toBe(400);

    // Explicit false -> rejected
    const falseRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${mappingId}`, {
        method: 'PATCH',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ upstreamWorkerUrl: 'https://custom.example.org/gateway', allowCustomHttpsOrigin: false }),
      }),
      ctx.env
    );
    expect(falseRes.status).toBe(400);

    // Verified *.workers.dev update succeeds even when allowCustomHttpsOrigin is omitted
    const workersDevRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${mappingId}`, {
        method: 'PATCH',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ upstreamWorkerUrl: 'https://api-v2.sub.workers.dev' }),
      }),
      ctx.env
    );
    expect(workersDevRes.status).toBe(200);

    // Explicit true -> custom public HTTPS URL allowed
    const trueRes = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/proxy/mappings/${mappingId}`, {
        method: 'PATCH',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ upstreamWorkerUrl: 'https://custom.example.org/gateway', allowCustomHttpsOrigin: true }),
      }),
      ctx.env
    );
    expect(trueRes.status).toBe(200);
  });

  it('29. keeps repository free of internal AI Studio artifacts and fails closed on source-tree leaks without deleting files', () => {
    const gitignorePath = path.resolve(process.cwd(), '.gitignore');
    expect(fs.readFileSync(gitignorePath, 'utf8')).toMatch(/^\.aistudio\/?$/m);

    // Match vite.config.ts buildStart guard: host container .aistudio/ mount is gitignored,
    // while any internal artifacts anywhere in the distributable source tree must fail closed.
    expect(() =>
      validateDistributableSourceTree(process.cwd(), { ignoreRootDirs: ['.aistudio'] })
    ).not.toThrow();

    // Nested .aistudio inside source/docs subtrees must STILL fail closed even with ignoreRootDirs
    const nestedLeakRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-nested-leak-'));
    cleanups.push(() => fs.rmSync(nestedLeakRoot, { recursive: true, force: true }));
    fs.mkdirSync(path.join(nestedLeakRoot, 'src/.aistudio'), { recursive: true });
    fs.writeFileSync(path.join(nestedLeakRoot, 'src/.aistudio/notes.md'), 'leak', 'utf8');
    expect(() =>
      validateDistributableSourceTree(nestedLeakRoot, { ignoreRootDirs: ['.aistudio'] })
    ).toThrow(/Build aborted/i);

    const forbiddenSourcePaths = [
      '.aistudio/artifacts/brain/walkthrough.md',
      'docs/implementation_plan.md',
      'src/bundle.js.map',
      'src/.env.production',
      'nested/wrangler.toml',
      'certs/private.pem',
    ];
    for (const relPath of forbiddenSourcePaths) {
      const tmpSrc = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-src-guard-'));
      cleanups.push(() => fs.rmSync(tmpSrc, { recursive: true, force: true }));
      const full = path.join(tmpSrc, relPath);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, 'leak', 'utf8');
      expect(() => validateDistributableSourceTree(tmpSrc)).toThrow(/Build aborted/i);
      expect(fs.existsSync(full)).toBe(true);
    }
  });

  it('30. enforces strict CSP, clickjacking protection, HSTS, and per-response nonced OAuth popups across API and static assets', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    // 1) HTTPS production API request -> CSP + X-Frame-Options: DENY + HSTS + no-store on /api/auth/*
    const apiRes = await ctx.app.fetch(
      new Request('https://clareos.example.com/api/auth/oauth/providers'),
      ctx.env
    );
    expect(apiRes.status).toBe(200);
    const apiCsp = apiRes.headers.get('Content-Security-Policy') || '';
    expect(apiCsp).toContain("default-src 'self'");
    expect(apiCsp).toContain("object-src 'none'");
    expect(apiCsp).toContain("frame-ancestors 'none'");
    expect(apiRes.headers.get('X-Frame-Options')).toBe('DENY');
    expect(apiRes.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(apiRes.headers.get('Strict-Transport-Security')).toContain('max-age=31536000');
    expect(apiRes.headers.get('Cache-Control')).toContain('no-store');

    // Localhost HTTP omits HSTS
    const localRes = await ctx.app.fetch(
      new Request('http://localhost:3000/api/auth/oauth/providers'),
      ctx.env
    );
    expect(localRes.headers.get('Strict-Transport-Security')).toBeNull();

    // 2) OAuth callback HTML uses per-response script & style nonce (no unsafe-inline)
    const oauthPopupRes = await ctx.app.fetch(
      new Request('https://clareos.example.com/api/auth/oauth/google/callback?error=access_denied'),
      ctx.env
    );
    expect(oauthPopupRes.status).toBe(200);
    const popupCsp = oauthPopupRes.headers.get('Content-Security-Policy') || '';
    const popupHtml = await oauthPopupRes.text();
    const nonceMatch = popupCsp.match(/'nonce-([^']+)'/);
    expect(nonceMatch).not.toBeNull();
    expect(popupCsp).not.toContain("'unsafe-inline'");
    expect(popupHtml).toContain(`<script nonce="${nonceMatch![1]}">`);
    expect(popupHtml).toContain(`<style nonce="${nonceMatch![1]}">`);

    // 3) Static asset entry worker enforces CSP (no unsafe-inline in style-src/style-src-elem, per-request meta csp-nonce), frame-ancestors 'none', DENY, and HSTS
    const staticRes = await cloudflareEntry.fetch(
      new Request('https://clareos.example.com/index.html'),
      {
        ...ctx.env,
        ASSETS: {
          fetch: async () =>
            new Response('<!doctype html><html><head></head><body>ok</body></html>', {
              status: 200,
              headers: { 'Content-Type': 'text/html' },
            }),
        },
      }
    );
    expect(staticRes.status).toBe(200);
    const staticCsp = staticRes.headers.get('Content-Security-Policy') || '';
    const staticHtml = await staticRes.text();
    const htmlNonceMatch = staticHtml.match(/<meta name="csp-nonce" content="([^"]+)" \/>/);
    expect(htmlNonceMatch).not.toBeNull();
    expect(staticCsp).toContain("frame-ancestors 'none'");
    expect(staticCsp).toContain("script-src 'self'");
    expect(staticCsp).toContain("style-src 'self' https://fonts.googleapis.com");
    expect(staticCsp).toContain(`style-src-elem 'self' 'nonce-${htmlNonceMatch![1]}' https://fonts.googleapis.com`);
    expect(staticCsp).toContain("style-src-attr 'unsafe-inline'");
    expect(apiCsp).not.toContain("'unsafe-inline'");
    expect(staticRes.headers.get('X-Frame-Options')).toBe('DENY');
    expect(staticRes.headers.get('Strict-Transport-Security')).toContain('max-age=31536000');

    // CSP_FRAME_ANCESTORS override still permits explicit framing when intentionally configured
    const framedRes = await cloudflareEntry.fetch(
      new Request('https://clareos.example.com/index.html'),
      {
        ...ctx.env,
        CSP_FRAME_ANCESTORS: "'self'",
        ASSETS: {
          fetch: async () =>
            new Response('<html><head></head><body>ok</body></html>', {
              status: 200,
              headers: { 'Content-Type': 'text/html' },
            }),
        },
      }
    );
    expect(framedRes.headers.get('Content-Security-Policy')).toContain("frame-ancestors 'self'");
    expect(framedRes.headers.get('X-Frame-Options')).toBe('SAMEORIGIN');
  });

  it('31. requires configured transactional email for password reset / verification and completes delivery cleanly without token leaks', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const user = await registerTestUser(ctx.app, ctx.env, { email: 'recovery@example.com' });

    // 1) Unconfigured email delivery fails cleanly (503) without issuing orphaned DB tokens or KV placeholders
    const unconfForgot = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/forgot-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'recovery@example.com' }),
      }),
      ctx.env
    );
    expect(unconfForgot.status).toBe(503);
    const resetRowsUnconf = await ctx.env.DB.prepare(`SELECT COUNT(*) AS cnt FROM password_resets`).first<{ cnt: number }>();
    expect(resetRowsUnconf?.cnt).toBe(0);
    expect(await ctx.env.APP_KV.get(`pw_reset_notice:${user.user.id}`)).toBeNull();

    const unconfVerify = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/resend-verification', {
        method: 'POST',
        headers: { Cookie: `wm_session=${user.sessionToken}`, 'X-CSRF-Token': user.csrfToken },
      }),
      ctx.env
    );
    expect(unconfVerify.status).toBe(503);
    const verifyRowsUnconf = await ctx.env.DB.prepare(`SELECT COUNT(*) AS cnt FROM email_verifications`).first<{ cnt: number }>();
    expect(verifyRowsUnconf?.cnt).toBe(0);

    // 2) Configured transactional webhook delivers reset & verification links without leaking raw tokens in API responses
    const sentEmails: Array<{ to: string; subject: string; text: string; html: string }> = [];
    ctx.env.EMAIL_WEBHOOK_URL = 'https://mailer.example.org/send';
    ctx.env.EMAIL_WEBHOOK_SECRET = 'mailer-secret-xyz';
    ctx.env.fetchImpl = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://mailer.example.org/send') {
        sentEmails.push(JSON.parse(String(init?.body || '{}')) as { to: string; subject: string; text: string; html: string });
        return new Response(JSON.stringify({ ok: true }), { status: 202 });
      }
      return new Response('not found', { status: 404 });
    };

    const forgotRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/forgot-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'recovery@example.com' }),
      }),
      ctx.env
    );
    expect(forgotRes.status).toBe(200);
    const forgotText = await forgotRes.text();
    expect(sentEmails.length).toBe(1);
    const resetMatch = sentEmails[0].text.match(/resetToken=([^\s]+)/);
    expect(resetMatch).not.toBeNull();
    const rawResetToken = decodeURIComponent(resetMatch![1]);
    expect(forgotText).not.toContain(rawResetToken);

    const doResetRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/reset-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: rawResetToken, newPassword: 'BrandNewPassword456!' }),
      }),
      ctx.env
    );
    expect(doResetRes.status).toBe(200);

    const resendRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/resend-verification', {
        method: 'POST',
        headers: { Cookie: `wm_session=${user.sessionToken}`, 'X-CSRF-Token': user.csrfToken },
      }),
      ctx.env
    );
    // Note: password reset revokes active sessions, so verify with fresh login first
    expect(resendRes.status).toBe(401);

    const relogin = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'recovery@example.com', password: 'BrandNewPassword456!' }),
      }),
      ctx.env
    );
    expect(relogin.status).toBe(200);
    const newCookie = extractSessionCookie(relogin);
    const newCsrf = ((await relogin.json()) as { csrfToken: string }).csrfToken;

    const resendAuthRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/resend-verification', {
        method: 'POST',
        headers: { Cookie: `wm_session=${newCookie}`, 'X-CSRF-Token': newCsrf },
      }),
      ctx.env
    );
    expect(resendAuthRes.status).toBe(200);
    const resendText = await resendAuthRes.text();
    expect(sentEmails.length).toBe(2);
    const verifyMatch = sentEmails[1].text.match(/verifyToken=([^\s]+)/);
    expect(verifyMatch).not.toBeNull();
    const rawVerifyToken = decodeURIComponent(verifyMatch![1]);
    expect(resendText).not.toContain(rawVerifyToken);

    const verifyRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/verify-email', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: rawVerifyToken }),
      }),
      ctx.env
    );
    expect(verifyRes.status).toBe(200);
  });

  it('32. completes one-click ?verifyToken= flow safely, prevents duplicate submits, strips URL token, handles edge tokens, and keeps manual fallback', async () => {
    resetEmailVerificationDedupeForTests();
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const sentEmails: Array<{ to: string; subject: string; text: string; html: string }> = [];
    ctx.env.EMAIL_WEBHOOK_URL = 'https://mailer.example.org/send';
    ctx.env.fetchImpl = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://mailer.example.org/send') {
        sentEmails.push(JSON.parse(String(init?.body || '{}')) as { to: string; subject: string; text: string; html: string });
        return new Response(JSON.stringify({ ok: true }), { status: 202 });
      }
      return new Response('not found', { status: 404 });
    };

    const user = await registerTestUser(ctx.app, ctx.env, { email: 'oneclick@example.com' });
    const meInitial = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/me', {
        headers: { Cookie: `wm_session=${user.sessionToken}` },
      }),
      ctx.env
    );
    expect(((await meInitial.json()) as { user: { emailVerified: boolean } }).user.emailVerified).toBe(false);

    const resendRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/resend-verification', {
        method: 'POST',
        headers: { Cookie: `wm_session=${user.sessionToken}`, 'X-CSRF-Token': user.csrfToken },
      }),
      ctx.env
    );
    expect(resendRes.status).toBe(200);
    const verifyMatch = sentEmails[1].text.match(/verifyToken=([^\s]+)/);
    expect(verifyMatch).not.toBeNull();
    const rawVerifyToken = decodeURIComponent(verifyMatch![1]);

    // 1) Unrelated URL parameters must NOT trigger email verification
    expect(extractVerifyTokenFromLocation('?resetToken=abc123456789012345&tab=security', '/app', '#top')).toEqual({
      status: 'absent',
    });
    let unrelatedCalls = 0;
    const unrelatedRes = await submitOneClickEmailVerification({
      search: '?token=abc123456789012345&code=xyz',
      pathname: '/auth',
      postVerify: async () => {
        unrelatedCalls += 1;
      },
    });
    expect(unrelatedRes.action).toBe('none');
    expect(unrelatedCalls).toBe(0);

    // 2) Malformed token cleans URL and rejects locally without exposing raw token or hitting API
    let cleanedMalformedUrl = '';
    let malformedApiCalls = 0;
    const badPayload = 'bad!token<script>';
    const malformedRes = await submitOneClickEmailVerification({
      search: `?verifyToken=${encodeURIComponent(badPayload)}&tab=overview`,
      pathname: '/',
      hash: '#anchor',
      replaceHistory: (u) => {
        cleanedMalformedUrl = u;
      },
      postVerify: async () => {
        malformedApiCalls += 1;
      },
    });
    expect(malformedApiCalls).toBe(0);
    expect(cleanedMalformedUrl).toBe('/?tab=overview#anchor');
    expect(malformedRes.action).toBe('error');
    expect(malformedRes.code).toBe('TOKEN_MALFORMED');
    expect(malformedRes.message).not.toContain(badPayload);

    // 3) API error leaves user unverified on server (no optimistic verification)
    const apiErrRes = await submitOneClickEmailVerification({
      search: '?verifyToken=TransientErrorToken123456',
      pathname: '/',
      postVerify: async () => {
        throw Object.assign(new Error('Service unavailable'), { status: 503 });
      },
    });
    expect(apiErrRes.action).toBe('error');
    expect(apiErrRes.code).toBe('API_ERROR');
    const meBefore = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/me', {
        headers: { Cookie: `wm_session=${user.sessionToken}` },
      }),
      ctx.env
    );
    expect(((await meBefore.json()) as { user: { emailVerified: boolean } }).user.emailVerified).toBe(false);

    // 4) Valid one-click link + duplicate concurrent mount deduplication (React StrictMode simulation)
    let postCalls = 0;
    const historyUpdates: string[] = [];
    const postVerifyReal = async (token: string) => {
      postCalls += 1;
      const r = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/verify-email', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token }),
        }),
        ctx.env
      );
      const data = (await r.json()) as { error?: string; code?: string };
      if (!r.ok) {
        throw Object.assign(new Error(data.error || 'Failed'), { status: r.status, data });
      }
    };

    const [firstCall, secondCall] = await Promise.all([
      submitOneClickEmailVerification({
        search: `?foo=bar&verifyToken=${encodeURIComponent(rawVerifyToken)}`,
        pathname: '/',
        replaceHistory: (u) => historyUpdates.push(u),
        postVerify: postVerifyReal,
      }),
      submitOneClickEmailVerification({
        search: `?foo=bar&verifyToken=${encodeURIComponent(rawVerifyToken)}`,
        pathname: '/',
        replaceHistory: (u) => historyUpdates.push(u),
        postVerify: postVerifyReal,
      }),
    ]);

    expect(postCalls).toBe(1);
    expect(firstCall.action).toBe('success');
    expect(secondCall.action).toBe('success');
    expect(historyUpdates).toEqual(['/?foo=bar', '/?foo=bar']);

    // Server now confirms user is verified
    const meAfter = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/me', {
        headers: { Cookie: `wm_session=${user.sessionToken}` },
      }),
      ctx.env
    );
    expect(((await meAfter.json()) as { user: { emailVerified: boolean } }).user.emailVerified).toBe(true);

    // 5) Already-used token fails cleanly on fresh reload (after dedupe reset)
    resetEmailVerificationDedupeForTests();
    const reusedRes = await submitOneClickEmailVerification({
      search: `?verifyToken=${encodeURIComponent(rawVerifyToken)}`,
      pathname: '/',
      postVerify: postVerifyReal,
    });
    expect(reusedRes.action).toBe('error');
    expect(reusedRes.code).toBe('TOKEN_ALREADY_USED');

    // 6) Invalid unknown token & expired token return distinct failure codes
    const invalidRes = await submitOneClickEmailVerification({
      search: '?verifyToken=UnknownValidFormatToken123456',
      pathname: '/',
      postVerify: postVerifyReal,
    });
    expect(invalidRes.action).toBe('error');
    expect(invalidRes.code).toBe('TOKEN_INVALID');

    const expiredToken = 'ExpiredFormatToken1234567890abcd';
    await ctx.env.DB.prepare(
      `INSERT INTO email_verifications (id, user_id, email, token_hash, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    )
      .bind(
        'exp-verif-1',
        user.user.id,
        'oneclick@example.com',
        sha256Hex(expiredToken),
        new Date(Date.now() - 60_000).toISOString(),
        new Date().toISOString()
      )
      .run();

    const expiredRes = await submitOneClickEmailVerification({
      search: `?verifyToken=${expiredToken}`,
      pathname: '/',
      postVerify: postVerifyReal,
    });
    expect(expiredRes.action).toBe('error');
    expect(expiredRes.code).toBe('TOKEN_EXPIRED');

    // 7) Manual token verification fallback (direct POST /api/auth/verify-email) still works
    const manualUser = await registerTestUser(ctx.app, ctx.env, { email: 'manualverify@example.com' });
    const manualToken = 'ManualVerifyToken1234567890abcdef';
    await ctx.env.DB.prepare(
      `INSERT INTO email_verifications (id, user_id, email, token_hash, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    )
      .bind(
        'man-verif-1',
        manualUser.user.id,
        'manualverify@example.com',
        sha256Hex(manualToken),
        new Date(Date.now() + 600_000).toISOString(),
        new Date().toISOString()
      )
      .run();

    const manualVerifyRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/verify-email', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: manualToken }),
      }),
      ctx.env
    );
    expect(manualVerifyRes.status).toBe(200);
    expect(((await manualVerifyRes.json()) as { verified: boolean }).verified).toBe(true);
  });

  it('33. reconciles drifted APP_KV with authoritative D1 key, fails closed on D1/KV errors, and refuses non-atomic KV-only production', async () => {
    const clearAutoKeyGlobals = () => {
      globalThis.__wmFallbackEncKey = undefined;
      globalThis.__wmFallbackEncKeyStore = undefined;
      globalThis.__wmFallbackEncKeyDb = undefined;
      globalThis.__wmAutoEncKeyLoaded = false;
    };
    cleanups.push(clearAutoKeyGlobals);

    // 1) D1 authoritative key wins over drifted APP_KV key and reconciles APP_KV
    clearAutoKeyGlobals();
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const authoritativeD1Key = 'authoritative-d1-master-key-64-chars-long-0123456789abcdef!!';
    const driftedKvKey = 'drifted-stale-kv-master-key-64-chars-long-fedcba9876543210!!';
    await ctx.env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS _wm_system_secrets (key_name TEXT PRIMARY KEY, key_value TEXT NOT NULL, created_at TEXT NOT NULL)`
    ).run();
    await ctx.env.DB.prepare(
      `INSERT INTO _wm_system_secrets (key_name, key_value, created_at) VALUES (?, ?, ?)`
    )
      .bind('auto_encryption_key', authoritativeD1Key, new Date().toISOString())
      .run();
    await ctx.env.APP_KV.put('system:auto_encryption_key', driftedKvKey);

    const devD1KvEnv = {
      ...ctx.env,
      ENCRYPTION_KEY: undefined,
      ENVIRONMENT: 'development',
      APP_URL: 'http://localhost:3000',
    };
    await ensureAutoEncryptionKey(devD1KvEnv);
    expect(getEncryptionKey(devD1KvEnv)).toBe(authoritativeD1Key);
    expect(await ctx.env.APP_KV.get('system:auto_encryption_key')).toBe(authoritativeD1Key);

    // Existing ciphertext encrypted with authoritative D1 key remains decryptable across fresh isolate
    const enc = await encryptSecret('cfat_d1_reconciled_token', authoritativeD1Key, 'v1');
    clearAutoKeyGlobals();
    await ensureAutoEncryptionKey(devD1KvEnv);
    expect(await decryptSecretWithEnv(enc.ciphertext, enc.iv, devD1KvEnv)).toBe('cfat_d1_reconciled_token');

    // 2) APP_KV reconciliation write failure fails closed
    clearAutoKeyGlobals();
    await ctx.env.APP_KV.put('system:auto_encryption_key', driftedKvKey);
    const reconcileFailEnv = {
      ...devD1KvEnv,
      APP_KV: {
        get: async (k: string) => ctx.env.APP_KV.get(k),
        put: async () => {
          throw new Error('KV reconciliation write denied');
        },
        delete: async (k: string) => ctx.env.APP_KV.delete(k),
      },
    };
    await expect(ensureAutoEncryptionKey(reconcileFailEnv)).rejects.toThrow(/reconcile APP_KV/i);
    expect(() => getEncryptionKey(reconcileFailEnv)).toThrow(/not initialized/i);

    // 3) D1 read failure fails closed
    clearAutoKeyGlobals();
    const d1ReadFailEnv = {
      ...devD1KvEnv,
      DB: {
        prepare: () => ({
          bind: () => ({
            first: async () => {
              throw new Error('D1 read unavailable');
            },
            all: async () => {
              throw new Error('D1 read unavailable');
            },
            run: async () => {
              throw new Error('D1 read unavailable');
            },
          }),
          first: async () => {
            throw new Error('D1 read unavailable');
          },
          all: async () => {
            throw new Error('D1 read unavailable');
          },
          run: async () => {
            throw new Error('D1 read unavailable');
          },
        }),
        batch: async () => [],
      } as unknown as typeof ctx.env.DB,
    };
    await expect(ensureAutoEncryptionKey(d1ReadFailEnv)).rejects.toThrow(/authoritative encryption key from D1/i);
    expect(() => getEncryptionKey(d1ReadFailEnv)).toThrow(/not initialized/i);

    // 4) D1 write failure (when DB has no key yet) fails closed
    clearAutoKeyGlobals();
    const freshKv = new LocalKVNamespace();
    const d1WriteFailEnv = {
      ...devD1KvEnv,
      APP_KV: freshKv,
      DB: {
        prepare: (sql: string) => {
          const makeStmt = () => ({
            bind: () => makeStmt(),
            first: async () => null,
            all: async () => ({ results: [], success: true }),
            run: async () => {
              if (/INSERT/i.test(sql)) {
                throw new Error('D1 write rejected');
              }
              return { success: true, meta: { changes: 0 } };
            },
          });
          return makeStmt();
        },
        batch: async () => [],
      } as unknown as typeof ctx.env.DB,
    };
    await expect(ensureAutoEncryptionKey(d1WriteFailEnv)).rejects.toThrow(/coordinate authoritative encryption key in D1/i);

    // 5) KV-only production fails closed even if ALLOW_AUTO_ENCRYPTION_KEY is set
    clearAutoKeyGlobals();
    const kvOnlyProdEnv = {
      ...ctx.env,
      DB: undefined as unknown as typeof ctx.env.DB,
      ENCRYPTION_KEY: undefined,
      ENVIRONMENT: 'production',
      ALLOW_AUTO_ENCRYPTION_KEY: 'true',
    };
    await expect(ensureAutoEncryptionKey(kvOnlyProdEnv)).rejects.toThrow(/non-atomic|must be configured/i);
    expect(() => getEncryptionKey(kvOnlyProdEnv)).toThrow(/must be configured in production/i);
  });

  it('34. pins wrangler in devDependencies, avoids unpinned npx in deployment scripts, and locks wrangler & patched ws in bun.lock', async () => {
    const rootDir = path.resolve(process.cwd());
    const pkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8')) as {
      scripts: Record<string, string>;
      dependencies: Record<string, string>;
      devDependencies: Record<string, string>;
      overrides?: Record<string, string>;
    };
    expect(pkg.devDependencies.wrangler).toBeDefined();
    expect(pkg.devDependencies.wrangler).toMatch(/^\d+\.\d+\.\d+$/);
    expect(pkg.overrides?.ws).toBe('^8.23.1');
    expect(pkg.scripts.build).toBe('tsx scripts/build-artifacts.ts');
    expect(pkg.scripts.deploy).not.toContain('npx');
    expect(pkg.scripts.deploy).toBe('tsx scripts/deploy.ts');
    expect(pkg.scripts['deploy:workers-ci']).toBeUndefined();
    expect(pkg.scripts['deploy:one-click']).toBeUndefined();
    expect(pkg.scripts['deploy:prepare']).toBeUndefined();
    expect(pkg.scripts['deploy:migrate']).toBeUndefined();
    expect(pkg.scripts['security:scan-history']).toContain('scripts/scan-git-history.ts');

    const gitignore = fs.readFileSync(path.join(rootDir, '.gitignore'), 'utf8');
    expect(gitignore.split(/\r?\n/).map((line) => line.trim())).not.toContain('bun.lock');

    const lockPath = path.join(rootDir, 'bun.lock');
    expect(fs.existsSync(lockPath)).toBe(true);
    const { parse } = await import('jsonc-parser');
    const lockText = fs.readFileSync(lockPath, 'utf8');
    const lockJson = parse(lockText) as {
      lockfileVersion: number;
      overrides?: Record<string, string>;
      workspaces: Record<
        string,
        {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        }
      >;
      packages: Record<string, unknown[]>;
    };
    expect(lockJson.lockfileVersion).toBeGreaterThanOrEqual(1);
    expect(lockJson.workspaces['']?.dependencies).toEqual(pkg.dependencies);
    expect(lockJson.workspaces['']?.devDependencies).toEqual(pkg.devDependencies);
    expect(lockJson.overrides?.ws).toBe(pkg.overrides?.ws);
    expect(lockJson.packages.wrangler?.[0]).toBe(`wrangler@${pkg.devDependencies.wrangler}`);
    expect(String(lockJson.packages.ws?.[0] || '')).toMatch(/^ws@8\.(2[3-9]|[3-9]\d+)\.\d+$/);

    const deployMd = fs.readFileSync(path.join(rootDir, 'DEPLOYMENT.md'), 'utf8');
    expect(deployMd).toContain('bun install --frozen-lockfile');
    expect(deployMd).toContain('bun run security:scan-history');
    expect(deployMd).not.toContain('npx wrangler');
  });

  it('35. refuses production D1/KV auto-generated encryption keys even when ALLOW_AUTO_ENCRYPTION_KEY=true', async () => {
    const clearAutoKeyGlobals = () => {
      globalThis.__wmFallbackEncKey = undefined;
      globalThis.__wmFallbackEncKeyStore = undefined;
      globalThis.__wmFallbackEncKeyDb = undefined;
      globalThis.__wmAutoEncKeyLoaded = false;
    };
    cleanups.push(clearAutoKeyGlobals);
    clearAutoKeyGlobals();

    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const prodAutoEnv = {
      ...ctx.env,
      ENCRYPTION_KEY: undefined,
      ENVIRONMENT: 'production',
      ALLOW_AUTO_ENCRYPTION_KEY: 'true',
      APP_URL: 'https://clareos.example.com',
    };

    await expect(ensureAutoEncryptionKey(prodAutoEnv)).rejects.toThrow(/must be configured in production/i);
    expect(() => getEncryptionKey(prodAutoEnv)).toThrow(/must be configured in production/i);

    const regRes = await ctx.app.fetch(
      new Request('https://clareos.example.com/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'prod-auto@example.com',
          fullName: 'Prod Auto Admin',
          password: 'StrongProdPassword123!',
          organizationName: 'Prod Auto Org',
        }),
      }),
      prodAutoEnv
    );
    expect(regRes.status).toBe(503);
    const bodyText = await regRes.text();
    expect(bodyText).toContain('must be configured in production');

    // Confirm production never created or wrote a key into D1 _wm_system_secrets
    const tbl = await prodAutoEnv.DB.prepare(
      `SELECT name FROM sqlite_master WHERE type = 'table' AND name = '_wm_system_secrets'`
    ).first<{ name: string }>();
    expect(tbl).toBeNull();
  });
});
