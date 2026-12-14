import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { scanGitRepository } from '../scripts/scan-git-history';
import {
  BROKER_PATHS,
  buildCanonicalBrokerRequestString,
  normalizeBrokerBaseUrl,
  signClareOsBrokerRequest,
} from '../src/integrations/clareos-auth/broker-client';
import { LocalD1Database } from '../src/runtime/d1-sqlite';
import { CloudflareApiClient } from '../src/worker/cloudflare-api';
import { generateUuid, sha256Hex } from '../src/worker/crypto';
import { ensureD1SchemaBootstrapped } from '../src/worker/d1-bootstrap';
import { resolveAccountToken } from '../src/worker/services/credentials';
import { createTestEnv, registerTestUser } from './test-harness';

function extractCookieValue(setCookieHeader: string | null, name: string): string {
  if (!setCookieHeader) return '';
  const regex = new RegExp(`${name}=([^;]+)`);
  const match = setCookieHeader.match(regex);
  return match ? decodeURIComponent(match[1]) : '';
}

describe('ClareOS CBIV Broker Audit & Hardening Suite', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('bootstraps migration 0015 idempotently with rotation, recovery, deactivation, and refresh lease schema', async () => {
    const db = new LocalD1Database(':memory:');
    await ensureD1SchemaBootstrapped(db);
    await ensureD1SchemaBootstrapped(db);

    const mig15 = await db
      .prepare(`SELECT name FROM _wm_migrations WHERE name = '0015_broker_hardening.sql'`)
      .first<{ name: string }>();
    expect(mig15?.name).toBe('0015_broker_hardening.sql');

    const brokerCols = await db.prepare(`PRAGMA table_info(broker_installations)`).all<{ name: string }>();
    const brokerColNames = new Set(brokerCols.results.map((c) => c.name));
    for (const col of [
      'organization_id',
      'previous_installation_secret_encrypted',
      'previous_installation_secret_iv',
      'pending_installation_secret_encrypted',
      'pending_installation_secret_iv',
      'rotation_state',
      'rotation_started_at',
      'rotation_lock_id',
      'rotation_lock_until',
      'revoked_at',
      'deactivated_by',
      'deactivation_reason',
    ]) {
      expect(brokerColNames.has(col)).toBe(true);
    }

    const acctCols = await db.prepare(`PRAGMA table_info(cloudflare_accounts)`).all<{ name: string }>();
    const acctColNames = new Set(acctCols.results.map((c) => c.name));
    expect(acctColNames.has('refresh_lock_id')).toBe(true);
    expect(acctColNames.has('refresh_lock_until')).toBe(true);
  });

  it('enforces canonical pathname signing and SSRF broker URL normalization', async () => {
    await expect(
      buildCanonicalBrokerRequestString({
        method: 'POST',
        pathname: '/api/v1/broker/oauth/cloudflare/init?evil=1',
        installationId: 'inst_1',
        timestamp: '1760000000',
        nonce: 'nonce_1',
        bodyText: '{}',
      })
    ).rejects.toThrow(/query string or fragment/i);

    await expect(
      signClareOsBrokerRequest({
        installationId: 'inst_1',
        installationSecret: 'clsec_valid_secret_123456',
        method: 'POST',
        pathname: 'relative/path',
        bodyText: '{}',
        timestamp: '1760000000',
        nonce: 'nonce_123456',
      })
    ).rejects.toThrow(/start with \//i);

    await expect(
      signClareOsBrokerRequest({
        installationId: 'inst_1',
        installationSecret: 'clsec_valid_secret_123456',
        method: 'POST',
        pathname: '/api/v1/broker/oauth/cloudflare/init',
        bodyText: '{}',
        timestamp: 'not-a-unix-ts',
        nonce: 'nonce_123456',
      })
    ).rejects.toThrow(/Unix epoch/i);

    for (const unsafeUrl of [
      'https://169.254.169.254',
      'https://10.0.0.5',
      'https://127.0.0.1',
      'https://100.64.0.10',
      'https://broker.internal',
      'https://auth.clareos.workers.dev/custom-prefix',
    ]) {
      expect(() =>
        normalizeBrokerBaseUrl(unsafeUrl, { allowLocalHttp: false, isProduction: true })
      ).toThrow();
    }
  });

  it('prevents premature migration on re-register, blocks callback state-burning, and enforces revocation/deactivation', async () => {
    const issuedSecretV1 = 'clsec_v1_secret_0123456789abcdef';
    const issuedSecretV2 = 'clsec_v2_secret_0123456789abcdef';
    const challengeV1 = 'chal_v1_0123456789abcdef';
    const challengeV2 = 'chal_v2_0123456789abcdef';
    let registerCount = 0;
    let lastInitInstHeader: string | null = null;
    let capturedState = '';
    const cfAcctId = 'a'.repeat(32);

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const parsed = new URL(url);
      const headers = new Headers(init?.headers);
      const body = init?.body ? JSON.parse(String(init.body)) : {};

      if (parsed.pathname === BROKER_PATHS.registerInstallation) {
        registerCount++;
        const id = registerCount === 1 ? 'inst_v1' : 'inst_v2';
        const sec = registerCount === 1 ? issuedSecretV1 : issuedSecretV2;
        const tok = registerCount === 1 ? challengeV1 : challengeV2;
        return new Response(
          JSON.stringify({
            installationId: id,
            installationSecret: sec,
            domain: 'test.worker-manager.local',
            origin: 'https://test.worker-manager.local',
            callbackUrl: 'https://test.worker-manager.local/api/v1/installation/cloudflare/callback',
            status: 'pending_verification',
            verificationChallenge: {
              token: tok,
              expiresAt: new Date(Date.now() + 3600_000).toISOString(),
              dnsTxt: {
                recordName: '_clareos-auth-challenge.test.worker-manager.local',
                recordValue: tok,
              },
              httpWellKnown: {
                url: 'https://test.worker-manager.local/.well-known/clareos-auth-verification',
                expectedPayload: {
                  service: 'clareos-auth',
                  installationId: id,
                  domain: 'test.worker-manager.local',
                  challengeToken: tok,
                },
              },
            },
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsed.pathname === BROKER_PATHS.verifyDomain('inst_v1')) {
        return new Response(
          JSON.stringify({
            verified: true,
            installationId: 'inst_v1',
            domain: 'test.worker-manager.local',
            origin: 'https://test.worker-manager.local',
            status: 'verified',
            method: 'http_well_known',
            verifiedAt: new Date().toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsed.pathname === BROKER_PATHS.verifyDomain('inst_v2')) {
        return new Response(
          JSON.stringify({
            verified: true,
            installationId: 'inst_v2',
            domain: 'test.worker-manager.local',
            origin: 'https://test.worker-manager.local',
            status: 'verified',
            method: 'http_well_known',
            verifiedAt: new Date().toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsed.pathname === BROKER_PATHS.oauthCloudflareInit) {
        lastInitInstHeader = headers.get('X-ClareOS-Installation-Id');
        capturedState = body.installationState;
        return new Response(
          JSON.stringify({
            transactionId: 'tx_cbiv_1',
            authorizeUrl: 'https://dash.cloudflare.com/oauth2/auth?client_id=broker&state=s1',
            expiresAt: new Date(Date.now() + 600_000).toISOString(),
            scopes: body.requestedScopes,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsed.pathname === BROKER_PATHS.oauthHandoffRedeem) {
        return new Response(
          JSON.stringify({
            installationId: headers.get('X-ClareOS-Installation-Id'),
            purpose: 'connect_account',
            authorizationMode: 'connect_account',
            cloudflareSub: 'cf-sub-cbiv',
            email: 'owner@cloudflare.test',
            name: 'Owner',
            twoFactorEnabled: true,
            requestedScopes: ['account:read', 'workers:write'],
            requestedCapabilities: ['workers'],
            grantedScopes: ['account:read', 'workers:write'],
            missingScopes: [],
            scopeGrantStatus: 'full',
            accessToken: 'cfat_cbiv_valid_access_token',
            refreshToken: 'cfrt_cbiv_valid_refresh_token',
            tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
            accounts: [{ id: cfAcctId, name: 'Production Edge' }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (url.includes('/client/v4/accounts/')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      return new Response(JSON.stringify({ error: 'Unhandled mock URL: ' + url }), { status: 404 });
    };

    const ctx = createTestEnv(mockFetch);
    ctx.env.CLAREOS_BROKER_BASE_URL = 'https://auth.clareos.workers.dev';
    ctx.env.CLAREOS_BROKER_ENABLED = 'true';
    cleanups.push(ctx.cleanup);

    const victimAdmin = await registerTestUser(ctx.app, ctx.env, { email: 'cbiv-victim@example.com' });
    const attacker = await registerTestUser(ctx.app, ctx.env, { email: 'cbiv-attacker@example.com' });

    // 1. Register and verify inst_v1
    const reg1 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/register', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${victimAdmin.sessionToken}`,
          'X-CSRF-Token': victimAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ label: 'V1' }),
      }),
      ctx.env
    );
    expect(reg1.status).toBe(201);

    const ver1 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/verify-domain', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${victimAdmin.sessionToken}`,
          'X-CSRF-Token': victimAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ method: 'http_well_known' }),
      }),
      ctx.env
    );
    expect(ver1.status).toBe(200);

    // 2. Register inst_v2 -> inst_v1 MUST remain 'verified' until inst_v2 verifies domain!
    const reg2 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/register', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${victimAdmin.sessionToken}`,
          'X-CSRF-Token': victimAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ label: 'V2' }),
      }),
      ctx.env
    );
    expect(reg2.status).toBe(201);

    const inst1Row = await ctx.env.DB.prepare(
      `SELECT status FROM broker_installations WHERE installation_id = 'inst_v1'`
    ).first<{ status: string }>();
    const inst2Row = await ctx.env.DB.prepare(
      `SELECT status FROM broker_installations WHERE installation_id = 'inst_v2'`
    ).first<{ status: string }>();
    expect(inst1Row?.status).toBe('verified');
    expect(inst2Row?.status).toBe('pending_verification');

    // Well-known endpoint immediately serves the new pending inst_v2 challenge
    const wkPendingV2 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/.well-known/clareos-auth-verification'),
      ctx.env
    );
    expect(wkPendingV2.status).toBe(200);
    expect(await wkPendingV2.json()).toMatchObject({
      installationId: 'inst_v2',
      challengeToken: challengeV2,
    });

    // Meanwhile, OAuth init STILL uses verified inst_v1 cleanly
    const initDuringPending = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/broker/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${victimAdmin.sessionToken}`,
          'X-CSRF-Token': victimAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ purpose: 'connect_account', preset: 'workers_core', selectAccounts: true }),
      }),
      ctx.env
    );
    expect(initDuringPending.status).toBe(200);
    expect(lastInitInstHeader).toBe('inst_v1');

    // 3. Anti-state-burning callback check:
    // Attacker tries callback with victim state -> rejected, state MUST stay unconsumed!
    const bindCookie = extractCookieValue(initDuringPending.headers.get('set-cookie'), 'clareos_broker_bind');
    const attackerCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/v1/installation/cloudflare/callback?code=hc_cbiv&state=${encodeURIComponent(capturedState)}`,
        {
          headers: {
            Cookie: `wm_session=${attacker.sessionToken}; clareos_broker_bind=${bindCookie}`,
          },
        }
      ),
      ctx.env
    );
    expect(await attackerCb.text()).toContain('Session Mismatch');

    const stateAfterAttacker = await ctx.env.DB.prepare(
      `SELECT consumed_at, nonce_encrypted FROM broker_oauth_states WHERE state_hash = ?`
    )
      .bind(sha256Hex(capturedState))
      .first<{ consumed_at: string | null; nonce_encrypted: string }>();
    expect(stateAfterAttacker?.consumed_at).toBeNull();
    expect(stateAfterAttacker?.nonce_encrypted).not.toBe('[CONSUMED]');

    // Rightful victim completes callback with the exact same state
    const victimCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/v1/installation/cloudflare/callback?code=hc_cbiv&state=${encodeURIComponent(capturedState)}`,
        {
          headers: {
            Cookie: `wm_session=${victimAdmin.sessionToken}; clareos_broker_bind=${bindCookie}`,
          },
        }
      ),
      ctx.env
    );
    const victimHtml = await victimCb.text();
    expect(victimHtml).toContain('OAUTH_SELECT_ACCOUNTS');
    const pendingToken = victimHtml.match(/"pendingToken":"([^"]+)"/)![1];

    // Confirm pending selection binds Cloudflare account to inst_v1
    const confirm1 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/broker/oauth/confirm', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${victimAdmin.sessionToken}`,
          'X-CSRF-Token': victimAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ pendingToken, selectedCfAccountIds: [cfAcctId] }),
      }),
      ctx.env
    );
    expect(confirm1.status).toBe(201);

    // 4. Verify inst_v2 -> promotes inst_v2 and transitions inst_v1 to 'migrated'
    const ver2 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/verify-domain', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${victimAdmin.sessionToken}`,
          'X-CSRF-Token': victimAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ method: 'http_well_known' }),
      }),
      ctx.env
    );
    expect(ver2.status).toBe(200);
    const inst1AfterV2 = await ctx.env.DB.prepare(
      `SELECT status FROM broker_installations WHERE installation_id = 'inst_v1'`
    ).first<{ status: string }>();
    const inst2AfterV2 = await ctx.env.DB.prepare(
      `SELECT status FROM broker_installations WHERE installation_id = 'inst_v2'`
    ).first<{ status: string }>();
    expect(inst1AfterV2?.status).toBe('migrated');
    expect(inst2AfterV2?.status).toBe('verified');

    // 5. Deactivate inst_v2 -> revokes & scrubs secrets, blocks new confirm on deactivated installation
    const deactRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/deactivate', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${victimAdmin.sessionToken}`,
          'X-CSRF-Token': victimAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ confirm: true, reason: 'Compromise drill' }),
      }),
      ctx.env
    );
    expect(deactRes.status).toBe(200);
    const deactJson = (await deactRes.json()) as {
      broker: { status: string; ready: boolean; installed: boolean };
      deactivatedIds: string[];
    };
    expect(deactJson.deactivatedIds).toContain('inst_v2');
    expect(deactJson.broker.status).toBe('revoked');
    expect(deactJson.broker.ready).toBe(false);

    const scrubbedInst = await ctx.env.DB.prepare(
      `SELECT installation_secret_encrypted, status FROM broker_installations WHERE installation_id = 'inst_v2'`
    ).first<{ installation_secret_encrypted: string; status: string }>();
    expect(scrubbedInst?.status).toBe('revoked');
    expect(scrubbedInst?.installation_secret_encrypted).toBe('[REVOKED]');

    // Also test fail-closed resolveAccountToken when an account's installation is revoked
    const acctRow = await ctx.env.DB.prepare(
      `SELECT * FROM cloudflare_accounts WHERE cf_account_id = ? AND organization_id = ?`
    )
      .bind(cfAcctId, victimAdmin.user.organizationId)
      .first<any>();
    await ctx.env.DB.prepare(`UPDATE broker_installations SET status = 'revoked' WHERE installation_id = 'inst_v1'`).run();
    await expect(resolveAccountToken(ctx.env, acctRow)).rejects.toThrow(/revoked/i);
  });

  it('enforces rotation lease concurrency, ambiguous-failure recovery state, secret recovery, and single-flight token refresh', async () => {
    let failRotateUpstream = false;
    let refreshCallCount = 0;

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const parsed = new URL(url);

      if (parsed.pathname === BROKER_PATHS.registerInstallation) {
        return new Response(
          JSON.stringify({
            installationId: 'inst_rot_01',
            installationSecret: 'clsec_rot_initial_0123456789',
            domain: 'test.worker-manager.local',
            origin: 'https://test.worker-manager.local',
            callbackUrl: 'https://test.worker-manager.local/api/v1/installation/cloudflare/callback',
            status: 'pending_verification',
            verificationChallenge: {
              token: 'tok_rot_1',
              expiresAt: new Date(Date.now() + 3600_000).toISOString(),
              dnsTxt: { recordName: '_clareos-auth-challenge.test.worker-manager.local', recordValue: 'tok_rot_1' },
              httpWellKnown: {
                url: 'https://test.worker-manager.local/.well-known/clareos-auth-verification',
                expectedPayload: {
                  service: 'clareos-auth',
                  installationId: 'inst_rot_01',
                  domain: 'test.worker-manager.local',
                  challengeToken: 'tok_rot_1',
                },
              },
            },
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsed.pathname === BROKER_PATHS.verifyDomain('inst_rot_01')) {
        return new Response(
          JSON.stringify({
            verified: true,
            installationId: 'inst_rot_01',
            domain: 'test.worker-manager.local',
            origin: 'https://test.worker-manager.local',
            status: 'verified',
            method: 'http_well_known',
            verifiedAt: new Date().toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsed.pathname === BROKER_PATHS.rotateSecret('inst_rot_01')) {
        if (failRotateUpstream) {
          return new Response(JSON.stringify({ error: 'Upstream gateway timeout' }), {
            status: 502,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        return new Response(
          JSON.stringify({
            installationId: 'inst_rot_01',
            installationSecret: 'clsec_rot_second_0123456789',
            rotatedAt: new Date().toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsed.pathname === BROKER_PATHS.oauthCloudflareRefresh) {
        refreshCallCount++;
        await new Promise((r) => setTimeout(r, 30));
        return new Response(
          JSON.stringify({
            accessToken: 'cfat_rotated_singleflight',
            refreshToken: 'cfrt_rotated_singleflight',
            tokenExpiresAt: new Date(Date.now() + 7200_000).toISOString(),
            grantedScopes: ['account:read', 'workers:write'],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      return new Response(JSON.stringify({ error: 'Not mocked ' + url }), { status: 404 });
    };

    const ctx = createTestEnv(mockFetch);
    ctx.env.CLAREOS_BROKER_BASE_URL = 'https://auth.clareos.workers.dev';
    ctx.env.CLAREOS_BROKER_ENABLED = 'true';
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'rot-admin@example.com' });

    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/register', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/verify-domain', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ method: 'http_well_known' }),
      }),
      ctx.env
    );

    // 1. Held rotation lease returns 409 Conflict
    await ctx.env.DB.prepare(
      `UPDATE broker_installations SET rotation_lock_id = 'lock_other', rotation_lock_until = ? WHERE installation_id = 'inst_rot_01'`
    )
      .bind(new Date(Date.now() + 30_000).toISOString())
      .run();

    const conflictRotate = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/rotate-secret', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(conflictRotate.status).toBe(409);

    // Clear lock & rotate successfully -> preserves previous secret snapshot
    await ctx.env.DB.prepare(
      `UPDATE broker_installations SET rotation_lock_id = NULL, rotation_lock_until = NULL WHERE installation_id = 'inst_rot_01'`
    ).run();

    const okRotate = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/rotate-secret', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(okRotate.status).toBe(200);
    const okRotateJson = (await okRotate.json()) as {
      broker: { hasPreviousSecret: boolean; rotationState: string };
    };
    expect(okRotateJson.broker.hasPreviousSecret).toBe(true);
    expect(okRotateJson.broker.rotationState).toBe('idle');

    // 2. Ambiguous 502 upstream failure marks recovery_required
    failRotateUpstream = true;
    const failedRotate = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/rotate-secret', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(failedRotate.status).toBe(502);
    const failedRotateJson = (await failedRotate.json()) as { recoveryRequired: boolean };
    expect(failedRotateJson.recoveryRequired).toBe(true);

    // Recover via restore_previous and set_secret (never leak secret in JSON or audit logs)
    const recoverPrev = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/recover-secret', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ mode: 'restore_previous' }),
      }),
      ctx.env
    );
    expect(recoverPrev.status).toBe(200);
    const recoverManualSecret = 'clsec_manual_recovered_secret_987654';
    const recoverSet = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/recover-secret', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ mode: 'set_secret', secret: recoverManualSecret }),
      }),
      ctx.env
    );
    expect(recoverSet.status).toBe(200);
    const recoverSetText = await recoverSet.text();
    expect(recoverSetText).not.toContain(recoverManualSecret);

    // 3. Single-flight concurrent OAuth token refresh triggers only 1 upstream call
    const acctId = generateUuid();
    const { encryptSecret } = await import('../src/worker/crypto');
    const { getEncryptionKey } = await import('../src/worker/security');
    const key = getEncryptionKey(ctx.env);
    const encAcc = await encryptSecret('cfat_old_near_expiry', key, 'v1');
    const encRef = await encryptSecret('cfrt_old_refresh_token', key, 'v1');
    await ctx.env.DB.prepare(
      `INSERT INTO cloudflare_accounts (
        id, organization_id, account_name, cf_account_id, auth_type, connection_origin,
        broker_installation_id, status, encrypted_access_token, access_token_iv,
        encrypted_refresh_token, refresh_token_iv, key_version, token_expires_at,
        created_by, created_at, updated_at
      ) VALUES (?, ?, 'Concurrent Edge', ?, 'oauth', 'broker', 'inst_rot_01', 'connected', ?, ?, ?, ?, 'v1', ?, ?, ?, ?)`
    )
      .bind(
        acctId,
        admin.user.organizationId,
        'b'.repeat(32),
        encAcc.ciphertext,
        encAcc.iv,
        encRef.ciphertext,
        encRef.iv,
        new Date(Date.now() + 20_000).toISOString(),
        admin.user.id,
        new Date().toISOString(),
        new Date().toISOString()
      )
      .run();

    const acctRow = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
      .bind(acctId)
      .first<any>();

    const [t1, t2] = await Promise.all([
      resolveAccountToken(ctx.env, acctRow),
      resolveAccountToken(ctx.env, acctRow),
    ]);
    expect(refreshCallCount).toBe(1);
    expect(t1).toBe('cfat_rotated_singleflight');
    expect(t2).toBe('cfat_rotated_singleflight');
  });

  it('keeps local authentication and API-token Cloudflare integration working while broker is disabled', async () => {
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/client/v4/accounts/')) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { id: 'c'.repeat(32), name: 'Local Token Acct' } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/client/v4/user/tokens/verify')) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { status: 'active' } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response(JSON.stringify({ error: 'Broker unreachable in offline test' }), { status: 503 });
    };

    const ctx = createTestEnv(mockFetch);
    ctx.env.CLAREOS_BROKER_ENABLED = 'false';
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'offline-local@example.com' });

    // Local login succeeds independently
    const loginRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'offline-local@example.com', password: 'SuperSecurePassword123!' }),
      }),
      ctx.env
    );
    expect(loginRes.status).toBe(200);

    // Broker status works read-only
    const statusRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/status', {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(statusRes.status).toBe(200);
    const statusJson = (await statusRes.json()) as { broker: { enabled: boolean; ready: boolean } };
    expect(statusJson.broker.enabled).toBe(false);
    expect(statusJson.broker.ready).toBe(false);

    // API Token account connection still works when broker is disabled/offline
    const tokenAcctRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/token', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          accountName: 'Offline API Token Account',
          cfAccountId: 'c'.repeat(32),
          apiToken: 'cf_test_token_value_1234567890abcd',
        }),
      }),
      ctx.env
    );
    expect(tokenAcctRes.status).toBe(201);
  });

  it('blocks cross-organization broker recovery IDOR and unauthorized admin lifecycle actions', async () => {
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const parsed = new URL(url);

      if (parsed.pathname === BROKER_PATHS.registerInstallation) {
        return new Response(
          JSON.stringify({
            installationId: 'inst_org_a',
            installationSecret: 'clsec_org_a_initial_0123456789',
            domain: 'test.worker-manager.local',
            origin: 'https://test.worker-manager.local',
            callbackUrl: 'https://test.worker-manager.local/api/v1/installation/cloudflare/callback',
            status: 'pending_verification',
            verificationChallenge: {
              token: 'chal_org_a_0123456789',
              expiresAt: new Date(Date.now() + 3600_000).toISOString(),
              dnsTxt: { recordName: '_clareos-auth-challenge.test.worker-manager.local', recordValue: 'chal_org_a_0123456789' },
              httpWellKnown: {
                url: 'https://test.worker-manager.local/.well-known/clareos-auth-verification',
                expectedPayload: {
                  service: 'clareos-auth',
                  installationId: 'inst_org_a',
                  domain: 'test.worker-manager.local',
                  challengeToken: 'chal_org_a_0123456789',
                },
              },
            },
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsed.pathname === BROKER_PATHS.verifyDomain('inst_org_a')) {
        return new Response(
          JSON.stringify({
            verified: true,
            installationId: 'inst_org_a',
            domain: 'test.worker-manager.local',
            origin: 'https://test.worker-manager.local',
            status: 'verified',
            method: 'http_well_known',
            verifiedAt: new Date().toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsed.pathname === BROKER_PATHS.rotateSecret('inst_org_a')) {
        return new Response(
          JSON.stringify({
            installationId: 'inst_org_a',
            installationSecret: 'clsec_org_a_rotated_0123456789',
            rotatedAt: new Date().toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      return new Response(JSON.stringify({ error: 'Unexpected URL: ' + url }), { status: 404 });
    };

    const ctx = createTestEnv(mockFetch);
    ctx.env.CLAREOS_BROKER_BASE_URL = 'https://auth.clareos.workers.dev';
    ctx.env.CLAREOS_BROKER_ENABLED = 'true';
    cleanups.push(ctx.cleanup);

    const orgAAdmin = await registerTestUser(ctx.app, ctx.env, { email: 'org-a-owner@example.com' });
    const orgBAdmin = await registerTestUser(ctx.app, ctx.env, { email: 'org-b-attacker@example.com' });

    const regRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/register', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgAAdmin.sessionToken}`,
          'X-CSRF-Token': orgAAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ label: 'Org A' }),
      }),
      ctx.env
    );
    expect(regRes.status).toBe(201);

    const verRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/verify-domain', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgAAdmin.sessionToken}`,
          'X-CSRF-Token': orgAAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ method: 'http_well_known' }),
      }),
      ctx.env
    );
    expect(verRes.status).toBe(200);

    const rotRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/rotate-secret', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgAAdmin.sessionToken}`,
          'X-CSRF-Token': orgAAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({}),
      }),
      ctx.env
    );
    expect(rotRes.status).toBe(200);

    // Org B status hides sensitive ownership/recovery metadata
    const orgBStatus = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/status', {
        headers: { Cookie: `wm_session=${orgBAdmin.sessionToken}` },
      }),
      ctx.env
    );
    expect(orgBStatus.status).toBe(200);
    const orgBStatusJson = (await orgBStatus.json()) as {
      broker: {
        ownedByCurrentOrganization: boolean;
        ownerOrganizationId: string | null;
        hasPreviousSecret: boolean;
        rotationState: string;
      };
    };
    expect(orgBStatusJson.broker.ownedByCurrentOrganization).toBe(false);
    expect(orgBStatusJson.broker.ownerOrganizationId).toBeNull();
    expect(orgBStatusJson.broker.hasPreviousSecret).toBe(false);
    expect(orgBStatusJson.broker.rotationState).toBe('idle');

    // Org B supplying caller-controlled installationId is rejected (400 strict schema)
    const idorBodyAttempt = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/recover-secret', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgBAdmin.sessionToken}`,
          'X-CSRF-Token': orgBAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          installationId: 'inst_org_a',
          mode: 'set_secret',
          secret: 'clsec_attacker_override_secret_1234',
        }),
      }),
      ctx.env
    );
    expect(idorBodyAttempt.status).toBe(400);

    // Org B attempting recovery, rotation, verification, deactivation, or registration overwrite gets 403
    for (const [endpoint, payload] of [
      ['/api/integrations/broker/recover-secret', { mode: 'restore_previous' }],
      ['/api/integrations/broker/recover-secret', { mode: 'set_secret', secret: 'clsec_attacker_override_secret_1234' }],
      ['/api/integrations/broker/rotate-secret', {}],
      ['/api/integrations/broker/verify-domain', { method: 'http_well_known' }],
      ['/api/integrations/broker/deactivate', { confirm: true }],
      ['/api/integrations/broker/register', { label: 'Hijack' }],
    ] as const) {
      const res = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local${endpoint}`, {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${orgBAdmin.sessionToken}`,
            'X-CSRF-Token': orgBAdmin.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(payload),
        }),
        ctx.env
      );
      expect(res.status).toBe(403);
    }

    // Org A's installation secret was never modified by Org B
    const instRow = await ctx.env.DB.prepare(
      `SELECT organization_id, installation_secret_encrypted, installation_secret_iv, status
       FROM broker_installations WHERE installation_id = 'inst_org_a'`
    ).first<{
      organization_id: string;
      installation_secret_encrypted: string;
      installation_secret_iv: string;
      status: string;
    }>();
    expect(instRow?.organization_id).toBe(orgAAdmin.user.organizationId);
    expect(instRow?.status).toBe('verified');

    const { decryptSecretWithEnv } = await import('../src/worker/security');
    const intactSecret = await decryptSecretWithEnv(
      instRow!.installation_secret_encrypted,
      instRow!.installation_secret_iv,
      ctx.env
    );
    expect(intactSecret).toBe('clsec_org_a_rotated_0123456789');

    // Owning org A CAN still restore previous secret without passing installationId
    const ownerRecover = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/recover-secret', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgAAdmin.sessionToken}`,
          'X-CSRF-Token': orgAAdmin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ mode: 'restore_previous' }),
      }),
      ctx.env
    );
    expect(ownerRecover.status).toBe(200);
  });

  it('rejects Cloudflare account mismatches across broker OAuth, direct OAuth, quick-connect, PATCH, and API token verify', async () => {
    const targetCfId = 'a'.repeat(32);
    const wrongCfId = 'f'.repeat(32);
    let brokerCapturedState = '';
    let brokerHandoffMode: 'wrong' | 'empty' | 'multi' = 'wrong';
    let directOAuthReturnWrongAccount = true;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const parsed = new URL(url);
      let body: Record<string, any> = {};
      if (init?.body && typeof init.body === 'string' && init.body.trim().startsWith('{')) {
        try {
          body = JSON.parse(init.body) as Record<string, any>;
        } catch {
          body = {};
        }
      }

      if (parsed.pathname === BROKER_PATHS.oauthCloudflareInit) {
        brokerCapturedState = body.installationState;
        return new Response(
          JSON.stringify({
            transactionId: 'tx_mismatch',
            authorizeUrl: 'https://dash.cloudflare.com/oauth2/auth?client_id=broker&state=m1',
            expiresAt: new Date(Date.now() + 600_000).toISOString(),
            scopes: body.requestedScopes,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsed.pathname === BROKER_PATHS.oauthHandoffRedeem) {
        const accounts =
          brokerHandoffMode === 'empty'
            ? []
            : brokerHandoffMode === 'multi'
              ? [
                  { id: targetCfId, name: 'Target Acct' },
                  { id: wrongCfId, name: 'Other Acct' },
                ]
              : [{ id: wrongCfId, name: 'Other Acct' }];
        return new Response(
          JSON.stringify({
            installationId: 'inst_mismatch_01',
            purpose: brokerHandoffMode === 'multi' ? 'connect_account' : 'reconnect',
            authorizationMode: brokerHandoffMode === 'multi' ? 'connect_account' : 'reconnect',
            cloudflareSub: 'cf-sub-mm',
            email: 'mm@cloudflare.test',
            name: 'MM User',
            twoFactorEnabled: true,
            requestedScopes: ['account:read', 'workers:write'],
            requestedCapabilities: ['workers'],
            grantedScopes: ['account:read', 'workers:write'],
            missingScopes: [],
            scopeGrantStatus: 'full',
            accessToken: 'cfat_new_unwanted_token',
            refreshToken: 'cfrt_new_unwanted_refresh',
            tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
            accounts,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (url === 'https://dash.cloudflare.com/oauth2/token') {
        return new Response(
          JSON.stringify({
            access_token: 'cfat_direct_new_token',
            refresh_token: 'cfrt_direct_new_refresh',
            expires_in: 3600,
            scope:
              'account-settings.read memberships.read user-details.read workers-scripts.metadata_read workers-scripts.content_read',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (url === 'https://dash.cloudflare.com/oauth2/userinfo') {
        return new Response(JSON.stringify({ email: 'direct@cloudflare.test' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (url.startsWith('https://api.cloudflare.com/client/v4/accounts?')) {
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            result: directOAuthReturnWrongAccount
              ? [{ id: wrongCfId, name: 'Wrong Direct Account' }]
              : [
                  { id: targetCfId, name: 'Target Direct Account' },
                  { id: wrongCfId, name: 'Wrong Direct Account' },
                ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (url.includes('/client/v4/user/tokens/verify')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: { id: 'tok1', status: 'active' } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (url === `https://api.cloudflare.com/client/v4/accounts/${targetCfId}`) {
        return new Response(
          JSON.stringify({ success: true, errors: [], result: { id: wrongCfId, name: 'Mismatched Account' } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (url.includes('/client/v4/accounts/')) {
        return new Response(JSON.stringify({ success: true, errors: [], result: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      return new Response(JSON.stringify({ error: 'Not mocked ' + url }), { status: 404 });
    };

    const ctx = createTestEnv(mockFetch);
    ctx.env.CLAREOS_BROKER_BASE_URL = 'https://auth.clareos.workers.dev';
    ctx.env.CLAREOS_ALLOW_ENV_INSTALLATION_FALLBACK = 'true';
    ctx.env.CLAREOS_INSTALLATION_ID = 'inst_mismatch_01';
    ctx.env.CLAREOS_INSTALLATION_SECRET = 'clsec_mismatch_secret_0123456789';
    ctx.env.CLAREOS_BROKER_ENABLED = 'true';
    ctx.env.CLOUDFLARE_OAUTH_CLIENT_ID = 'cf_direct_client_id';
    ctx.env.CLOUDFLARE_OAUTH_CLIENT_SECRET = 'cf_direct_client_secret';
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'mismatch-admin@example.com' });

    // Create existing Cloudflare account in org
    const acctUuid = generateUuid();
    await ctx.env.DB.prepare(
      `INSERT INTO cloudflare_accounts (
        id, organization_id, account_name, cf_account_id, auth_type, connection_origin,
        broker_installation_id, status, encrypted_access_token, access_token_iv, key_version,
        created_by, created_at, updated_at
      ) VALUES (?, ?, 'Original Production', ?, 'oauth', 'broker', 'inst_mismatch_01', 'connected', 'ORIG_CIPHER', 'ORIG_IV', 'v1', ?, ?, ?)`
    )
      .bind(
        acctUuid,
        admin.user.organizationId,
        targetCfId,
        admin.user.id,
        new Date().toISOString(),
        new Date().toISOString()
      )
      .run();

    // 1. reconnect / upgrade_scopes without accountId rejected with 400
    for (const purpose of ['reconnect', 'upgrade_scopes'] as const) {
      const noAcctRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/accounts/broker/oauth/start', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ purpose }),
        }),
        ctx.env
      );
      expect(noAcctRes.status).toBe(400);
    }

    // 2. Broker reconnect callback rejects both mismatched account and empty accounts: []
    for (const mode of ['wrong', 'empty'] as const) {
      brokerHandoffMode = mode;
      const startRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/accounts/broker/oauth/start', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ purpose: 'reconnect', accountId: acctUuid }),
        }),
        ctx.env
      );
      expect(startRes.status).toBe(200);
      const bindCookie = extractCookieValue(startRes.headers.get('set-cookie'), 'clareos_broker_bind');
      const cbRes = await ctx.app.fetch(
        new Request(
          `https://test.worker-manager.local/api/v1/installation/cloudflare/callback?code=hc_mm&state=${encodeURIComponent(brokerCapturedState)}`,
          { headers: { Cookie: `wm_session=${admin.sessionToken}; clareos_broker_bind=${bindCookie}` } }
        ),
        ctx.env
      );
      expect(await cbRes.text()).toContain('Cloudflare account mismatch');
    }

    // Verify original token cipher & cf_account_id remain completely untouched
    const afterBrokerCb = await ctx.env.DB.prepare(
      `SELECT cf_account_id, encrypted_access_token FROM cloudflare_accounts WHERE id = ?`
    )
      .bind(acctUuid)
      .first<{ cf_account_id: string; encrypted_access_token: string }>();
    expect(afterBrokerCb?.cf_account_id).toBe(targetCfId);
    expect(afterBrokerCb?.encrypted_access_token).toBe('ORIG_CIPHER');

    // 3. Broker oauth/confirm rejects mismatched targetAccountId (409) without burning pending selection
    brokerHandoffMode = 'multi';
    const startMulti = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/broker/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ purpose: 'connect_account', selectAccounts: true }),
      }),
      ctx.env
    );
    const bindMulti = extractCookieValue(startMulti.headers.get('set-cookie'), 'clareos_broker_bind');
    const cbMulti = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/v1/installation/cloudflare/callback?code=hc_multi&state=${encodeURIComponent(brokerCapturedState)}`,
        { headers: { Cookie: `wm_session=${admin.sessionToken}; clareos_broker_bind=${bindMulti}` } }
      ),
      ctx.env
    );
    const pendingToken = (await cbMulti.text()).match(/"pendingToken":"([^"]+)"/)![1];

    const mismatchConfirm = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/broker/oauth/confirm', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          pendingToken,
          selectedCfAccountIds: [wrongCfId],
          targetAccountId: acctUuid,
        }),
      }),
      ctx.env
    );
    expect(mismatchConfirm.status).toBe(409);

    // Matching confirm succeeds because pending token was NOT burned by mismatch
    const validConfirm = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/broker/oauth/confirm', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          pendingToken,
          selectedCfAccountIds: [targetCfId],
          targetAccountId: acctUuid,
        }),
      }),
      ctx.env
    );
    expect(validConfirm.status).toBe(201);

    // 4. Direct OAuth quick-connect binds targetAccountId and rejects mismatched Cloudflare account
    await ctx.env.DB.prepare(
      `UPDATE cloudflare_accounts SET connection_origin = 'direct', broker_installation_id = NULL WHERE id = ?`
    )
      .bind(acctUuid)
      .run();

    directOAuthReturnWrongAccount = true;
    const directQc = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${acctUuid}/quick-connect`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ mode: 'oauth' }),
      }),
      ctx.env
    );
    expect(directQc.status).toBe(200);
    const directQcJson = (await directQc.json()) as { url: string };
    const directState = new URL(directQcJson.url).searchParams.get('state')!;
    const directCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=dc_1&state=${encodeURIComponent(directState)}`,
        { headers: { Cookie: `wm_session=${admin.sessionToken}` } }
      ),
      ctx.env
    );
    expect(await directCb.text()).toContain('Cloudflare account mismatch');

    // Direct OAuth selectAccounts confirm rejects targetAccountId mismatch (409)
    directOAuthReturnWrongAccount = false;
    const directSelectStart = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ selectAccounts: true }),
      }),
      ctx.env
    );
    const directSelectState = new URL(((await directSelectStart.json()) as { url: string }).url).searchParams.get('state')!;
    const directSelectCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/accounts/oauth/callback?code=dc_2&state=${encodeURIComponent(directSelectState)}`,
        { headers: { Cookie: `wm_session=${admin.sessionToken}` } }
      ),
      ctx.env
    );
    const directPendingToken = (await directSelectCb.text()).match(/"pendingToken":"([^"]+)"/)![1];
    const directConfirmMismatch = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/oauth/confirm', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          pendingToken: directPendingToken,
          selectedCfAccountIds: [wrongCfId],
          targetAccountId: acctUuid,
        }),
      }),
      ctx.env
    );
    expect(directConfirmMismatch.status).toBe(409);

    // 5. PATCH and quick-connect reject mismatched cfAccountId (409) and verifyTokenAndAccount rejects mismatched API response
    const patchMismatch = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${acctUuid}`, {
        method: 'PATCH',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ cfAccountId: wrongCfId }),
      }),
      ctx.env
    );
    expect(patchMismatch.status).toBe(409);

    const qcMismatch = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/accounts/${acctUuid}/quick-connect`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ cfAccountId: wrongCfId, apiToken: 'cfat_replacement_token_1234567890' }),
      }),
      ctx.env
    );
    expect(qcMismatch.status).toBe(409);

    const cfClient = new CloudflareApiClient({ fetchFn: mockFetch });
    await expect(cfClient.verifyTokenAndAccount('cfat_any_token_123456789012', targetCfId)).rejects.toThrow(
      /Cloudflare account mismatch/i
    );
  });

  it('isolates multiple deployment origins and removes global active-installation fallback', async () => {
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const parsed = new URL(url);
      const body = init?.body ? JSON.parse(String(init.body)) : {};

      if (parsed.pathname === BROKER_PATHS.registerInstallation) {
        const origin = String(body.origin);
        const isA = origin.includes('origin-a');
        const instId = isA ? 'inst_origin_a' : 'inst_origin_b';
        const tok = isA ? 'chal_origin_a_123456' : 'chal_origin_b_123456';
        const domain = new URL(origin).hostname;
        return new Response(
          JSON.stringify({
            installationId: instId,
            installationSecret: `clsec_${instId}_secret_0123456789`,
            domain,
            origin,
            callbackUrl: `${origin}/api/v1/installation/cloudflare/callback`,
            status: 'pending_verification',
            verificationChallenge: {
              token: tok,
              expiresAt: new Date(Date.now() + 3600_000).toISOString(),
              dnsTxt: { recordName: `_clareos-auth-challenge.${domain}`, recordValue: tok },
              httpWellKnown: {
                url: `${origin}/.well-known/clareos-auth-verification`,
                expectedPayload: { service: 'clareos-auth', installationId: instId, domain, challengeToken: tok },
              },
            },
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (parsed.pathname.includes('/verify-domain')) {
        const instId = parsed.pathname.includes('inst_origin_a') ? 'inst_origin_a' : 'inst_origin_b';
        const origin = instId === 'inst_origin_a' ? 'https://origin-a.example.com' : 'https://origin-b.example.com';
        return new Response(
          JSON.stringify({
            verified: true,
            installationId: instId,
            domain: new URL(origin).hostname,
            origin,
            status: 'verified',
            method: 'http_well_known',
            verifiedAt: new Date().toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      return new Response(JSON.stringify({ error: 'Not mocked ' + url }), { status: 404 });
    };

    const ctx = createTestEnv(mockFetch);
    ctx.env.APP_URL = '';
    ctx.env.ALLOWED_HOSTS = 'test.worker-manager.local,origin-a.example.com,origin-b.example.com';
    ctx.env.CLAREOS_BROKER_BASE_URL = 'https://auth.clareos.workers.dev';
    ctx.env.CLAREOS_BROKER_ENABLED = 'true';
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'multi-origin@example.com' });
    expect(admin.res.status).toBe(201);

    // Register and verify Origin A
    const regA = await ctx.app.fetch(
      new Request('https://origin-a.example.com/api/integrations/broker/register', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ label: 'Origin A' }),
      }),
      ctx.env
    );
    expect(regA.status).toBe(201);

    const verA = await ctx.app.fetch(
      new Request('https://origin-a.example.com/api/integrations/broker/verify-domain', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ method: 'http_well_known' }),
      }),
      ctx.env
    );
    expect(verA.status).toBe(200);

    // Origin B MUST NOT fall back to Origin A's active installation
    const statusB = await ctx.app.fetch(
      new Request('https://origin-b.example.com/api/integrations/broker/status', {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(statusB.status).toBe(200);
    const statusBJson = (await statusB.json()) as {
      broker: { installed: boolean; status: string; installationId: string | null; origin: string };
    };
    expect(statusBJson.broker.installed).toBe(false);
    expect(statusBJson.broker.status).toBe('unregistered');
    expect(statusBJson.broker.installationId).toBeNull();
    expect(statusBJson.broker.origin).toBe('https://origin-b.example.com');

    const wkB = await ctx.app.fetch(
      new Request('https://origin-b.example.com/.well-known/clareos-auth-verification'),
      ctx.env
    );
    expect(wkB.status).toBe(404);

    for (const [endpoint, body] of [
      ['/api/accounts/broker/oauth/start', { purpose: 'connect_account' }],
      ['/api/integrations/broker/rotate-secret', {}],
      ['/api/integrations/broker/recover-secret', { mode: 'restore_previous' }],
      ['/api/integrations/broker/deactivate', { confirm: true }],
    ] as const) {
      const res = await ctx.app.fetch(
        new Request(`https://origin-b.example.com${endpoint}`, {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${admin.sessionToken}`,
            'X-CSRF-Token': admin.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(body),
        }),
        ctx.env
      );
      expect(res.status).toBe(404);
    }

    // Register Origin B independently -> Origin A remains verified and untouched
    const regB = await ctx.app.fetch(
      new Request('https://origin-b.example.com/api/integrations/broker/register', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ label: 'Origin B' }),
      }),
      ctx.env
    );
    expect(regB.status).toBe(201);

    const statusA = await ctx.app.fetch(
      new Request('https://origin-a.example.com/api/integrations/broker/status', {
        headers: { Cookie: `wm_session=${admin.sessionToken}` },
      }),
      ctx.env
    );
    expect(((await statusA.json()) as { broker: { installationId: string; status: string } }).broker).toMatchObject({
      installationId: 'inst_origin_a',
      status: 'verified',
    });
  });

  it('rejects invalid or expired OAuth state and fails closed on revoked installations', async () => {
    const ctx = createTestEnv(async () => new Response(JSON.stringify({ error: 'unexpected' }), { status: 500 }));
    ctx.env.CLAREOS_BROKER_BASE_URL = 'https://auth.clareos.workers.dev';
    ctx.env.CLAREOS_BROKER_ENABLED = 'true';
    cleanups.push(ctx.cleanup);

    const admin = await registerTestUser(ctx.app, ctx.env, { email: 'revoked-state@example.com' });

    // 1. Invalid OAuth state on broker callback
    const invalidCb = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/v1/installation/cloudflare/callback?code=hc_1&state=nonexistent_state_value', {
        headers: { Cookie: `wm_session=${admin.sessionToken}; clareos_broker_bind=some_bind_value` },
      }),
      ctx.env
    );
    expect(await invalidCb.text()).toContain('Authorization Expired');

    // 2. Expired OAuth state on broker callback
    const { encryptSecret } = await import('../src/worker/crypto');
    const { getEncryptionKey } = await import('../src/worker/security');
    const encKey = getEncryptionKey(ctx.env);
    const encNonce = await encryptSecret('nonce_exp', encKey, 'v1');
    const encVerifier = await encryptSecret('verif_exp', encKey, 'v1');
    const expiredState = 'expired_state_tok_123456';
    await ctx.env.DB.prepare(
      `INSERT INTO broker_installations (
        id, installation_id, organization_id, origin, callback_url, broker_base_url, domain,
        status, installation_secret_encrypted, installation_secret_iv, key_version, created_at, updated_at
      ) VALUES (?, 'inst_rev_test', ?, 'https://test.worker-manager.local',
        'https://test.worker-manager.local/api/v1/installation/cloudflare/callback',
        'https://auth.clareos.workers.dev', 'test.worker-manager.local', 'verified', 'sec', 'iv', 'v1', ?, ?)`
    )
      .bind(generateUuid(), admin.user.organizationId, new Date().toISOString(), new Date().toISOString())
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO broker_oauth_states (
        id, organization_id, user_id, installation_id, state_hash,
        nonce_encrypted, nonce_iv, code_verifier_encrypted, code_verifier_iv,
        key_version, browser_binding_hash, callback_url, purpose, authorization_mode,
        expires_at, created_at
      ) VALUES (?, ?, ?, 'inst_rev_test', ?, ?, ?, ?, ?, 'v1', ?, 'https://test.worker-manager.local/api/v1/installation/cloudflare/callback', 'connect_account', 'connect_account', ?, ?)`
    )
      .bind(
        generateUuid(),
        admin.user.organizationId,
        admin.user.id,
        sha256Hex(expiredState),
        encNonce.ciphertext,
        encNonce.iv,
        encVerifier.ciphertext,
        encVerifier.iv,
        sha256Hex('bind_exp'),
        new Date(Date.now() - 60_000).toISOString(),
        new Date().toISOString()
      )
      .run();

    const expiredCb = await ctx.app.fetch(
      new Request(
        `https://test.worker-manager.local/api/v1/installation/cloudflare/callback?code=hc_2&state=${encodeURIComponent(expiredState)}`,
        { headers: { Cookie: `wm_session=${admin.sessionToken}; clareos_broker_bind=bind_exp` } }
      ),
      ctx.env
    );
    expect(await expiredCb.text()).toContain('Authorization Expired');

    // 3. Deactivate installation -> scrubs pending tokens and blocks confirm + resolveAccountToken
    const pendingTok = 'pending_before_revoke_123456';
    const encPendingAcc = await encryptSecret('cfat_before_revoke', encKey, 'v1');
    await ctx.env.DB.prepare(
      `INSERT INTO broker_oauth_pending (
        id, organization_id, user_id, installation_id, token_hash, purpose, authorization_mode,
        cloudflare_sub, requested_scopes_json, requested_capabilities_json, granted_scopes_json,
        missing_scopes_json, scope_grant_status, encrypted_access_token, access_token_iv,
        key_version, accounts_json, expires_at, created_at
      ) VALUES (?, ?, ?, 'inst_rev_test', ?, 'connect_account', 'connect_account', 'sub_1', '[]', '[]', '[]', '[]', 'full', ?, ?, 'v1', ?, ?, ?)`
    )
      .bind(
        generateUuid(),
        admin.user.organizationId,
        admin.user.id,
        sha256Hex(pendingTok),
        encPendingAcc.ciphertext,
        encPendingAcc.iv,
        JSON.stringify([{ id: 'd'.repeat(32), name: 'Edge' }]),
        new Date(Date.now() + 600_000).toISOString(),
        new Date().toISOString()
      )
      .run();

    const deact = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/deactivate', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ confirm: true }),
      }),
      ctx.env
    );
    expect(deact.status).toBe(200);

    const confirmRevoked = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/broker/oauth/confirm', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${admin.sessionToken}`,
          'X-CSRF-Token': admin.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ pendingToken: pendingTok, selectedCfAccountIds: ['d'.repeat(32)] }),
      }),
      ctx.env
    );
    expect([403, 404]).toContain(confirmRevoked.status);
  });

  it('distinguishes forbidden-path violations from confirmed credential exposures in git history scanner', () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-scan-test-'));
    try {
      execFileSync('git', ['init'], { cwd: tempDir });
      execFileSync('git', ['config', 'user.email', 'audit@example.com'], { cwd: tempDir });
      execFileSync('git', ['config', 'user.name', 'Audit'], { cwd: tempDir });

      // Clean commit -> passed
      fs.writeFileSync(path.join(tempDir, 'README.md'), '# Clean Repo\n');
      execFileSync('git', ['add', '.'], { cwd: tempDir });
      execFileSync('git', ['commit', '-m', 'clean'], { cwd: tempDir });
      const cleanRes = scanGitRepository(tempDir, { runGitleaks: false });
      expect(cleanRes.status).toBe('passed');
      expect(cleanRes.forbiddenPaths).toHaveLength(0);
      expect(cleanRes.confirmedCredentials).toHaveLength(0);

      // Forbidden-path artifact with NO secrets -> only forbiddenPaths flagged
      fs.mkdirSync(path.join(tempDir, 'public/assets/aistudio'), { recursive: true });
      fs.writeFileSync(
        path.join(tempDir, 'public/assets/aistudio/Paste_November_30_test'),
        'Harmless walkthrough text with no credential tokens.'
      );
      execFileSync('git', ['add', '.'], { cwd: tempDir });
      execFileSync('git', ['commit', '-m', 'add paste artifact'], { cwd: tempDir });
      const pathOnlyRes = scanGitRepository(tempDir, { runGitleaks: false });
      expect(pathOnlyRes.status).toBe('failed');
      expect(pathOnlyRes.forbiddenPaths).toHaveLength(1);
      expect(pathOnlyRes.forbiddenPaths[0].category).toBe('forbidden_path');
      expect(pathOnlyRes.confirmedCredentials).toHaveLength(0);

      // Commit with confirmed credential literal -> confirmedCredentials flagged
      fs.writeFileSync(
        path.join(tempDir, 'leaked.txt'),
        'token=cfat_1234567890abcdefghijklmnop'
      );
      execFileSync('git', ['add', '.'], { cwd: tempDir });
      execFileSync('git', ['commit', '-m', 'add credential'], { cwd: tempDir });
      const credRes = scanGitRepository(tempDir, { runGitleaks: false });
      expect(credRes.status).toBe('failed');
      expect(credRes.confirmedCredentials.length).toBeGreaterThanOrEqual(1);
      expect(credRes.confirmedCredentials[0].category).toBe('confirmed_credential');
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('handles D1 success, NOT_FOUND, DATABASE_UNAVAILABLE outages, env fallback validation, and concurrent refresh revocation fail-closed', async () => {
    const {
      BrokerInstallationError,
      deactivateBrokerInstallation,
      getActiveBrokerInstallationRow,
      getBrokerInstallationById,
      resolveInstallationCredentials,
    } = await import('../src/worker/services/broker-installation');
    const { encryptSecret } = await import('../src/worker/crypto');
    const { getEncryptionKey } = await import('../src/worker/security');

    let releaseRefreshHttp!: () => void;
    let refreshEntered!: () => void;
    const refreshEnteredPromise = new Promise<void>((res) => {
      refreshEntered = res;
    });
    const refreshGate = new Promise<void>((res) => {
      releaseRefreshHttp = res;
    });

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const parsed = new URL(url);
      if (parsed.pathname === BROKER_PATHS.oauthCloudflareRefresh) {
        refreshEntered();
        await refreshGate;
        return new Response(
          JSON.stringify({
            accessToken: 'cfat_refreshed_while_revoking',
            refreshToken: 'cfrt_refreshed_while_revoking',
            tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
            grantedScopes: ['account:read', 'workers:write'],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response(JSON.stringify({ error: 'unexpected ' + url }), { status: 404 });
    };

    const ctx = createTestEnv(mockFetch);
    ctx.env.CLAREOS_BROKER_BASE_URL = 'https://auth.clareos.workers.dev';
    ctx.env.CLAREOS_BROKER_ENABLED = 'true';
    cleanups.push(ctx.cleanup);

    const orgA = await registerTestUser(ctx.app, ctx.env, { email: 'd1-org-a@example.com' });
    const orgB = await registerTestUser(ctx.app, ctx.env, { email: 'd1-org-b@example.com' });

    const encKey = getEncryptionKey(ctx.env);
    const encSecret = await encryptSecret('clsec_d1_valid_secret_0123456789', encKey, 'v1');
    const nowIso = new Date().toISOString();

    await ctx.env.DB.prepare(
      `INSERT INTO broker_installations (
        id, installation_id, organization_id, origin, callback_url, broker_base_url, domain,
        status, installation_secret_encrypted, installation_secret_iv, key_version,
        rotation_state, created_at, updated_at
      ) VALUES (?, 'inst_d1_ok', ?, 'https://test.worker-manager.local',
        'https://test.worker-manager.local/api/v1/installation/cloudflare/callback',
        'https://auth.clareos.workers.dev', 'test.worker-manager.local', 'verified',
        ?, ?, 'v1', 'idle', ?, ?)`
    )
      .bind(generateUuid(), orgA.user.organizationId, encSecret.ciphertext, encSecret.iv, nowIso, nowIso)
      .run();

    // 1. D1 succeeds and installation exists
    const foundById = await getBrokerInstallationById(ctx.env, 'inst_d1_ok');
    expect(foundById?.installation_id).toBe('inst_d1_ok');
    const foundActive = await getActiveBrokerInstallationRow(ctx.env, {
      expectedOrigin: 'https://test.worker-manager.local',
      organizationId: orgA.user.organizationId,
    });
    expect(foundActive?.installation_id).toBe('inst_d1_ok');
    const resolvedDb = await resolveInstallationCredentials(ctx.env, {
      requireVerified: true,
      expectedOrigin: 'https://test.worker-manager.local',
      expectedOrganizationId: orgA.user.organizationId,
    });
    expect(resolvedDb.source).toBe('database');
    expect(resolvedDb.installationId).toBe('inst_d1_ok');
    expect(resolvedDb.installationSecret).toBe('clsec_d1_valid_secret_0123456789');

    // 2. D1 succeeds and installation does not exist -> null / 404 BROKER_NOT_FOUND
    expect(await getBrokerInstallationById(ctx.env, 'inst_nonexistent')).toBeNull();
    expect(
      await getActiveBrokerInstallationRow(ctx.env, {
        expectedOrigin: 'https://other-origin.example.com',
      })
    ).toBeNull();
    await expect(
      resolveInstallationCredentials(ctx.env, {
        expectedOrigin: 'https://other-origin.example.com',
      })
    ).rejects.toMatchObject({ status: 404, code: 'BROKER_NOT_FOUND' });

    // 4. Installation belongs to another organization -> 403 BROKER_OWNERSHIP_FORBIDDEN
    await expect(
      resolveInstallationCredentials(ctx.env, {
        expectedOrigin: 'https://test.worker-manager.local',
        expectedOrganizationId: orgB.user.organizationId,
      })
    ).rejects.toMatchObject({ status: 403, code: 'BROKER_OWNERSHIP_FORBIDDEN' });

    // 5. Installation origin does not match -> 403 BROKER_ORIGIN_MISMATCH
    await expect(
      resolveInstallationCredentials(ctx.env, {
        expectedInstallationId: 'inst_d1_ok',
        expectedOrigin: 'https://wrong-origin.example.com',
      })
    ).rejects.toMatchObject({ status: 403, code: 'BROKER_ORIGIN_MISMATCH' });

    // 7a. Installation in recovery_required CANNOT resolve usable credentials (409)
    await ctx.env.DB.prepare(
      `UPDATE broker_installations SET rotation_state = 'recovery_required' WHERE installation_id = 'inst_d1_ok'`
    ).run();
    await expect(
      resolveInstallationCredentials(ctx.env, {
        expectedOrigin: 'https://test.worker-manager.local',
        expectedOrganizationId: orgA.user.organizationId,
      })
    ).rejects.toMatchObject({ status: 409, code: 'BROKER_RECOVERY_REQUIRED' });

    // Restore idle for concurrent refresh test, then test 6 & 7b & 11
    await ctx.env.DB.prepare(
      `UPDATE broker_installations SET rotation_state = 'idle' WHERE installation_id = 'inst_d1_ok'`
    ).run();

    // 11. Concurrent credential refresh during revocation fails closed for ALL callers
    const acctId = generateUuid();
    const encAcc = await encryptSecret('cfat_near_expiry_tok', encKey, 'v1');
    const encRef = await encryptSecret('cfrt_near_expiry_tok', encKey, 'v1');
    await ctx.env.DB.prepare(
      `INSERT INTO cloudflare_accounts (
        id, organization_id, account_name, cf_account_id, auth_type, connection_origin,
        broker_installation_id, status, encrypted_access_token, access_token_iv,
        encrypted_refresh_token, refresh_token_iv, key_version, token_expires_at,
        created_by, created_at, updated_at
      ) VALUES (?, ?, 'Revoke During Refresh', ?, 'oauth', 'broker', 'inst_d1_ok', 'connected', ?, ?, ?, ?, 'v1', ?, ?, ?, ?)`
    )
      .bind(
        acctId,
        orgA.user.organizationId,
        'e'.repeat(32),
        encAcc.ciphertext,
        encAcc.iv,
        encRef.ciphertext,
        encRef.iv,
        new Date(Date.now() + 20_000).toISOString(),
        orgA.user.id,
        nowIso,
        nowIso
      )
      .run();

    const acctRow = await ctx.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
      .bind(acctId)
      .first<any>();

    const p1 = resolveAccountToken(ctx.env, acctRow);
    const p2 = resolveAccountToken(ctx.env, acctRow);
    await refreshEnteredPromise;

    // Deactivate/revoke installation while upstream broker HTTP refresh is in flight
    await deactivateBrokerInstallation(ctx.env, {
      expectedOrigin: 'https://test.worker-manager.local',
      organizationId: orgA.user.organizationId,
      userId: orgA.user.id,
      reason: 'Revoked mid-refresh',
    });
    releaseRefreshHttp();

    await expect(p1).rejects.toThrow(/revoked/i);
    await expect(p2).rejects.toThrow(/revoked/i);

    const postRevokeAcct = await ctx.env.DB.prepare(
      `SELECT status, encrypted_access_token FROM cloudflare_accounts WHERE id = ?`
    )
      .bind(acctId)
      .first<{ status: string; encrypted_access_token: string }>();
    expect(postRevokeAcct?.status).toBe('error');
    expect(postRevokeAcct?.encrypted_access_token).toBe(encAcc.ciphertext);

    // 6 & 7b. Revoked/deactivated installation cannot resolve usable credentials
    await expect(
      resolveInstallationCredentials(ctx.env, {
        expectedInstallationId: 'inst_d1_ok',
        expectedOrigin: 'https://test.worker-manager.local',
      })
    ).rejects.toMatchObject({ status: 403, code: 'BROKER_INSTALLATION_INACTIVE' });

    // 9. Environment fallback is disabled by default even if ID & secret are present
    const envDisabledCtx = {
      ...ctx.env,
      CLAREOS_ALLOW_ENV_INSTALLATION_FALLBACK: 'false',
      CLAREOS_INSTALLATION_ID: 'inst_env_only',
      CLAREOS_INSTALLATION_SECRET: 'clsec_env_only_secret_0123456789',
    };
    await expect(
      resolveInstallationCredentials(envDisabledCtx, {
        expectedOrigin: 'https://test.worker-manager.local',
      })
    ).rejects.toMatchObject({ status: 404, code: 'BROKER_NOT_FOUND' });

    // Invalid config when enabled without valid secret fails closed (500)
    await expect(
      resolveInstallationCredentials(
        {
          ...ctx.env,
          CLAREOS_ALLOW_ENV_INSTALLATION_FALLBACK: 'true',
          CLAREOS_INSTALLATION_ID: 'inst_env_only',
          CLAREOS_INSTALLATION_SECRET: 'too_short',
        },
        { expectedOrigin: 'https://test.worker-manager.local' }
      )
    ).rejects.toMatchObject({ status: 500, code: 'INVALID_ENV_INSTALLATION_CONFIG' });

    // 8. Environment fallback explicitly enabled and valid resolves safely (without bypassing org ownership)
    const envEnabledCtx = {
      ...ctx.env,
      CLAREOS_ALLOW_ENV_INSTALLATION_FALLBACK: 'true',
      CLAREOS_INSTALLATION_ID: 'inst_env_only',
      CLAREOS_INSTALLATION_SECRET: 'clsec_env_only_secret_0123456789',
    };
    const envResolved = await resolveInstallationCredentials(envEnabledCtx, {
      expectedOrigin: 'https://test.worker-manager.local',
    });
    expect(envResolved.source).toBe('env');
    expect(envResolved.installationId).toBe('inst_env_only');

    // Env fallback CANNOT satisfy org-owned admin lifecycle lookups
    await expect(
      resolveInstallationCredentials(envEnabledCtx, {
        expectedOrigin: 'https://test.worker-manager.local',
        expectedOrganizationId: orgA.user.organizationId,
      })
    ).rejects.toMatchObject({ status: 404, code: 'BROKER_NOT_FOUND' });

    // Env fallback CANNOT bypass revoked DB record matching env installation ID
    await expect(
      resolveInstallationCredentials(
        {
          ...ctx.env,
          CLAREOS_ALLOW_ENV_INSTALLATION_FALLBACK: 'true',
          CLAREOS_INSTALLATION_ID: 'inst_d1_ok',
          CLAREOS_INSTALLATION_SECRET: 'clsec_env_override_0123456789',
        },
        { expectedOrigin: 'https://test.worker-manager.local' }
      )
    ).rejects.toMatchObject({ status: 403, code: 'BROKER_INSTALLATION_INACTIVE' });

    // 3 & 10. D1 query failure/timeout returns 503 DATABASE_UNAVAILABLE & env fallback CANNOT bypass D1 failure!
    const failingDb = {
      ...ctx.env.DB,
      prepare(sql: string) {
        if (sql.includes('broker_installations')) {
          const stmt = {
            bind() {
              return stmt;
            },
            async first() {
              throw new Error('D1_ERROR: internal connection timeout to sqlite-primary-secret-host');
            },
            async all() {
              throw new Error('D1_ERROR: internal connection timeout');
            },
            async run() {
              throw new Error('D1_ERROR: internal connection timeout');
            },
          };
          return stmt as any;
        }
        return ctx.env.DB.prepare(sql);
      },
    } as typeof ctx.env.DB;

    const brokenDbEnv = {
      ...envEnabledCtx,
      DB: failingDb,
    };

    await expect(getBrokerInstallationById(brokenDbEnv, 'inst_env_only')).rejects.toBeInstanceOf(
      BrokerInstallationError
    );
    await expect(getBrokerInstallationById(brokenDbEnv, 'inst_env_only')).rejects.toMatchObject({
      status: 503,
      code: 'DATABASE_UNAVAILABLE',
    });
    await expect(
      getActiveBrokerInstallationRow(brokenDbEnv, { expectedOrigin: 'https://test.worker-manager.local' })
    ).rejects.toMatchObject({ status: 503, code: 'DATABASE_UNAVAILABLE' });

    // Env fallback enabled + valid MUST NOT bypass D1 failure!
    await expect(
      resolveInstallationCredentials(brokenDbEnv, {
        expectedOrigin: 'https://test.worker-manager.local',
      })
    ).rejects.toMatchObject({ status: 503, code: 'DATABASE_UNAVAILABLE' });
    await expect(
      resolveInstallationCredentials(brokenDbEnv, {
        expectedInstallationId: 'inst_env_only',
        expectedOrigin: 'https://test.worker-manager.local',
      })
    ).rejects.toMatchObject({ status: 503, code: 'DATABASE_UNAVAILABLE' });

    // HTTP endpoints return safe 503 without leaking internal DB host/error text
    const statusOutage = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/integrations/broker/status', {
        headers: { Cookie: `wm_session=${orgA.sessionToken}` },
      }),
      brokenDbEnv
    );
    expect(statusOutage.status).toBe(503);
    const statusOutageBody = await statusOutage.text();
    expect(statusOutageBody).toContain('DATABASE_UNAVAILABLE');
    expect(statusOutageBody).not.toContain('sqlite-primary-secret-host');
    expect(statusOutageBody).not.toContain('clsec_env_only_secret_0123456789');

    const startOutage = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/accounts/broker/oauth/start', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgA.sessionToken}`,
          'X-CSRF-Token': orgA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ purpose: 'connect_account' }),
      }),
      brokenDbEnv
    );
    expect(startOutage.status).toBe(503);

    // resolveAccountToken also fails closed with 503 DATABASE_UNAVAILABLE when D1 throws
    const freshAcct = { ...acctRow, token_expires_at: new Date(Date.now() + 3600_000).toISOString() };
    await expect(resolveAccountToken(brokenDbEnv, freshAcct)).rejects.toMatchObject({
      status: 503,
      code: 'DATABASE_UNAVAILABLE',
    });
  });

  it('respects .gitignore in working-tree scans while still scanning tracked files, deleted historical files, and flagging missing/shallow history as UNVERIFIED', () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-scan-gitignore-'));
    const cloneDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-scan-shallow-'));
    try {
      execFileSync('git', ['init'], { cwd: tempDir });
      execFileSync('git', ['config', 'user.email', 'audit@example.com'], { cwd: tempDir });
      execFileSync('git', ['config', 'user.name', 'Audit'], { cwd: tempDir });

      fs.writeFileSync(
        path.join(tempDir, '.gitignore'),
        ['.data/', '*.tmp', '.env*', '!.env.example'].join('\n') + '\n'
      );
      fs.writeFileSync(path.join(tempDir, 'README.md'), '# Clean Repo\n');
      fs.writeFileSync(path.join(tempDir, '.env.example'), 'SESSION_SECRET=\n');
      execFileSync('git', ['add', '.'], { cwd: tempDir });
      execFileSync('git', ['commit', '-m', 'initial'], { cwd: tempDir });

      // 1. Ignored runtime SQLite & temp files in working tree must NOT cause false positives
      fs.mkdirSync(path.join(tempDir, '.data'), { recursive: true });
      fs.writeFileSync(path.join(tempDir, '.data/worker-manager.db'), 'sqlite-dummy');
      fs.writeFileSync(path.join(tempDir, '.data/worker-manager.db-shm'), 'shm-dummy');
      fs.writeFileSync(path.join(tempDir, '.data/worker-manager.db-wal'), 'wal-dummy');
      fs.writeFileSync(path.join(tempDir, 'scratch.tmp'), 'temporary work');

      const ignoredClean = scanGitRepository(tempDir, { runGitleaks: false });
      expect(ignoredClean.status).toBe('passed');
      expect(ignoredClean.historyComplete).toBe(true);
      expect(ignoredClean.workingTreeViolations).toHaveLength(0);
      expect(ignoredClean.forbiddenPaths).toHaveLength(0);
      expect(ignoredClean.confirmedCredentials).toHaveLength(0);

      // 2. Shallow clone (incomplete history) MUST return UNVERIFIED even when visible commits are clean
      execFileSync('git', ['clone', '--depth', '1', `file://${tempDir}`, cloneDir]);
      // Recreate ignored runtime files inside shallow clone too
      fs.mkdirSync(path.join(cloneDir, '.data'), { recursive: true });
      fs.writeFileSync(path.join(cloneDir, '.data/worker-manager.db'), 'sqlite-dummy');
      const shallowRes = scanGitRepository(cloneDir, { runGitleaks: false });
      expect(shallowRes.status).toBe('unverified');
      expect(shallowRes.historyComplete).toBe(false);
      expect(shallowRes.workingTreeViolations).toHaveLength(0);

      // 3. Missing .git directory MUST return UNVERIFIED, and fallback .gitignore still excludes .data/
      const noGitDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-scan-nogit-'));
      try {
        fs.writeFileSync(path.join(noGitDir, '.gitignore'), '.data/\n*.tmp\n');
        fs.mkdirSync(path.join(noGitDir, '.data'), { recursive: true });
        fs.writeFileSync(path.join(noGitDir, '.data/worker-manager.db'), 'sqlite-dummy');
        fs.writeFileSync(path.join(noGitDir, 'note.tmp'), 'tmp');
        const noGitClean = scanGitRepository(noGitDir, { runGitleaks: false });
        expect(noGitClean.status).toBe('unverified');
        expect(noGitClean.historyComplete).toBe(false);
        expect(noGitClean.workingTreeViolations).toHaveLength(0);
      } finally {
        fs.rmSync(noGitDir, { recursive: true, force: true });
      }

      // 4. Tracked file matching .gitignore rule MUST still be scanned & flagged
      fs.writeFileSync(path.join(tempDir, '.env.tracked'), 'TOKEN=cfrt_tracked_secret_1234567890');
      execFileSync('git', ['add', '-f', '.env.tracked'], { cwd: tempDir });
      execFileSync('git', ['commit', '-m', 'force-add ignored env file'], { cwd: tempDir });
      const trackedHit = scanGitRepository(tempDir, { runGitleaks: false });
      expect(trackedHit.status).toBe('failed');
      expect(trackedHit.forbiddenPaths.some((f) => f.path === '.env.tracked')).toBe(true);
      expect(trackedHit.confirmedCredentials.some((f) => f.path === '.env.tracked')).toBe(true);

      // 5. Deleted historical file (even if currently ignored!) MUST still be caught in Git history
      execFileSync('git', ['rm', '.env.tracked'], { cwd: tempDir });
      execFileSync('git', ['commit', '-m', 'delete tracked env file'], { cwd: tempDir });
      const deletedHistHit = scanGitRepository(tempDir, { runGitleaks: false });
      expect(deletedHistHit.status).toBe('failed');
      expect(deletedHistHit.historyComplete).toBe(true);
      expect(deletedHistHit.forbiddenPaths.some((f) => f.path === '.env.tracked')).toBe(true);
      expect(deletedHistHit.confirmedCredentials.some((f) => f.path === '.env.tracked')).toBe(true);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
      fs.rmSync(cloneDir, { recursive: true, force: true });
    }
  });
});
