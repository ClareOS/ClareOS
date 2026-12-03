import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { buildPrimaryProxyWorkerModules } from '../src/proxy-worker/bundle-builder';
import {
  getProxyKvKey,
  PROXY_CACHE_TTL_SECONDS,
  resolveProxyTarget,
} from '../src/proxy-worker/hostname-resolver';
import { handleProxyRequest } from '../src/proxy-worker/proxy-router';
import { LocalKVNamespace } from '../src/runtime/kv-local';
import { fromBase64Url, encryptSecret, generateUuid, sha256Hex, toBase64Url } from '../src/worker/crypto';
import { handleScheduledSync } from '../src/worker/index';
import { cleanupExpiredAuthRecords } from '../src/worker/services/auth-cleanup';
import {
  createProxyMapping,
  deleteProxyMapping,
  invalidateProxyHostnameCache,
  updateProxyMapping,
} from '../src/worker/services/proxy-service';
import type { CloudflareAccountRow } from '../src/worker/services/credentials';
import type { KVNamespaceLike, WorkerEnv } from '../src/worker/types';
import { createTestEnv, extractSessionCookie, registerTestUser } from './test-harness';
import { createWebAuthnRegistrationPayload, encodeTestCbor } from './webauthn-test-helper';

function signResetLikeEmailCaptureMock(captured: { resetToken?: string; verifyToken?: string; bodies: string[] }) {
  return async (_input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const rawBody = typeof init?.body === 'string' ? init.body : '';
    captured.bodies.push(rawBody);
    const resetMatch = rawBody.match(/resetToken=([A-Za-z0-9_-]+)/);
    if (resetMatch) {
      captured.resetToken = resetMatch[1];
    }
    const verifyMatch = rawBody.match(/verifyToken=([A-Za-z0-9_-]+)/);
    if (verifyMatch) {
      captured.verifyToken = verifyMatch[1];
    }
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  };
}

async function createWebAuthnAssertion(opts: {
  privateKey: CryptoKey;
  alg: 'ES256' | 'RS256';
  challenge: string;
  origin?: string;
  rpId?: string;
  signCount?: number;
  flags?: number;
}) {
  const clientBytes = new TextEncoder().encode(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: opts.challenge,
      origin: opts.origin || 'https://test.worker-manager.local',
    })
  );
  const rpHashBytes = new Uint8Array(
    sha256Hex(opts.rpId || 'test.worker-manager.local')
      .match(/.{2}/g)!
      .map((h) => parseInt(h, 16))
  );
  const authData = new Uint8Array(37);
  authData.set(rpHashBytes, 0);
  authData[32] = opts.flags ?? 0x05;
  const sc = opts.signCount ?? 1;
  authData[33] = (sc >>> 24) & 0xff;
  authData[34] = (sc >>> 16) & 0xff;
  authData[35] = (sc >>> 8) & 0xff;
  authData[36] = sc & 0xff;

  const clientHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientBytes));
  const signedPayload = new Uint8Array(authData.length + clientHash.length);
  signedPayload.set(authData, 0);
  signedPayload.set(clientHash, authData.length);

  const signAlgo =
    opts.alg === 'ES256'
      ? { name: 'ECDSA', hash: 'SHA-256' }
      : { name: 'RSASSA-PKCS1-v1_5' };
  const sig = new Uint8Array(await crypto.subtle.sign(signAlgo, opts.privateKey, signedPayload));
  return {
    clientDataJSON: toBase64Url(clientBytes),
    authenticatorData: toBase64Url(authData),
    signature: toBase64Url(sig),
  };
}

describe('Security Remediation Pass Regression Suite', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    vi.restoreAllMocks();
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  // =========================================================================
  // 1. Atomic One-Time Password-Reset Token Consumption & Session Revocation
  // =========================================================================
  describe('1. Password Reset Atomicity & Single-Use Safety', () => {
    it('enforces single-use atomic reset under simultaneous requests, revokes sessions, and never logs raw tokens', async () => {
      const captured: { resetToken?: string; verifyToken?: string; bodies: string[] } = { bodies: [] };
      const ctx = createTestEnv(signResetLikeEmailCaptureMock(captured));
      ctx.env.EMAIL_WEBHOOK_URL = 'https://mailer.example.com/hook';
      cleanups.push(ctx.cleanup);

      const logSpy = vi.spyOn(console, 'log');
      const infoSpy = vi.spyOn(console, 'info');
      const warnSpy = vi.spyOn(console, 'warn');
      const errorSpy = vi.spyOn(console, 'error');

      const user = await registerTestUser(ctx.app, ctx.env, { email: 'reset-race@example.com' });
      // Mark verified & create a second independent user and second session to ensure no cross-user corruption
      await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1 WHERE id = ?`).bind(user.user.id).run();
      const otherUser = await registerTestUser(ctx.app, ctx.env, { email: 'unrelated-user@example.com' });
      await ctx.env.DB.prepare(`UPDATE users SET email_verified = 1 WHERE id = ?`).bind(otherUser.user.id).run();

      // Verify user has active session before reset
      const preMe = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/me', {
          headers: { Cookie: `wm_session=${user.sessionToken}` },
        }),
        ctx.env
      );
      expect(preMe.status).toBe(200);

      // Issue password reset token
      const forgotRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/forgot-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: 'reset-race@example.com' }),
        }),
        ctx.env
      );
      expect(forgotRes.status).toBe(200);
      const forgotText = await forgotRes.text();
      const rawToken = captured.resetToken!;
      expect(rawToken).toBeTruthy();
      expect(forgotText).not.toContain(rawToken);

      // Fire TWO simultaneous reset requests with the same token and distinct passwords
      const [r1, r2] = await Promise.all([
        ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/auth/reset-password', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '198.51.100.10' },
            body: JSON.stringify({ token: rawToken, newPassword: 'FirstWinningPassword123!' }),
          }),
          ctx.env
        ),
        ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/auth/reset-password', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '198.51.100.11' },
            body: JSON.stringify({ token: rawToken, newPassword: 'SecondLosingPassword456!' }),
          }),
          ctx.env
        ),
      ]);

      const statuses = [r1.status, r2.status].sort((a, b) => a - b);
      expect(statuses).toEqual([200, 400]);

      const winnerPassword = r1.status === 200 ? 'FirstWinningPassword123!' : 'SecondLosingPassword456!';
      const loserPassword = r1.status === 200 ? 'SecondLosingPassword456!' : 'FirstWinningPassword123!';

      // Sequential reuse of already-consumed token must fail 400
      const replayRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/reset-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: rawToken, newPassword: 'ThirdPassword789!' }),
        }),
        ctx.env
      );
      expect(replayRes.status).toBe(400);

      // Existing session for reset user MUST be revoked
      const postMe = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/me', {
          headers: { Cookie: `wm_session=${user.sessionToken}` },
        }),
        ctx.env
      );
      expect(postMe.status).toBe(401);

      // Unrelated user session must remain intact
      const otherMe = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/me', {
          headers: { Cookie: `wm_session=${otherUser.sessionToken}` },
        }),
        ctx.env
      );
      expect(otherMe.status).toBe(200);

      // Only winner password works; loser and old passwords rejected
      const winLogin = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: 'reset-race@example.com', password: winnerPassword }),
        }),
        ctx.env
      );
      expect(winLogin.status).toBe(200);

      for (const badPw of [loserPassword, 'SuperSecurePassword123!']) {
        const failLogin = await ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email: 'reset-race@example.com', password: badPw }),
          }),
          ctx.env
        );
        expect(failLogin.status).toBe(401);
      }

      // Raw reset token never leaked to console logs or audit_logs
      const allLogged = [
        ...logSpy.mock.calls.flat(),
        ...infoSpy.mock.calls.flat(),
        ...warnSpy.mock.calls.flat(),
        ...errorSpy.mock.calls.flat(),
      ]
        .map((v) => String(v))
        .join('\n');
      expect(allLogged).not.toContain(rawToken);

      const audits = await ctx.env.DB.prepare(`SELECT details_json FROM audit_logs`).all<{ details_json: string }>();
      expect(JSON.stringify(audits.results)).not.toContain(rawToken);
    });

    it('rejects expired/invalid tokens and ensures failed reset does not consume a valid token or revoke sessions', async () => {
      const captured: { resetToken?: string; verifyToken?: string; bodies: string[] } = { bodies: [] };
      const ctx = createTestEnv(signResetLikeEmailCaptureMock(captured));
      ctx.env.EMAIL_WEBHOOK_URL = 'https://mailer.example.com/hook';
      cleanups.push(ctx.cleanup);

      const user = await registerTestUser(ctx.app, ctx.env, { email: 'reset-fail@example.com' });

      await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/forgot-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: 'reset-fail@example.com' }),
        }),
        ctx.env
      );
      const validToken = captured.resetToken!;
      expect(validToken).toBeTruthy();

      // Attempt with wrong token -> 400, does NOT invalidate validToken or active session
      const wrongRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/reset-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: 'wrong-token-value-123456', newPassword: 'AnotherPassword123!' }),
        }),
        ctx.env
      );
      expect(wrongRes.status).toBe(400);

      // Short password rejected by schema without consuming validToken
      const shortPwRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/reset-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: validToken, newPassword: 'short' }),
        }),
        ctx.env
      );
      expect(shortPwRes.status).toBe(400);

      const stillActiveMe = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/me', {
          headers: { Cookie: `wm_session=${user.sessionToken}` },
        }),
        ctx.env
      );
      expect(stillActiveMe.status).toBe(200);

      // Insert explicitly expired reset token -> rejected 400
      const expiredRaw = 'expired_reset_token_value_123456';
      await ctx.env.DB.prepare(
        `INSERT INTO password_resets (id, user_id, token_hash, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?)`
      )
        .bind(
          generateUuid(),
          user.user.id,
          sha256Hex(expiredRaw),
          new Date(Date.now() - 60_000).toISOString(),
          new Date(Date.now() - 120_000).toISOString()
        )
        .run();

      const expRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/reset-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: expiredRaw, newPassword: 'BrandNewPassword123!' }),
        }),
        ctx.env
      );
      expect(expRes.status).toBe(400);

      // Valid token STILL works after failed attempts
      const goodRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/reset-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: validToken, newPassword: 'FinalValidPassword123!' }),
        }),
        ctx.env
      );
      expect(goodRes.status).toBe(200);
    });
  });

  // =========================================================================
  // 2. WebAuthn Challenges Single-Use & Race Safety
  // =========================================================================
  describe('2. WebAuthn Challenge Single-Use & Validation', () => {
    it('supports ES256/RS256 & discoverable login, prevents challenge replay/concurrent races, wrong user/flow, duplicate credentials, bad origin/RP/sig', async () => {
      const ctx = createTestEnv();
      cleanups.push(ctx.cleanup);

      const userA = await registerTestUser(ctx.app, ctx.env, { email: 'passkey-a@example.com' });
      const userB = await registerTestUser(ctx.app, ctx.env, { email: 'passkey-b@example.com' });

      // Generate ES256 and RS256 keys
      const esKey = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
      const esCredId = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));

      const rsKey = await crypto.subtle.generateKey(
        {
          name: 'RSASSA-PKCS1-v1_5',
          modulusLength: 2048,
          publicExponent: new Uint8Array([1, 0, 1]),
          hash: 'SHA-256',
        },
        true,
        ['sign', 'verify']
      );
      const rsCredId = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));

      // Helper to get reg challenge
      const getRegOpts = async (u: typeof userA) => {
        const res = await ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/auth/passkeys/register-options', {
            method: 'POST',
            headers: { Cookie: `wm_session=${u.sessionToken}`, 'X-CSRF-Token': u.csrfToken },
          }),
          ctx.env
        );
        expect(res.status).toBe(200);
        return (await res.json()) as { challenge: string; rp: { id: string } };
      };

      const regA1 = await getRegOpts(userA);
      const regB1 = await getRegOpts(userB);

      // 1) Wrong user trying to consume User A's registration challenge -> 400
      const wrongUserReg = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/register-verify', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${userB.sessionToken}`,
            'X-CSRF-Token': userB.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(
            await createWebAuthnRegistrationPayload({
              keyPair: esKey,
              alg: 'ES256',
              credentialId: esCredId,
              challenge: regA1.challenge,
              rpId: regA1.rp.id,
            })
          ),
        }),
        ctx.env
      );
      expect(wrongUserReg.status).toBe(400);

      // 2) Wrong RP ID in registration attestationObject authenticatorData -> 400
      const badRpReg = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/register-verify', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${userA.sessionToken}`,
            'X-CSRF-Token': userA.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(
            await createWebAuthnRegistrationPayload({
              keyPair: esKey,
              alg: 'ES256',
              credentialId: esCredId,
              challenge: regA1.challenge,
              rpId: 'evil.example.com',
            })
          ),
        }),
        ctx.env
      );
      expect(badRpReg.status).toBe(400);

      // 3) Incorrect flow type: use authentication challenge on register-verify -> 400
      const authChallengeForFlowTestRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/login-options', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: 'passkey-a@example.com' }),
        }),
        ctx.env
      );
      const authOptsForFlowTest = (await authChallengeForFlowTestRes.json()) as { challenge: string; rpId: string };

      const wrongFlowReg = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/register-verify', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${userA.sessionToken}`,
            'X-CSRF-Token': userA.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(
            await createWebAuthnRegistrationPayload({
              keyPair: esKey,
              alg: 'ES256',
              credentialId: esCredId,
              challenge: authOptsForFlowTest.challenge,
              rpId: authOptsForFlowTest.rpId,
            })
          ),
        }),
        ctx.env
      );
      expect(wrongFlowReg.status).toBe(400);

      // 4) Expired registration challenge -> 400
      const expiredRegChallenge = 'expired_reg_challenge_' + toBase64Url(crypto.getRandomValues(new Uint8Array(12)));
      await ctx.env.DB.prepare(
        `INSERT INTO webauthn_challenges (id, user_id, email, challenge, flow_type, expires_at, created_at)
         VALUES (?, ?, ?, ?, 'registration', ?, ?)`
      )
        .bind(
          generateUuid(),
          userA.user.id,
          userA.user.email,
          expiredRegChallenge,
          new Date(Date.now() - 60_000).toISOString(),
          new Date(Date.now() - 120_000).toISOString()
        )
        .run();

      const expRegRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/register-verify', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${userA.sessionToken}`,
            'X-CSRF-Token': userA.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(
            await createWebAuthnRegistrationPayload({
              keyPair: esKey,
              alg: 'ES256',
              credentialId: esCredId,
              challenge: expiredRegChallenge,
              rpId: regA1.rp.id,
            })
          ),
        }),
        ctx.env
      );
      expect(expRegRes.status).toBe(400);

      // 5) Valid ES256 registration for User A
      const goodRegPayloadA = await createWebAuthnRegistrationPayload({
        keyPair: esKey,
        alg: 'ES256',
        credentialId: esCredId,
        challenge: regA1.challenge,
        rpId: regA1.rp.id,
      });
      const validRegRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/register-verify', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${userA.sessionToken}`,
            'X-CSRF-Token': userA.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(goodRegPayloadA),
        }),
        ctx.env
      );
      expect(validRegRes.status).toBe(201);

      // 6) Registration challenge replay rejected -> 400 (using a fresh credId)
      const replayRegRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/register-verify', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${userA.sessionToken}`,
            'X-CSRF-Token': userA.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(
            await createWebAuthnRegistrationPayload({
              keyPair: esKey,
              alg: 'ES256',
              credentialId: toBase64Url(crypto.getRandomValues(new Uint8Array(16))),
              challenge: regA1.challenge,
              rpId: regA1.rp.id,
            })
          ),
        }),
        ctx.env
      );
      expect(replayRegRes.status).toBe(400);

      // 7) Duplicate credential registration rejected -> 409 even with User B's fresh valid challenge
      const dupCredRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/register-verify', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${userB.sessionToken}`,
            'X-CSRF-Token': userB.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(
            await createWebAuthnRegistrationPayload({
              keyPair: rsKey,
              alg: 'RS256',
              credentialId: esCredId,
              challenge: regB1.challenge,
              rpId: regB1.rp.id,
            })
          ),
        }),
        ctx.env
      );
      expect(dupCredRes.status).toBe(409);

      // Register RS256 credential for User B legitimately
      const regB2 = await getRegOpts(userB);
      const validRsRegRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/register-verify', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${userB.sessionToken}`,
            'X-CSRF-Token': userB.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(
            await createWebAuthnRegistrationPayload({
              keyPair: rsKey,
              alg: 'RS256',
              credentialId: rsCredId,
              challenge: regB2.challenge,
              rpId: regB2.rp.id,
            })
          ),
        }),
        ctx.env
      );
      expect(validRsRegRes.status).toBe(201);

      // 8) Wrong flow type on login-verify (registration challenge used for login) -> 400
      const regAForFlow = await getRegOpts(userA);
      const wrongFlowLoginAssertion = await createWebAuthnAssertion({
        privateKey: esKey.privateKey,
        alg: 'ES256',
        challenge: regAForFlow.challenge,
      });
      const wrongFlowLoginRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/login-verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ credentialId: esCredId, ...wrongFlowLoginAssertion }),
        }),
        ctx.env
      );
      expect(wrongFlowLoginRes.status).toBe(400);

      // 9) Email-bound login challenge prevents User B's credential from authenticating -> 401
      const wrongUserLoginAssertion = await createWebAuthnAssertion({
        privateKey: rsKey.privateKey,
        alg: 'RS256',
        challenge: authOptsForFlowTest.challenge,
      });
      const wrongUserLoginRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/login-verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ credentialId: rsCredId, ...wrongUserLoginAssertion }),
        }),
        ctx.env
      );
      expect(wrongUserLoginRes.status).toBe(401);

      // 10) Invalid origin, invalid signature, and expired authentication challenge
      const badOriginAssertion = await createWebAuthnAssertion({
        privateKey: esKey.privateKey,
        alg: 'ES256',
        challenge: authOptsForFlowTest.challenge,
        origin: 'https://attacker.example.com',
      });
      const badOriginLoginRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/login-verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ credentialId: esCredId, ...badOriginAssertion }),
        }),
        ctx.env
      );
      expect(badOriginLoginRes.status).toBe(401);

      const goodEsAssertion = await createWebAuthnAssertion({
        privateKey: esKey.privateKey,
        alg: 'ES256',
        challenge: authOptsForFlowTest.challenge,
        signCount: 1,
      });
      const tamperedSigBytes = Buffer.from(goodEsAssertion.signature, 'base64url');
      tamperedSigBytes[0] ^= 0xff;
      const badSigLoginRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/login-verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            credentialId: esCredId,
            ...goodEsAssertion,
            signature: toBase64Url(new Uint8Array(tamperedSigBytes)),
          }),
        }),
        ctx.env
      );
      expect(badSigLoginRes.status).toBe(401);

      const expiredAuthChallenge = 'expired_auth_challenge_' + toBase64Url(crypto.getRandomValues(new Uint8Array(12)));
      await ctx.env.DB.prepare(
        `INSERT INTO webauthn_challenges (id, user_id, email, challenge, flow_type, expires_at, created_at)
         VALUES (?, ?, ?, ?, 'authentication', ?, ?)`
      )
        .bind(
          generateUuid(),
          userA.user.id,
          userA.user.email,
          expiredAuthChallenge,
          new Date(Date.now() - 60_000).toISOString(),
          new Date(Date.now() - 120_000).toISOString()
        )
        .run();
      const expLoginAssertion = await createWebAuthnAssertion({
        privateKey: esKey.privateKey,
        alg: 'ES256',
        challenge: expiredAuthChallenge,
      });
      const expLoginRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/login-verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ credentialId: esCredId, ...expLoginAssertion }),
        }),
        ctx.env
      );
      expect(expLoginRes.status).toBe(400);

      // 11) Simultaneous replay attempts on the SAME authentication assertion -> only ONE creates a session
      const beforeSessions = await ctx.env.DB.prepare(
        `SELECT COUNT(*) AS cnt FROM sessions WHERE user_id = ?`
      )
        .bind(userA.user.id)
        .first<{ cnt: number }>();

      const raceAssertion = await createWebAuthnAssertion({
        privateKey: esKey.privateKey,
        alg: 'ES256',
        challenge: authOptsForFlowTest.challenge,
        signCount: 2,
        flags: 0x05,
      });

      const [race1, race2] = await Promise.all([
        ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/auth/passkeys/login-verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '203.0.113.10' },
            body: JSON.stringify({ credentialId: esCredId, ...raceAssertion }),
          }),
          ctx.env
        ),
        ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/auth/passkeys/login-verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '203.0.113.11' },
            body: JSON.stringify({ credentialId: esCredId, ...raceAssertion }),
          }),
          ctx.env
        ),
      ]);

      expect([race1.status, race2.status].sort((a, b) => a - b)).toEqual([200, 400]);

      const afterSessions = await ctx.env.DB.prepare(
        `SELECT COUNT(*) AS cnt FROM sessions WHERE user_id = ?`
      )
        .bind(userA.user.id)
        .first<{ cnt: number }>();
      expect((afterSessions?.cnt ?? 0) - (beforeSessions?.cnt ?? 0)).toBe(1);

      // Sequential replay after winning login -> 400
      const seqReplayRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/login-verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ credentialId: esCredId, ...raceAssertion }),
        }),
        ctx.env
      );
      expect(seqReplayRes.status).toBe(400);

      // 12) Discoverable credential flow (no email sent in login-options) using RS256 credential for User B
      const discOptsRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/login-options', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({}),
        }),
        ctx.env
      );
      expect(discOptsRes.status).toBe(200);
      const discOpts = (await discOptsRes.json()) as { challenge: string; allowCredentials: unknown[] };
      expect(discOpts.allowCredentials).toEqual([]);

      const rsAssertion = await createWebAuthnAssertion({
        privateKey: rsKey.privateKey,
        alg: 'RS256',
        challenge: discOpts.challenge,
        signCount: 1,
        flags: 0x05,
      });
      const rsLoginRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/login-verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ credentialId: rsCredId, ...rsAssertion }),
        }),
        ctx.env
      );
      expect(rsLoginRes.status).toBe(200);
      expect(extractSessionCookie(rsLoginRes)).toBeTruthy();

      // 13) MFA + UV=true bypasses MFA step-up legitimately (with higher signCount=3)
      const setupRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/mfa/setup', {
          method: 'POST',
          headers: { Cookie: `wm_session=${userA.sessionToken}`, 'X-CSRF-Token': userA.csrfToken },
        }),
        ctx.env
      );
      expect(setupRes.status).toBe(200);
      const { secret } = (await setupRes.json()) as { secret: string };
      const { generateTotpCode } = await import('../src/worker/crypto');
      const enableRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/mfa/enable', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${userA.sessionToken}`,
            'X-CSRF-Token': userA.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ code: await generateTotpCode(secret) }),
        }),
        ctx.env
      );
      expect(enableRes.status).toBe(200);

      const mfaBypassOptsRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/login-options', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: 'passkey-a@example.com' }),
        }),
        ctx.env
      );
      const mfaBypassOpts = (await mfaBypassOptsRes.json()) as { challenge: string };
      const uvFalseAssertion = await createWebAuthnAssertion({
        privateKey: esKey.privateKey,
        alg: 'ES256',
        challenge: mfaBypassOpts.challenge,
        signCount: 3,
        flags: 0x01, // UP=1, UV=0
      });
      const uvFalseRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/login-verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ credentialId: esCredId, ...uvFalseAssertion }),
        }),
        ctx.env
      );
      expect(uvFalseRes.status).toBe(200);
      const uvFalseJson = (await uvFalseRes.json()) as { mfaRequired?: boolean };
      expect(uvFalseJson.mfaRequired).toBe(true);

      const mfaBypassOptsRes2 = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/login-options', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: 'passkey-a@example.com' }),
        }),
        ctx.env
      );
      expect(mfaBypassOptsRes2.status).toBe(200);
      const mfaBypassOpts2 = (await mfaBypassOptsRes2.json()) as { challenge: string };
      const uvTrueAssertion = await createWebAuthnAssertion({
        privateKey: esKey.privateKey,
        alg: 'ES256',
        challenge: mfaBypassOpts2.challenge,
        signCount: 4,
        flags: 0x05, // UP=1, UV=1
      });
      const uvTrueRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/login-verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ credentialId: esCredId, ...uvTrueAssertion }),
        }),
        ctx.env
      );
      expect(uvTrueRes.status).toBe(200);
      const uvTrueJson = (await uvTrueRes.json()) as { mfaRequired?: boolean };
      expect(Boolean(uvTrueJson.mfaRequired)).toBe(false);
    });
  });

  // =========================================================================
  // 3. Proxy Cache Invalidation & Stale Mapping Behavior
  // =========================================================================
  describe('3. Proxy Cache Safety & Stale Mapping Prevention', () => {
    function createCfProxyMock() {
      const cfAcctA = 'a'.repeat(32);
      const cfAcctB = 'b'.repeat(32);
      const zoneId = 'zone-cache-001';
      const deployedScripts = new Map<string, Set<string>>([
        [cfAcctA, new Set()],
        [cfAcctB, new Set(['svc-v1', 'svc-v2'])],
      ]);
      const routes = new Map<string, { id: string; pattern: string; script: string }>();
      let routeSeq = 1;
      const fetchImpl: typeof fetch = async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url.includes('.workers.dev')) {
          return new Response(JSON.stringify({ upstreamUrl: url }), { status: 200 });
        }
        if (url.endsWith('/workers/subdomain')) {
          const isA = url.includes(cfAcctA);
          return new Response(JSON.stringify({ success: true, result: { subdomain: isA ? 'gw-a' : 'sec-b' } }));
        }
        if (url.match(/\/workers\/scripts\/[^/]+\/subdomain$/)) {
          return new Response(JSON.stringify({ success: true, result: { enabled: true } }));
        }
        if (url.endsWith('/workers/scripts')) {
          const isA = url.includes(cfAcctA);
          const list = Array.from(deployedScripts.get(isA ? cfAcctA : cfAcctB) || []).map((id) => ({ id }));
          return new Response(JSON.stringify({ success: true, result: list }));
        }
        if (url.match(/\/workers\/scripts\/[^/?]+$/) && init?.method === 'PUT') {
          return new Response(JSON.stringify({ success: true, result: { id: 'clareos-proxy' } }));
        }
        if (url.endsWith(`/zones/${zoneId}`)) {
          return new Response(JSON.stringify({ success: true, result: { id: zoneId, name: 'cachetest.com', status: 'active' } }));
        }
        if (url.endsWith(`/zones/${zoneId}/dns_records`)) {
          return new Response(JSON.stringify({ success: true, result: [{ id: 'dns-1', type: 'CNAME', name: 'api.cachetest.com', content: 'proxy', proxied: true }] }));
        }
        if (url.endsWith(`/zones/${zoneId}/workers/routes`) && (!init?.method || init.method === 'GET')) {
          return new Response(JSON.stringify({ success: true, result: Array.from(routes.values()) }));
        }
        if (url.endsWith(`/zones/${zoneId}/workers/routes`) && init?.method === 'POST') {
          const parsed = JSON.parse(String(init.body || '{}')) as { pattern: string; script: string };
          const id = `r-${routeSeq++}`;
          routes.set(id, { id, pattern: parsed.pattern, script: parsed.script });
          return new Response(JSON.stringify({ success: true, result: routes.get(id) }));
        }
        if (url.includes(`/zones/${zoneId}/workers/routes/`) && init?.method === 'DELETE') {
          const id = url.split('/').pop()!;
          routes.delete(id);
          return new Response(JSON.stringify({ success: true, result: { id } }));
        }
        return new Response(JSON.stringify({ success: true, result: {} }));
      };
      return { cfAcctA, cfAcctB, zoneId, fetchImpl };
    }

    it('invalidates KV immediately across updates, policy changes, hostname renames, disables, and deletes', async () => {
      const cfMock = createCfProxyMock();
      const ctx = createTestEnv(cfMock.fetchImpl);
      cleanups.push(ctx.cleanup);

      const admin = await registerTestUser(ctx.app, ctx.env, { email: 'proxy-cache@example.com' });
      const now = new Date().toISOString();
      const acctAId = generateUuid();
      const acctBId = generateUuid();
      const encA = await encryptSecret('cfat_a_cache_test', ctx.env.ENCRYPTION_KEY!, 'v1');
      const encB = await encryptSecret('cfat_b_cache_test', ctx.env.ENCRYPTION_KEY!, 'v1');

      await ctx.env.DB.prepare(
        `INSERT INTO cloudflare_accounts (id, organization_id, account_name, cf_account_id, auth_type, encrypted_api_token, api_token_iv, key_version, status, workers_dev_subdomain, created_at, updated_at)
         VALUES (?, ?, 'PrimaryA', ?, 'api_token', ?, ?, 'v1', 'connected', 'gw-a', ?, ?),
                (?, ?, 'SecondaryB', ?, 'api_token', ?, ?, 'v1', 'connected', 'sec-b', ?, ?)`
      )
        .bind(
          acctAId, admin.user.organizationId, cfMock.cfAcctA, encA.ciphertext, encA.iv, now, now,
          acctBId, admin.user.organizationId, cfMock.cfAcctB, encB.ciphertext, encB.iv, now, now
        )
        .run();

      expect(PROXY_CACHE_TTL_SECONDS).toBeLessThanOrEqual(60);

      const created = await createProxyMapping(ctx.env, {
        organizationId: admin.user.organizationId,
        userId: admin.user.id,
        primaryCloudflareAccountId: acctAId,
        primaryZoneId: cfMock.zoneId,
        proxyWorkerScriptName: 'clareos-proxy',
        publicHostname: 'v1.cachetest.com',
        secondaryCloudflareAccountId: acctBId,
        secondaryWorkerScriptName: 'svc-v1',
        upstreamWorkerUrl: 'https://svc-v1.sec-b.workers.dev',
        gatewayPolicy: { requireJwt: true, jwtSecret: 'super-secret-jwt-value-123456' },
      });

      // Populate KV via D1 resolve, and verify JWT secret NEVER leaks into KV cache JSON
      const resolved1 = await resolveProxyTarget('v1.cachetest.com', ctx.env);
      expect(resolved1.upstreamHostname).toBe('svc-v1.sec-b.workers.dev');
      expect(resolved1.gatewayPolicy.jwtSecret).toBe('super-secret-jwt-value-123456');

      const rawKvAfterResolve = await ctx.env.APP_KV.get(getProxyKvKey('v1.cachetest.com'));
      expect(rawKvAfterResolve).toBeTruthy();
      expect(rawKvAfterResolve!).not.toContain('super-secret-jwt-value-123456');

      // Edge-only lookup without D1 (still receives API-key / header changes cleanly after update)
      await updateProxyMapping(ctx.env, admin.user.organizationId, created.mappingId, {
        userId: admin.user.id,
        secondaryWorkerScriptName: 'svc-v2',
        upstreamWorkerUrl: 'https://svc-v2.sec-b.workers.dev',
        headerPolicy: { forwardAuthorization: true, forwardCookies: false, addForwardedHost: true },
        gatewayPolicy: { requireApiKey: true, apiKey: 'edge-api-key-9999', requireJwt: false },
      });

      // Resolve WITHOUT DB first -> edge KV must immediately reflect updated v2 upstream and security policies (never stale v1)
      const edgeResolved = await resolveProxyTarget('v1.cachetest.com', { APP_KV: ctx.env.APP_KV });
      expect(edgeResolved.upstreamHostname).toBe('svc-v2.sec-b.workers.dev');
      expect(edgeResolved.headerPolicy.forwardAuthorization).toBe(true);
      expect(edgeResolved.gatewayPolicy.requireApiKey).toBe(true);
      expect(edgeResolved.gatewayPolicy.requireJwt).toBe(false);

      // Resolve WITH DB confirms authoritative mapping & policies match
      const resolved2 = await resolveProxyTarget('v1.cachetest.com', ctx.env);
      expect(resolved2.upstreamHostname).toBe('svc-v2.sec-b.workers.dev');
      expect(resolved2.headerPolicy.forwardAuthorization).toBe(true);
      expect(resolved2.gatewayPolicy.requireApiKey).toBe(true);

      // Disable mapping -> KV receives disabled tombstone immediately (blocks edge without DB too)
      await updateProxyMapping(ctx.env, admin.user.organizationId, created.mappingId, {
        userId: admin.user.id,
        status: 'disabled',
      });
      await expect(
        resolveProxyTarget('v1.cachetest.com', { APP_KV: ctx.env.APP_KV })
      ).rejects.toMatchObject({ status: 503, category: 'MAPPING_DISABLED' });

      // Re-enable and rename hostname -> old hostname returns 404 even without DB
      await updateProxyMapping(ctx.env, admin.user.organizationId, created.mappingId, {
        userId: admin.user.id,
        status: 'active',
        publicHostname: 'v2.cachetest.com',
      });
      await expect(
        resolveProxyTarget('v1.cachetest.com', { APP_KV: ctx.env.APP_KV })
      ).rejects.toMatchObject({ status: 404, category: 'UNKNOWN_HOSTNAME' });

      const resolvedNewHost = await resolveProxyTarget('v2.cachetest.com', ctx.env);
      expect(resolvedNewHost.publicHostname).toBe('v2.cachetest.com');

      // Delete mapping -> KV invalidated with deleted tombstone, edge lookup returns 404
      await deleteProxyMapping(ctx.env, admin.user.organizationId, created.mappingId);
      await expect(
        resolveProxyTarget('v2.cachetest.com', { APP_KV: ctx.env.APP_KV })
      ).rejects.toMatchObject({ status: 404, category: 'UNKNOWN_HOSTNAME' });
      await expect(resolveProxyTarget('v2.cachetest.com', ctx.env)).rejects.toMatchObject({
        status: 404,
      });
    });

    it('fails closed on KV invalidation failure, KV read failure, malformed/expired KV entries, and D1 unavailability', async () => {
      const brokenKv: KVNamespaceLike = {
        get: async () => {
          throw new Error('KV read down');
        },
        put: async () => {
          throw new Error('KV write down');
        },
        delete: async () => {
          throw new Error('KV delete down');
        },
      };

      // Invalidation failure throws instead of silently swallowing
      await expect(
        invalidateProxyHostnameCache({ APP_KV: brokenKv } as unknown as WorkerEnv, ['api.example.com'], {
          deleted: true,
        })
      ).rejects.toThrow(/Proxy cache invalidation failed/);

      // KV read down without DB fails closed 503
      await expect(
        resolveProxyTarget('api.example.com', { APP_KV: brokenKv })
      ).rejects.toMatchObject({ status: 503, category: 'PROXY_CACHE_UNAVAILABLE' });

      // Malformed KV JSON without DB fails closed 503
      const localKv = new LocalKVNamespace();
      await localKv.put(getProxyKvKey('badjson.example.com'), '{not valid json');
      await expect(
        resolveProxyTarget('badjson.example.com', { APP_KV: localKv })
      ).rejects.toMatchObject({ status: 503, category: 'PROXY_CACHE_INVALID' });

      // Missing upstreamUrl without DB fails closed 503
      await localKv.put(
        getProxyKvKey('noupstream.example.com'),
        JSON.stringify({ publicHostname: 'noupstream.example.com', status: 'active' })
      );
      await expect(
        resolveProxyTarget('noupstream.example.com', { APP_KV: localKv })
      ).rejects.toMatchObject({ status: 503, category: 'PROXY_CACHE_INVALID' });

      // Expired KV record rejected & cleaned up
      await localKv.put(
        getProxyKvKey('expired.example.com'),
        JSON.stringify({
          publicHostname: 'expired.example.com',
          upstreamUrl: 'https://up.sub.workers.dev',
          status: 'active',
          cachedAt: new Date(Date.now() - 120_000).toISOString(),
          cacheExpiresAt: new Date(Date.now() - 10_000).toISOString(),
        })
      );
      await expect(
        resolveProxyTarget('expired.example.com', { APP_KV: localKv })
      ).rejects.toMatchObject({ status: 404, category: 'UNKNOWN_HOSTNAME' });
      expect(await localKv.get(getProxyKvKey('expired.example.com'))).toBeNull();

      // D1 unavailable fails closed 503 even if KV contains a cached active record
      await localKv.put(
        getProxyKvKey('d1down.example.com'),
        JSON.stringify({
          publicHostname: 'd1down.example.com',
          upstreamUrl: 'https://up.sub.workers.dev',
          status: 'active',
        })
      );
      const brokenDb = {
        prepare: () => {
          throw new Error('D1 unreachable');
        },
        batch: async () => [],
      };
      await expect(
        resolveProxyTarget('d1down.example.com', {
          DB: brokenDb as unknown as WorkerEnv['DB'],
          APP_KV: localKv,
        })
      ).rejects.toMatchObject({ status: 503, category: 'PROXY_REGISTRY_UNAVAILABLE' });
    });

    it('standalone proxy bundle enforces tombstones over PROXY_MAPPINGS_JSON, updatedAt ordering, and rejects malformed KV', async () => {
      const bundle = buildPrimaryProxyWorkerModules();
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-bundle-cache-'));
      cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

      for (const f of bundle.files) {
        const targetName = f.filePath === 'index.js' ? 'index.mjs' : f.filePath;
        fs.writeFileSync(path.join(tmpDir, targetName), f.content, 'utf8');
      }

      const mod = (await import(/* @vite-ignore */ pathToFileURL(path.join(tmpDir, 'index.mjs')).href)) as {
        default: { fetch: (req: Request, env: Record<string, unknown>) => Promise<Response> };
      };

      const kv = new LocalKVNamespace();
      const staticBindings = JSON.stringify({
        'revoked.example.com': {
          upstreamUrl: 'https://stale.sub.workers.dev',
          status: 'active',
          updatedAt: '2026-01-01T00:00:00.000Z',
        },
        'malformed.example.com': {
          upstreamUrl: 'https://fallback.sub.workers.dev',
          status: 'active',
        },
      });

      // Tombstone in KV overrides active static PROXY_MAPPINGS_JSON
      await kv.put(
        'proxy:host:revoked.example.com',
        JSON.stringify({
          publicHostname: 'revoked.example.com',
          status: 'disabled',
          deleted: true,
          updatedAt: '2026-01-02T00:00:00.000Z',
          cacheExpiresAt: new Date(Date.now() + 60_000).toISOString(),
        })
      );
      const tombRes = await mod.default.fetch(
        new Request('https://revoked.example.com/test', { headers: { Host: 'revoked.example.com' } }),
        { PROXY_KV: kv, PROXY_MAPPINGS_JSON: staticBindings }
      );
      expect(tombRes.status).toBe(404);

      // Malformed KV JSON fails closed 503 instead of bypassing to static binding
      await kv.put('proxy:host:malformed.example.com', '{corrupted');
      const malformedRes = await mod.default.fetch(
        new Request('https://malformed.example.com/test', { headers: { Host: 'malformed.example.com' } }),
        { PROXY_KV: kv, PROXY_MAPPINGS_JSON: staticBindings }
      );
      expect(malformedRes.status).toBe(503);
    });
  });

  // =========================================================================
  // 4. Retention & Cleanup for Expired Auth Records
  // =========================================================================
  describe('4. Expired Auth Records Retention & Cleanup', () => {
    it('cleans expired/consumed records and aged history while preserving active data, respecting batch bounds, and surviving sync errors', async () => {
      const ctx = createTestEnv();
      cleanups.push(ctx.cleanup);

      const user = await registerTestUser(ctx.app, ctx.env, { email: 'cleanup-owner@example.com' });
      const now = new Date('2026-11-28T12:00:00.000Z');
      const nowMs = now.getTime();
      const pastIso = new Date(nowMs - 60 * 60 * 1000).toISOString();
      const futureIso = new Date(nowMs + 60 * 60 * 1000).toISOString();
      const oldHistoryIso = new Date(nowMs - 100 * 24 * 60 * 60 * 1000).toISOString();
      const recentHistoryIso = new Date(nowMs - 5 * 24 * 60 * 60 * 1000).toISOString();
      const nowEpoch = Math.floor(nowMs / 1000);

      // Seed expired + consumed + active rows across every auth retention table
      await ctx.env.DB.batch([
        ctx.env.DB.prepare(
          `INSERT INTO webauthn_challenges (id, user_id, email, challenge, flow_type, expires_at, consumed_at, created_at)
           VALUES ('wc-exp', ?, 'a@b.com', 'ch1', 'authentication', ?, NULL, ?),
                  ('wc-used', ?, 'a@b.com', 'ch2', 'registration', ?, ?, ?),
                  ('wc-act', ?, 'a@b.com', 'ch3', 'authentication', ?, NULL, ?)`
        ).bind(user.user.id, pastIso, pastIso, user.user.id, futureIso, pastIso, pastIso, user.user.id, futureIso, pastIso),
        ctx.env.DB.prepare(
          `INSERT INTO email_verifications (id, user_id, email, token_hash, expires_at, verified_at, created_at)
           VALUES ('ev-exp', ?, ?, 'eh1', ?, NULL, ?),
                  ('ev-used', ?, ?, 'eh2', ?, ?, ?),
                  ('ev-act', ?, ?, 'eh3', ?, NULL, ?)`
        ).bind(
          user.user.id, user.user.email, pastIso, pastIso,
          user.user.id, user.user.email, futureIso, pastIso, pastIso,
          user.user.id, user.user.email, futureIso, pastIso
        ),
        ctx.env.DB.prepare(
          `INSERT INTO password_resets (id, user_id, token_hash, expires_at, used_at, created_at)
           VALUES ('pr-exp', ?, 'ph1', ?, NULL, ?),
                  ('pr-used', ?, 'ph2', ?, ?, ?),
                  ('pr-act', ?, 'ph3', ?, NULL, ?)`
        ).bind(user.user.id, pastIso, pastIso, user.user.id, futureIso, pastIso, pastIso, user.user.id, futureIso, pastIso),
        ctx.env.DB.prepare(
          `INSERT INTO sessions (id, user_id, organization_id, token_hash, csrf_token, expires_at, idle_expires_at, revoked_at, created_at)
           VALUES ('s-exp', ?, ?, 'sh1', 'c1', ?, ?, NULL, ?),
                  ('s-idle', ?, ?, 'sh2', 'c2', ?, ?, NULL, ?),
                  ('s-rev', ?, ?, 'sh3', 'c3', ?, ?, ?, ?),
                  ('s-act', ?, ?, 'sh4', 'c4', ?, ?, NULL, ?)`
        ).bind(
          user.user.id, user.user.organizationId, pastIso, futureIso, pastIso,
          user.user.id, user.user.organizationId, futureIso, pastIso, pastIso,
          user.user.id, user.user.organizationId, futureIso, futureIso, pastIso, pastIso,
          user.user.id, user.user.organizationId, futureIso, futureIso, pastIso
        ),
        ctx.env.DB.prepare(
          `INSERT INTO oauth_states (id, organization_id, user_id, state_hash, code_verifier_encrypted, code_verifier_iv, redirect_uri, scopes, expires_at, consumed_at, created_at)
           VALUES ('os-exp', ?, ?, 'st1', 'enc', 'iv', 'https://app.local/cb', 'account:read', ?, NULL, ?),
                  ('os-used', ?, ?, 'st2', 'enc', 'iv', 'https://app.local/cb', 'account:read', ?, ?, ?),
                  ('os-act', ?, ?, 'st3', 'enc', 'iv', 'https://app.local/cb', 'account:read', ?, NULL, ?)`
        ).bind(
          user.user.organizationId, user.user.id, pastIso, pastIso,
          user.user.organizationId, user.user.id, futureIso, pastIso, pastIso,
          user.user.organizationId, user.user.id, futureIso, pastIso
        ),
        ctx.env.DB.prepare(
          `INSERT INTO user_oauth_states (id, provider, mode, user_id, state_hash, code_verifier_encrypted, code_verifier_iv, redirect_uri, expires_at, consumed_at, created_at)
           VALUES ('uos-exp', 'github', 'login', NULL, 'ust1', 'enc', 'iv', 'https://app.local/cb', ?, NULL, ?),
                  ('uos-used', 'google', 'login', NULL, 'ust2', 'enc', 'iv', 'https://app.local/cb', ?, ?, ?),
                  ('uos-act', 'github', 'login', NULL, 'ust3', 'enc', 'iv', 'https://app.local/cb', ?, NULL, ?)`
        ).bind(pastIso, pastIso, futureIso, pastIso, pastIso, futureIso, pastIso),
        ctx.env.DB.prepare(
          `INSERT INTO rate_limits (rate_key, bucket, count, expires_at)
           VALUES ('rl:exp1', ?, 5, ?), ('rl:exp2', ?, 2, ?), ('rl:act', ?, 1, ?)`
        ).bind(nowEpoch - 600, nowEpoch - 10, nowEpoch - 500, nowEpoch - 1, nowEpoch, nowEpoch + 600),
        ctx.env.DB.prepare(
          `INSERT INTO login_history (id, user_id, email, method, status, created_at)
           VALUES ('lh-old', ?, ?, 'password', 'success', ?),
                  ('lh-recent', ?, ?, 'password', 'success', ?)`
        ).bind(user.user.id, user.user.email, oldHistoryIso, user.user.id, user.user.email, recentHistoryIso),
      ]);

      // First run with strict bounded batchSize=1, maxBatchesPerTable=1 -> deletes at most 1 per table
      const bounded = await cleanupExpiredAuthRecords(ctx.env, {
        now,
        batchSize: 1,
        maxBatchesPerTable: 1,
        loginHistoryRetentionDays: 90,
      });
      for (const t of bounded.tables) {
        expect(t.deleted).toBeLessThanOrEqual(1);
        expect(t.error).toBeUndefined();
      }

      // Second run with ample batch size cleans remaining expired/consumed/aged rows
      const full = await cleanupExpiredAuthRecords(ctx.env, {
        now,
        batchSize: 500,
        maxBatchesPerTable: 5,
        loginHistoryRetentionDays: 90,
      });
      expect(full.totalDeleted).toBeGreaterThan(0);

      // Verify ONLY active rows remain
      expect(
        (await ctx.env.DB.prepare(`SELECT id FROM webauthn_challenges`).all<{ id: string }>()).results.map((r) => r.id)
      ).toEqual(['wc-act']);
      expect(
        (await ctx.env.DB.prepare(`SELECT id FROM email_verifications`).all<{ id: string }>()).results.map((r) => r.id)
      ).toEqual(['ev-act']);
      expect(
        (await ctx.env.DB.prepare(`SELECT id FROM password_resets`).all<{ id: string }>()).results.map((r) => r.id)
      ).toEqual(['pr-act']);
      expect(
        (await ctx.env.DB.prepare(`SELECT id FROM oauth_states`).all<{ id: string }>()).results.map((r) => r.id)
      ).toEqual(['os-act']);
      expect(
        (await ctx.env.DB.prepare(`SELECT id FROM user_oauth_states`).all<{ id: string }>()).results.map((r) => r.id)
      ).toEqual(['uos-act']);
      const remainingRateLimits = (
        await ctx.env.DB.prepare(`SELECT rate_key FROM rate_limits`).all<{ rate_key: string }>()
      ).results.map((r) => r.rate_key);
      expect(remainingRateLimits).toContain('rl:act');
      expect(remainingRateLimits).not.toContain('rl:exp1');
      expect(remainingRateLimits).not.toContain('rl:exp2');
      const remainingSessions = (
        await ctx.env.DB.prepare(`SELECT id FROM sessions`).all<{ id: string }>()
      ).results.map((r) => r.id);
      expect(remainingSessions).toContain('s-act');
      expect(remainingSessions).not.toContain('s-exp');
      expect(remainingSessions).not.toContain('s-idle');
      expect(remainingSessions).not.toContain('s-rev');

      const remainingLh = (
        await ctx.env.DB.prepare(`SELECT id FROM login_history`).all<{ id: string }>()
      ).results.map((r) => r.id);
      expect(remainingLh).toContain('lh-recent');
      expect(remainingLh).not.toContain('lh-old');

      // Isolated table failure does not abort cleanup of remaining tables
      await ctx.env.DB.prepare(`DROP TABLE user_oauth_states`).run();
      await ctx.env.DB.prepare(
        `INSERT INTO password_resets (id, user_id, token_hash, expires_at, used_at, created_at)
         VALUES ('pr-exp-2', ?, 'ph-err', ?, NULL, ?)`
      )
        .bind(user.user.id, pastIso, pastIso)
        .run();

      const partialReport = await cleanupExpiredAuthRecords(ctx.env, { now });
      expect(partialReport.tables.find((t) => t.table === 'user_oauth_states')?.error).toBeTruthy();
      expect(partialReport.tables.find((t) => t.table === 'password_resets')?.deleted).toBe(1);
    });

    it('handleScheduledSync runs auth cleanup even if connected account sync throws', async () => {
      const ctx = createTestEnv();
      cleanups.push(ctx.cleanup);

      const user = await registerTestUser(ctx.app, ctx.env, { email: 'sched-resilient@example.com' });
      const acctId = generateUuid();
      // Deliberately insert malformed encrypted token so syncAllConnectedAccounts hits an error path
      // OR corrupt sync query while keeping auth cleanup tables operational
      await ctx.env.DB.prepare(
        `INSERT INTO cloudflare_accounts (id, organization_id, account_name, cf_account_id, auth_type, encrypted_api_token, api_token_iv, key_version, status, created_at, updated_at)
         VALUES (?, ?, 'BadAcct', ?, 'api_token', 'corrupted', 'badiv', 'v1', 'connected', ?, ?)`
      )
        .bind(acctId, user.user.organizationId, 'a'.repeat(32), new Date().toISOString(), new Date().toISOString())
        .run();

      // Also drop account_worker_inventory so syncAllConnectedAccounts throws mid-sync
      await ctx.env.DB.prepare(`DROP TABLE account_worker_inventory`).run();

      const pastIso = new Date(Date.now() - 60 * 60 * 1000).toISOString();
      await ctx.env.DB.prepare(
        `INSERT INTO email_verifications (id, user_id, email, token_hash, expires_at, verified_at, created_at)
         VALUES ('ev-sched-exp', ?, ?, 'hash-sched', ?, NULL, ?)`
      )
        .bind(user.user.id, user.user.email, pastIso, pastIso)
        .run();

      await expect(handleScheduledSync(ctx.env)).resolves.toBeUndefined();

      const remaining = await ctx.env.DB.prepare(
        `SELECT COUNT(*) AS cnt FROM email_verifications WHERE id = 'ev-sched-exp'`
      ).first<{ cnt: number }>();
      expect(remaining?.cnt).toBe(0);
    });
  });

  // =========================================================================
  // 5. Consistent Email-Verification Policy & Lifecycle Enforcement
  // =========================================================================
  describe('5. Email Verification Policy Consistency & Lifecycle', () => {
    it('blocks unverified accounts across all sensitive routes when email delivery is configured and unblocks immediately after atomic verify-email', async () => {
      const captured: { resetToken?: string; verifyToken?: string; bodies: string[] } = { bodies: [] };
      const ctx = createTestEnv(signResetLikeEmailCaptureMock(captured));
      ctx.env.EMAIL_WEBHOOK_URL = 'https://mailer.example.com/hook';
      cleanups.push(ctx.cleanup);

      const user = await registerTestUser(ctx.app, ctx.env, { email: 'verify-policy@example.com' });
      const rawVerifyToken = captured.verifyToken!;
      expect(rawVerifyToken).toBeTruthy();

      const authHeaders = {
        Cookie: `wm_session=${user.sessionToken}`,
        'X-CSRF-Token': user.csrfToken,
        'Content-Type': 'application/json',
      };

      // Seed minimal CF account & project IDs in DB to reach route handlers cleanly
      const acctId = generateUuid();
      const projId = generateUuid();
      const now = new Date().toISOString();
      const enc = await encryptSecret('cfat_verify_policy_tok', ctx.env.ENCRYPTION_KEY!, 'v1');
      await ctx.env.DB.prepare(
        `INSERT INTO cloudflare_accounts (id, organization_id, account_name, cf_account_id, auth_type, encrypted_api_token, api_token_iv, key_version, status, created_at, updated_at)
         VALUES (?, ?, 'VerifyAcct', ?, 'api_token', ?, ?, 'v1', 'connected', ?, ?)`
      )
        .bind(acctId, user.user.organizationId, 'd'.repeat(32), enc.ciphertext, enc.iv, now, now)
        .run();
      await ctx.env.DB.prepare(
        `INSERT INTO worker_projects (id, organization_id, name, slug, main_module, compatibility_date, created_at, updated_at)
         VALUES (?, ?, 'VerifyProj', 'verify-proj', 'src/index.ts', '2026-01-01', ?, ?)`
      )
        .bind(projId, user.user.organizationId, now, now)
        .run();

      const sensitiveAttempts: Array<{ method: string; path: string; body?: unknown }> = [
        { method: 'POST', path: '/api/accounts/token', body: { accountName: 'New', apiToken: 'cfat_1234567890' } },
        { method: 'POST', path: '/api/projects', body: { name: 'Blocked Project' } },
        { method: 'POST', path: '/api/deployments', body: { projectId: projId, targetAccountIds: [acctId] } },
        { method: 'POST', path: '/api/workers/sync', body: { accountId: acctId } },
        {
          method: 'POST',
          path: '/api/proxy/routes',
          body: { primaryCloudflareAccountId: acctId, zoneId: 'z1', pattern: 'a.example.com/*' },
        },
        { method: 'POST', path: `/api/resources/${acctId}/d1`, body: { name: 'blocked_db' } },
        {
          method: 'POST',
          path: `/api/resources/${acctId}/d1/db-1/query`,
          body: { sql: 'CREATE TABLE hacked (id INT)' },
        },
        {
          method: 'PUT',
          path: `/api/resources/${acctId}/kv/ns-1/value`,
          body: { key: 'k', value: 'v' },
        },
        {
          method: 'POST',
          path: '/api/git/triggers',
          body: { projectId: projId, repoFullName: 'acme/worker', targetAccountIds: [acctId] },
        },
        {
          method: 'POST',
          path: '/api/canary/rollouts',
          body: {
            projectId: projId,
            cloudflareAccountId: acctId,
            scriptName: 'my-worker',
            canaryVersionTag: 'v2',
          },
        },
        {
          method: 'POST',
          path: '/api/observability/tails',
          body: { cloudflareAccountId: acctId, scriptName: 'my-worker' },
        },
        {
          method: 'POST',
          path: '/api/observability/alerts',
          body: { name: 'Hook', provider: 'webhook', targetUrl: 'https://hooks.example.com/1' },
        },
        {
          method: 'POST',
          path: '/api/ai/code-assist',
          body: { instruction: 'Write hello world worker', mode: 'generate' },
        },
        { method: 'POST', path: '/api/auth/mfa/setup', body: {} },
        { method: 'POST', path: '/api/auth/passkeys/register-options', body: {} },
        {
          method: 'POST',
          path: '/api/team/members',
          body: { email: 'teammate@example.com', fullName: 'Team Mate', password: 'Password1234!', role: 'operator' },
        },
      ];

      for (const reqSpec of sensitiveAttempts) {
        const res = await ctx.app.fetch(
          new Request(`https://test.worker-manager.local${reqSpec.path}`, {
            method: reqSpec.method,
            headers: authHeaders,
            body: reqSpec.body ? JSON.stringify(reqSpec.body) : undefined,
          }),
          ctx.env
        );
        expect(res.status, `Expected 403 EMAIL_VERIFICATION_REQUIRED on ${reqSpec.method} ${reqSpec.path}`).toBe(403);
        const body = (await res.json()) as { code?: string };
        expect(body.code).toBe('EMAIL_VERIFICATION_REQUIRED');
      }

      // Read-only D1 SELECT query does NOT fail with EMAIL_VERIFICATION_REQUIRED (allowed through verification check)
      ctx.env.fetchImpl = async () =>
        new Response(JSON.stringify({ success: true, result: [{ results: [{ ok: 1 }], success: true }] }));
      const readSqlRes = await ctx.app.fetch(
        new Request(`https://test.worker-manager.local/api/resources/${acctId}/d1/db-1/query`, {
          method: 'POST',
          headers: authHeaders,
          body: JSON.stringify({ sql: 'SELECT 1 AS ok' }),
        }),
        ctx.env
      );
      expect(readSqlRes.status).toBe(200);

      // Concurrent verify-email with the SAME verification token -> only 1 wins
      const [v1, v2] = await Promise.all([
        ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/auth/verify-email', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '192.0.2.20' },
            body: JSON.stringify({ token: rawVerifyToken }),
          }),
          ctx.env
        ),
        ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/auth/verify-email', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '192.0.2.21' },
            body: JSON.stringify({ token: rawVerifyToken }),
          }),
          ctx.env
        ),
      ]);
      expect([v1.status, v2.status].sort((a, b) => a - b)).toEqual([200, 400]);

      // Replay after verification -> 400 TOKEN_ALREADY_USED
      const vReplay = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/verify-email', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: rawVerifyToken }),
        }),
        ctx.env
      );
      expect(vReplay.status).toBe(400);

      // Now sensitive endpoints succeed (no longer blocked by EMAIL_VERIFICATION_REQUIRED)
      const projAfter = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/projects', {
          method: 'POST',
          headers: authHeaders,
          body: JSON.stringify({ name: 'Verified Project' }),
        }),
        ctx.env
      );
      expect(projAfter.status).toBe(201);

      // Provisioning a team member while email delivery is configured sends verification email to member
      ctx.env.fetchImpl = signResetLikeEmailCaptureMock(captured);
      captured.verifyToken = undefined;
      const teamRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/team/members', {
          method: 'POST',
          headers: authHeaders,
          body: JSON.stringify({
            email: 'new-member@example.com',
            fullName: 'New Member',
            password: 'MemberPassword123!',
            role: 'operator',
          }),
        }),
        ctx.env
      );
      expect(teamRes.status).toBe(201);
      const teamJson = (await teamRes.json()) as { emailVerificationSent?: boolean };
      expect(teamJson.emailVerificationSent).toBe(true);
      expect(captured.verifyToken).toBeTruthy();

      // Expired verification token fails with 400 TOKEN_EXPIRED
      const expiredVerTok = 'expired_email_verify_token_123456';
      await ctx.env.DB.prepare(
        `INSERT INTO email_verifications (id, user_id, email, token_hash, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
        .bind(
          generateUuid(),
          user.user.id,
          user.user.email,
          sha256Hex(expiredVerTok),
          new Date(Date.now() - 60_000).toISOString(),
          new Date(Date.now() - 120_000).toISOString()
        )
        .run();
      const expVerRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/verify-email', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: expiredVerTok }),
        }),
        ctx.env
      );
      expect(expVerRes.status).toBe(400);
      expect(((await expVerRes.json()) as { code?: string }).code).toBe('TOKEN_EXPIRED');
    });

    it('cleans up dangling verification tokens on delivery failure and preserves safe production admin recovery', async () => {
      // Email delivery failure during register cleans up dangling verification token & reports explicit flags
      const ctx = createTestEnv(async () => new Response('SMTP relay failure', { status: 502 }));
      ctx.env.EMAIL_WEBHOOK_URL = 'https://mailer.example.com/fail';
      cleanups.push(ctx.cleanup);

      const regFailEmailRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/register', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            email: 'mailfail@example.com',
            fullName: 'Mail Fail User',
            password: 'SuperSecurePassword123!',
            organizationName: 'MailFailOrg',
          }),
        }),
        ctx.env
      );
      expect(regFailEmailRes.status).toBe(201);
      const regBody = (await regFailEmailRes.json()) as {
        user: { id: string; organizationId: string };
        emailVerificationSent: boolean;
        emailDeliveryFailed?: boolean;
      };
      expect(regBody.emailVerificationSent).toBe(false);
      expect(regBody.emailDeliveryFailed).toBe(true);

      const evRows = await ctx.env.DB.prepare(
        `SELECT COUNT(*) AS cnt FROM email_verifications WHERE user_id = ?`
      )
        .bind(regBody.user.id)
        .first<{ cnt: number }>();
      expect(evRows?.cnt).toBe(0);

      // resend-verification with failing email delivery returns 502 and leaves no dangling token
      const sessionToken = extractSessionCookie(regFailEmailRes);
      const csrfRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/me', {
          headers: { Cookie: `wm_session=${sessionToken}` },
        }),
        ctx.env
      );
      const meJson = (await csrfRes.json()) as { csrfToken: string };
      const resendFailRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/resend-verification', {
          method: 'POST',
          headers: { Cookie: `wm_session=${sessionToken}`, 'X-CSRF-Token': meJson.csrfToken },
        }),
        ctx.env
      );
      expect(resendFailRes.status).toBe(502);
      const evAfterResend = await ctx.env.DB.prepare(
        `SELECT COUNT(*) AS cnt FROM email_verifications WHERE user_id = ?`
      )
        .bind(regBody.user.id)
        .first<{ cnt: number }>();
      expect(evAfterResend?.cnt).toBe(0);

      // Unconfigured production: allows org_admin sensitive recovery while blocking non-admin & delegation
      const prodCtx = createTestEnv();
      prodCtx.env.ENVIRONMENT = 'production';
      cleanups.push(prodCtx.cleanup);

      const prodAdmin = await registerTestUser(prodCtx.app, prodCtx.env, { email: 'prod-admin@example.com' });
      // Admin can create a project in unconfigured production (recovery mode)
      const adminProjRes = await prodCtx.app.fetch(
        new Request('https://test.worker-manager.local/api/projects', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${prodAdmin.sessionToken}`,
            'X-CSRF-Token': prodAdmin.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ name: 'Prod Recovery Proj' }),
        }),
        prodCtx.env
      );
      expect(adminProjRes.status).toBe(201);

      // Admin delegation (/api/team/members) is STILL blocked until email delivery & verification complete
      const adminDelegateRes = await prodCtx.app.fetch(
        new Request('https://test.worker-manager.local/api/team/members', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${prodAdmin.sessionToken}`,
            'X-CSRF-Token': prodAdmin.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            email: 'prod-op@example.com',
            fullName: 'Prod Op',
            password: 'OperatorPassword123!',
            role: 'operator',
          }),
        }),
        prodCtx.env
      );
      expect(adminDelegateRes.status).toBe(403);
    });
  });

  // =========================================================================
  // 6. Pass 6 Finding 1 — WebAuthn Credential Registration Proof Enforcement
  // =========================================================================
  describe('6. WebAuthn Credential Registration Proof Enforcement', () => {
    it('accepts valid none and packed self-attestation registrations and verifies stored COSE keys end-to-end', async () => {
      const ctx = createTestEnv();
      cleanups.push(ctx.cleanup);

      const user = await registerTestUser(ctx.app, ctx.env, { email: 'webauthn-proof@example.com' });
      const esKey = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
      const credPackedId = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));

      const optsRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/register-options', {
          method: 'POST',
          headers: { Cookie: `wm_session=${user.sessionToken}`, 'X-CSRF-Token': user.csrfToken },
        }),
        ctx.env
      );
      expect(optsRes.status).toBe(200);
      const opts = (await optsRes.json()) as { challenge: string; rp: { id: string } };

      // Register without supplying client publicKeySpki -> server extracts SPKI strictly from attestationObject
      const packedPayload = await createWebAuthnRegistrationPayload({
        keyPair: esKey,
        alg: 'ES256',
        credentialId: credPackedId,
        challenge: opts.challenge,
        rpId: opts.rp.id,
        fmt: 'packed',
        signCount: 7,
      });

      const regRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/register-verify', {
          method: 'POST',
          headers: {
            Cookie: `wm_session=${user.sessionToken}`,
            'X-CSRF-Token': user.csrfToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            attestationObject: packedPayload.attestationObject,
            clientDataJSON: packedPayload.clientDataJSON,
            deviceName: 'YubiKey Packed',
          }),
        }),
        ctx.env
      );
      expect(regRes.status).toBe(201);

      const stored = await ctx.env.DB.prepare(
        `SELECT credential_id, public_key_spki, algorithm, sign_count FROM webauthn_credentials WHERE user_id = ?`
      )
        .bind(user.user.id)
        .first<{ credential_id: string; public_key_spki: string; algorithm: number; sign_count: number }>();
      expect(stored?.credential_id).toBe(credPackedId);
      expect(stored?.algorithm).toBe(-7);
      expect(stored?.sign_count).toBe(7);
      const exportedSpki = toBase64Url(new Uint8Array(await crypto.subtle.exportKey('spki', esKey.publicKey)));
      expect(stored?.public_key_spki).toBe(exportedSpki);

      // Login using that enrolled passkey (signCount=8 > 7) proves stored extracted key works end-to-end
      const loginOptsRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/login-options', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: 'webauthn-proof@example.com' }),
        }),
        ctx.env
      );
      const loginOpts = (await loginOptsRes.json()) as { challenge: string; rpId: string };
      const assertion = await createWebAuthnAssertion({
        privateKey: esKey.privateKey,
        alg: 'ES256',
        challenge: loginOpts.challenge,
        rpId: loginOpts.rpId,
        signCount: 8,
      });
      const loginRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/passkeys/login-verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ credentialId: credPackedId, ...assertion }),
        }),
        ctx.env
      );
      expect(loginRes.status).toBe(200);
      expect(extractSessionCookie(loginRes)).toBeTruthy();
    });

    it('rejects missing attestationObject, forged keys, mismatches, bad flags, UV violations, malformed authData, unsupported algs, and concurrent registration races', async () => {
      const ctx = createTestEnv();
      cleanups.push(ctx.cleanup);

      const userA = await registerTestUser(ctx.app, ctx.env, { email: 'reg-hardening-a@example.com' });
      const userB = await registerTestUser(ctx.app, ctx.env, { email: 'reg-hardening-b@example.com' });

      const keyA = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
      const keyAttacker = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
      const spkiA = toBase64Url(new Uint8Array(await crypto.subtle.exportKey('spki', keyA.publicKey)));
      const forgedSpki = toBase64Url(new Uint8Array(await crypto.subtle.exportKey('spki', keyAttacker.publicKey)));
      const credId = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
      const otherCredId = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));

      const fetchRegOpts = async (u: typeof userA, body?: Record<string, unknown>) => {
        const res = await ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/auth/passkeys/register-options', {
            method: 'POST',
            headers: {
              Cookie: `wm_session=${u.sessionToken}`,
              'X-CSRF-Token': u.csrfToken,
              ...(body ? { 'Content-Type': 'application/json' } : {}),
            },
            body: body ? JSON.stringify(body) : undefined,
          }),
          ctx.env
        );
        expect(res.status).toBe(200);
        return (await res.json()) as { challenge: string; rp: { id: string } };
      };

      const postRegVerify = (u: typeof userA, payload: Record<string, unknown>) =>
        ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/auth/passkeys/register-verify', {
            method: 'POST',
            headers: {
              Cookie: `wm_session=${u.sessionToken}`,
              'X-CSRF-Token': u.csrfToken,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify(payload),
          }),
          ctx.env
        );

      const optsA = await fetchRegOpts(userA);
      const validPayload = await createWebAuthnRegistrationPayload({
        keyPair: keyA,
        alg: 'ES256',
        credentialId: credId,
        challenge: optsA.challenge,
        rpId: optsA.rp.id,
      });

      // 1. Missing authenticator registration data (raw publicKeySpki-only payload without attestationObject) -> 400
      const missingAttRes = await postRegVerify(userA, {
        credentialId: credId,
        publicKeySpki: forgedSpki,
        algorithm: -7,
        clientDataJSON: validPayload.clientDataJSON,
      });
      expect(missingAttRes.status).toBe(400);

      // 2. Forged / mismatched publicKeySpki alongside valid attestationObject -> 400
      const forgedPubRes = await postRegVerify(userA, {
        ...validPayload,
        publicKeySpki: forgedSpki,
      });
      expect(forgedPubRes.status).toBe(400);

      // 3. credentialId mismatch against attested credential data -> 400
      const credIdMismatchRes = await postRegVerify(userA, {
        ...validPayload,
        credentialId: otherCredId,
      });
      expect(credIdMismatchRes.status).toBe(400);

      // 4. Wrong challenge -> 400
      const wrongChallengePayload = await createWebAuthnRegistrationPayload({
        keyPair: keyA,
        alg: 'ES256',
        credentialId: credId,
        challenge: 'non_existent_challenge_value_12345',
        rpId: optsA.rp.id,
      });
      expect((await postRegVerify(userA, wrongChallengePayload)).status).toBe(400);

      // 5. Wrong origin -> 400
      const wrongOriginPayload = await createWebAuthnRegistrationPayload({
        keyPair: keyA,
        alg: 'ES256',
        credentialId: credId,
        challenge: optsA.challenge,
        rpId: optsA.rp.id,
        origin: 'https://phishing.example.com',
      });
      expect((await postRegVerify(userA, wrongOriginPayload)).status).toBe(400);

      // 6. Wrong RP ID hash -> 400
      const wrongRpPayload = await createWebAuthnRegistrationPayload({
        keyPair: keyA,
        alg: 'ES256',
        credentialId: credId,
        challenge: optsA.challenge,
        rpId: 'evil.rp.example.com',
      });
      expect((await postRegVerify(userA, wrongRpPayload)).status).toBe(400);

      // 7. Invalid user-presence flag (UP=0, flags=0x44) and missing AT flag (AT=0, flags=0x05) -> 400
      const noUpPayload = await createWebAuthnRegistrationPayload({
        keyPair: keyA,
        alg: 'ES256',
        credentialId: credId,
        challenge: optsA.challenge,
        rpId: optsA.rp.id,
        flags: 0x44,
      });
      expect((await postRegVerify(userA, noUpPayload)).status).toBe(400);

      const noAtPayload = await createWebAuthnRegistrationPayload({
        keyPair: keyA,
        alg: 'ES256',
        credentialId: credId,
        challenge: optsA.challenge,
        rpId: optsA.rp.id,
        flags: 0x05,
        omitCoseKey: true,
      });
      expect((await postRegVerify(userA, noAtPayload)).status).toBe(400);

      // 8. Invalid packed self-attestation signature -> 400
      const tamperedPackedPayload = await createWebAuthnRegistrationPayload({
        keyPair: keyA,
        alg: 'ES256',
        credentialId: credId,
        challenge: optsA.challenge,
        rpId: optsA.rp.id,
        fmt: 'packed',
        tamperPackedSig: true,
      });
      expect((await postRegVerify(userA, tamperedPackedPayload)).status).toBe(400);

      // 9. Malformed authenticator data / truncated CBOR / unexpected trailing bytes -> 400
      const malformedTrailingPayload = await createWebAuthnRegistrationPayload({
        keyPair: keyA,
        alg: 'ES256',
        credentialId: credId,
        challenge: optsA.challenge,
        rpId: optsA.rp.id,
        trailingBytes: new Uint8Array([0xde, 0xad, 0xbe, 0xef]),
      });
      expect((await postRegVerify(userA, malformedTrailingPayload)).status).toBe(400);

      const corruptAttPayload = {
        ...validPayload,
        attestationObject: toBase64Url(new Uint8Array([0xa1, 0x63, 0x66, 0x6d, 0x74])), // truncated CBOR
      };
      expect((await postRegVerify(userA, corruptAttPayload)).status).toBe(400);

      // 10. Unsupported algorithm (EdDSA / -8 in COSE key) -> 400
      const eddsaCoseMap = new Map<number, unknown>([
        [1, 1], // OKP
        [3, -8], // EdDSA
        [-1, 6], // Ed25519
        [-2, crypto.getRandomValues(new Uint8Array(32))],
      ]);
      const unsupportedAlgPayload = await createWebAuthnRegistrationPayload({
        keyPair: keyA,
        alg: 'ES256',
        credentialId: credId,
        challenge: optsA.challenge,
        rpId: optsA.rp.id,
        overrideCoseBytes: encodeTestCbor(eddsaCoseMap),
      });
      expect((await postRegVerify(userA, unsupportedAlgPayload)).status).toBe(400);

      // 11. Invalid user-verification flag (UV=0) when userVerification='required' -> 400
      const uvOpts = await fetchRegOpts(userA, { userVerification: 'required' });
      const uvZeroPayload = await createWebAuthnRegistrationPayload({
        keyPair: keyA,
        alg: 'ES256',
        credentialId: credId,
        challenge: uvOpts.challenge,
        rpId: uvOpts.rp.id,
        flags: 0x41, // UP=1, AT=1, UV=0
      });
      expect((await postRegVerify(userA, uvZeroPayload)).status).toBe(400);

      // Succeeds once UV=1 is set on authenticatorData flags
      const uvOnePayload = await createWebAuthnRegistrationPayload({
        keyPair: keyA,
        alg: 'ES256',
        credentialId: credId,
        challenge: uvOpts.challenge,
        rpId: uvOpts.rp.id,
        flags: 0x45, // UP=1, UV=1, AT=1
      });
      const uvPass = await postRegVerify(userA, {
        ...uvOnePayload,
        publicKeySpki: spkiA,
        algorithm: -7,
      });
      expect(uvPass.status).toBe(201);

      // 12. Wrong account binding: User B cannot use User A's challenge -> 400
      const optsA2 = await fetchRegOpts(userA);
      const wrongAcctPayload = await createWebAuthnRegistrationPayload({
        keyPair: keyAttacker,
        alg: 'ES256',
        credentialId: otherCredId,
        challenge: optsA2.challenge,
        rpId: optsA2.rp.id,
      });
      expect((await postRegVerify(userB, wrongAcctPayload)).status).toBe(400);

      // 13. Concurrent registration attempts on the SAME valid challenge -> only ONE succeeds (201) and ONE fails (400)
      const [conc1, conc2] = await Promise.all([
        postRegVerify(
          userA,
          await createWebAuthnRegistrationPayload({
            keyPair: keyAttacker,
            alg: 'ES256',
            credentialId: toBase64Url(crypto.getRandomValues(new Uint8Array(16))),
            challenge: optsA2.challenge,
            rpId: optsA2.rp.id,
          })
        ),
        postRegVerify(
          userA,
          await createWebAuthnRegistrationPayload({
            keyPair: keyAttacker,
            alg: 'ES256',
            credentialId: toBase64Url(crypto.getRandomValues(new Uint8Array(16))),
            challenge: optsA2.challenge,
            rpId: optsA2.rp.id,
          })
        ),
      ]);
      expect([conc1.status, conc2.status].sort((a, b) => a - b)).toEqual([201, 400]);

      // 14. Duplicate credential ID rejected -> 409
      const optsB = await fetchRegOpts(userB);
      const dupPayload = await createWebAuthnRegistrationPayload({
        keyPair: keyA,
        alg: 'ES256',
        credentialId: credId,
        challenge: optsB.challenge,
        rpId: optsB.rp.id,
      });
      expect((await postRegVerify(userB, dupPayload)).status).toBe(409);

      // 15. Challenge replay after successful registration -> 400
      const replayPayload = await createWebAuthnRegistrationPayload({
        keyPair: keyAttacker,
        alg: 'ES256',
        credentialId: toBase64Url(crypto.getRandomValues(new Uint8Array(16))),
        challenge: optsA2.challenge,
        rpId: optsA2.rp.id,
      });
      expect((await postRegVerify(userA, replayPayload)).status).toBe(400);
    });
  });

  // =========================================================================
  // 7. Pass 6 Finding 2 — Password-Reset Transactional Consistency
  // =========================================================================
  describe('7. Password-Reset Transactional Consistency', () => {
    it('prevents competing resets with different tokens from creating inconsistent account or token state', async () => {
      const ctx = createTestEnv();
      cleanups.push(ctx.cleanup);

      const user = await registerTestUser(ctx.app, ctx.env, { email: 'competing-reset@example.com' });
      const tok1 = 'competing_reset_token_one_' + toBase64Url(crypto.getRandomValues(new Uint8Array(12)));
      const tok2 = 'competing_reset_token_two_' + toBase64Url(crypto.getRandomValues(new Uint8Array(12)));
      const id1 = generateUuid();
      const id2 = generateUuid();
      const nowIso = new Date().toISOString();
      const expIso = new Date(Date.now() + 30 * 60_000).toISOString();

      await ctx.env.DB.batch([
        ctx.env.DB.prepare(
          `INSERT INTO password_resets (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)`
        ).bind(id1, user.user.id, sha256Hex(tok1), expIso, nowIso),
        ctx.env.DB.prepare(
          `INSERT INTO password_resets (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)`
        ).bind(id2, user.user.id, sha256Hex(tok2), expIso, nowIso),
      ]);

      const [res1, res2] = await Promise.all([
        ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/auth/reset-password', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '198.51.100.51' },
            body: JSON.stringify({ token: tok1, newPassword: 'WinningCompetingPassword1!' }),
          }),
          ctx.env
        ),
        ctx.app.fetch(
          new Request('https://test.worker-manager.local/api/auth/reset-password', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '198.51.100.52' },
            body: JSON.stringify({ token: tok2, newPassword: 'LosingCompetingPassword2!' }),
          }),
          ctx.env
        ),
      ]);

      expect([res1.status, res2.status].sort((a, b) => a - b)).toEqual([200, 400]);

      const winnerPw = res1.status === 200 ? 'WinningCompetingPassword1!' : 'LosingCompetingPassword2!';
      const loserPw = res1.status === 200 ? 'LosingCompetingPassword2!' : 'WinningCompetingPassword1!';
      const losingToken = res1.status === 200 ? tok2 : tok1;

      // Active sessions revoked
      const postMe = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/me', {
          headers: { Cookie: `wm_session=${user.sessionToken}` },
        }),
        ctx.env
      );
      expect(postMe.status).toBe(401);

      // Losing token cannot later hijack/override password either
      const lateRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/reset-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: losingToken, newPassword: 'HijackAfterCompetition3!' }),
        }),
        ctx.env
      );
      expect(lateRes.status).toBe(400);

      // Only winning password authenticates
      const winLogin = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: 'competing-reset@example.com', password: winnerPw }),
        }),
        ctx.env
      );
      expect(winLogin.status).toBe(200);

      const loseLogin = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: 'competing-reset@example.com', password: loserPw }),
        }),
        ctx.env
      );
      expect(loseLogin.status).toBe(401);
    });

    it('does NOT consume reset token or revoke sessions when conditional password update affects zero rows', async () => {
      const ctx = createTestEnv();
      cleanups.push(ctx.cleanup);

      const user = await registerTestUser(ctx.app, ctx.env, { email: 'zero-rows-reset@example.com' });
      const rawToken = 'zero_row_guard_reset_token_' + toBase64Url(crypto.getRandomValues(new Uint8Array(10)));
      const resetId = generateUuid();
      const nowIso = new Date().toISOString();
      const expIso = new Date(Date.now() + 30 * 60_000).toISOString();

      await ctx.env.DB.prepare(
        `INSERT INTO password_resets (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)`
      )
        .bind(resetId, user.user.id, sha256Hex(rawToken), expIso, nowIso)
        .run();

      // Simulate a concurrent password change occurring between the initial SELECT and batch() execution
      // by mutating users.password_hash right when DB.batch() is invoked for the reset.
      const realDb = ctx.env.DB;
      let simulatedRaceInjected = false;
      const racingDb: typeof realDb = {
        prepare: (q: string) => realDb.prepare(q),
        exec: (q: string) => realDb.exec(q),
        batch: async <T = unknown>(stmts: Parameters<typeof realDb.batch>[0]) => {
          if (!simulatedRaceInjected) {
            simulatedRaceInjected = true;
            await realDb
              .prepare(`UPDATE users SET password_hash = ? WHERE id = ?`)
              .bind('concurrently_rotated_hash_sentinel', user.user.id)
              .run();
          }
          return realDb.batch<T>(stmts);
        },
      };

      const raceRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/reset-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: rawToken, newPassword: 'ShouldNotApplyPassword123!' }),
        }),
        { ...ctx.env, DB: racingDb }
      );
      expect(raceRes.status).toBe(400);

      // CRITICAL INVARIANT: Reset token MUST remain unconsumed (used_at IS NULL),
      // user password must not have changed to ShouldNotApplyPassword123!,
      // and active sessions MUST NOT be revoked on failed reset!
      const tokenState = await realDb
        .prepare(`SELECT used_at FROM password_resets WHERE id = ?`)
        .bind(resetId)
        .first<{ used_at: string | null }>();
      expect(tokenState?.used_at).toBeNull();

      const userRow = await realDb
        .prepare(`SELECT password_hash FROM users WHERE id = ?`)
        .bind(user.user.id)
        .first<{ password_hash: string }>();
      expect(userRow?.password_hash).toBe('concurrently_rotated_hash_sentinel');

      const sessionRow = await realDb
        .prepare(`SELECT revoked_at FROM sessions WHERE user_id = ?`)
        .bind(user.user.id)
        .first<{ revoked_at: string | null }>();
      expect(sessionRow?.revoked_at).toBeNull();
    });

    it('rolls back password update cleanly and preserves token and sessions if a database failure occurs during reset', async () => {
      const ctx = createTestEnv();
      cleanups.push(ctx.cleanup);

      const user = await registerTestUser(ctx.app, ctx.env, { email: 'db-fail-reset@example.com' });
      const rawToken = 'db_failure_rollback_token_' + toBase64Url(crypto.getRandomValues(new Uint8Array(10)));
      const resetId = generateUuid();
      const nowIso = new Date().toISOString();
      const expIso = new Date(Date.now() + 30 * 60_000).toISOString();

      await ctx.env.DB.prepare(
        `INSERT INTO password_resets (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)`
      )
        .bind(resetId, user.user.id, sha256Hex(rawToken), expIso, nowIso)
        .run();

      // Inject a SQLite trigger that raises ABORT on Statement 2 (password_resets UPDATE)
      // AFTER Statement 1 (users UPDATE) has already modified users.password_hash in the tx.
      await ctx.env.DB.exec(
        `CREATE TRIGGER fail_password_reset_consume BEFORE UPDATE ON password_resets
         BEGIN
           SELECT RAISE(ABORT, 'Simulated D1 write failure on token consumption');
         END;`
      );

      const failRes = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/reset-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: rawToken, newPassword: 'RolledBackPassword123!' }),
        }),
        ctx.env
      );
      expect(failRes.status).toBe(500);

      // Remove failing trigger and verify complete rollback invariants:
      await ctx.env.DB.exec(`DROP TRIGGER fail_password_reset_consume`);

      // 1) Token remained unconsumed
      const resetRow = await ctx.env.DB.prepare(`SELECT used_at FROM password_resets WHERE id = ?`)
        .bind(resetId)
        .first<{ used_at: string | null }>();
      expect(resetRow?.used_at).toBeNull();

      // 2) Active session NOT revoked
      const meAfterFail = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/me', {
          headers: { Cookie: `wm_session=${user.sessionToken}` },
        }),
        ctx.env
      );
      expect(meAfterFail.status).toBe(200);

      // 3) Password rolled back to original (RolledBackPassword123! fails; original password works)
      const rolledBackAttempt = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: 'db-fail-reset@example.com', password: 'RolledBackPassword123!' }),
        }),
        ctx.env
      );
      expect(rolledBackAttempt.status).toBe(401);

      const originalLogin = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: 'db-fail-reset@example.com', password: 'SuperSecurePassword123!' }),
        }),
        ctx.env
      );
      expect(originalLogin.status).toBe(200);

      // 4) After DB recovers, the uncorrupted token still works cleanly
      const recoveryReset = await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/reset-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: rawToken, newPassword: 'RecoveredNewPassword123!' }),
        }),
        ctx.env
      );
      expect(recoveryReset.status).toBe(200);
    });
  });
});
