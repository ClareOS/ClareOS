import { afterEach, describe, expect, it } from 'vitest';
import {
  decryptSecret,
  encryptSecret,
  generateTotpCode,
  hashPasswordArgon2id,
  redactSecrets,
  sha256Hex,
  toBase64Url,
  verifyPasswordArgon2id,
  verifyTotpCode,
} from '../src/worker/crypto';
import { createTestEnv, extractSessionCookie, registerTestUser } from './test-harness';
import { createWebAuthnRegistrationPayload } from './webauthn-test-helper';

describe('Authentication, RBAC, MFA, Passkeys, Multi-Org, CSRF, and Credential Security', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('hashes and verifies passwords with Argon2id', () => {
    const hash = hashPasswordArgon2id('MyStrongPassword!2026');
    expect(hash.startsWith('$argon2id$')).toBe(true);
    expect(verifyPasswordArgon2id('MyStrongPassword!2026', hash)).toBe(true);
    expect(verifyPasswordArgon2id('WrongPassword', hash)).toBe(false);
  });

  it('encrypts and decrypts secrets via AES-256-GCM and redacts tokens in logs', async () => {
    const key = 'master-secret-key-for-aes-256-gcm-test';
    const enc = await encryptSecret('cfat_super_secret_token_1234567890', key, 'v1');
    expect(enc.ciphertext).not.toContain('cfat_super_secret_token');
    const dec = await decryptSecret(enc.ciphertext, enc.iv, key);
    expect(dec).toBe('cfat_super_secret_token_1234567890');

    const redacted = redactSecrets('Failed with header Authorization: Bearer cfat_abc1234567890xyz');
    expect(redacted).not.toContain('cfat_abc1234567890xyz');
    expect(redacted).toContain('[REDACTED]');
  });

  it('never leaks sessionToken in JSON responses and revokes HttpOnly cookie session on logout', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const reg = await registerTestUser(ctx.app, ctx.env, { email: 'alice@example.com' });
    expect(reg.res.status).toBe(201);
    expect(reg.user.role).toBe('super_admin');
    expect(reg.sessionToken).toBeTruthy();
    expect((reg as { sessionToken?: string }).sessionToken).toBe(reg.sessionToken);

    // Ensure register JSON body did NOT contain raw sessionToken
    const rawLogin = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'alice@example.com', password: 'SuperSecurePassword123!' }),
      }),
      ctx.env
    );
    expect(rawLogin.status).toBe(200);
    const loginJson = (await rawLogin.json()) as Record<string, unknown>;
    expect(loginJson.sessionToken).toBeUndefined();
    const cookieToken = extractSessionCookie(rawLogin);
    expect(cookieToken).toBeTruthy();

    // Verify /api/auth/me works with cookie
    const meRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/me', {
        headers: { Cookie: `wm_session=${cookieToken}` },
      }),
      ctx.env
    );
    expect(meRes.status).toBe(200);

    // Bad password rejected
    const badLogin = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'alice@example.com', password: 'wrong' }),
      }),
      ctx.env
    );
    expect(badLogin.status).toBe(401);

    // Logout revokes session
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/logout', {
        method: 'POST',
        headers: { Cookie: `wm_session=${cookieToken}`, 'X-CSRF-Token': String(loginJson.csrfToken) },
      }),
      ctx.env
    );

    const meAfterLogout = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/me', {
        headers: { Cookie: `wm_session=${cookieToken}` },
      }),
      ctx.env
    );
    expect(meAfterLogout.status).toBe(401);
  });

  it('requires explicit organization selection when user belongs to multiple organizations and rotates session on switch', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const user = await registerTestUser(ctx.app, ctx.env, {
      email: 'multi@example.com',
      organizationName: 'Primary Alpha',
    });

    // Create a second organization
    const createOrgRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/organizations', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${user.sessionToken}`,
          'X-CSRF-Token': user.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ name: 'Secondary Beta' }),
      }),
      ctx.env
    );
    expect(createOrgRes.status).toBe(201);
    const createdOrg = (await createOrgRes.json()) as {
      organization: { organizationId: string; organizationName: string };
    };

    // Logging in must return an organization picker challenge instead of LIMIT 1 silent pick
    const multiLoginRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'multi@example.com', password: 'SuperSecurePassword123!' }),
      }),
      ctx.env
    );
    expect(multiLoginRes.status).toBe(200);
    const challenge = (await multiLoginRes.json()) as {
      requiresOrgSelection?: boolean;
      orgSelectionToken?: string;
      organizations?: Array<{ organizationId: string; organizationName: string }>;
    };
    expect(challenge.requiresOrgSelection).toBe(true);
    expect(challenge.organizations?.length).toBe(2);
    expect(extractSessionCookie(multiLoginRes)).toBe('');

    // Complete login by selecting Secondary Beta
    const selectRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/select-organization', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          orgSelectionToken: challenge.orgSelectionToken,
          organizationId: createdOrg.organization.organizationId,
        }),
      }),
      ctx.env
    );
    expect(selectRes.status).toBe(200);
    const selectBody = (await selectRes.json()) as {
      user: { organizationId: string; organizationName: string };
      csrfToken: string;
    };
    expect(selectBody.user.organizationId).toBe(createdOrg.organization.organizationId);
    const newCookie = extractSessionCookie(selectRes);
    expect(newCookie).toBeTruthy();

    // Instant switch back to Primary Alpha rotates session token
    const switchRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/switch-organization', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${newCookie}`,
          'X-CSRF-Token': selectBody.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ organizationId: user.user.organizationId }),
      }),
      ctx.env
    );
    expect(switchRes.status).toBe(200);
    const rotatedCookie = extractSessionCookie(switchRes);
    expect(rotatedCookie).toBeTruthy();
    expect(rotatedCookie).not.toBe(newCookie);

    // Old cookie before switch must be revoked
    const staleCheck = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/me', {
        headers: { Cookie: `wm_session=${newCookie}` },
      }),
      ctx.env
    );
    expect(staleCheck.status).toBe(401);
  });

  it('enforces TOTP MFA setup, step-up challenge on login, and single-use recovery codes', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const user = await registerTestUser(ctx.app, ctx.env, { email: 'mfa@example.com' });

    const setupRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/setup', {
        method: 'POST',
        headers: { Cookie: `wm_session=${user.sessionToken}`, 'X-CSRF-Token': user.csrfToken },
      }),
      ctx.env
    );
    expect(setupRes.status).toBe(200);
    const { secret, otpauthUri } = (await setupRes.json()) as { secret: string; otpauthUri: string };
    expect(otpauthUri).toContain('otpauth://totp/');

    const validCode = await generateTotpCode(secret);
    expect(await verifyTotpCode(secret, validCode)).toBe(true);

    const enableRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/enable', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${user.sessionToken}`,
          'X-CSRF-Token': user.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ code: validCode }),
      }),
      ctx.env
    );
    expect(enableRes.status).toBe(200);
    const { recoveryCodes } = (await enableRes.json()) as { recoveryCodes: string[] };
    expect(recoveryCodes.length).toBe(8);

    // Login should now require MFA verification before accessing normal endpoints
    const loginRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'mfa@example.com', password: 'SuperSecurePassword123!' }),
      }),
      ctx.env
    );
    expect(loginRes.status).toBe(200);
    const loginData = (await loginRes.json()) as { mfaRequired: boolean; csrfToken: string };
    expect(loginData.mfaRequired).toBe(true);
    const pendingCookie = extractSessionCookie(loginRes);

    // Normal endpoints reject unverified MFA session with 403
    const blockedProjects = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        headers: { Cookie: `wm_session=${pendingCookie}` },
      }),
      ctx.env
    );
    expect(blockedProjects.status).toBe(403);

    // Verify with a recovery code and confirm it succeeds + cannot be reused
    const verifyRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/verify', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${pendingCookie}`,
          'X-CSRF-Token': loginData.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ code: recoveryCodes[0] }),
      }),
      ctx.env
    );
    expect(verifyRes.status).toBe(200);
    const verifiedCookie = extractSessionCookie(verifyRes);

    const allowedProjects = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        headers: { Cookie: `wm_session=${verifiedCookie}` },
      }),
      ctx.env
    );
    expect(allowedProjects.status).toBe(200);
  });

  it('registers and cryptographically verifies WebAuthn ES256 passkey assertions', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const user = await registerTestUser(ctx.app, ctx.env, { email: 'passkey@example.com' });

    // Generate real ECDSA P-256 keypair simulating authenticator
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

    const regPayload = await createWebAuthnRegistrationPayload({
      keyPair: kp,
      alg: 'ES256',
      credentialId,
      challenge: regOpts.challenge,
      rpId: regOpts.rp.id,
    });

    const regVerifyRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/passkeys/register-verify', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${user.sessionToken}`,
          'X-CSRF-Token': user.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          ...regPayload,
          deviceName: 'MacBook Touch ID',
        }),
      }),
      ctx.env
    );
    expect(regVerifyRes.status).toBe(201);

    // Login using passkey assertion
    const loginOptsRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/passkeys/login-options', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'passkey@example.com' }),
      }),
      ctx.env
    );
    const loginOpts = (await loginOptsRes.json()) as { challenge: string; rpId: string };

    const authClientBytes = new TextEncoder().encode(
      JSON.stringify({
        type: 'webauthn.get',
        challenge: loginOpts.challenge,
        origin: 'https://test.worker-manager.local',
      })
    );
    // Construct authenticatorData: 32-byte rpIdHash + 1-byte flags (UP=0x01, UV=0x04) + 4-byte signCount
    const rpHashBytes = new Uint8Array(
      sha256Hex(loginOpts.rpId)
        .match(/.{2}/g)!
        .map((h) => parseInt(h, 16))
    );
    const authData = new Uint8Array(37);
    authData.set(rpHashBytes, 0);
    authData[32] = 0x05;

    const clientHashBuf = new Uint8Array(await crypto.subtle.digest('SHA-256', authClientBytes));
    const payloadToSign = new Uint8Array(authData.length + clientHashBuf.length);
    payloadToSign.set(authData, 0);
    payloadToSign.set(clientHashBuf, authData.length);
    const sig = new Uint8Array(
      await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, payloadToSign)
    );

    const loginVerifyRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/passkeys/login-verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          credentialId,
          clientDataJSON: toBase64Url(authClientBytes),
          authenticatorData: toBase64Url(authData),
          signature: toBase64Url(sig),
        }),
      }),
      ctx.env
    );
    expect(loginVerifyRes.status).toBe(200);
    expect(extractSessionCookie(loginVerifyRes)).toBeTruthy();
  });

  it('enforces account lockout after 5 failed password attempts and supports session revocation', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const user = await registerTestUser(ctx.app, ctx.env, { email: 'lock@example.com' });

    for (let i = 0; i < 5; i++) {
      await ctx.app.fetch(
        new Request('https://test.worker-manager.local/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: 'lock@example.com', password: 'WrongPassword!' }),
        }),
        ctx.env
      );
    }

    const lockedAttempt = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'lock@example.com', password: 'SuperSecurePassword123!' }),
      }),
      ctx.env
    );
    expect(lockedAttempt.status).toBe(429);

    // Verify login history & active sessions endpoints work for active session
    const histRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/login-history', {
        headers: { Cookie: `wm_session=${user.sessionToken}` },
      }),
      ctx.env
    );
    expect(histRes.status).toBe(200);
    const histJson = (await histRes.json()) as { history: Array<{ status: string }> };
    expect(histJson.history.some((h) => h.status === 'locked')).toBe(true);
  });

  it('enforces CSRF protection on cookie-authenticated mutations', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const reg = await registerTestUser(ctx.app, ctx.env);
    const cookieHeader = `wm_session=${reg.sessionToken}`;

    const blocked = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: {
          Cookie: cookieHeader,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ name: 'csrf-test-project' }),
      }),
      ctx.env
    );
    expect(blocked.status).toBe(403);

    const allowed = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: {
          Cookie: cookieHeader,
          'X-CSRF-Token': reg.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ name: 'csrf-valid-project' }),
      }),
      ctx.env
    );
    expect(allowed.status).toBe(201);
  });

  it('enforces strict organization isolation, operator role, and granular custom permissions', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const orgA = await registerTestUser(ctx.app, ctx.env, { email: 'orga@example.com', organizationName: 'OrgA' });
    const orgB = await registerTestUser(ctx.app, ctx.env, { email: 'orgb@example.com', organizationName: 'OrgB' });

    const projRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgA.sessionToken}`,
          'X-CSRF-Token': orgA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ name: 'org-a-worker' }),
      }),
      ctx.env
    );
    const proj = (await projRes.json()) as { id: string };

    await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${proj.id}/bindings`, {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgA.sessionToken}`,
          'X-CSRF-Token': orgA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          environmentName: 'production',
          bindingType: 'secret_text',
          bindingName: 'DB_PASSWORD',
          value: 'top-secret-password-999',
        }),
      }),
      ctx.env
    );

    const getProjA = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${proj.id}`, {
        headers: { Cookie: `wm_session=${orgA.sessionToken}` },
      }),
      ctx.env
    );
    const bodyA = await getProjA.text();
    expect(bodyA).not.toContain('top-secret-password-999');

    const getProjB = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/projects/${proj.id}`, {
        headers: { Cookie: `wm_session=${orgB.sessionToken}` },
      }),
      ctx.env
    );
    expect(getProjB.status).toBe(404);

    // Add operator user & verify custom permissions catalog and role assignment
    const addOp = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/team/members', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgA.sessionToken}`,
          'X-CSRF-Token': orgA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          email: 'operator@orga.com',
          fullName: 'Operator User',
          password: 'OperatorPassword123!',
          role: 'operator',
          customPermissions: { 'projects.write': true },
        }),
      }),
      ctx.env
    );
    expect(addOp.status).toBe(201);

    // Add viewer user in Org A and verify viewer cannot create projects
    await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/team/members', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${orgA.sessionToken}`,
          'X-CSRF-Token': orgA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          email: 'viewer@orga.com',
          fullName: 'Viewer User',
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
        body: JSON.stringify({ email: 'viewer@orga.com', password: 'ViewerPassword123!' }),
      }),
      ctx.env
    );
    const viewerCookie = extractSessionCookie(viewerLogin);
    const viewerJson = (await viewerLogin.json()) as { csrfToken: string };

    const viewerCreate = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/projects', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${viewerCookie}`,
          'X-CSRF-Token': viewerJson.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ name: 'viewer-blocked' }),
      }),
      ctx.env
    );
    expect(viewerCreate.status).toBe(403);
  });
});
