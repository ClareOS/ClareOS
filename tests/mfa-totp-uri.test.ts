import { afterEach, describe, expect, it } from 'vitest';
import { validateTotpProvisioningUri } from '../src/lib/totp-uri';
import { buildTotpUri, generateTotpCode, generateTotpSecret, verifyTotpCode } from '../src/worker/crypto';
import { createTestEnv, registerTestUser } from './test-harness';

describe('TOTP Provisioning URI & Backend MFA Enrollment', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('builds standards-compliant otpauth://totp/ URIs with a literal colon separator', () => {
    const secret = 'JBSWY3DPEHPK3PXP';
    const uri = buildTotpUri(secret, 'wendoro.desk@gmail.com', 'ClareOS');

    expect(uri).toBe(
      'otpauth://totp/ClareOS:wendoro.desk%40gmail.com?secret=JBSWY3DPEHPK3PXP&issuer=ClareOS&algorithm=SHA1&digits=6&period=30'
    );
    expect(uri.startsWith('otpauth://totp/')).toBe(true);

    const [pathPart] = uri.split('?');
    expect(pathPart).toBe('otpauth://totp/ClareOS:wendoro.desk%40gmail.com');
    expect(pathPart).not.toContain('%3A');

    const parsed = new URL(uri);
    expect(parsed.protocol).toBe('otpauth:');
    expect(parsed.hostname).toBe('totp');
    expect(parsed.searchParams.get('secret')).toBe(secret);
    expect(parsed.searchParams.get('issuer')).toBe('ClareOS');
    expect(parsed.searchParams.get('algorithm')).toBe('SHA1');
    expect(parsed.searchParams.get('digits')).toBe('6');
    expect(parsed.searchParams.get('period')).toBe('30');
  });

  it('normalizes and encodes email addresses while preserving the literal colon separator', () => {
    const secret = generateTotpSecret();
    const uri = buildTotpUri(secret, '  Wendoro.Desk+ops@GMAIL.COM  ', 'ClareOS');

    expect(uri.startsWith('otpauth://totp/ClareOS:wendoro.desk%2Bops%40gmail.com?')).toBe(true);
    const [pathPart] = uri.split('?');
    expect(pathPart).not.toContain('%3A');

    const validated = validateTotpProvisioningUri(uri);
    expect(validated.valid).toBe(true);
    if (validated.valid) {
      expect(validated.issuer).toBe('ClareOS');
      expect(validated.account).toBe('wendoro.desk+ops@gmail.com');
      expect(validated.algorithm).toBe('SHA1');
      expect(validated.digits).toBe('6');
      expect(validated.period).toBe('30');
    }
  });

  it('rejects malformed provisioning URIs including %3A-encoded separators', () => {
    const encodedColon =
      'otpauth://totp/ClareOS%3Awendoro.desk%40gmail.com?secret=JBSWY3DPEHPK3PXP&issuer=ClareOS&algorithm=SHA1&digits=6&period=30';
    expect(validateTotpProvisioningUri(encodedColon).valid).toBe(false);
    expect(validateTotpProvisioningUri('').valid).toBe(false);
    expect(validateTotpProvisioningUri('https://example.com').valid).toBe(false);
    expect(validateTotpProvisioningUri('otpauth://hotp/ClareOS:user%40example.com?secret=JBSWY3DPEHPK3PXP').valid).toBe(
      false
    );
    expect(validateTotpProvisioningUri('otpauth://totp/ClareOS:user%40example.com?issuer=ClareOS').valid).toBe(false);
    expect(validateTotpProvisioningUri('otpauth://totp/ClareOS:user%40example.com?secret=NOT_BASE32!').valid).toBe(
      false
    );
  });

  it('completes /api/auth/mfa/setup -> QR URI secret extraction -> /api/auth/mfa/enable and enforces invalid/expired failures', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const user = await registerTestUser(ctx.app, ctx.env, { email: 'wendoro.desk@gmail.com' });

    const setupRes1 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/setup', {
        method: 'POST',
        headers: { Cookie: `wm_session=${user.sessionToken}`, 'X-CSRF-Token': user.csrfToken },
      }),
      ctx.env
    );
    expect(setupRes1.status).toBe(200);
    const setup1 = (await setupRes1.json()) as {
      secret: string;
      otpauthUri: string;
      issuer: string;
      account: string;
    };

    expect(setup1.issuer).toBe('ClareOS');
    expect(setup1.account).toBe('wendoro.desk@gmail.com');
    expect(setup1.otpauthUri).toBe(
      `otpauth://totp/ClareOS:wendoro.desk%40gmail.com?secret=${setup1.secret}&issuer=ClareOS&algorithm=SHA1&digits=6&period=30`
    );
    expect(validateTotpProvisioningUri(setup1.otpauthUri).valid).toBe(true);

    // Re-running setup issues a new secret (never reuses a previously exposed secret)
    const setupRes2 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/setup', {
        method: 'POST',
        headers: { Cookie: `wm_session=${user.sessionToken}`, 'X-CSRF-Token': user.csrfToken },
      }),
      ctx.env
    );
    expect(setupRes2.status).toBe(200);
    const setup2 = (await setupRes2.json()) as { secret: string; otpauthUri: string };
    expect(setup2.secret).not.toBe(setup1.secret);

    // Simulate authenticator app scanning otpauthUri and computing 6-digit TOTP code
    const scannedUrl = new URL(setup2.otpauthUri);
    const scannedSecret = scannedUrl.searchParams.get('secret')!;
    expect(scannedSecret).toBe(setup2.secret);
    const validCode = await generateTotpCode(scannedSecret);
    expect(await verifyTotpCode(setup2.secret, validCode)).toBe(true);

    // Invalid TOTP code does not activate MFA
    const badEnableRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/enable', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${user.sessionToken}`,
          'X-CSRF-Token': user.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ code: validCode === '000000' ? '111111' : '000000' }),
      }),
      ctx.env
    );
    expect(badEnableRes.status).toBe(400);
    const stillDisabled = await ctx.env.DB.prepare(`SELECT mfa_enabled FROM users WHERE id = ?`)
      .bind(user.user.id)
      .first<{ mfa_enabled: number }>();
    expect(stillDisabled?.mfa_enabled).toBe(0);

    // Expired pending enrollment cannot activate MFA
    await ctx.env.APP_KV.delete(`mfa_pending:${user.user.id}`);
    const expiredEnableRes = await ctx.app.fetch(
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
    expect(expiredEnableRes.status).toBe(400);
    const expiredBody = (await expiredEnableRes.json()) as { error: string };
    expect(expiredBody.error).toMatch(/expired/i);

    // Re-initialize and activate with scanned URI secret
    const setupRes3 = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/setup', {
        method: 'POST',
        headers: { Cookie: `wm_session=${user.sessionToken}`, 'X-CSRF-Token': user.csrfToken },
      }),
      ctx.env
    );
    const setup3 = (await setupRes3.json()) as { secret: string; otpauthUri: string };
    const finalSecret = new URL(setup3.otpauthUri).searchParams.get('secret')!;
    const finalCode = await generateTotpCode(finalSecret);

    const okEnableRes = await ctx.app.fetch(
      new Request('https://test.worker-manager.local/api/auth/mfa/enable', {
        method: 'POST',
        headers: {
          Cookie: `wm_session=${user.sessionToken}`,
          'X-CSRF-Token': user.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ code: finalCode }),
      }),
      ctx.env
    );
    expect(okEnableRes.status).toBe(200);
    const enabledJson = (await okEnableRes.json()) as { enabled: boolean; recoveryCodes: string[] };
    expect(enabledJson.enabled).toBe(true);
    expect(enabledJson.recoveryCodes).toHaveLength(8);
  });
});
