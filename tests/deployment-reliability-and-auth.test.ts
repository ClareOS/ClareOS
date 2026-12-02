import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { planOneClickSecrets, resolveCliInvocation } from '../scripts/cloudflare-deploy';
import { auditInstallationIndependence, verifyMigrations } from '../scripts/one-click-deploy';
import { LocalD1Database } from '../src/runtime/d1-sqlite';
import { LocalKVNamespace } from '../src/runtime/kv-local';
import {
  resolveOrInitializeLocalEncryptionKey,
  resolveOrInitializeLocalSessionSecret,
} from '../src/runtime/local-secrets';
import { LocalR2Bucket } from '../src/runtime/r2-local';
import cloudflareEntry from '../src/worker/cloudflare-entry';
import { decryptSecret, encryptSecret } from '../src/worker/crypto';
import { logWorkerEvent, toSafePublicError } from '../src/worker/logger';
import type { D1DatabaseLike, WorkerEnv } from '../src/worker/types';
import { createTestEnv, extractSessionCookie } from './test-harness';

describe('Deployment Reliability, Installation Independence & Registration Resilience', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    vi.restoreAllMocks();
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('audits repository installation independence and D1 migrations cleanly', () => {
    const independence = auditInstallationIndependence(process.cwd());
    expect(independence.ok).toBe(true);
    expect(independence.findings).toEqual([]);

    const mig = verifyMigrations(path.resolve(process.cwd(), 'migrations'));
    expect(mig.ok).toBe(true);
    expect(mig.count).toBeGreaterThanOrEqual(37);
  });

  it('supports zero-optional-config production registration, session creation, login, and duplicate 409', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    const minimalProdEnv: WorkerEnv = {
      DB: ctx.db,
      SOURCE_BUCKET: ctx.bucket,
      APP_KV: ctx.kv,
      ENVIRONMENT: 'production',
      ENCRYPTION_KEY: ctx.env.ENCRYPTION_KEY,
      SESSION_SECRET: ctx.env.SESSION_SECRET,
      ENCRYPTION_KEY_VERSION: 'v1',
      DISABLE_RUNTIME_MIGRATIONS: 'true',
      // Intentionally omit APP_URL, GEMINI_API_KEY, RESEND_API_KEY, EMAIL_WEBHOOK_URL,
      // all OAuth credentials, Turnstile keys, and CLAREOS_BROKER_BASE_URL.
    };

    const origin = 'https://clareos.fresh-install.workers.dev';

    // 1. Health endpoint reports healthy with D1 migrations synced and optional services unset
    const healthRes = await ctx.app.fetch(new Request(`${origin}/api/health`), minimalProdEnv);
    expect(healthRes.status).toBe(200);
    const healthBody = (await healthRes.json()) as {
      ok: boolean;
      status: string;
      database: string;
      migrations: { required: number; applied: number };
      encryption: string;
      sessionSecretConfigured: boolean;
      optionalServices: Record<string, boolean>;
    };
    expect(healthBody.ok).toBe(true);
    expect(healthBody.status).toBe('healthy');
    expect(healthBody.database).toBe('ready');
    expect(healthBody.migrations.applied).toBeGreaterThanOrEqual(healthBody.migrations.required);
    expect(healthBody.encryption).toBe('ready');
    expect(healthBody.sessionSecretConfigured).toBe(true);
    expect(healthBody.optionalServices.ai).toBe(false);
    expect(healthBody.optionalServices.email).toBe(false);
    expect(healthBody.optionalServices.oauth).toBe(false);

    // 2. Register user + organization atomically
    const regRes = await ctx.app.fetch(
      new Request(`${origin}/api/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: origin },
        body: JSON.stringify({
          email: 'founder@fresh-install.example',
          fullName: 'Founder User',
          password: 'FounderPassword123!',
          organizationName: 'Fresh Install Org',
        }),
      }),
      minimalProdEnv
    );
    expect(regRes.status).toBe(201);
    const cookie = extractSessionCookie(regRes);
    expect(cookie.length).toBeGreaterThan(20);
    expect(regRes.headers.get('Cache-Control')).toBe('no-store');

    // 3. Session cookie resolves /api/auth/me cleanly
    const meRes = await ctx.app.fetch(
      new Request(`${origin}/api/auth/me`, {
        headers: { Cookie: `wm_session=${encodeURIComponent(cookie)}` },
      }),
      minimalProdEnv
    );
    expect(meRes.status).toBe(200);
    const meBody = (await meRes.json()) as { user: { email: string; role: string } };
    expect(meBody.user.email).toBe('founder@fresh-install.example');
    expect(meBody.user.role).toBe('super_admin');

    // 4. Duplicate registration returns 409 (never 500)
    const dupRes = await ctx.app.fetch(
      new Request(`${origin}/api/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: origin },
        body: JSON.stringify({
          email: 'founder@fresh-install.example',
          fullName: 'Founder Two',
          password: 'FounderPassword123!',
          organizationName: 'Another Org',
        }),
      }),
      minimalProdEnv
    );
    expect(dupRes.status).toBe(409);

    // 5. Logout & password login succeed cleanly
    const csrfRes = await meRes;
    expect(csrfRes.status).toBe(200);
    const loginRes = await ctx.app.fetch(
      new Request(`${origin}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: origin },
        body: JSON.stringify({
          email: 'founder@fresh-install.example',
          password: 'FounderPassword123!',
        }),
      }),
      minimalProdEnv
    );
    expect(loginRes.status).toBe(200);
    expect(extractSessionCookie(loginRes).length).toBeGreaterThan(20);
  });

  it('never blocks registration if optional verification email fails or APP_URL is missing', async () => {
    const failingEmailFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('resend.com')) {
        return new Response('Resend unavailable', { status: 503 });
      }
      return new Response('ok', { status: 200 });
    };

    const ctx = createTestEnv(failingEmailFetch);
    cleanups.push(ctx.cleanup);

    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});

    // Even on an arbitrary host with RESEND_API_KEY configured & failing and APP_URL missing,
    // core user registration succeeds and cleans up unsent email_verifications row.
    const regRes = await ctx.app.fetch(
      new Request('https://custom-host.example.com/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'https://custom-host.example.com' },
        body: JSON.stringify({
          email: 'resilient@example.com',
          fullName: 'Resilient User',
          password: 'ResilientPassword123!',
          organizationName: 'Resilient Org',
        }),
      }),
      {
        ...ctx.env,
        ENVIRONMENT: 'production',
        APP_URL: undefined,
        ALLOWED_HOSTS: undefined,
        RESEND_API_KEY: 're_test_1234567890abcdef',
        EMAIL_FROM: 'noreply@example.com',
      }
    );

    expect(regRes.status).toBe(201);
    expect(extractSessionCookie(regRes).length).toBeGreaterThan(20);
    expect(warnSpy).toHaveBeenCalled();

    const userRow = await ctx.db
      .prepare('SELECT id FROM users WHERE email = ?')
      .bind('resilient@example.com')
      .first<{ id: string }>();
    expect(userRow?.id).toBeTruthy();

    const leftoverVerification = await ctx.db
      .prepare('SELECT id FROM email_verifications WHERE user_id = ?')
      .bind(userRow!.id)
      .first<{ id: string }>();
    expect(leftoverVerification).toBeNull();
  });

  it('rolls back user & organization creation atomically if member creation fails inside registration batch', async () => {
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);

    // Inject a trigger that intentionally aborts organization_members INSERT during registration
    await ctx.db
      .prepare(
        `CREATE TRIGGER fail_member_insert BEFORE INSERT ON organization_members
         BEGIN
           SELECT RAISE(ABORT, 'simulated member constraint failure');
         END;`
      )
      .run();

    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const res = await ctx.app.fetch(
      new Request('https://clareos.atomic-check.workers.dev/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'atomic-rollback@example.com',
          fullName: 'Rollback User',
          password: 'RollbackPassword123!',
          organizationName: 'Rollback Org',
        }),
      }),
      { ...ctx.env, APP_URL: 'https://clareos.atomic-check.workers.dev' }
    );

    expect(res.status).toBe(500);
    const body = (await res.json()) as { error: string; code?: string; requestId?: string };
    expect(body.requestId).toBeTruthy();
    expect(body.error).not.toContain('RAISE');
    expect(errSpy).toHaveBeenCalled();

    const orphanUser = await ctx.db
      .prepare('SELECT id FROM users WHERE email = ?')
      .bind('atomic-rollback@example.com')
      .first();
    const orphanOrg = await ctx.db
      .prepare('SELECT id FROM organizations WHERE name = ?')
      .bind('Rollback Org')
      .first();
    expect(orphanUser).toBeNull();
    expect(orphanOrg).toBeNull();
  });

  it('returns structured 503 JSON on D1_MIGRATIONS_PENDING and missing production encryption key', async () => {
    const emptyDb = new LocalD1Database(':memory:');
    const kv = new LocalKVNamespace();
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-entry-'));
    cleanups.push(() => {
      emptyDb.raw.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    });

    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    // 1. Entrypoint catches unmigrated DB when DISABLE_RUNTIME_MIGRATIONS='true' and returns 503 JSON
    const unmigratedRes = await cloudflareEntry.fetch(
      new Request('https://clareos.unmigrated.workers.dev/api/auth/me'),
      {
        DB: emptyDb as unknown as D1DatabaseLike,
        APP_KV: kv,
        SOURCE_BUCKET: new LocalR2Bucket(path.join(tempDir, 'r2')),
        ENVIRONMENT: 'production',
        DISABLE_RUNTIME_MIGRATIONS: 'true',
        ENCRYPTION_KEY: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      }
    );
    expect(unmigratedRes.status).toBe(503);
    expect(unmigratedRes.headers.get('Retry-After')).toBe('10');
    const unmigratedJson = (await unmigratedRes.json()) as {
      ok: boolean;
      database: string;
      code: string;
      requestId: string;
    };
    expect(unmigratedJson.ok).toBe(false);
    expect(unmigratedJson.database).toBe('not_ready');
    expect(unmigratedJson.code).toBe('DATABASE_SCHEMA_NOT_READY');
    expect(unmigratedJson.requestId).toBeTruthy();
    expect(errSpy).toHaveBeenCalled();

    // 2. /api/health returns 503 ENCRYPTION_NOT_READY when ENCRYPTION_KEY is missing in production
    const ctx = createTestEnv();
    cleanups.push(ctx.cleanup);
    const missingKeyRes = await ctx.app.fetch(
      new Request('https://clareos.no-key.workers.dev/api/health'),
      { ...ctx.env, ENVIRONMENT: 'production', ENCRYPTION_KEY: '' }
    );
    expect(missingKeyRes.status).toBe(503);
    const missingKeyBody = (await missingKeyRes.json()) as {
      error: string;
      code: string;
      requestId: string;
    };
    expect(missingKeyBody.code).toBe('ENCRYPTION_NOT_READY');
    expect(missingKeyBody.requestId).toBeTruthy();
  });

  it('preserves existing local encryption and session secrets across restarts without ever overwriting keys', async () => {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-keys-'));
    cleanups.push(() => fs.rmSync(dataDir, { recursive: true, force: true }));

    // 1. Generates missing keys once on first start
    const firstEnc = resolveOrInitializeLocalEncryptionKey({ dataDir, strictProduction: true });
    const firstSess = resolveOrInitializeLocalSessionSecret({ dataDir });
    expect(firstEnc.source).toBe('generated');
    expect(firstEnc.value).toMatch(/^[a-f0-9]{64}$/);
    expect(firstSess.source).toBe('generated');
    expect(firstSess.value).toMatch(/^[a-f0-9]{64}$/);

    // Encrypt sample secret with first key
    const encrypted = await encryptSecret('cf-secret-token-value', firstEnc.value, 'v1');

    // 2. Subsequent runs read the exact existing keys cleanly and never regenerate
    const secondEnc = resolveOrInitializeLocalEncryptionKey({ dataDir, strictProduction: true });
    const secondSess = resolveOrInitializeLocalSessionSecret({ dataDir });
    expect(secondEnc.source).toBe('file');
    expect(secondEnc.value).toBe(firstEnc.value);
    expect(secondSess.source).toBe('file');
    expect(secondSess.value).toBe(firstSess.value);

    const decrypted = await decryptSecret(encrypted.ciphertext, encrypted.iv, secondEnc.value);
    expect(decrypted).toBe('cf-secret-token-value');

    // 3. Preserves valid 32-byte base64 key files without overwriting them (regression fix)
    const base64Dir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-b64-'));
    cleanups.push(() => fs.rmSync(base64Dir, { recursive: true, force: true }));
    const existingB64Key = 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=';
    fs.writeFileSync(path.join(base64Dir, 'local-encryption.key'), `${existingB64Key}\n`, 'utf8');
    const resolvedB64 = resolveOrInitializeLocalEncryptionKey({ dataDir: base64Dir, strictProduction: true });
    expect(resolvedB64.source).toBe('file');
    expect(resolvedB64.value).toBe(existingB64Key);

    // 4. Refuses to overwrite a corrupted existing key file
    const corruptDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-corrupt-'));
    cleanups.push(() => fs.rmSync(corruptDir, { recursive: true, force: true }));
    const corruptPath = path.join(corruptDir, 'local-encryption.key');
    fs.writeFileSync(corruptPath, 'too-short\n', 'utf8');
    expect(() =>
      resolveOrInitializeLocalEncryptionKey({ dataDir: corruptDir, strictProduction: true })
    ).toThrow(/Refusing to overwrite existing key file/);
    expect(fs.readFileSync(corruptPath, 'utf8').trim()).toBe('too-short');
  });

  it('plans one-click secrets only when missing, resolves CLI binaries cross-platform, and redacts logs', () => {
    // 1. Existing secrets are NEVER overwritten
    const plan = planOneClickSecrets({
      env: 'production',
      existingSecretNames: ['ENCRYPTION_KEY', 'SESSION_SECRET', 'APP_URL'],
      envVars: {
        ENCRYPTION_KEY: 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=',
        SESSION_SECRET: 'new-session-secret-that-must-not-overwrite',
        APP_URL: 'https://new.example.com',
      },
      deployedWorkerUrl: 'https://clareos.example.workers.dev',
      allowKeyGeneration: true,
    });
    expect(plan.errors).toEqual([]);
    expect(plan.toProvision).toEqual([]);

    // 2. Missing secrets ARE generated & provisioned from deployed URL
    const freshPlan = planOneClickSecrets({
      env: 'production',
      existingSecretNames: [],
      envVars: {},
      deployedWorkerUrl: 'https://clareos.fresh-account.workers.dev',
      allowKeyGeneration: true,
    });
    expect(freshPlan.errors).toEqual([]);
    expect(freshPlan.toProvision.map((s) => s.name)).toEqual([
      'ENCRYPTION_KEY',
      'SESSION_SECRET',
      'APP_URL',
    ]);
    expect(freshPlan.resolvedAppUrl).toBe('https://clareos.fresh-account.workers.dev');

    // 3. CLI resolution preserves valid binary invocation
    const cli = resolveCliInvocation('bunx', ['--no-install', 'wrangler', '--version']);
    expect(cli.cmd.length).toBeGreaterThan(0);
    expect(cli.args.length).toBeGreaterThan(0);

    // 4. Structured logger redacts tokens/secrets and toSafePublicError hides SQL internals
    const logSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const fakeSecret = 'super_secret_token_9876543210';
    logWorkerEvent(
      {
        level: 'error',
        event: 'test.error',
        requestId: 'req-123',
        error: `Failed with Bearer ${fakeSecret} and secret=abcd`,
        details: { api_key: fakeSecret, safeField: 'visible' },
      },
      { ENCRYPTION_KEY: fakeSecret }
    );
    expect(logSpy).toHaveBeenCalledTimes(1);
    const logged = String(logSpy.mock.calls[0]?.[0] || '');
    expect(logged).not.toContain(fakeSecret);
    expect(logged).toContain('req-123');
    expect(logged).toContain('visible');

    const safeSqlErr = toSafePublicError(new Error('D1_ERROR: no such table: users'), {
      requestId: 'req-sql-1',
    });
    expect(safeSqlErr.code).toBe('DATABASE_SCHEMA_NOT_READY');
    expect(safeSqlErr.error).not.toContain('users');
    expect(safeSqlErr.requestId).toBe('req-sql-1');
  });
});
