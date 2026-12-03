import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { parseWranglerEnvironments } from '../scripts/cloudflare-deploy';
import { LocalD1Database } from '../src/runtime/d1-sqlite';
import { LocalKVNamespace } from '../src/runtime/kv-local';
import { LocalR2Bucket } from '../src/runtime/r2-local';
import cloudflareEntry from '../src/worker/cloudflare-entry';
import {
  ensureD1SchemaBootstrapped,
  getSchemaMigrationStatus,
  REQUIRED_MIGRATIONS,
} from '../src/worker/d1-bootstrap';
import { createWorkerApp } from '../src/worker/index';
import type { D1DatabaseLike, WorkerEnv } from '../src/worker/types';
import { extractSessionCookie } from './test-harness';

function createWranglerEntryEnv(db: LocalD1Database, r2Dir: string): WorkerEnv {
  return {
    DB: db as unknown as D1DatabaseLike,
    APP_KV: new LocalKVNamespace(),
    SOURCE_BUCKET: new LocalR2Bucket(r2Dir),
    ENVIRONMENT: 'production',
    DISABLE_RUNTIME_MIGRATIONS: 'true',
    APP_URL: 'https://clareos.prod-check.workers.dev',
    ENCRYPTION_KEY: 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=',
    ENCRYPTION_KEY_VERSION: 'v1',
    SESSION_SECRET: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
  };
}

describe('D1 Schema Readiness, Migration Tracking & Registration Flow', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    vi.restoreAllMocks();
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('keeps migrations/ files, REQUIRED_MIGRATIONS, and wrangler.toml D1 bindings aligned', () => {
    const root = process.cwd();
    const migrationsDir = path.resolve(root, 'migrations');
    const diskFiles = fs
      .readdirSync(migrationsDir)
      .filter((f) => f.endsWith('.sql'))
      .sort();

    expect(diskFiles).toEqual([...REQUIRED_MIGRATIONS]);
    expect(diskFiles[0]).toBe('0001_initial.sql');
    expect(diskFiles[diskFiles.length - 1]).toBe('0037_phaseE_integrity_closeout.sql');

    const wranglerToml = fs.readFileSync(path.resolve(root, 'wrangler.toml'), 'utf8');
    expect(wranglerToml).toMatch(/^main\s*=\s*"src\/worker\/cloudflare-entry\.ts"/m);
    expect(wranglerToml).toMatch(/^migrations_dir\s*=\s*"migrations"/m);

    const envs = parseWranglerEnvironments(path.resolve(root, 'wrangler.toml'));
    expect(envs.production.hasD1).toBe(true);
    expect(envs.production.databaseName).toBe('clareos-db');
    expect(envs.production.vars.DISABLE_RUNTIME_MIGRATIONS).toBe('true');
    expect(envs.staging.databaseName).toBe('clareos-db-staging');
    expect(envs.staging.vars.DISABLE_RUNTIME_MIGRATIONS).toBe('true');
    expect(envs.preview.databaseName).toBe('clareos-db-preview');
    expect(envs.preview.vars.DISABLE_RUNTIME_MIGRATIONS).toBe('true');
  });

  it('fails closed on /api/health and /api/auth/register via cloudflareEntry when D1 is uninitialized', async () => {
    const emptyDb = new LocalD1Database(':memory:');
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-uninit-'));
    cleanups.push(() => {
      emptyDb.raw.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    vi.spyOn(console, 'error').mockImplementation(() => {});
    const env = createWranglerEntryEnv(emptyDb, path.join(tmpDir, 'r2'));

    const status = await getSchemaMigrationStatus(emptyDb);
    expect(status.applied).toEqual([]);
    expect(status.missing).toEqual([...REQUIRED_MIGRATIONS]);

    const healthRes = await cloudflareEntry.fetch(
      new Request('https://clareos.prod-check.workers.dev/api/health'),
      env
    );
    expect(healthRes.status).toBe(503);
    expect(healthRes.headers.get('Retry-After')).toBe('10');
    const healthJson = (await healthRes.json()) as {
      ok: boolean;
      status: string;
      database: string;
      code: string;
      error: string;
      requestId: string;
    };
    expect(healthJson).toMatchObject({
      ok: false,
      status: 'unhealthy',
      database: 'not_ready',
      code: 'DATABASE_SCHEMA_NOT_READY',
      error: 'Database schema is not initialized or migrations are pending. Apply D1 migrations and retry.',
    });
    expect(healthJson.requestId).toBeTruthy();

    const registerRes = await cloudflareEntry.fetch(
      new Request('https://clareos.prod-check.workers.dev/api/auth/register', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://clareos.prod-check.workers.dev',
        },
        body: JSON.stringify({
          email: 'blocked@example.com',
          fullName: 'Blocked User',
          password: 'StrongPassword123!',
          organizationName: 'Blocked Org',
        }),
      }),
      env
    );
    expect(registerRes.status).toBe(503);
    const registerJson = (await registerRes.json()) as {
      ok: boolean;
      database: string;
      code: string;
      error: string;
    };
    expect(registerJson).toMatchObject({
      ok: false,
      database: 'not_ready',
      code: 'DATABASE_SCHEMA_NOT_READY',
      error: 'Database schema is not initialized or migrations are pending. Apply D1 migrations and retry.',
    });
  });

  it('detects partial d1_migrations, preserves existing records when pending migrations are applied, and enables registration', async () => {
    const migrationsDir = path.resolve(process.cwd(), 'migrations');
    const db = new LocalD1Database(':memory:');
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-partial-'));
    cleanups.push(() => {
      db.raw.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    vi.spyOn(console, 'error').mockImplementation(() => {});
    const env = createWranglerEntryEnv(db, path.join(tmpDir, 'r2'));

    // Simulate Wrangler `d1_migrations` table with only 0001..0024 applied (missing 0025..0037)
    db.raw.exec(
      `CREATE TABLE d1_migrations (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);`
    );
    const partialSplit = 24;
    for (const file of REQUIRED_MIGRATIONS.slice(0, partialSplit)) {
      db.raw.exec(fs.readFileSync(path.join(migrationsDir, file), 'utf8'));
      db.raw.prepare(`INSERT INTO d1_migrations (name) VALUES (?)`).run(file);
    }

    // Seed an existing production user & organization record before applying remaining migrations
    const now = '2026-01-15T00:00:00.000Z';
    db.raw
      .prepare(
        `INSERT INTO users (id, email, full_name, password_hash, email_verified, created_at, updated_at)
         VALUES ('existing-u1', 'legacy-admin@example.com', 'Legacy Admin', '$argon2id$existing', 1, ?, ?)`
      )
      .run(now, now);
    db.raw
      .prepare(
        `INSERT INTO organizations (id, name, slug, owner_user_id, created_at, updated_at)
         VALUES ('existing-o1', 'Existing Prod Org', 'existing-prod-org', 'existing-u1', ?, ?)`
      )
      .run(now, now);

    // 1. Migration status reports exact pending migrations (0025..0037)
    const partialStatus = await getSchemaMigrationStatus(db);
    expect(partialStatus.applied.length).toBe(partialSplit);
    expect(partialStatus.missing).toEqual(REQUIRED_MIGRATIONS.slice(partialSplit));

    // 2. Direct app /api/health reports degraded migrations_pending; cloudflareEntry fails closed with 503
    const directApp = createWorkerApp();
    const directHealthRes = await directApp.fetch(
      new Request('https://clareos.prod-check.workers.dev/api/health'),
      env
    );
    expect(directHealthRes.status).toBe(503);
    expect(await directHealthRes.json()).toMatchObject({
      ok: false,
      status: 'degraded',
      database: 'migrations_pending',
      migrations: {
        required: REQUIRED_MIGRATIONS.length,
        applied: partialSplit,
        missingCount: REQUIRED_MIGRATIONS.length - partialSplit,
      },
    });

    const entryBlockedReg = await cloudflareEntry.fetch(
      new Request('https://clareos.prod-check.workers.dev/api/auth/register', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://clareos.prod-check.workers.dev',
        },
        body: JSON.stringify({
          email: 'new-user@example.com',
          fullName: 'New User',
          password: 'StrongPassword123!',
          organizationName: 'New Org',
        }),
      }),
      env
    );
    expect(entryBlockedReg.status).toBe(503);
    expect(await entryBlockedReg.json()).toMatchObject({
      code: 'DATABASE_SCHEMA_NOT_READY',
      error: 'Database schema is not initialized or migrations are pending. Apply D1 migrations and retry.',
    });

    // 3. Apply remaining pending migrations (0025..0037) into Wrangler's d1_migrations table (still no _wm_migrations)
    for (const file of REQUIRED_MIGRATIONS.slice(partialSplit)) {
      db.raw.exec(fs.readFileSync(path.join(migrationsDir, file), 'utf8'));
      db.raw.prepare(`INSERT INTO d1_migrations (name) VALUES (?)`).run(file);
    }

    const readyStatus = await getSchemaMigrationStatus(db);
    expect(readyStatus.applied).toEqual([...REQUIRED_MIGRATIONS]);
    expect(readyStatus.missing).toEqual([]);
    await expect(
      ensureD1SchemaBootstrapped(db, { disableRuntimeMutations: true })
    ).resolves.toBeUndefined();

    // 4. Existing user & org records remain untouched after applying pending migrations
    const preservedUser = db.raw
      .prepare(`SELECT id, email, password_hash FROM users WHERE id = 'existing-u1'`)
      .get() as { id: string; email: string; password_hash: string } | undefined;
    expect(preservedUser).toEqual({
      id: 'existing-u1',
      email: 'legacy-admin@example.com',
      password_hash: '$argon2id$existing',
    });

    // 5. cloudflareEntry /api/health returns 200 healthy and /api/auth/register succeeds with 201 + session
    const readyHealthRes = await cloudflareEntry.fetch(
      new Request('https://clareos.prod-check.workers.dev/api/health'),
      env
    );
    expect(readyHealthRes.status).toBe(200);
    expect(await readyHealthRes.json()).toMatchObject({
      ok: true,
      status: 'healthy',
      database: 'ready',
      migrations: {
        required: REQUIRED_MIGRATIONS.length,
        applied: REQUIRED_MIGRATIONS.length,
      },
    });

    const regRes = await cloudflareEntry.fetch(
      new Request('https://clareos.prod-check.workers.dev/api/auth/register', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://clareos.prod-check.workers.dev',
        },
        body: JSON.stringify({
          email: 'verified-founder@example.com',
          fullName: 'Verified Founder',
          password: 'StrongPassword123!',
          organizationName: 'Verified Org',
        }),
      }),
      env
    );
    expect(regRes.status).toBe(201);
    const cookie = extractSessionCookie(regRes);
    expect(cookie.length).toBeGreaterThan(20);

    const meRes = await cloudflareEntry.fetch(
      new Request('https://clareos.prod-check.workers.dev/api/auth/me', {
        headers: { Cookie: `wm_session=${encodeURIComponent(cookie)}` },
      }),
      env
    );
    expect(meRes.status).toBe(200);
    expect(await meRes.json()).toMatchObject({
      user: {
        email: 'verified-founder@example.com',
        role: 'super_admin',
      },
    });

    // 6. Verify Argon2id password hash + session persistence in D1 without any optional external API integrations
    expect(env.RESEND_API_KEY).toBeUndefined();
    expect(env.EMAIL_WEBHOOK_URL).toBeUndefined();
    expect(env.GEMINI_API_KEY).toBeUndefined();
    expect(env.CLOUDFLARE_OAUTH_CLIENT_ID).toBeUndefined();
    expect(env.CLAREOS_BROKER_BASE_URL).toBeUndefined();

    const storedUser = db.raw
      .prepare(`SELECT id, email, password_hash FROM users WHERE email = 'verified-founder@example.com'`)
      .get() as { id: string; email: string; password_hash: string } | undefined;
    expect(storedUser?.password_hash.startsWith('$argon2id$v=19$')).toBe(true);

    const sessionRow = db.raw
      .prepare(`SELECT id, user_id, organization_id FROM sessions WHERE user_id = ?`)
      .get(storedUser!.id) as { id: string; user_id: string; organization_id: string } | undefined;
    expect(sessionRow?.user_id).toBe(storedUser!.id);
    expect(sessionRow?.organization_id).toBeTruthy();
  });
});
