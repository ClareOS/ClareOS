import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildDeployPlan,
  extractDeployedWorkerUrl,
  getKvTitleCandidates,
  injectResolvedResourceIdsIntoToml,
  inspectWranglerConfig,
  isWorkerScriptNotFoundError,
  parseDeployArgs,
  parseWranglerWhoAmIAccountIds,
  parseWranglerD1TableNames,
  parseWranglerEnvironments,
  planOneClickSecrets,
  resolveMissingResourceIdsFromRemote,
  validateEnvironmentIsolation,
  validateExplicitResourceIds,
  validateRemoteResourcesAndSecrets,
  validateWranglerD1MigrationHistory,
  validateD1MigrationTableState,
  type WranglerEnvironmentConfig,
} from '../scripts/cloudflare-deploy';
import { inspectMigrationSqlSafety } from '../scripts/migrate-d1';
import { scanWorkingTree } from '../scripts/scan-git-history';
import { LocalD1Database } from '../src/runtime/d1-sqlite';
import { LocalKVNamespace } from '../src/runtime/kv-local';
import { redactSecrets, validateEncryptionKeyMaterial } from '../src/worker/crypto';
import {
  ensureD1SchemaBootstrapped,
  getSchemaMigrationStatus,
  REQUIRED_MIGRATIONS,
} from '../src/worker/d1-bootstrap';
import { getSourceBucket } from '../src/worker/source-bucket';
import { createTestEnv, registerTestUser } from './test-harness';

describe('Production Deployment, Cloudflare Infrastructure, Migrations & Security Hardening', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('validates Wrangler D1 migration history and permits pending migrations', () => {
    const output = JSON.stringify([
      {
        success: true,
        results: [
          { name: REQUIRED_MIGRATIONS[0] },
          { name: REQUIRED_MIGRATIONS[1] },
          { name: REQUIRED_MIGRATIONS[2] },
        ],
      },
    ]);

    expect(validateWranglerD1MigrationHistory(output)).toEqual(
      REQUIRED_MIGRATIONS.slice(0, 3)
    );
  });

  it('rejects an empty history when the migration table already exists', () => {
    const output = JSON.stringify([{ success: true, results: [] }]);

    expect(() => validateWranglerD1MigrationHistory(output)).toThrow(/history is empty/);
  });

  it('rejects unknown, duplicate, and out-of-order migration history entries', () => {
    const makeOutput = (names: string[]) =>
      JSON.stringify([{ success: true, results: names.map((name) => ({ name })) }]);

    expect(() =>
      validateWranglerD1MigrationHistory(makeOutput(['9999_unknown.sql']))
    ).toThrow(/unknown migration/);

    expect(() =>
      validateWranglerD1MigrationHistory(
        makeOutput([REQUIRED_MIGRATIONS[0], REQUIRED_MIGRATIONS[0]])
      )
    ).toThrow(/duplicate migration/);

    expect(() =>
      validateWranglerD1MigrationHistory(
        makeOutput([REQUIRED_MIGRATIONS[2], REQUIRED_MIGRATIONS[1]])
      )
    ).toThrow(/out of order/);

    expect(() =>
      validateWranglerD1MigrationHistory(
        makeOutput([REQUIRED_MIGRATIONS[0], REQUIRED_MIGRATIONS[2]])
      )
    ).toThrow(/missing a required migration/);
  });

  it('fails closed on malformed or unsuccessful Wrangler migration responses', () => {
    expect(() => validateWranglerD1MigrationHistory('{invalid')).toThrow(/malformed JSON/);

    expect(() =>
      validateWranglerD1MigrationHistory(JSON.stringify([{ success: false, results: [] }]))
    ).toThrow(/unsuccessful or invalid/);

    expect(() => validateWranglerD1MigrationHistory('[]')).toThrow(/invalid or empty/);
  });

  it('parses valid Wrangler D1 table inspection results', () => {
    const output = JSON.stringify([
      {
        success: true,
        results: [{ name: 'users' }, { name: 'd1_migrations' }],
      },
    ]);

    expect(parseWranglerD1TableNames(output)).toEqual(['users', 'd1_migrations']);
  });

  it('accepts a fresh D1 database with no application tables', () => {
    const output = JSON.stringify([{ success: true, results: [] }]);

    expect(parseWranglerD1TableNames(output)).toEqual([]);
  });

  it('detects existing application tables without migration history', () => {
    const output = JSON.stringify([
      { success: true, results: [{ name: 'users' }, { name: 'organizations' }] },
    ]);

    const tables = parseWranglerD1TableNames(output);

    expect(tables).toContain('users');
    expect(tables).not.toContain('d1_migrations');
    expect(tables.length).toBeGreaterThan(0);
  });

  it('classifies a fresh D1 database as safe for initial migrations', () => {
    expect(validateD1MigrationTableState([])).toEqual({ fresh: true });
  });

  it('accepts an existing D1 database when migration history is present', () => {
    expect(
      validateD1MigrationTableState(['users', 'organizations', 'd1_migrations'])
    ).toEqual({ fresh: false });
  });

  it('rejects existing application tables when D1 migration history is missing', () => {
    expect(() =>
      validateD1MigrationTableState(['users', 'organizations'])
    ).toThrow(/no d1_migrations history table/);
  });

  it('fails closed on malformed, unsuccessful, or duplicate D1 table results', () => {
    expect(() => parseWranglerD1TableNames('{invalid')).toThrow(/malformed JSON/);

    expect(() =>
      parseWranglerD1TableNames(JSON.stringify([{ success: false, results: [] }]))
    ).toThrow(/unsuccessful or invalid/);

    expect(() =>
      parseWranglerD1TableNames(
        JSON.stringify([{ success: true, results: [{ name: 'users' }, { name: 'users' }] }])
      )
    ).toThrow(/duplicate table/);
  });

  it('rejects missing, placeholder, or malformed D1/KV resource IDs in validateExplicitResourceIds', () => {
    const baseCfg: WranglerEnvironmentConfig = {
      env: 'production',
      workerName: 'clareos',
      accountId: '0123456789abcdef0123456789abcdef',
      hasD1: true,
      hasKv: true,
      r2Enabled: false,
      queuesEnabled: false,
      databaseName: 'clareos-db',
      databaseId: '11111111-2222-4333-8444-555555555555',
      kvNamespaceId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      bucketNames: [],
      vars: {},
    };

    expect(validateExplicitResourceIds(baseCfg, { requireIds: true }).valid).toBe(true);

    const missingIds = validateExplicitResourceIds(
      { ...baseCfg, databaseId: null, kvNamespaceId: null },
      { requireIds: true }
    );
    expect(missingIds.valid).toBe(false);
    expect(missingIds.errors.some((e) => e.includes('Explicit D1 database_id is missing'))).toBe(true);
    expect(missingIds.errors.some((e) => e.includes('[code: 10014]'))).toBe(true);

    const placeholders = validateExplicitResourceIds(
      {
        ...baseCfg,
        databaseId: '<OPERATOR_SUPPLIED_PRODUCTION_D1_DATABASE_UUID>',
        kvNamespaceId: 'YOUR_KV_NAMESPACE_ID',
      },
      { requireIds: true }
    );
    expect(placeholders.valid).toBe(false);
    expect(placeholders.errors.length).toBe(2);

    const malformed = validateExplicitResourceIds(
      {
        ...baseCfg,
        accountId: 'not-32-hex',
        databaseId: 'not-a-uuid',
        kvNamespaceId: 'short-kv-id',
      },
      { requireIds: true }
    );
    expect(malformed.valid).toBe(false);
    expect(malformed.errors.some((e) => e.includes('Invalid account_id'))).toBe(true);
    expect(malformed.errors.some((e) => e.includes('Malformed D1 database_id'))).toBe(true);
    expect(malformed.errors.some((e) => e.includes('Malformed KV namespace id'))).toBe(true);
  });

  it('catches KV title [code: 10014], duplicate resources, account mismatches, and missing secrets without leaking values', () => {
    const prodCfg: WranglerEnvironmentConfig = {
      env: 'production',
      workerName: 'clareos',
      accountId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      hasD1: true,
      hasKv: true,
      r2Enabled: false,
      queuesEnabled: false,
      databaseName: 'clareos-db',
      databaseId: '11111111-2222-4333-8444-555555555555',
      kvNamespaceId: null,
      bucketNames: [],
      vars: {},
    };

    const existingKvConflict = validateRemoteResourcesAndSecrets({
      config: prodCfg,
      expectedAccountId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      whoAmIAccountIds: ['aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'],
      d1Databases: [{ uuid: '11111111-2222-4333-8444-555555555555', name: 'clareos-db' }],
      kvNamespaces: [{ id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', title: 'clareos-app-kv' }],
      secretNames: ['ENCRYPTION_KEY', 'APP_URL'],
    });
    expect(existingKvConflict.valid).toBe(false);
    expect(existingKvConflict.errors.some((e) => e.includes('[code: 10014]'))).toBe(true);
    expect(existingKvConflict.errors.some((e) => e.includes('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'))).toBe(true);

    const mismatchAndMissingSecrets = validateRemoteResourcesAndSecrets({
      config: { ...prodCfg, kvNamespaceId: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' },
      expectedAccountId: 'cccccccccccccccccccccccccccccccc',
      whoAmIAccountIds: ['aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'],
      d1Databases: [
        { uuid: '11111111-2222-4333-8444-555555555555', name: 'other-db' },
        { uuid: '22222222-2222-4333-8444-555555555555', name: 'clareos-db' },
      ],
      kvNamespaces: [
        { id: 'dddddddddddddddddddddddddddddddd', title: 'clareos-app-kv' },
        { id: 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', title: 'clareos-app-kv' },
      ],
      secretNames: [],
    });
    expect(mismatchAndMissingSecrets.valid).toBe(false);
    expect(mismatchAndMissingSecrets.errors.some((e) => e.includes('Account mismatch'))).toBe(true);
    expect(mismatchAndMissingSecrets.errors.some((e) => e.includes('does not own CLOUDFLARE_ACCOUNT_ID'))).toBe(true);
    expect(mismatchAndMissingSecrets.errors.some((e) => e.includes('D1 resource mismatch'))).toBe(true);
    expect(mismatchAndMissingSecrets.errors.some((e) => e.includes('Duplicate KV namespaces'))).toBe(true);
    expect(mismatchAndMissingSecrets.errors.some((e) => e.includes('ENCRYPTION_KEY, APP_URL'))).toBe(true);
  });

  it('resolves exact unique existing Cloudflare D1/KV IDs when omitted, rejects ambiguity/missing, and injects valid TOML', () => {
    const baseCfg: WranglerEnvironmentConfig = {
      env: 'production',
      workerName: 'clareos',
      accountId: null,
      hasD1: true,
      hasKv: true,
      r2Enabled: false,
      queuesEnabled: false,
      databaseName: 'clareos-db',
      databaseId: null,
      kvNamespaceId: null,
      bucketNames: [],
      vars: {},
    };

    const resolved = resolveMissingResourceIdsFromRemote({
      config: baseCfg,
      d1Databases: [{ uuid: '11111111-2222-4333-8444-555555555555', name: 'clareos-db' }],
      kvNamespaces: [{ id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', title: 'clareos-app-kv' }],
    });
    expect(resolved.errors).toEqual([]);
    expect(resolved.resolvedFromRemote).toBe(true);
    expect(resolved.missingD1Name).toBeNull();
    expect(resolved.missingKvTitle).toBeNull();
    expect(resolved.config.databaseId).toBe('11111111-2222-4333-8444-555555555555');
    expect(resolved.config.kvNamespaceId).toBe('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');

    // Also resolves legacy `<workerName>-APP_KV` and Wrangler default naming cleanly per environment
    expect(getKvTitleCandidates(baseCfg)).toEqual(['clareos-app-kv', 'clareos-APP_KV']);
    expect(
      getKvTitleCandidates({ ...baseCfg, env: 'staging', workerName: 'clareos-staging' })
    ).toEqual([
      'clareos-app-kv-staging',
      'clareos-APP_KV-staging',
      'clareos-staging-app-kv',
      'clareos-staging-APP_KV',
    ]);

    const missingBoth = resolveMissingResourceIdsFromRemote({
      config: baseCfg,
      d1Databases: [],
      kvNamespaces: [],
    });
    expect(missingBoth.missingD1Name).toBe('clareos-db');
    expect(missingBoth.missingKvTitle).toBe('clareos-app-kv');
    expect(parseDeployArgs([]).autoCreate).toBe(false);
    expect(parseDeployArgs([]).approveMigrations).toBe(false);
    expect(parseDeployArgs(['--approve-migrations']).approveMigrations).toBe(true);
    expect(parseDeployArgs(['--auto-create']).autoCreate).toBe(true);
    expect(parseDeployArgs(['--no-auto-create']).autoCreate).toBe(false);

    expect(isWorkerScriptNotFoundError('This Worker does not exist on your account [code: 10007]')).toBe(true);
    expect(isWorkerScriptNotFoundError('Authentication error [code: 10000]')).toBe(false);
    expect(isWorkerScriptNotFoundError('Wrangler returned malformed JSON')).toBe(false);

    const ambiguous = resolveMissingResourceIdsFromRemote({
      config: baseCfg,
      d1Databases: [],
      kvNamespaces: [
        { id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', title: 'clareos-app-kv' },
        { id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', title: 'clareos-app-kv' },
      ],
    });
    expect(ambiguous.errors.some((e) => e.includes('No existing D1 database'))).toBe(true);
    expect(ambiguous.errors.some((e) => e.includes('Ambiguous KV namespaces'))).toBe(true);
    expect(ambiguous.missingD1Name).toBe('clareos-db');
    expect(ambiguous.missingKvTitle).toBeNull();

    const rawToml = fs.readFileSync(path.resolve(process.cwd(), 'wrangler.toml'), 'utf8');
    const injectedToml = injectResolvedResourceIdsIntoToml(rawToml, 'production', {
      databaseId: '11111111-2222-4333-8444-555555555555',
      kvNamespaceId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      projectRoot: process.cwd(),
    });
    const tmpTomlPath = path.join(os.tmpdir(), `clareos-test-injected-${Date.now()}.toml`);
    cleanups.push(() => fs.rmSync(tmpTomlPath, { force: true }));
    fs.writeFileSync(tmpTomlPath, injectedToml, 'utf8');
    const parsedEnvs = parseWranglerEnvironments(tmpTomlPath);
    expect(parsedEnvs.production.databaseId).toBe('11111111-2222-4333-8444-555555555555');
    expect(parsedEnvs.production.kvNamespaceId).toBe('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
    expect(parsedEnvs.staging.databaseId).toBeNull();
    expect(parsedEnvs.staging.kvNamespaceId).toBeNull();
  });

  it('enforces environment isolation between production, staging, and preview in wrangler.toml', () => {
    const prod: WranglerEnvironmentConfig = {
      env: 'production',
      workerName: 'clareos',
      accountId: null,
      hasD1: true,
      hasKv: true,
      r2Enabled: true,
      queuesEnabled: false,
      databaseName: 'clareos-db',
      databaseId: '11111111-2222-4333-8444-555555555555',
      kvNamespaceId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      bucketNames: ['clareos-source-bucket'],
      vars: {},
    };
    const sharedStaging: WranglerEnvironmentConfig = {
      ...prod,
      env: 'staging',
      workerName: 'clareos-staging',
    };
    const isolationFailure = validateEnvironmentIsolation({ production: prod, staging: sharedStaging });
    expect(isolationFailure.valid).toBe(false);
    expect(isolationFailure.errors.some((e) => e.includes('shares production D1 database_name'))).toBe(true);
    expect(isolationFailure.errors.some((e) => e.includes('shares production D1 database_id'))).toBe(true);
    expect(isolationFailure.errors.some((e) => e.includes('shares production KV namespace id'))).toBe(true);
    expect(isolationFailure.errors.some((e) => e.includes('shares production R2 bucket_name'))).toBe(true);

    const wranglerPath = path.resolve(process.cwd(), 'wrangler.toml');
    const envs = parseWranglerEnvironments(wranglerPath);
    const repoIsolation = validateEnvironmentIsolation(envs);
    expect(repoIsolation.valid).toBe(true);

    expect(envs.production.databaseName).toBe('clareos-db');
    expect(envs.staging.workerName).toBe('clareos-staging');
    expect(envs.staging.databaseName).toBe('clareos-db-staging');
    expect(envs.preview.workerName).toBe('clareos-preview');
    expect(envs.preview.databaseName).toBe('clareos-db-preview');

    for (const envCfg of [envs.production, envs.staging, envs.preview]) {
      expect(envCfg.vars.DISABLE_RUNTIME_MIGRATIONS).toBe('true');
      expect(envCfg.vars.CLAREOS_BROKER_ENABLED).toBe('false');
      expect(envCfg.vars.CLAREOS_ALLOW_ENV_INSTALLATION_FALLBACK).toBe('false');
    }
  });

  it('orders gated deployment lifecycle steps and targets isolated environments correctly', () => {
    const prodPlan = buildDeployPlan(parseDeployArgs(['--mode=upgrade', '--approve-migrations']));
    expect(prodPlan.map((s) => s.id)).toEqual([
      'verify-lint',
      'verify-migrations',
      'wrangler-whoami',
      'build-bundle',
      'inspect-secrets',
      'wrangler-dry-run',
      'verify-d1-migration-history',
      'apply-d1-migrations',
      'deploy-worker',
    ]);
    const deployStep = prodPlan.find((s) => s.id === 'deploy-worker')!;
    expect(deployStep.command).toEqual(['bunx', '--no-install', 'wrangler', 'deploy']);

    const stagingOpts = parseDeployArgs(['--mode=upgrade', '--env=staging', '--skip-build', '--approve-migrations']);
    expect(stagingOpts.databaseName).toBe('clareos-db-staging');
    expect(stagingOpts.kvTitle).toBe('clareos-app-kv-staging');
    const stagingPlan = buildDeployPlan(stagingOpts);
    expect(stagingPlan.some((s) => s.id === 'build-bundle')).toBe(false);
    expect(stagingPlan.find((s) => s.id === 'apply-d1-migrations')?.command).toContain('clareos-db-staging');
    expect(stagingPlan.find((s) => s.id === 'deploy-worker')?.command).toEqual([
      'bunx',
      '--no-install',
      'wrangler',
      'deploy',
      '--env',
      'staging',
    ]);
  });

  it('enforces D1 migration SQL safety, atomic rollback, checksum drift detection, and d1_migrations parity', async () => {
    const unsafeTruncate = inspectMigrationSqlSafety('9999_bad.sql', 'TRUNCATE TABLE users;');
    expect(unsafeTruncate.length).toBeGreaterThan(0);

    const unsafeDropCol = inspectMigrationSqlSafety('9999_bad.sql', 'ALTER TABLE users DROP COLUMN email;');
    expect(unsafeDropCol.length).toBeGreaterThan(0);

    const unsafeDrop = inspectMigrationSqlSafety('9999_bad.sql', 'DROP TABLE users;');
    expect(unsafeDrop.length).toBeGreaterThan(0);

    const safeRebuild = inspectMigrationSqlSafety(
      '0099_rebuild.sql',
      `CREATE TABLE users_new (id TEXT PRIMARY KEY);
       INSERT INTO users_new SELECT id FROM users;
       DROP TABLE users;
       ALTER TABLE users_new RENAME TO users;`
    );
    expect(safeRebuild).toEqual([]);

    const tmpMigrations = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-mig-test-'));
    cleanups.push(() => fs.rmSync(tmpMigrations, { recursive: true, force: true }));

    fs.writeFileSync(
      path.join(tmpMigrations, '0001_init.sql'),
      'CREATE TABLE items (id TEXT PRIMARY KEY, name TEXT NOT NULL);'
    );
    fs.writeFileSync(
      path.join(tmpMigrations, '0002_fail.sql'),
      `INSERT INTO items (id, name) VALUES ('i1', 'before-error');
       THIS IS INVALID SQL SYNTAX;`
    );

    const db = new LocalD1Database(':memory:');
    cleanups.push(() => db.raw.close());

    expect(() => db.applyMigrations(tmpMigrations)).toThrow();
    const rowAfterRollback = db.raw.prepare(`SELECT COUNT(*) AS cnt FROM items`).get() as { cnt: number };
    expect(rowAfterRollback.cnt).toBe(0);
    const failedTrack = db.raw
      .prepare(`SELECT status, error_message FROM _wm_migrations WHERE name = '0002_fail.sql'`)
      .get() as { status: string; error_message: string };
    expect(failedTrack.status).toBe('failed');
    expect(failedTrack.error_message.length).toBeGreaterThan(0);

    // Fix 0002 and re-run -> succeeds and detects checksum drift if mutated later
    fs.writeFileSync(
      path.join(tmpMigrations, '0002_fail.sql'),
      `INSERT INTO items (id, name) VALUES ('i1', 'valid-row');`
    );
    db.applyMigrations(tmpMigrations);
    db.applyMigrations(tmpMigrations); // idempotent re-run
    const itemCount = db.raw.prepare(`SELECT COUNT(*) AS cnt FROM items`).get() as { cnt: number };
    expect(itemCount.cnt).toBe(1);

    fs.writeFileSync(
      path.join(tmpMigrations, '0002_fail.sql'),
      `INSERT INTO items (id, name) VALUES ('i2', 'tampered');`
    );
    expect(() => db.applyMigrations(tmpMigrations)).toThrow(/checksum drift/i);

    // Verify DISABLE_RUNTIME_MIGRATIONS=true works with Wrangler d1_migrations and source-bucket D1 fallback
    const d1NativeDb = new LocalD1Database(':memory:');
    cleanups.push(() => d1NativeDb.raw.close());
    d1NativeDb.applyMigrations(path.resolve(process.cwd(), 'migrations'));
    await d1NativeDb.exec(`DROP TABLE _wm_migrations;`);
    await d1NativeDb.exec(
      `CREATE TABLE d1_migrations (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, applied_at TEXT NOT NULL)`
    );
    for (const m of REQUIRED_MIGRATIONS) {
      await d1NativeDb
        .prepare(`INSERT INTO d1_migrations (name, applied_at) VALUES (?, ?)`)
        .bind(m, new Date().toISOString())
        .run();
    }

    const status = await getSchemaMigrationStatus(d1NativeDb);
    expect(status.missing).toEqual([]);
    await expect(
      ensureD1SchemaBootstrapped(d1NativeDb, { disableRuntimeMutations: true })
    ).resolves.toBeUndefined();

    // Source bucket D1 fallback works under DISABLE_RUNTIME_MIGRATIONS=true via migration 0016 (_wm_source_blobs)
    const fallbackBucket = getSourceBucket({
      DB: d1NativeDb,
      APP_KV: new LocalKVNamespace(),
      DISABLE_RUNTIME_MIGRATIONS: 'true',
      ENCRYPTION_KEY: 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=',
    });
    await fallbackBucket.put('projects/p1/index.ts', 'export default { fetch: () => new Response("ok") };');
    const obj = await fallbackBucket.get('projects/p1/index.ts');
    expect(await obj?.text()).toContain('Response("ok")');

    // Marked failed migration must fail closed even if present in d1_migrations
    await d1NativeDb.exec(
      `CREATE TABLE _wm_migrations (name TEXT PRIMARY KEY, applied_at TEXT NOT NULL, status TEXT NOT NULL)`
    );
    await d1NativeDb
      .prepare(`INSERT INTO _wm_migrations (name, applied_at, status) VALUES (?, ?, 'failed')`)
      .bind('0016_source_blobs.sql', new Date().toISOString())
      .run();
    await expect(
      ensureD1SchemaBootstrapped(d1NativeDb, { disableRuntimeMutations: true })
    ).rejects.toThrow(/0016_source_blobs\.sql/);
  });

  it('enforces cross-organization isolation on observability tail deletion and redacts secrets', async () => {
    const ctx = createTestEnv(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/accounts/cf-org-a/workers/scripts/worker-a/tails/cf-tail-123')) {
        return new Response(JSON.stringify({ success: true, result: null }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ success: true, result: {} }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });
    cleanups.push(ctx.cleanup);

    const orgA = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Tail Org A' });
    const orgB = await registerTestUser(ctx.app, ctx.env, { organizationName: 'Tail Org B' });

    const now = new Date().toISOString();
    const accountIdA = '11111111-1111-4111-8111-111111111111';
    const tailIdA = '22222222-2222-4222-8222-222222222222';
    await ctx.env.DB.prepare(
      `INSERT INTO cloudflare_accounts (id, organization_id, account_name, cf_account_id, auth_type, status, created_by, created_at, updated_at)
       VALUES (?, ?, 'Acct A', 'cf-org-a', 'api_token', 'connected', ?, ?, ?)`
    )
      .bind(accountIdA, orgA.user.organizationId, orgA.user.id, now, now)
      .run();

    await ctx.env.DB.prepare(
      `INSERT INTO worker_tail_sessions (id, organization_id, cloudflare_account_id, script_name, cf_tail_id, tail_url, expires_at, status, created_by, created_at)
       VALUES (?, ?, ?, 'worker-a', 'cf-tail-123', 'wss://tail.example', '2099-01-01T00:00:00.000Z', 'active', ?, ?)`
    )
      .bind(tailIdA, orgA.user.organizationId, accountIdA, orgA.user.id, now)
      .run();

    const crossOrgDelete = await ctx.app.fetch(
      new Request(`https://test.worker-manager.local/api/observability/tails/${tailIdA}`, {
        method: 'DELETE',
        headers: {
          Cookie: `wm_session=${encodeURIComponent(orgB.sessionToken)}`,
          'X-CSRF-Token': orgB.csrfToken,
        },
      }),
      ctx.env
    );
    expect(crossOrgDelete.status).toBe(404);

    const stillActive = await ctx.env.DB.prepare(
      `SELECT status FROM worker_tail_sessions WHERE id = ?`
    )
      .bind(tailIdA)
      .first<{ status: string }>();
    expect(stillActive?.status).toBe('active');

    const leaked = redactSecrets(
      'Bearer cfut_super_secret_token_1234567890 postgres://user:pass123@db.internal:5432/prod'
    );
    expect(leaked).not.toContain('cfut_super_secret_token_1234567890');
    expect(leaked).not.toContain('pass123');
  });

  it('keeps frontend routes/CodeMirror/docs-index lazily loaded and uses ESM-safe Vite/Vitest configs', () => {
    const root = process.cwd();
    const appSource = fs.readFileSync(path.join(root, 'src/App.tsx'), 'utf8');
    expect(appSource).not.toMatch(/^import\s+\{[^}]+\}\s+from\s+['"]\.\/components\/[A-Za-z]+View['"]/m);
    expect(appSource).not.toMatch(/^import\s+\{[^}]*ALL_DOCS[^}]*\}\s+from\s+['"]\.\/lib\/docs-index['"]/m);
    expect(appSource).toContain("import('./lib/docs-index')");

    const docsCatalog = fs.readFileSync(path.join(root, 'src/lib/docs-catalog.ts'), 'utf8');
    expect(docsCatalog).not.toContain('docs-index');
    expect(docsCatalog).not.toContain('?raw');

    const docHelpButton = fs.readFileSync(path.join(root, 'src/components/ui/DocHelpButton.tsx'), 'utf8');
    expect(docHelpButton).not.toContain('DocsView');
    expect(docHelpButton).not.toContain('docs-index');

    for (const editorConsumer of ['src/components/ProjectsView.tsx', 'src/components/resources/D1ConsolePanel.tsx']) {
      const code = fs.readFileSync(path.join(root, editorConsumer), 'utf8');
      expect(code).not.toMatch(/^import\s+\{\s*CodeEditor\s*\}\s+from/m);
      expect(code).toContain('lazy(');
    }

    for (const configFile of ['vite.config.ts', 'vitest.config.ts']) {
      const cfg = fs.readFileSync(path.join(root, configFile), 'utf8');
      expect(cfg).toContain('import.meta.dirname');
      expect(cfg).not.toContain('__dirname');
    }

    const viteCfg = fs.readFileSync(path.join(root, 'vite.config.ts'), 'utf8');
    expect(viteCfg).toContain('sourcemap: false');
    expect(viteCfg).not.toContain('chunkSizeWarningLimit');
  });

  it('supports one-click deploy metadata, URL/secret planning, fail-closed upgrade protection, and clean .dev.vars.example scanning', () => {
    const root = process.cwd();
    const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')) as {
      scripts: Record<string, string>;
      cloudflare?: { bindings?: Record<string, { description?: string }> };
    };
    expect(pkg.scripts['deploy:one-click']).toContain('scripts/cloudflare-deploy.ts');
    expect(pkg.scripts['deploy:one-click']).toContain('--auto-secrets');
    expect(pkg.cloudflare?.bindings?.DB?.description).toBeTruthy();
    expect(pkg.cloudflare?.bindings?.APP_KV?.description).toBeTruthy();
    expect(pkg.cloudflare?.bindings?.ENCRYPTION_KEY?.description).toBeTruthy();
    expect(pkg.cloudflare?.bindings?.APP_URL?.description).toBeTruthy();
    expect(pkg.cloudflare?.bindings?.SESSION_SECRET?.description).toBeTruthy();

    expect(fs.existsSync(path.join(root, '.dev.vars.example'))).toBe(true);
    const workingFindings = scanWorkingTree(root);
    expect(workingFindings.filter((f) => f.path.includes('.dev.vars.example'))).toEqual([]);

    const oneClickOpts = parseDeployArgs(['--mode=install', '--auto-secrets', '--app-url=https://clareos.example.com/setup']);
    expect(oneClickOpts.autoSecrets).toBe(true);
    expect(oneClickOpts.appUrl).toBe('https://clareos.example.com');

    const upgradeOpts = parseDeployArgs(['--mode=upgrade']);
    expect(upgradeOpts.autoSecrets).toBe(false);

    const wranglerOutput = `
      Uploaded clareos (2.10 sec)
      Published clareos (0.45 sec)
        https://clareos.acme-corp.workers.dev
      Current Version ID: 1234
    `;
    expect(extractDeployedWorkerUrl(wranglerOutput, 'clareos')).toBe('https://clareos.acme-corp.workers.dev');

    // Fresh install plans valid 256-bit ENCRYPTION_KEY, SESSION_SECRET, and APP_URL from deployed URL
    const freshPlan = planOneClickSecrets({
      env: 'production',
      existingSecretNames: [],
      envVars: { RESEND_API_KEY: '' },
      deployedWorkerUrl: 'https://clareos.acme-corp.workers.dev',
      allowKeyGeneration: true,
    });
    expect(freshPlan.errors).toEqual([]);
    const encItem = freshPlan.toProvision.find((p) => p.name === 'ENCRYPTION_KEY');
    expect(encItem?.source).toBe('generated');
    expect(validateEncryptionKeyMaterial(encItem!.value, { strictProduction: true }).valid).toBe(true);
    expect(freshPlan.toProvision.find((p) => p.name === 'SESSION_SECRET')?.source).toBe('generated');
    expect(freshPlan.toProvision.find((p) => p.name === 'APP_URL')).toEqual({
      name: 'APP_URL',
      value: 'https://clareos.acme-corp.workers.dev',
      source: 'deployed-url',
    });

    // Existing production upgrade refuses generating a brand-new ENCRYPTION_KEY that could orphan encrypted rows
    const upgradeMissingKey = planOneClickSecrets({
      env: 'production',
      existingSecretNames: ['APP_URL'],
      envVars: {},
      allowKeyGeneration: false,
    });
    expect(upgradeMissingKey.errors.some((e) => e.includes('ENCRYPTION_KEY'))).toBe(true);
    expect(upgradeMissingKey.toProvision).toEqual([]);

    // Rejects weak supplied key without exposing its material
    const badSuppliedKey = 'super-weak-passphrase-that-should-never-leak';
    const invalidSupplied = planOneClickSecrets({
      env: 'production',
      existingSecretNames: [],
      envVars: { ENCRYPTION_KEY: badSuppliedKey, APP_URL: 'https://clareos.example.com' },
      allowKeyGeneration: true,
    });
    expect(invalidSupplied.errors.length).toBeGreaterThan(0);
    expect(invalidSupplied.errors.join('\n')).not.toContain(badSuppliedKey);
  });

  it('parses safe deployment targets, rejects unknown arguments, and orders remote inspection after local build gates', () => {
    const staging = parseDeployArgs(['--env', 'staging', '--approve-migrations']);
    expect(staging.env).toBe('staging');
    expect(staging.databaseName).toBe('clareos-db-staging');
    expect(parseDeployArgs(['--env=preview']).env).toBe('preview');
    expect(parseWranglerWhoAmIAccountIds('Account Name: ClareOS\\nAccount ID: 0123456789abcdef0123456789abcdef')).toEqual(['0123456789abcdef0123456789abcdef']);
    expect(parseWranglerWhoAmIAccountIds('not authenticated')).toEqual([]);
    expect(() => parseDeployArgs(['--env', 'stagin'])).toThrow(/Invalid --env/);
    expect(() => parseDeployArgs(['--env'])).toThrow(/requires a non-empty value/);
    expect(() => parseDeployArgs(['--env', 'staging', 'unexpected'])).toThrow(/Unexpected positional argument/);
    expect(() => parseDeployArgs(['--env=stagingg'])).toThrow(/Invalid --env/);
    expect(() => parseDeployArgs(['--unknown-flag'])).toThrow(/Unknown deployment option/);
    expect(() => parseDeployArgs(['--app-url=http://clareos.example.com', '--env', 'production'])).toThrow(/must use https/);

    const plan = buildDeployPlan(staging);
    const ids = plan.map((step) => step.id);
    expect(ids.indexOf('build-bundle')).toBeLessThan(ids.indexOf('inspect-secrets'));
    expect(ids.indexOf('inspect-secrets')).toBeLessThan(ids.indexOf('wrangler-dry-run'));
    expect(ids.indexOf('inspect-secrets')).toBeLessThan(ids.indexOf('apply-d1-migrations'));
    expect(ids).toContain('deploy-worker');

    const migrate = buildDeployPlan(parseDeployArgs(['--mode', 'migrate', '--env', 'staging', '--no-auto-create', '--approve-migrations']));
    const migrateIds = migrate.map((step) => step.id);
    expect(migrateIds).toContain('inspect-secrets');
    expect(migrateIds).toContain('apply-d1-migrations');
    expect(migrateIds).not.toContain('deploy-worker');
    expect(migrateIds).not.toContain('build-bundle');
  });

  it('rejects unrecognized Wrangler environments and detects staging-preview resource collisions', () => {
    const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-wrangler-env-'));
    cleanups.push(() => fs.rmSync(temp, { recursive: true, force: true }));
    const wranglerPath = path.join(temp, 'wrangler.toml');
    fs.writeFileSync(wranglerPath, '[env.production]\nname = "clareos"\n[env.staging]\nname = "clareos-staging"\n[env.qa]\nname = "clareos-qa"\n');
    expect(() => parseWranglerEnvironments(wranglerPath)).toThrow(/Unsupported Wrangler environment section/);

    const cfg = (env: 'production' | 'staging' | 'preview'): WranglerEnvironmentConfig => ({
      env,
      workerName: `clareos-${env}`,
      accountId: '0123456789abcdef0123456789abcdef',
      hasD1: true,
      hasKv: true,
      r2Enabled: true,
      queuesEnabled: false,
      databaseName: `clareos-db-${env}`,
      databaseId: env === 'staging' ? '11111111-2222-4333-8444-555555555555' : null,
      kvNamespaceId: env === 'staging' ? 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' : null,
      bucketNames: [env === 'staging' ? 'shared-bucket' : `bucket-${env}`],
      vars: {},
    });
    const collision = validateEnvironmentIsolation({
      production: cfg('production'),
      staging: cfg('staging'),
      preview: {
        ...cfg('preview'),
        databaseId: '11111111-2222-4333-8444-555555555555',
        kvNamespaceId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        bucketNames: ['shared-bucket'],
      },
    });
    expect(collision.valid).toBe(false);
    expect(collision.errors.some((error) => error.includes('[staging] and [preview]'))).toBe(true);
  });

});
