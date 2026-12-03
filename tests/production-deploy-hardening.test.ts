import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  assessWorkersBuildsAuthReadiness,
  buildDeployPlan,
  computePendingMigrations,
  discoverCloudflareResources,
  evaluateFirstTimeProvisioningSafety,
  executeDeployPlan,
  extractDeployedWorkerUrl,
  generateEphemeralWranglerConfig,
  getKvTitleCandidates,
  injectResolvedResourceIdsIntoToml,
  inspectWranglerConfig,
  isWorkerScriptNotFoundError,
  parseDeployArgs,
  parseWranglerWhoAmIAccountIds,
  parseWranglerD1TableNames,
  parseWranglerEnvironments,
  planOneClickSecrets,
  REQUIRED_CORE_APPLICATION_TABLES,
  resolveAndVerifyLiveEnvironment,
  resolveMissingResourceIdsFromRemote,
  validateDatabaseBindingTarget,
  validateEnvironmentIsolation,
  validateExplicitResourceIds,
  validateLiveHealthPayload,
  validatePostMigrationSchemaState,
  validateProductionWorkflowAuthorization,
  validateRemoteResourcesAndSecrets,
  validateWranglerD1MigrationHistory,
  validateD1MigrationTableState,
  verifyAuthenticatedCloudflareAccount,
  verifyCloudflareAuthentication,
  verifyLiveHealthEndpoint,
  type CliRunnerFn,
  type WranglerEnvironmentConfig,
} from '../scripts/cloudflare-deploy';
import { runPreflightChecks } from '../scripts/one-click-deploy';
import { evaluateWranglerBuildGate } from '../scripts/wrangler-build-guard';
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

  const authorizedProdCiEnv = {
    GITHUB_ACTIONS: 'true',
    GITHUB_REF: 'refs/heads/main',
  };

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

  it('classifies a fresh D1 database as safe for initial migrations even when Cloudflare _cf_* internal tables exist', () => {
    expect(validateD1MigrationTableState([])).toEqual({ fresh: true });
    expect(validateD1MigrationTableState(['_cf_KV'])).toEqual({ fresh: true });
    expect(validateD1MigrationTableState(['_cf_KV', '_cf_METADATA', 'sqlite_sequence'])).toEqual({
      fresh: true,
    });
  });

  it('accepts an existing D1 database when migration history is present', () => {
    expect(
      validateD1MigrationTableState(['users', 'organizations', 'd1_migrations'])
    ).toEqual({ fresh: false });
    expect(
      validateD1MigrationTableState(['_cf_KV', 'users', 'organizations', 'd1_migrations'])
    ).toEqual({ fresh: false });
  });

  it('rejects existing application tables when D1 migration history is missing (excluding _cf_* from table list)', () => {
    expect(() =>
      validateD1MigrationTableState(['users', 'organizations'])
    ).toThrow(/no d1_migrations history table/);
    expect(() =>
      validateD1MigrationTableState(['_cf_KV', 'users'])
    ).toThrow(/no d1_migrations history table \(users\)/);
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
      'build-bundle',
      'wrangler-whoami',
      'inspect-secrets',
      'wrangler-dry-run',
      'check-pending-migrations',
      'apply-d1-migrations',
      'verify-d1-schema-post-migration',
      'deploy-worker',
    ]);
    const deployStep = prodPlan.find((s) => s.id === 'deploy-worker')!;
    expect(deployStep.command).toEqual(['bunx', '--no-install', 'wrangler', 'deploy']);
    expect(prodPlan.find((s) => s.id === 'apply-d1-migrations')?.command).toContain('-y');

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
    expect(pkg.scripts.build).toBe('tsx scripts/build-artifacts.ts');
    expect(pkg.scripts.deploy).toBe('tsx scripts/deploy.ts');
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
    expect(ids.indexOf('build-bundle')).toBeLessThan(ids.indexOf('wrangler-whoami'));
    expect(ids.indexOf('wrangler-whoami')).toBeLessThan(ids.indexOf('inspect-secrets'));
    expect(ids.indexOf('inspect-secrets')).toBeLessThan(ids.indexOf('wrangler-dry-run'));
    expect(ids.indexOf('wrangler-dry-run')).toBeLessThan(ids.indexOf('check-pending-migrations'));
    expect(ids.indexOf('check-pending-migrations')).toBeLessThan(ids.indexOf('apply-d1-migrations'));
    expect(ids.indexOf('apply-d1-migrations')).toBeLessThan(ids.indexOf('verify-d1-schema-post-migration'));
    expect(ids.indexOf('verify-d1-schema-post-migration')).toBeLessThan(ids.indexOf('deploy-worker'));

    const migrate = buildDeployPlan(parseDeployArgs(['--mode', 'migrate', '--env', 'staging', '--no-auto-create', '--approve-migrations']));
    const migrateIds = migrate.map((step) => step.id);
    expect(migrateIds).toContain('inspect-secrets');
    expect(migrateIds).toContain('check-pending-migrations');
    expect(migrateIds).toContain('apply-d1-migrations');
    expect(migrateIds).toContain('verify-d1-schema-post-migration');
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

  it('prevents cross-environment D1 database mismatches and validates pending/post-migration schema gates', () => {
    const envs = parseWranglerEnvironments(path.resolve(process.cwd(), 'wrangler.toml'));

    expect(
      validateDatabaseBindingTarget(
        parseDeployArgs(['--env=staging', '--db-name=clareos-db']),
        envs.staging,
        envs
      ).valid
    ).toBe(false);

    expect(
      validateDatabaseBindingTarget(
        parseDeployArgs(['--env=production', '--db-name=clareos-db-staging']),
        envs.production,
        envs
      ).valid
    ).toBe(false);

    expect(
      validateDatabaseBindingTarget(
        parseDeployArgs(['--env=production']),
        envs.production,
        envs
      ).valid
    ).toBe(true);

    expect(computePendingMigrations(REQUIRED_MIGRATIONS.slice(0, 30)).pending).toEqual(
      REQUIRED_MIGRATIONS.slice(30)
    );
    expect(computePendingMigrations(REQUIRED_MIGRATIONS).upToDate).toBe(true);

    // Empty database -> blocks Worker deploy
    expect(() => validatePostMigrationSchemaState({ tables: [] })).toThrow(/d1_migrations table is missing/i);

    // Leftover temporary table -> blocks Worker deploy
    expect(() =>
      validatePostMigrationSchemaState({
        tables: [...REQUIRED_CORE_APPLICATION_TABLES, '_mig0034_template_versions_backup'],
        migrationHistoryOutput: JSON.stringify([
          { success: true, results: REQUIRED_MIGRATIONS.map((name) => ({ name })) },
        ]),
      })
    ).toThrow(/leftover migration temp tables/i);

    // Partial migrations -> blocks Worker deploy
    expect(() =>
      validatePostMigrationSchemaState({
        tables: [...REQUIRED_CORE_APPLICATION_TABLES],
        migrationHistoryOutput: JSON.stringify([
          { success: true, results: REQUIRED_MIGRATIONS.slice(0, 35).map((name) => ({ name })) },
        ]),
      })
    ).toThrow(/2 pending migration/i);

    // Full schema & 37/37 migrations -> unlocks Worker deploy
    expect(
      validatePostMigrationSchemaState({
        tables: [...REQUIRED_CORE_APPLICATION_TABLES],
        migrationHistoryOutput: JSON.stringify([
          { success: true, results: REQUIRED_MIGRATIONS.map((name) => ({ name })) },
        ]),
      })
    ).toEqual({
      appliedCount: REQUIRED_MIGRATIONS.length,
      tableCount: REQUIRED_CORE_APPLICATION_TABLES.length,
    });

    expect(
      validateLiveHealthPayload({
        ok: true,
        status: 'healthy',
        database: 'ready',
        migrations: { required: REQUIRED_MIGRATIONS.length, applied: REQUIRED_MIGRATIONS.length },
      }).valid
    ).toBe(true);
    expect(
      validateLiveHealthPayload({
        ok: true,
        status: 'degraded',
        database: 'migrations_pending',
        migrations: { required: REQUIRED_MIGRATIONS.length, applied: 10, missingCount: 27 },
      }).valid
    ).toBe(false);
    expect(
      validateLiveHealthPayload({
        ok: true,
        status: 'healthy',
        database: 'ready',
        migrations: { required: REQUIRED_MIGRATIONS.length, applied: REQUIRED_MIGRATIONS.length - 1 },
      }).valid
    ).toBe(false);
  });

  it('blocks production Worker deployment whenever migrations fail, are skipped on an empty DB, or leave partial state', async () => {
    const envs = parseWranglerEnvironments(path.resolve(process.cwd(), 'wrangler.toml'));
    const prodConfig: WranglerEnvironmentConfig = {
      ...envs.production,
      databaseId: '11111111-2222-4333-8444-555555555555',
      kvNamespaceId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    };
    const fakeEnvContext = () => ({
      resolvedConfigPath: null,
      resolvedConfig: prodConfig,
      d1Databases: [{ uuid: prodConfig.databaseId!, name: 'clareos-db' }],
      kvNamespaces: [{ id: prodConfig.kvNamespaceId!, title: 'clareos-app-kv' }],
      workerExistedBefore: true,
    });

    // Case 1: --skip-migrate against empty D1 still runs verify-d1-schema-post-migration and blocks deploy-worker
    const skipOpts = parseDeployArgs(['--mode=upgrade', '--env=production', '--skip-build', '--skip-migrate']);
    const skipPlan = buildDeployPlan(skipOpts).filter((s) =>
      ['inspect-secrets', 'verify-d1-schema-post-migration', 'deploy-worker'].includes(s.id)
    );
    const skipInvoked: string[] = [];
    await expect(
      executeDeployPlan({
        opts: skipOpts,
        plan: skipPlan,
        targetEnvConfig: prodConfig,
        resolveEnvironmentFn: fakeEnvContext,
        envVars: authorizedProdCiEnv,
        runCli: (_cmd, args) => {
          skipInvoked.push(args.join(' '));
          return { status: 0, stdout: JSON.stringify([{ success: true, results: [] }]), stderr: '' };
        },
      })
    ).rejects.toThrow(/d1_migrations table is missing/i);
    expect(skipInvoked.some((cmd) => cmd.includes('wrangler deploy'))).toBe(false);

    // Case 2: Failed migration aborts pipeline, redacts leaked tokens, and never invokes deploy-worker
    const failOpts = parseDeployArgs(['--mode=upgrade', '--env=production', '--skip-build', '--approve-migrations']);
    const failPlan = buildDeployPlan(failOpts).filter((s) =>
      ['inspect-secrets', 'check-pending-migrations', 'apply-d1-migrations', 'verify-d1-schema-post-migration', 'deploy-worker'].includes(s.id)
    );
    const failInvoked: string[] = [];
    let failErrMsg = '';
    try {
      await executeDeployPlan({
        opts: failOpts,
        plan: failPlan,
        targetEnvConfig: prodConfig,
        resolveEnvironmentFn: fakeEnvContext,
        envVars: authorizedProdCiEnv,
        runCli: (_cmd, args) => {
          const joined = args.join(' ');
          failInvoked.push(joined);
          if (joined.includes('migrations apply')) {
            return { status: 1, stdout: '', stderr: 'SQLITE_ERROR Bearer cfut_sensitive_token_1234567890' };
          }
          return { status: 0, stdout: JSON.stringify([{ success: true, results: [] }]), stderr: '' };
        },
      });
    } catch (err) {
      failErrMsg = err instanceof Error ? err.message : String(err);
    }
    expect(failErrMsg).toMatch(/apply-d1-migrations/);
    expect(failErrMsg).not.toContain('cfut_sensitive_token_1234567890');
    expect(failInvoked.some((cmd) => cmd.includes('wrangler deploy'))).toBe(false);

    // Case 3: Successful 37/37 migration + schema verification unlocks deploy-worker and probes /api/health
    const okInvoked: string[] = [];
    let probedHealthUrl = '';
    const res = await executeDeployPlan({
      opts: { ...failOpts, appUrl: 'https://clareos.example.com' },
      plan: failPlan,
      targetEnvConfig: prodConfig,
      resolveEnvironmentFn: fakeEnvContext,
      envVars: authorizedProdCiEnv,
      runCli: (_cmd, args) => {
        const joined = args.join(' ');
        okInvoked.push(joined);
        if (joined.includes('sqlite_master')) {
          return {
            status: 0,
            stdout: JSON.stringify([
              { success: true, results: REQUIRED_CORE_APPLICATION_TABLES.map((name) => ({ name })) },
            ]),
            stderr: '',
          };
        }
        if (joined.includes('FROM d1_migrations')) {
          return {
            status: 0,
            stdout: JSON.stringify([
              { success: true, results: REQUIRED_MIGRATIONS.map((name) => ({ name })) },
            ]),
            stderr: '',
          };
        }
        if (joined.includes('wrangler deploy')) {
          return { status: 0, stdout: 'Published clareos\nhttps://clareos.example.workers.dev', stderr: '' };
        }
        return { status: 0, stdout: 'Applied all migrations', stderr: '' };
      },
      verifyHealthFn: async (url) => {
        probedHealthUrl = url;
      },
    });
    expect(res.deployedWorkerUrl).toBe('https://clareos.example.workers.dev');
    expect(probedHealthUrl).toBe('https://clareos.example.com');
    expect(okInvoked.some((cmd) => cmd.includes('wrangler deploy'))).toBe(true);
    const applyIdx = okInvoked.findIndex((cmd) => cmd.includes('migrations apply'));
    const verifyIdx = okInvoked.findIndex((cmd, idx) => cmd.includes('FROM d1_migrations') && idx > applyIdx);
    const deployIdx = okInvoked.findIndex((cmd) => cmd.includes('wrangler deploy'));
    expect(applyIdx).toBeGreaterThan(-1);
    expect(verifyIdx).toBeGreaterThan(applyIdx);
    expect(deployIdx).toBeGreaterThan(verifyIdx);
  });

  it('allows Stage 5 verified Workers Builds and dry-run builds while blocking unverified direct wrangler deploy and Cloudflare Pages', () => {
    expect(() =>
      evaluateWranglerBuildGate({
        env: { WORKERS_CI: '1' },
      })
    ).toThrow(/Blocked unverified Cloudflare Workers Builds/i);

    expect(
      evaluateWranglerBuildGate({
        env: { CF_WORKERS_CI: '1', CLAREOS_WRANGLER_DRY_RUN: '1' },
        ancestorCommands: ['bunx wrangler deploy --dry-run'],
      })
    ).toMatchObject({ allowed: true, mode: 'dry-run' });

    expect(() =>
      evaluateWranglerBuildGate({
        env: { CF_PAGES: '1' },
      })
    ).toThrow(/Cloudflare Pages/i);

    expect(() =>
      evaluateWranglerBuildGate({
        env: {},
      })
    ).toThrow(/Blocked direct `wrangler deploy`/);

    expect(() =>
      evaluateWranglerBuildGate({
        env: { CLAREOS_WRANGLER_DRY_RUN: '1' },
        ancestorCommands: ['npm run build:wrangler', 'node server.ts'],
      })
    ).toThrow(/only valid when invoked by `wrangler deploy --dry-run`/);

    expect(
      evaluateWranglerBuildGate({
        env: { CLAREOS_WRANGLER_DRY_RUN: '1' },
        ancestorCommands: ['sh -c npm run build:wrangler', '/repo/node_modules/.bin/wrangler deploy --dry-run'],
      })
    ).toMatchObject({ allowed: true, mode: 'dry-run' });

    const tmpProofDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-proof-test-'));
    cleanups.push(() => fs.rmSync(tmpProofDir, { recursive: true, force: true }));
    const proofPath = path.join(tmpProofDir, 'stage5.json');
    const now = 1_750_000_000_000;
    const token = 'proof-token-123';

    fs.writeFileSync(
      proofPath,
      JSON.stringify({
        token,
        appliedMigrations: REQUIRED_MIGRATIONS.length,
        tableCount: 92,
        env: 'production',
        databaseName: 'clareos-db',
        verifiedAtMs: now - 10_000,
      })
    );

    expect(
      evaluateWranglerBuildGate({
        env: {
          WORKERS_CI: '1',
          CLAREOS_STAGE5_PROOF_FILE: proofPath,
          CLAREOS_STAGE5_PROOF_TOKEN: token,
        },
        nowMs: now,
      })
    ).toMatchObject({ allowed: true, mode: 'stage5-verified' });

    expect(() =>
      evaluateWranglerBuildGate({
        env: { CLAREOS_STAGE5_PROOF_FILE: proofPath, CLAREOS_STAGE5_PROOF_TOKEN: 'wrong-token' },
        nowMs: now,
      })
    ).toThrow(/token mismatch/i);

    expect(() =>
      evaluateWranglerBuildGate({
        env: { CLAREOS_STAGE5_PROOF_FILE: proofPath, CLAREOS_STAGE5_PROOF_TOKEN: token },
        nowMs: now + 15 * 60 * 1000,
      })
    ).toThrow(/expired/i);

    fs.writeFileSync(
      proofPath,
      JSON.stringify({
        token,
        appliedMigrations: REQUIRED_MIGRATIONS.length - 1,
        verifiedAtMs: now,
      })
    );
    expect(() =>
      evaluateWranglerBuildGate({
        env: { CLAREOS_STAGE5_PROOF_FILE: proofPath, CLAREOS_STAGE5_PROOF_TOKEN: token },
        nowMs: now,
      })
    ).toThrow(/36\/37/);
  });

  it('enforces main-branch isolation for Workers Builds and GitHub Actions without legacy custom approval flags', () => {
    const prodOpts = parseDeployArgs(['--mode=upgrade', '--env=production', '--approve-migrations']);

    expect(
      validateProductionWorkflowAuthorization(prodOpts, {
        GITHUB_ACTIONS: 'true',
        GITHUB_REF: 'refs/heads/feature/bypass',
      }).valid
    ).toBe(false);

    expect(
      validateProductionWorkflowAuthorization(prodOpts, {
        GITHUB_ACTIONS: 'true',
        GITHUB_EVENT_NAME: 'pull_request',
        GITHUB_REF: 'refs/heads/main',
      }).valid
    ).toBe(false);

    expect(
      validateProductionWorkflowAuthorization(prodOpts, {
        GITHUB_ACTIONS: 'true',
        GITHUB_REF: 'refs/heads/main',
      })
    ).toEqual({ valid: true, errors: [] });

    expect(
      validateProductionWorkflowAuthorization(prodOpts, {
        WORKERS_CI: '1',
        WORKERS_CI_BRANCH: 'feature/bypass',
      }).valid
    ).toBe(false);

    expect(
      validateProductionWorkflowAuthorization(prodOpts, {
        WORKERS_CI: '1',
        WORKERS_CI_BRANCH: 'main',
      })
    ).toEqual({ valid: true, errors: [] });

    expect(
      validateProductionWorkflowAuthorization(parseDeployArgs(['--env=production', '--dry-run']), {
        GITHUB_ACTIONS: 'true',
        GITHUB_REF: 'refs/pull/42/merge',
      }).valid
    ).toBe(true);
  });

  it('marks deployment unsuccessful when health check fails and validates deploy.yml & wrangler.toml governance invariants', async () => {
    const root = process.cwd();
    const envs = parseWranglerEnvironments(path.join(root, 'wrangler.toml'));
    const prodConfig: WranglerEnvironmentConfig = {
      ...envs.production,
      databaseId: '11111111-2222-4333-8444-555555555555',
      kvNamespaceId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    };
    const fakeEnvContext = () => ({
      resolvedConfigPath: null,
      resolvedConfig: prodConfig,
      d1Databases: [{ uuid: prodConfig.databaseId!, name: 'clareos-db' }],
      kvNamespaces: [{ id: prodConfig.kvNamespaceId!, title: 'clareos-app-kv' }],
      workerExistedBefore: true,
    });

    const upgradeOpts = parseDeployArgs([
      '--mode=upgrade',
      '--env=production',
      '--skip-build',
      '--approve-migrations',
      '--app-url=https://clareos.example.com',
    ]);
    const fullPlan = buildDeployPlan(upgradeOpts).filter((s) =>
      ['inspect-secrets', 'verify-d1-schema-post-migration', 'deploy-worker'].includes(s.id)
    );

    await expect(
      executeDeployPlan({
        opts: upgradeOpts,
        plan: fullPlan,
        targetEnvConfig: prodConfig,
        resolveEnvironmentFn: fakeEnvContext,
        envVars: authorizedProdCiEnv,
        runCli: (_cmd, args) => {
          const joined = args.join(' ');
          if (joined.includes('sqlite_master')) {
            return {
              status: 0,
              stdout: JSON.stringify([
                { success: true, results: REQUIRED_CORE_APPLICATION_TABLES.map((name) => ({ name })) },
              ]),
              stderr: '',
            };
          }
          if (joined.includes('FROM d1_migrations')) {
            return {
              status: 0,
              stdout: JSON.stringify([
                { success: true, results: REQUIRED_MIGRATIONS.map((name) => ({ name })) },
              ]),
              stderr: '',
            };
          }
          return { status: 0, stdout: 'Published clareos\nhttps://clareos.example.workers.dev', stderr: '' };
        },
        verifyHealthFn: async () => {
          throw new Error('[health-check] HTTP 503 migrations_pending');
        },
      })
    ).rejects.toThrow(/HTTP 503 migrations_pending/);

    const originalFetch = globalThis.fetch;
    try {
      globalThis.fetch = (async () =>
        new Response(JSON.stringify({ ok: false, status: 'degraded', database: 'migrations_pending' }), {
          status: 503,
          headers: { 'Content-Type': 'application/json' },
        })) as typeof fetch;

      await expect(verifyLiveHealthEndpoint('https://clareos.example.com', [0])).rejects.toThrow(/HTTP 503/);

      globalThis.fetch = (async () =>
        new Response(
          JSON.stringify({
            ok: true,
            status: 'degraded',
            database: 'migrations_pending',
            migrations: { required: REQUIRED_MIGRATIONS.length, applied: 10, missingCount: 27 },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        )) as typeof fetch;

      await expect(verifyLiveHealthEndpoint('https://clareos.example.com', [0])).rejects.toThrow(
        /health verification failed/i
      );
    } finally {
      globalThis.fetch = originalFetch;
    }

    const deployWorkflow = fs.readFileSync(path.join(root, '.github/workflows/deploy.yml'), 'utf8');
    expect(deployWorkflow).toMatch(/push:\s*\n\s*branches:\s*\[main\]/);
    expect(deployWorkflow).toContain('workflow_dispatch:');
    expect(deployWorkflow).toContain('group: clareos-deploy-production');
    expect(deployWorkflow).toContain('cancel-in-progress: false');
    expect(deployWorkflow).toContain('bun run validate:wrangler');
    expect(deployWorkflow).toContain('bun run migrations:check');
    expect(deployWorkflow).toContain('bun run test');
    expect(deployWorkflow).toContain('bun run build');
    expect(deployWorkflow).not.toContain('deploy_production');
    expect(deployWorkflow).not.toContain('CLOUDFLARE_API_TOKEN');
    expect(deployWorkflow).not.toContain('CLOUDFLARE_ACCOUNT_ID');
    expect(deployWorkflow).not.toContain('/approvals');
    expect(deployWorkflow).not.toContain('CLAREOS_SERVER_APPROVAL_VERIFIED');
    expect(deployWorkflow).not.toContain('environment: production');
    expect(deployWorkflow).not.toContain('--approve-migrations');
    expect(deployWorkflow).not.toMatch(/--env[=\s]+(staging|preview)|environment:\s*(staging|preview)|clareos(-db)?-(staging|preview)|\boptions:\s*[\r\n]+\s*-\s*(staging|preview)/i);

    // Also verify executeDeployPlan refuses to invoke deploy-worker if Stage 5 verification was bypassed in plan
    const bypassInvoked: string[] = [];
    await expect(
      executeDeployPlan({
        opts: upgradeOpts,
        plan: buildDeployPlan(upgradeOpts).filter((s) => ['inspect-secrets', 'deploy-worker'].includes(s.id)),
        targetEnvConfig: prodConfig,
        resolveEnvironmentFn: fakeEnvContext,
        envVars: authorizedProdCiEnv,
        runCli: (_cmd, args) => {
          bypassInvoked.push(args.join(' '));
          return { status: 0, stdout: 'should not run', stderr: '' };
        },
      })
    ).rejects.toThrow(/Stage 5 post-migration D1 schema verification has not succeeded/i);
    expect(bypassInvoked).toEqual([]);

    const wranglerToml = fs.readFileSync(path.join(root, 'wrangler.toml'), 'utf8');
    expect(wranglerToml).toMatch(/\[build\]\s*\ncommand\s*=\s*"npm run build:wrangler"/);
  });

  it('parses Wrangler 4.x whoami JSON, ANSI table rows, and token URLs for native Workers Builds authentication', () => {
    const acctA = '0123456789abcdef0123456789abcdef';
    const acctB = 'fedcba9876543210fedcba9876543210';

    expect(
      parseWranglerWhoAmIAccountIds(
        JSON.stringify({
          loggedIn: true,
          authType: 'Account API Token',
          accounts: [{ id: acctA, name: 'ClareOS Prod' }],
        })
      )
    ).toEqual([acctA]);

    const ansiTableOutput = [
      'Getting User settings...',
      `👋 You are logged in with an Account API Token, associated with the account \u001b[34mClareOS Prod\u001b[39m.`,
      '┌──────────────┬──────────────────────────────────┐',
      '│ \u001b[1mAccount Name\u001b[22m │ \u001b[1mAccount ID\u001b[22m                       │',
      '├──────────────┼──────────────────────────────────┤',
      `│ ClareOS Prod │ \u001b[34m${acctA}\u001b[39m │`,
      '└──────────────┴──────────────────────────────────┘',
      `🔓 To see token permissions visit https://dash.cloudflare.com/${acctA}/api-tokens`,
    ].join('\n');
    expect(parseWranglerWhoAmIAccountIds(ansiTableOutput)).toEqual([acctA]);

    expect(
      verifyAuthenticatedCloudflareAccount(undefined, (_cmd, args) => {
        expect(args).toContain('--json');
        return {
          status: 0,
          stdout: JSON.stringify({
            loggedIn: true,
            authType: 'Account API Token',
            accounts: [{ id: acctA, name: 'ClareOS Prod' }],
          }),
          stderr: '',
        };
      })
    ).toBe(acctA);

    // Falls back cleanly when older Wrangler rejects --json
    expect(
      verifyAuthenticatedCloudflareAccount(undefined, (_cmd, args) => {
        if (args.includes('--json')) {
          return { status: 1, stdout: '', stderr: 'Unknown argument: json' };
        }
        return { status: 0, stdout: ansiTableOutput, stderr: '' };
      })
    ).toBe(acctA);

    // Rejects ambiguous multi-account sessions unless explicit account ID is given
    expect(() =>
      verifyAuthenticatedCloudflareAccount(undefined, () => ({
        status: 0,
        stdout: JSON.stringify({
          loggedIn: true,
          accounts: [
            { id: acctA, name: 'Account A' },
            { id: acctB, name: 'Account B' },
          ],
        }),
        stderr: '',
      }))
    ).toThrow(/Multiple Cloudflare accounts/i);
  });

  it('prevents bare wrangler deploy in Cloudflare Workers Builds configuration and validates simplified npm run build / npm run deploy invariants', async () => {
    const root = process.cwd();
    const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')) as {
      scripts: Record<string, string>;
    };

    expect(pkg.scripts.build).toBe('tsx scripts/build-artifacts.ts');
    expect(pkg.scripts.deploy).toBe('tsx scripts/deploy.ts');
    expect(pkg.scripts.deploy).not.toMatch(/^(npx\s+|bunx\s+)?wrangler\s+deploy\b/i);
    for (const removed of [
      'build:ci',
      'build:worker',
      'deploy:check',
      'deploy:prepare',
      'deploy:workers-ci',
      'deploy:migrate',
      'deploy:one-click',
    ]) {
      expect(pkg.scripts[removed]).toBeUndefined();
    }

    const envs = parseWranglerEnvironments(path.join(root, 'wrangler.toml'));
    const prodOpts = parseDeployArgs(['--mode=install', '--env=production', '--db-name=clareos-db', '--approve-migrations']);
    expect(validateDatabaseBindingTarget(prodOpts, envs.production, envs)).toEqual({
      valid: true,
      errors: [],
    });
    expect(
      validateDatabaseBindingTarget(
        { ...prodOpts, databaseName: 'clareos-db-staging' },
        envs.production,
        envs
      ).valid
    ).toBe(false);

    // Build-stage scripts and custom [build] guard must never invoke live `wrangler deploy`
    for (const buildScriptKey of ['build', 'build:wrangler', 'validate:wrangler']) {
      expect(pkg.scripts[buildScriptKey]).toBeDefined();
      expect(pkg.scripts[buildScriptKey]).not.toMatch(/\bwrangler\s+deploy\b/i);
    }
    const buildGuardSrc = fs.readFileSync(path.join(root, 'scripts/wrangler-build-guard.ts'), 'utf8');
    expect(buildGuardSrc).not.toMatch(/spawnSync\([^)]*['"]wrangler['"]/);
    expect(buildGuardSrc).toContain('npm run deploy');

    // Bare `wrangler deploy` under Workers Builds env vars must be blocked
    expect(() =>
      evaluateWranglerBuildGate({ env: { WORKERS_CI: '1', WORKERS_CI_BRANCH: 'main' } })
    ).toThrow(/npm run deploy/);
    expect(() =>
      evaluateWranglerBuildGate({ env: { CF_WORKERS_CI: '1', WORKERS_CI_BRANCH: 'main' } })
    ).toThrow(/npm run deploy/);

    // Verify docs & wrangler.toml specify exact simplified Build/Deploy commands
    const deploymentMd = fs.readFileSync(path.join(root, 'DEPLOYMENT.md'), 'utf8');
    const readmeMd = fs.readFileSync(path.join(root, 'README.md'), 'utf8');
    const installMd = fs.readFileSync(path.join(root, 'docs/getting-started/installation.md'), 'utf8');
    const userDeployMd = fs.readFileSync(path.join(root, 'docs/user-guide/deployments.md'), 'utf8');
    const wranglerToml = fs.readFileSync(path.join(root, 'wrangler.toml'), 'utf8');

    for (const doc of [deploymentMd, readmeMd, installMd, userDeployMd]) {
      expect(doc).toContain('npm run build');
      expect(doc).toContain('npm run deploy');
    }
    expect(wranglerToml).toContain('npm run deploy');
    expect(wranglerToml).not.toMatch(/command\s*=\s*"[^"]*wrangler\s+deploy/i);

    for (const wfFile of ['ci.yml', 'ci-build.yml', 'tests-and-migrations.yml', 'deploy.yml', 'codeql.yml']) {
      const wfText = fs.readFileSync(path.join(root, '.github/workflows', wfFile), 'utf8');
      expect(wfText).not.toMatch(/\b(npx|bunx)\s+wrangler\s+deploy\b(?!.*--dry-run)/i);
    }
  });

  it('distinguishes native Workers Builds, OAuth, and local CLOUDFLARE_API_TOKEN and rejects unverified accounts', () => {
    const acctA = '0123456789abcdef0123456789abcdef';
    const acctB = 'fedcba9876543210fedcba9876543210';
    const oauthOutput = JSON.stringify({
      loggedIn: true,
      authType: 'OAuth Token',
      email: 'ops@example.com',
      accounts: [{ id: acctA, name: 'ClareOS Primary' }],
    });
    const apiTokenOutput = JSON.stringify({
      loggedIn: true,
      authType: 'Account API Token',
      accounts: [{ id: acctA, name: 'ClareOS Primary' }],
    });

    // Local CLOUDFLARE_API_TOKEN without a working whoami session is NEVER accepted as authenticated
    const localTokenBrokenSession = assessWorkersBuildsAuthReadiness(
      { CLOUDFLARE_API_TOKEN: 'cfat_local_only_not_verified' },
      'Not authenticated',
      1
    );
    expect(localTokenBrokenSession.authenticated).toBe(false);
    expect(localTokenBrokenSession.workersBuildsNativeVerified).toBe(false);
    expect(localTokenBrokenSession.localEnvTokenDetected).toBe(true);

    // Local CLOUDFLARE_API_TOKEN outside WORKERS_CI=1 verifies CLI token access ONLY, never native Workers Builds auth
    const localTokenValid = assessWorkersBuildsAuthReadiness(
      { CLOUDFLARE_API_TOKEN: 'cfat_local_valid' },
      apiTokenOutput,
      0
    );
    expect(localTokenValid.authenticated).toBe(true);
    expect(localTokenValid.authSource).toBe('env-api-token');
    expect(localTokenValid.workersBuildsNativeVerified).toBe(false);
    expect(localTokenValid.reason).toMatch(/does NOT verify native Workers Builds/i);

    // OAuth session without WORKERS_CI=1
    const oauthSession = assessWorkersBuildsAuthReadiness({}, oauthOutput, 0);
    expect(oauthSession.authenticated).toBe(true);
    expect(oauthSession.authSource).toBe('oauth');
    expect(oauthSession.workersBuildsNativeVerified).toBe(false);

    // Native Workers Builds session (WORKERS_CI=1)
    const workersCiSession = assessWorkersBuildsAuthReadiness(
      { WORKERS_CI: '1', CLOUDFLARE_API_TOKEN: 'cfat_workers_builds_managed' },
      apiTokenOutput,
      0
    );
    expect(workersCiSession.authenticated).toBe(true);
    expect(workersCiSession.authSource).toBe('workers-builds-native');
    expect(workersCiSession.workersBuildsNativeVerified).toBe(true);

    // Wrong account ownership must fail closed
    expect(() =>
      verifyCloudflareAuthentication({
        expectedAccountId: acctB,
        envVars: { WORKERS_CI: '1' },
        runCli: () => ({ status: 0, stdout: apiTokenOutput, stderr: '' }),
      })
    ).toThrow(new RegExp(`does not match the intended Cloudflare account ${acctB}`, 'i'));

    // one-click-deploy preflight must NOT report Cloudflare Auth as passed just because CLOUDFLARE_API_TOKEN is set
    const preflightFailed = runPreflightChecks({
      root: process.cwd(),
      checkOnly: false,
      preflightOnly: true,
      skipChecks: true,
      targetEnv: 'production',
      includeRemoteChecks: true,
      envVars: { CLOUDFLARE_API_TOKEN: 'cfat_unverified_token' },
      runRemoteCli: () => ({ status: 1, stdout: '', stderr: 'Authentication error [code: 10000]' }),
    });
    const authItem = preflightFailed.find((item) => item.name === 'Cloudflare Auth');
    expect(authItem?.status).toBe('fail');
    expect(authItem?.detail).toMatch(/local CLOUDFLARE_API_TOKEN/i);
  });

  it('discovers existing D1/KV/R2 resources into ephemeral Wrangler config without touching wrangler.toml and rejects ambiguity or existing-worker DB loss', () => {
    const root = process.cwd();
    const wranglerTomlPath = path.join(root, 'wrangler.toml');
    const originalToml = fs.readFileSync(wranglerTomlPath, 'utf8');
    const allEnvs = parseWranglerEnvironments(wranglerTomlPath);
    const acctA = '0123456789abcdef0123456789abcdef';
    const d1Uuid = '11111111-2222-4333-8444-555555555555';
    const kvId = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    // 1. Existing D1, KV, and R2 discovery generates 0600 ephemeral config in os.tmpdir() and leaves wrangler.toml untouched
    const existingCli: CliRunnerFn = (_cmd, args) => {
      const joined = args.join(' ');
      if (joined.includes('whoami')) {
        return {
          status: 0,
          stdout: JSON.stringify({ loggedIn: true, authType: 'OAuth Token', accounts: [{ id: acctA, name: 'Prod' }] }),
          stderr: '',
        };
      }
      if (joined.includes('secret list')) {
        return { status: 0, stdout: JSON.stringify([{ name: 'ENCRYPTION_KEY' }, { name: 'APP_URL' }]), stderr: '' };
      }
      if (joined.includes('d1 list')) {
        return { status: 0, stdout: JSON.stringify([{ uuid: d1Uuid, name: 'clareos-db' }]), stderr: '' };
      }
      if (joined.includes('kv namespace list')) {
        return { status: 0, stdout: JSON.stringify([{ id: kvId, title: 'clareos-app-kv' }]), stderr: '' };
      }
      if (joined.includes('r2 bucket list')) {
        return { status: 0, stdout: JSON.stringify([{ name: 'clareos-source-bucket' }]), stderr: '' };
      }
      return { status: 0, stdout: '', stderr: '' };
    };

    const upgradeOpts = parseDeployArgs([
      '--mode=upgrade',
      '--env=production',
      '--db-name=clareos-db',
      '--skip-build',
      '--approve-migrations',
      '--no-auto-create',
    ]);
    const live = resolveAndVerifyLiveEnvironment(upgradeOpts, wranglerTomlPath, allEnvs, {
      runCli: existingCli,
      envVars: { WORKERS_CI: '1', WORKERS_CI_BRANCH: 'main' },
    });
    expect(live.resolvedConfigPath).toBeTruthy();
    cleanups.push(() => {
      if (live.resolvedConfigPath) fs.rmSync(live.resolvedConfigPath, { force: true });
    });

    expect(live.resolvedConfigPath!.startsWith(os.tmpdir())).toBe(true);
    expect(live.resolvedConfig.databaseId).toBe(d1Uuid);
    expect(live.resolvedConfig.kvNamespaceId).toBe(kvId);
    expect(live.workerExistedBefore).toBe(true);
    expect(live.auth.workersBuildsNative).toBe(true);
    expect(fs.readFileSync(wranglerTomlPath, 'utf8')).toBe(originalToml);

    const ephemeralEnvs = parseWranglerEnvironments(live.resolvedConfigPath!);
    expect(ephemeralEnvs.production.databaseId).toBe(d1Uuid);
    expect(ephemeralEnvs.production.kvNamespaceId).toBe(kvId);
    expect(ephemeralEnvs.staging.databaseId).toBeNull();

    // 2. Missing D1 under --no-auto-create (deploy:workers-ci) fails closed
    const missingCli: CliRunnerFn = (_cmd, args) => {
      const joined = args.join(' ');
      if (joined.includes('whoami')) {
        return {
          status: 0,
          stdout: JSON.stringify({ loggedIn: true, authType: 'Account API Token', accounts: [{ id: acctA, name: 'Prod' }] }),
          stderr: '',
        };
      }
      if (joined.includes('secret list')) {
        return { status: 1, stdout: '', stderr: 'This Worker does not exist on your account [code: 10007]' };
      }
      if (joined.includes('d1 list')) return { status: 0, stdout: '[]', stderr: '' };
      if (joined.includes('kv namespace list')) return { status: 0, stdout: '[]', stderr: '' };
      if (joined.includes('r2 bucket list')) return { status: 0, stdout: '[]', stderr: '' };
      return { status: 0, stdout: '', stderr: '' };
    };
    expect(() =>
      resolveAndVerifyLiveEnvironment(upgradeOpts, wranglerTomlPath, allEnvs, {
        runCli: missingCli,
        envVars: { WORKERS_CI: '1', WORKERS_CI_BRANCH: 'main' },
      })
    ).toThrow(/--no-auto-create is active/i);

    // 3. Existing production Worker with missing clareos-db MUST refuse creating replacement production DB even with --mode=install --auto-create
    const oneClickOpts = parseDeployArgs(['--mode=install', '--auto-secrets', '--auto-create', '--approve-migrations']);
    const existingWorkerMissingDbCli: CliRunnerFn = (_cmd, args) => {
      const joined = args.join(' ');
      if (joined.includes('secret list')) {
        return { status: 0, stdout: JSON.stringify([{ name: 'ENCRYPTION_KEY' }]), stderr: '' };
      }
      return missingCli(_cmd, args);
    };
    expect(() =>
      resolveAndVerifyLiveEnvironment(oneClickOpts, wranglerTomlPath, allEnvs, {
        runCli: existingWorkerMissingDbCli,
        envVars: {},
      })
    ).toThrow(/already exists.*Refusing to create a replacement production database/i);

    // 4. Ambiguous D1 databases fail closed
    const auth = verifyCloudflareAuthentication({
      envVars: {},
      runCli: () => ({
        status: 0,
        stdout: JSON.stringify({ loggedIn: true, authType: 'OAuth Token', accounts: [{ id: acctA, name: 'Prod' }] }),
        stderr: '',
      }),
    });
    const ambiguousDiscovery = discoverCloudflareResources({
      config: allEnvs.production,
      auth,
      includeR2: false,
      runCli: (_cmd, args) => {
        const joined = args.join(' ');
        if (joined.includes('d1 list')) {
          return {
            status: 0,
            stdout: JSON.stringify([
              { uuid: d1Uuid, name: 'clareos-db' },
              { uuid: '22222222-2222-4333-8444-555555555555', name: 'clareos-db' },
            ]),
            stderr: '',
          };
        }
        return { status: 0, stdout: JSON.stringify([{ id: kvId, title: 'clareos-app-kv' }]), stderr: '' };
      },
    });
    expect(ambiguousDiscovery.errors.some((e) => e.includes('Ambiguous D1 databases'))).toBe(true);
    const ambiguousDecision = evaluateFirstTimeProvisioningSafety({
      mode: 'install',
      autoCreate: true,
      env: 'production',
      workerExistedBefore: false,
      discovery: ambiguousDiscovery,
    });
    expect(ambiguousDecision.allowed).toBe(false);

    // 5. generateEphemeralWranglerConfig validates and cleans up deterministically
    const handle = generateEphemeralWranglerConfig({
      wranglerTomlPath,
      env: 'production',
      resolvedConfig: { ...allEnvs.production, databaseId: d1Uuid, kvNamespaceId: kvId },
      allEnvs,
    });
    expect(fs.existsSync(handle.path)).toBe(true);
    handle.cleanup();
    expect(fs.existsSync(handle.path)).toBe(false);
  });

  it('provisions fresh one-click production resources idempotently on first install and reports separate deploy stages & post-deploy failure rollback context', async () => {
    const root = process.cwd();
    const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')) as {
      scripts: Record<string, string>;
    };
    expect(pkg.scripts.deploy).toBe('tsx scripts/deploy.ts');

    const wranglerTomlPath = path.join(root, 'wrangler.toml');
    const allEnvs = parseWranglerEnvironments(wranglerTomlPath);
    const acctA = '0123456789abcdef0123456789abcdef';
    const createdD1Uuid = '99999999-1111-4222-8333-444444444444';
    const createdKvId = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

    const state = {
      d1: [] as Array<{ uuid: string; name: string }>,
      kv: [] as Array<{ id: string; title: string }>,
      r2: [] as Array<{ name: string }>,
      workerDeployed: false,
      secrets: [] as string[],
      createdOps: [] as string[],
    };

    const statefulCli: CliRunnerFn = (_cmd, args) => {
      const joined = args.join(' ');
      if (joined.includes('whoami')) {
        return {
          status: 0,
          stdout: JSON.stringify({ loggedIn: true, authType: 'OAuth Token', accounts: [{ id: acctA, name: 'ClareOS' }] }),
          stderr: '',
        };
      }
      if (joined.includes('secret list')) {
        if (!state.workerDeployed) {
          return { status: 1, stdout: '', stderr: 'This Worker does not exist on your account [code: 10007]' };
        }
        return { status: 0, stdout: JSON.stringify(state.secrets.map((name) => ({ name }))), stderr: '' };
      }
      if (joined.includes('d1 list')) return { status: 0, stdout: JSON.stringify(state.d1), stderr: '' };
      if (joined.includes('kv namespace list')) return { status: 0, stdout: JSON.stringify(state.kv), stderr: '' };
      if (joined.includes('r2 bucket list')) return { status: 0, stdout: JSON.stringify(state.r2), stderr: '' };
      if (joined.includes('d1 create clareos-db')) {
        state.createdOps.push('d1:clareos-db');
        state.d1.push({ uuid: createdD1Uuid, name: 'clareos-db' });
        return { status: 0, stdout: `Created clareos-db (${createdD1Uuid})`, stderr: '' };
      }
      if (joined.includes('kv namespace create clareos-app-kv')) {
        state.createdOps.push('kv:clareos-app-kv');
        state.kv.push({ id: createdKvId, title: 'clareos-app-kv' });
        return { status: 0, stdout: `Created clareos-app-kv (${createdKvId})`, stderr: '' };
      }
      if (joined.includes('r2 bucket create clareos-source-bucket')) {
        state.createdOps.push('r2:clareos-source-bucket');
        state.r2.push({ name: 'clareos-source-bucket' });
        return { status: 0, stdout: 'Created bucket clareos-source-bucket', stderr: '' };
      }
      if (joined.includes('sqlite_master')) {
        return {
          status: 0,
          stdout: JSON.stringify([{ success: true, results: REQUIRED_CORE_APPLICATION_TABLES.map((name) => ({ name })) }]),
          stderr: '',
        };
      }
      if (joined.includes('FROM d1_migrations')) {
        return {
          status: 0,
          stdout: JSON.stringify([{ success: true, results: REQUIRED_MIGRATIONS.map((name) => ({ name })) }]),
          stderr: '',
        };
      }
      if (joined.includes('wrangler deploy') && !joined.includes('--dry-run')) {
        state.workerDeployed = true;
        return { status: 0, stdout: 'Published clareos\nhttps://clareos.first-install.workers.dev', stderr: '' };
      }
      return { status: 0, stdout: 'ok', stderr: '' };
    };

    const oneClickOpts = parseDeployArgs([
      '--mode=install',
      '--auto-secrets',
      '--auto-create',
      '--approve-migrations',
      '--skip-build',
    ]);
    const oneClickPlan = buildDeployPlan(oneClickOpts).filter((s) =>
      ['inspect-secrets', 'check-pending-migrations', 'apply-d1-migrations', 'verify-d1-schema-post-migration', 'deploy-worker'].includes(s.id)
    );

    // Run 1: Fresh account provisions D1, KV, R2, ephemeral config, migrations, Worker deploy, secrets, and health check
    const firstResult = await executeDeployPlan({
      opts: oneClickOpts,
      plan: oneClickPlan,
      targetEnvConfig: allEnvs.production,
      resolveEnvironmentFn: () =>
        resolveAndVerifyLiveEnvironment(oneClickOpts, wranglerTomlPath, allEnvs, {
          runCli: statefulCli,
          envVars: {},
        }),
      runCli: statefulCli,
      envVars: {},
      provisionSecretsFn: async ({ deployedWorkerUrl }) => {
        state.secrets = ['ENCRYPTION_KEY', 'SESSION_SECRET', 'APP_URL'];
        return deployedWorkerUrl;
      },
      verifyHealthFn: async () => {},
    });

    expect(state.createdOps).toEqual(['d1:clareos-db', 'kv:clareos-app-kv', 'r2:clareos-source-bucket']);
    expect(firstResult.deployedWorkerUrl).toBe('https://clareos.first-install.workers.dev');
    expect(firstResult.verifiedHealthUrl).toBe('https://clareos.first-install.workers.dev');
    expect(firstResult.stages).toEqual({
      authAndDiscovery: 'passed',
      migrations: 'passed',
      stage5SchemaVerification: 'passed',
      workerDeploy: 'passed',
      secretProvisioning: 'passed',
      healthCheck: 'passed',
    });

    // Run 2 (Idempotency): Re-running one-click deploy creates 0 duplicate resources and preserves existing secrets
    state.createdOps = [];
    const secondResult = await executeDeployPlan({
      opts: oneClickOpts,
      plan: oneClickPlan,
      targetEnvConfig: allEnvs.production,
      resolveEnvironmentFn: () =>
        resolveAndVerifyLiveEnvironment(oneClickOpts, wranglerTomlPath, allEnvs, {
          runCli: statefulCli,
          envVars: {},
        }),
      runCli: statefulCli,
      envVars: {},
      provisionSecretsFn: async ({ deployedWorkerUrl }) => {
        // Existing secrets must be preserved without overwriting
        expect(state.secrets).toEqual(['ENCRYPTION_KEY', 'SESSION_SECRET', 'APP_URL']);
        return deployedWorkerUrl;
      },
      verifyHealthFn: async () => {},
    });
    expect(state.createdOps).toEqual([]);
    expect(secondResult.stages.workerDeploy).toBe('passed');

    // Run 3: Post-deploy health failure reports separated stage outcomes (migrations=passed, workerDeploy=passed, healthCheck=failed) + rollback guidance
    let healthFailErr: (Error & { deployStages?: Record<string, string> }) | null = null;
    try {
      await executeDeployPlan({
        opts: oneClickOpts,
        plan: oneClickPlan,
        targetEnvConfig: allEnvs.production,
        resolveEnvironmentFn: () =>
          resolveAndVerifyLiveEnvironment(oneClickOpts, wranglerTomlPath, allEnvs, {
            runCli: statefulCli,
            envVars: {},
          }),
        runCli: statefulCli,
        envVars: {},
        provisionSecretsFn: async ({ deployedWorkerUrl }) => deployedWorkerUrl,
        verifyHealthFn: async () => {
          throw new Error('[health-check] HTTP 503 service unavailable');
        },
      });
    } catch (err) {
      healthFailErr = err as Error & { deployStages?: Record<string, string> };
    }
    expect(healthFailErr?.message).toMatch(/Roll back via Cloudflare Workers Versions/i);
    expect(healthFailErr?.deployStages).toMatchObject({
      authAndDiscovery: 'passed',
      migrations: 'passed',
      stage5SchemaVerification: 'passed',
      workerDeploy: 'passed',
      secretProvisioning: 'passed',
      healthCheck: 'failed',
    });
  });
});


