import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  acquireDeployLock,
  assertProductionMigrationPolicy,
  buildDeployPlan,
  fetchWhoAmIInfo,
  parseDeployArgs,
  parseWranglerD1MigrationsListOutput,
  parseWranglerEnvironments,
  validateEnvironmentIsolation,
  validateEnvironmentTargetSafety,
  verifyLiveHealthEndpoint,
  verifyRemoteD1MigrationsApplied,
  type CliRunnerFn,
} from '../scripts/cloudflare-deploy';
import { LocalD1Database } from '../src/runtime/d1-sqlite';
import { LocalKVNamespace } from '../src/runtime/kv-local';
import { LocalR2Bucket } from '../src/runtime/r2-local';
import cloudflareEntry from '../src/worker/cloudflare-entry';
import { REQUIRED_MIGRATIONS } from '../src/worker/d1-bootstrap';
import type { D1DatabaseLike } from '../src/worker/types';

describe('Production D1 Migration Deployment Enforcement', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    vi.restoreAllMocks();
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('orders D1 migrations strictly before Worker deploy and targets environment-specific databases', () => {
    for (const mode of ['install', 'upgrade', 'repair'] as const) {
      const prodPlan = buildDeployPlan(parseDeployArgs([`--mode=${mode}`]));
      const migrateIdx = prodPlan.findIndex((s) => s.id === 'apply-d1-migrations');
      const deployIdx = prodPlan.findIndex((s) => s.id === 'deploy-worker');
      expect(migrateIdx).toBeGreaterThanOrEqual(0);
      expect(deployIdx).toBeGreaterThan(migrateIdx);
      expect(prodPlan[migrateIdx]?.command).toContain('clareos-db');
    }

    const stagingOpts = parseDeployArgs(['--mode=upgrade', '--env=staging']);
    expect(stagingOpts.databaseName).toBe('clareos-db-staging');
    const stagingPlan = buildDeployPlan(stagingOpts);
    expect(stagingPlan.find((s) => s.id === 'apply-d1-migrations')?.command).toContain('clareos-db-staging');
    expect(stagingPlan.find((s) => s.id === 'apply-d1-migrations')?.command).toContain('staging');

    const previewOpts = parseDeployArgs(['--mode=upgrade', '--env=preview']);
    expect(previewOpts.databaseName).toBe('clareos-db-preview');
    const previewPlan = buildDeployPlan(previewOpts);
    expect(previewPlan.find((s) => s.id === 'apply-d1-migrations')?.command).toContain('clareos-db-preview');
    expect(previewPlan.find((s) => s.id === 'apply-d1-migrations')?.command).toContain('preview');

    // Preflight and migrate-only modes never auto-create missing databases by default
    expect(parseDeployArgs(['--preflight']).autoCreate).toBe(false);
    expect(parseDeployArgs(['--mode=migrate']).autoCreate).toBe(false);
  });

  it('enforces DISABLE_RUNTIME_MIGRATIONS=true policy and blocks cross-environment database targeting', () => {
    const envs = parseWranglerEnvironments(path.resolve(process.cwd(), 'wrangler.toml'));
    expect(validateEnvironmentIsolation(envs).valid).toBe(true);
    expect(assertProductionMigrationPolicy(envs).valid).toBe(true);

    // Weakening DISABLE_RUNTIME_MIGRATIONS in production must fail policy check
    const weakenedEnvs = {
      ...envs,
      production: {
        ...envs.production,
        vars: { ...envs.production.vars, DISABLE_RUNTIME_MIGRATIONS: 'false' },
      },
    };
    const weakPolicy = assertProductionMigrationPolicy(weakenedEnvs);
    expect(weakPolicy.valid).toBe(false);
    expect(weakPolicy.errors.some((e) => e.includes('DISABLE_RUNTIME_MIGRATIONS must be "true"'))).toBe(true);

    // Staging or preview targeting production DB `clareos-db` or production KV title must be rejected
    const stagingTargetsProdDb = validateEnvironmentTargetSafety(
      { env: 'staging', databaseName: 'clareos-db', kvTitle: 'clareos-app-kv-staging' },
      envs
    );
    expect(stagingTargetsProdDb.valid).toBe(false);
    expect(stagingTargetsProdDb.errors.some((e) => e.includes('isolation violation'))).toBe(true);

    const previewTargetsProdDb = validateEnvironmentTargetSafety(
      { env: 'preview', databaseName: 'clareos-db', kvTitle: 'clareos-app-kv-preview' },
      envs
    );
    expect(previewTargetsProdDb.valid).toBe(false);
    expect(previewTargetsProdDb.errors.some((e) => e.includes('isolation violation'))).toBe(true);

    const stagingTargetsProdKv = validateEnvironmentTargetSafety(
      { env: 'staging', databaseName: 'clareos-db-staging', kvTitle: 'clareos-app-kv' },
      envs
    );
    expect(stagingTargetsProdKv.valid).toBe(false);

    expect(
      validateEnvironmentTargetSafety(
        { env: 'staging', databaseName: 'clareos-db-staging', kvTitle: 'clareos-app-kv-staging' },
        envs
      ).valid
    ).toBe(true);
  });

  it('fails closed on missing, invalid, or unauthenticated Cloudflare credentials', () => {
    const unauthRunner: CliRunnerFn = () => ({
      status: 1,
      stdout: '',
      stderr: 'You are not authenticated. Set CLOUDFLARE_API_TOKEN or run wrangler login.',
    });
    expect(() => fetchWhoAmIInfo(unauthRunner)).toThrow(/authentication verification failed/i);

    const loggedOutJsonRunner: CliRunnerFn = () => ({
      status: 0,
      stdout: JSON.stringify({ loggedIn: false, accounts: [] }),
      stderr: '',
    });
    expect(() => fetchWhoAmIInfo(loggedOutJsonRunner)).toThrow(/not authenticated/i);

    const malformedJsonRunner: CliRunnerFn = () => ({
      status: 0,
      stdout: 'not-json',
      stderr: '',
    });
    expect(() => fetchWhoAmIInfo(malformedJsonRunner)).toThrow(/malformed JSON/i);

    const validRunner: CliRunnerFn = () => ({
      status: 0,
      stdout: JSON.stringify({
        loggedIn: true,
        authType: 'API Token',
        accounts: [{ id: '0123456789abcdef0123456789abcdef', name: 'Prod Account' }],
      }),
      stderr: '',
    });
    const whoAmI = fetchWhoAmIInfo(validRunner);
    expect(whoAmI.accountIds).toEqual(['0123456789abcdef0123456789abcdef']);
  });

  it('fails closed when remote D1 migrations are pending, missing, or failed in _wm_migrations', () => {
    expect(parseWranglerD1MigrationsListOutput('✅ No migrations to apply!\n')).toEqual({
      noPending: true,
      pending: [],
    });

    const pendingOut = parseWranglerD1MigrationsListOutput(
      'Migrations to be applied:\n┌──────────────────────────────────────┐\n│ Name                                 │\n├──────────────────────────────────────┤\n│ 0036_phaseE_guided_installations.sql │\n│ 0037_phaseE_integrity_closeout.sql   │\n└──────────────────────────────────────┘'
    );
    expect(pendingOut.noPending).toBe(false);
    expect(pendingOut.pending).toEqual([
      '0036_phaseE_guided_installations.sql',
      '0037_phaseE_integrity_closeout.sql',
    ]);

    expect(() => parseWranglerD1MigrationsListOutput('')).toThrow(/empty output/i);
    expect(() => parseWranglerD1MigrationsListOutput('unrecognized garbage')).toThrow(/Unrecognized output/i);

    // 1. Fails if remote `d1 migrations list` reports pending migrations
    const pendingCli: CliRunnerFn = () => ({
      status: 0,
      stdout: 'Migrations to be applied:\n│ 0037_phaseE_integrity_closeout.sql │',
      stderr: '',
    });
    expect(() =>
      verifyRemoteD1MigrationsApplied({
        databaseName: 'clareos-db',
        env: 'production',
        resolvedConfigPath: null,
        runCli: pendingCli,
      })
    ).toThrow(/pending migration\(s\): 0037_phaseE_integrity_closeout\.sql/);

    // 2. Fails if `d1_migrations` is missing entries despite CLI text
    const missingRowCli: CliRunnerFn = (_cmd, args) => {
      if (args.includes('list')) {
        return { status: 0, stdout: '✅ No migrations to apply!', stderr: '' };
      }
      return {
        status: 0,
        stdout: JSON.stringify([{ results: REQUIRED_MIGRATIONS.slice(0, 36).map((name) => ({ name })) }]),
        stderr: '',
      };
    };
    expect(() =>
      verifyRemoteD1MigrationsApplied({
        databaseName: 'clareos-db',
        env: 'production',
        resolvedConfigPath: null,
        runCli: missingRowCli,
      })
    ).toThrow(/missing 1 required migration\(s\): 0037_phaseE_integrity_closeout\.sql/);

    // 3. Fails if `_wm_migrations` contains a failed row
    const failedWmCli: CliRunnerFn = (_cmd, args) => {
      if (args.includes('list')) {
        return { status: 0, stdout: '✅ No migrations to apply!', stderr: '' };
      }
      const cmdSql = args[args.length - 1] || '';
      if (cmdSql.includes('failed_count')) {
        return { status: 0, stdout: JSON.stringify([{ results: [{ failed_count: 1 }] }]), stderr: '' };
      }
      return {
        status: 0,
        stdout: JSON.stringify([{ results: REQUIRED_MIGRATIONS.map((name) => ({ name })) }]),
        stderr: '',
      };
    };
    expect(() =>
      verifyRemoteD1MigrationsApplied({
        databaseName: 'clareos-db',
        env: 'production',
        resolvedConfigPath: null,
        runCli: failedWmCli,
      })
    ).toThrow(/1 failed migration record/);

    // 4. Succeeds when all 37 migrations are applied and 0 failed rows exist
    const healthyCli: CliRunnerFn = (_cmd, args) => {
      if (args.includes('list')) {
        return { status: 0, stdout: '✅ No migrations to apply!', stderr: '' };
      }
      const cmdSql = args[args.length - 1] || '';
      if (cmdSql.includes('failed_count')) {
        return { status: 0, stdout: JSON.stringify([{ results: [{ failed_count: 0 }] }]), stderr: '' };
      }
      return {
        status: 0,
        stdout: JSON.stringify([{ results: REQUIRED_MIGRATIONS.map((name) => ({ name })) }]),
        stderr: '',
      };
    };
    expect(
      verifyRemoteD1MigrationsApplied({
        databaseName: 'clareos-db-staging',
        env: 'staging',
        resolvedConfigPath: null,
        runCli: healthyCli,
      })
    ).toEqual({ pending: [], verified: true });
  });

  it('detects migration-bypassed Worker deployments both in runtime requests and post-deploy health probes', async () => {
    const emptyDb = new LocalD1Database(':memory:');
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-bypass-'));
    cleanups.push(() => {
      emptyDb.raw.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    const errLogs: string[] = [];
    vi.spyOn(console, 'error').mockImplementation((msg) => {
      errLogs.push(String(msg));
    });

    const res = await cloudflareEntry.fetch(
      new Request('https://clareos.bypass-test.workers.dev/api/health'),
      {
        DB: emptyDb as unknown as D1DatabaseLike,
        APP_KV: new LocalKVNamespace(),
        SOURCE_BUCKET: new LocalR2Bucket(path.join(tmpDir, 'r2')),
        ENVIRONMENT: 'production',
        DISABLE_RUNTIME_MIGRATIONS: 'true',
        ENCRYPTION_KEY: 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=',
      }
    );

    expect(res.status).toBe(503);
    const body = (await res.json()) as {
      ok: boolean;
      code: string;
      migrationBypassDetected?: boolean;
      migrations?: { required: number; applied: number; missingCount: number };
      error: string;
    };
    expect(body.ok).toBe(false);
    expect(body.code).toBe('DATABASE_SCHEMA_NOT_READY');
    expect(body.migrationBypassDetected).toBe(true);
    expect(body.migrations).toEqual({
      required: REQUIRED_MIGRATIONS.length,
      applied: 0,
      missingCount: REQUIRED_MIGRATIONS.length,
    });
    // Must not expose internal SQL migration filenames in public HTTP JSON
    expect(body.error).not.toContain('0001_initial.sql');
    expect(errLogs.some((l) => l.includes('worker.d1_migration_bypass_detected'))).toBe(true);

    // Post-deploy probe fails closed immediately on bypassed health endpoint
    await expect(
      verifyLiveHealthEndpoint('https://clareos.bypass-test.workers.dev', {
        waitMsOverride: [0],
        requireHealthy: true,
        fetchImpl: async () =>
          new Response(JSON.stringify(body), {
            status: 503,
            headers: { 'Content-Type': 'application/json' },
          }),
      })
    ).rejects.toThrow(/Deployment bypass or uninitialized D1 schema detected/);

    // Post-deploy probe succeeds only when health reports ok:true, database:'ready', and full migrations
    await expect(
      verifyLiveHealthEndpoint('https://clareos.healthy-test.workers.dev', {
        waitMsOverride: [0],
        requireHealthy: true,
        fetchImpl: async () =>
          new Response(
            JSON.stringify({
              ok: true,
              status: 'healthy',
              database: 'ready',
              migrations: { required: REQUIRED_MIGRATIONS.length, applied: REQUIRED_MIGRATIONS.length },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          ),
      })
    ).resolves.toBeUndefined();
  });

  it('prevents concurrent migration/deployment runs via exclusive lock and validates CI/CD workflow gates', () => {
    const lockDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-lock-test-'));
    cleanups.push(() => fs.rmSync(lockDir, { recursive: true, force: true }));

    const release = acquireDeployLock({
      env: 'production',
      databaseKey: 'clareos-db',
      lockDir,
    });
    expect(() =>
      acquireDeployLock({
        env: 'production',
        databaseKey: 'clareos-db',
        lockDir,
      })
    ).toThrow(/Concurrent deployment or migration operation already in progress/);

    // Different environment/database does not conflict
    const releaseStaging = acquireDeployLock({
      env: 'staging',
      databaseKey: 'clareos-db-staging',
      lockDir,
    });
    releaseStaging();
    release();

    // Re-acquiring after clean release succeeds
    const releaseAgain = acquireDeployLock({
      env: 'production',
      databaseKey: 'clareos-db',
      lockDir,
    });
    releaseAgain();

    const root = process.cwd();
    const ciYml = fs.readFileSync(path.join(root, '.github/workflows/ci.yml'), 'utf8');
    expect(ciYml).toContain('deploy -- --env=production --dry-run');
    expect(ciYml).toContain('deploy -- --env=staging --dry-run');
    expect(ciYml).toContain('deploy -- --env=preview --dry-run');
    expect(ciYml).not.toContain('deploy:preflight');

    const deployYml = fs.readFileSync(path.join(root, '.github/workflows/deploy.yml'), 'utf8');
    expect(deployYml).toContain('cancel-in-progress: false');
    expect(deployYml).toContain('validateDatabaseBindingTarget');
    expect(deployYml).toContain('bun run validate:wrangler');
    expect(deployYml).toContain('bun run migrations:check');
    expect(deployYml).toContain('bun run build');
    expect(deployYml).not.toContain('CLOUDFLARE_API_TOKEN');
    expect(deployYml).not.toContain('CLOUDFLARE_ACCOUNT_ID');
  });
});
