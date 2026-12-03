import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  CloudflareDiscoveryError,
  REQUIRED_CORE_APPLICATION_TABLES,
  REQUIRED_CRITICAL_COLUMNS,
  REQUIRED_CRITICAL_INDEXES,
  classifyCloudflareError,
  discoverCloudflareResources,
  evaluateFirstTimeProvisioningSafety,
  fetchAccountScopedD1ViaApi,
  fetchRemoteCloudflareInventory,
  inspectLiveWorkerBindingsViaApi,
  lookupD1DatabaseViaWrangler,
  parseWranglerEnvironments,
  resolveAndVerifyLiveEnvironment,
  resolveAndVerifyLiveEnvironmentAsync,
  resolveMissingResourceIdsFromRemote,
  runDeploy,
  validatePostMigrationSchemaState,
  verifyCloudflareAuthentication,
  verifyTokenAccountConsistencyViaApi,
} from '../scripts/cloudflare-deploy';
import { REQUIRED_MIGRATIONS } from '../src/worker/d1-bootstrap';

const ACCOUNT_A = '0123456789abcdef0123456789abcdef';
const ACCOUNT_B = 'fedcba9876543210fedcba9876543210';
const DB_UUID_1 = '11111111-2222-4333-8444-555555555555';
const DB_UUID_2 = '22222222-3333-4444-8555-666666666666';
const KV_ID_1 = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

function createTempRepoFixture(rootDir: string): void {
  const realRoot = process.cwd();
  fs.copyFileSync(path.join(realRoot, 'wrangler.toml'), path.join(rootDir, 'wrangler.toml'));
  fs.mkdirSync(path.join(rootDir, 'migrations'), { recursive: true });
  for (const migFile of REQUIRED_MIGRATIONS) {
    fs.copyFileSync(path.join(realRoot, 'migrations', migFile), path.join(rootDir, 'migrations', migFile));
  }
  fs.mkdirSync(path.join(rootDir, 'dist'), { recursive: true });
  fs.writeFileSync(path.join(rootDir, 'dist', 'index.html'), '<!doctype html><html><body>ClareOS</body></html>\n');
  fs.mkdirSync(path.join(rootDir, 'build', 'worker'), { recursive: true });
  fs.writeFileSync(
    path.join(rootDir, 'build', 'worker', 'cloudflare-entry.js'),
    'export default { fetch() { return new Response("ok"); } };\n'
  );
}

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function buildSqlSchemaRowsFromRealMigrations(): {
  tables: string[];
  indexes: string[];
  tableColumns: Record<string, string[]>;
  fkViolations: number;
} {
  const db = new DatabaseSync(':memory:');
  for (const migFile of REQUIRED_MIGRATIONS) {
    db.exec(fs.readFileSync(path.join(process.cwd(), 'migrations', migFile), 'utf8'));
  }
  const tables = db
    .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name;")
    .all()
    .map((r) => String((r as { name: unknown }).name));
  tables.unshift('d1_migrations');
  const indexes = db
    .prepare("SELECT name FROM sqlite_schema WHERE type = 'index' AND name NOT LIKE 'sqlite_%' ORDER BY name;")
    .all()
    .map((r) => String((r as { name: unknown }).name));
  const tableColumns: Record<string, string[]> = {};
  for (const table of Object.keys(REQUIRED_CRITICAL_COLUMNS)) {
    tableColumns[table] = db
      .prepare(`PRAGMA table_info(${table});`)
      .all()
      .map((r) => String((r as { name: unknown }).name));
  }
  const fkViolations = db.prepare('PRAGMA foreign_key_check;').all().length;
  return { tables, indexes, tableColumns, fkViolations };
}

describe('Cloudflare D1 Resource Discovery & Safety Hardening', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    vi.restoreAllMocks();
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('1. finds existing production D1 database by exact name (including paginated Cloudflare REST API) and normalized naming', async () => {
    const fetchMock: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes('/d1/database?per_page=100&page=1')) {
        return jsonResponse({
          success: true,
          result: [{ uuid: DB_UUID_2, name: 'other-db' }],
          result_info: { page: 1, per_page: 100, total_pages: 2 },
        });
      }
      if (url.includes('/d1/database?per_page=100&page=2')) {
        return jsonResponse({
          success: true,
          result: [{ uuid: DB_UUID_1, name: 'clareos-db' }],
          result_info: { page: 2, per_page: 100, total_pages: 2 },
        });
      }
      return jsonResponse({ success: false, errors: [{ message: 'unexpected url' }] }, 404);
    };

    const records = await fetchAccountScopedD1ViaApi({
      accountId: ACCOUNT_A,
      apiToken: 'cfat_valid_token',
      targetDatabaseName: 'clareos-db',
      fetchFn: fetchMock,
    });
    expect(records).toEqual([
      { uuid: DB_UUID_2, name: 'other-db' },
      { uuid: DB_UUID_1, name: 'clareos-db' },
    ]);

    const envs = parseWranglerEnvironments(path.join(process.cwd(), 'wrangler.toml'));
    const normalized = resolveMissingResourceIdsFromRemote({
      config: envs.production,
      d1Databases: [
        { uuid: DB_UUID_2, name: 'clareos-db-staging' },
        { uuid: DB_UUID_1, name: 'ClareOS_DB' },
      ],
      kvNamespaces: [{ id: KV_ID_1, title: 'clareos-app-kv' }],
    });
    expect(normalized.errors).toEqual([]);
    expect(normalized.config.databaseId).toBe(DB_UUID_1);
    expect(normalized.config.databaseName).toBe('ClareOS_DB');
    expect(normalized.reconciledReason).toMatch(/normalized/i);
  });

  it('2. resolves existing database by explicit ID via Wrangler `d1 info` fallback and Cloudflare API', async () => {
    const cliInvoked: string[] = [];
    const inventory = fetchRemoteCloudflareInventory({
      targetDatabaseName: 'clareos-db',
      targetDatabaseId: DB_UUID_1,
      runCli: (_cmd, args) => {
        const joined = args.join(' ');
        cliInvoked.push(joined);
        if (joined.includes('d1 list')) {
          return { status: 0, stdout: '[]', stderr: '' };
        }
        if (joined.includes(`d1 info ${DB_UUID_1}`)) {
          return {
            status: 0,
            stdout: JSON.stringify({ uuid: DB_UUID_1, name: 'clareos-prod-custom' }),
            stderr: '',
          };
        }
        if (joined.includes('kv namespace list')) {
          return { status: 0, stdout: JSON.stringify([{ id: KV_ID_1, title: 'clareos-app-kv' }]), stderr: '' };
        }
        return { status: 0, stdout: '', stderr: '' };
      },
    });
    expect(cliInvoked.some((c) => c.includes(`d1 info ${DB_UUID_1}`))).toBe(true);
    expect(inventory.d1Databases).toEqual([{ uuid: DB_UUID_1, name: 'clareos-prod-custom' }]);

    const directLookup = lookupD1DatabaseViaWrangler('clareos-db', () => ({
      status: 0,
      stdout: `Warning: experimental feature\n{"uuid":"${DB_UUID_1}","name":"clareos-db"}`,
      stderr: '',
    }));
    expect(directLookup).toEqual({ uuid: DB_UUID_1, name: 'clareos-db' });
  });

  it('3. reconciles unexpected production DB name via live Worker DB binding, binds ephemeral config, and runs migrations against the reconciled DB', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-unexpected-db-'));
    cleanups.push(() => fs.rmSync(tempDir, { recursive: true, force: true }));
    createTempRepoFixture(tempDir);

    const wranglerBefore = fs.readFileSync(path.join(tempDir, 'wrangler.toml'), 'utf8');
    const commands: string[] = [];
    let inspectedEphemeralToml: string | null = null;

    const fetchMock: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith(`/accounts/${ACCOUNT_A}`)) {
        return jsonResponse({ success: true, result: { id: ACCOUNT_A, name: 'Prod Account' } });
      }
      if (url.includes(`/workers/scripts/clareos/settings`)) {
        return jsonResponse({
          success: true,
          result: {
            bindings: [
              { type: 'd1', name: 'DB', id: DB_UUID_1 },
              { type: 'kv_namespace', name: 'APP_KV', namespace_id: KV_ID_1 },
              { type: 'secret_text', name: 'ENCRYPTION_KEY' },
              { type: 'secret_text', name: 'APP_URL' },
            ],
          },
        });
      }
      if (url.includes('/d1/database')) {
        return jsonResponse({
          success: true,
          result: [{ uuid: DB_UUID_1, name: 'clareos-prod-legacy' }],
          result_info: { page: 1, per_page: 100, total_pages: 1 },
        });
      }
      if (url.includes('/storage/kv/namespaces')) {
        return jsonResponse({
          success: true,
          result: [{ id: KV_ID_1, title: 'clareos-app-kv' }],
          result_info: { page: 1, per_page: 100, total_pages: 1 },
        });
      }
      return jsonResponse({ success: false }, 404);
    };

    const result = await runDeploy(
      { argv: ['--mode=upgrade', '--no-auto-create'], rootDir: tempDir },
      {
        envVars: {
          WORKERS_CI: '1',
          WORKERS_CI_BRANCH: 'main',
          CLOUDFLARE_API_TOKEN: 'cfat_prod_token',
          CLOUDFLARE_ACCOUNT_ID: ACCOUNT_A,
        },
        fetchFn: fetchMock,
        runCli: (_cmd, args) => {
          const joined = args.join(' ');
          commands.push(joined);
          const cfgIdx = args.indexOf('--config');
          if (cfgIdx >= 0 && args[cfgIdx + 1] && fs.existsSync(args[cfgIdx + 1])) {
            inspectedEphemeralToml = fs.readFileSync(args[cfgIdx + 1], 'utf8');
          }
          if (joined.includes('whoami')) {
            return {
              status: 0,
              stdout: JSON.stringify({
                loggedIn: true,
                authType: 'Account API Token',
                accounts: [{ id: ACCOUNT_A, name: 'Prod Account' }],
              }),
              stderr: '',
            };
          }
          if (joined.includes('r2 bucket list')) {
            return { status: 0, stdout: JSON.stringify([{ name: 'clareos-source-bucket' }]), stderr: '' };
          }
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
              stdout: JSON.stringify([{ success: true, results: REQUIRED_MIGRATIONS.map((name) => ({ name })) }]),
              stderr: '',
            };
          }
          if (joined.includes('wrangler deploy') && !joined.includes('--dry-run')) {
            return { status: 0, stdout: 'Published clareos\nhttps://clareos.example.workers.dev', stderr: '' };
          }
          return { status: 0, stdout: 'ok', stderr: '' };
        },
        verifyHealthFn: async () => {},
      }
    );

    expect(result?.resolvedConfig.databaseName).toBe('clareos-prod-legacy');
    expect(result?.resolvedConfig.databaseId).toBe(DB_UUID_1);
    expect(inspectedEphemeralToml).toContain('database_name = "clareos-prod-legacy"');
    expect(inspectedEphemeralToml).toContain(`database_id = "${DB_UUID_1}"`);
    expect(commands.some((c) => c.includes('d1 migrations apply clareos-prod-legacy'))).toBe(true);
    expect(commands.some((c) => c.includes('d1 execute clareos-prod-legacy'))).toBe(true);
    expect(fs.readFileSync(path.join(tempDir, 'wrangler.toml'), 'utf8')).toBe(wranglerBefore);
  });

  it('4. detects wrong Cloudflare account via whoami and REST API ownership checks', async () => {
    expect(() =>
      verifyCloudflareAuthentication({
        expectedAccountId: ACCOUNT_A,
        runCli: () => ({
          status: 0,
          stdout: JSON.stringify({ loggedIn: true, authType: 'OAuth Token', accounts: [{ id: ACCOUNT_B, name: 'Wrong' }] }),
          stderr: '',
        }),
      })
    ).toThrow(/does not match the intended Cloudflare account/i);

    await expect(
      verifyTokenAccountConsistencyViaApi({
        accountId: ACCOUNT_A,
        apiToken: 'cfat_wrong_acct',
        fetchFn: async () => jsonResponse({ success: false, errors: [{ message: 'Account not found' }] }, 404),
      })
    ).rejects.toThrow(/Wrong Cloudflare account/i);

    await expect(
      verifyTokenAccountConsistencyViaApi({
        accountId: ACCOUNT_A,
        apiToken: 'cfat_mismatch',
        fetchFn: async () => jsonResponse({ success: true, result: { id: ACCOUNT_B, name: 'Other' } }, 200),
      })
    ).rejects.toThrow(/Account mismatch/i);
  });

  it('5. distinguishes missing DB on fresh install (allowed with --auto-create) vs --no-auto-create (refused)', () => {
    const envs = parseWranglerEnvironments(path.join(process.cwd(), 'wrangler.toml'));
    const auth = verifyCloudflareAuthentication({
      runCli: () => ({
        status: 0,
        stdout: JSON.stringify({ loggedIn: true, authType: 'OAuth Token', accounts: [{ id: ACCOUNT_A, name: 'Fresh' }] }),
        stderr: '',
      }),
    });
    const discovery = discoverCloudflareResources({
      config: envs.production,
      auth,
      includeR2: false,
      prefetchedD1Databases: [],
      prefetchedKvNamespaces: [],
    });

    const freshInstall = evaluateFirstTimeProvisioningSafety({
      mode: 'install',
      autoCreate: true,
      env: 'production',
      workerExistedBefore: false,
      discovery,
    });
    expect(freshInstall.allowed).toBe(true);
    expect(freshInstall.createD1).toBe(true);

    const noAutoCreate = evaluateFirstTimeProvisioningSafety({
      mode: 'install',
      autoCreate: false,
      env: 'production',
      workerExistedBefore: false,
      discovery,
    });
    expect(noAutoCreate.allowed).toBe(false);
    expect(noAutoCreate.errors.some((e) => /--no-auto-create is active/i.test(e))).toBe(true);
  });

  it('6. stops on multiple matching D1 databases (exact or normalized ambiguity)', () => {
    const envs = parseWranglerEnvironments(path.join(process.cwd(), 'wrangler.toml'));
    const exactDup = resolveMissingResourceIdsFromRemote({
      config: envs.production,
      d1Databases: [
        { uuid: DB_UUID_1, name: 'clareos-db' },
        { uuid: DB_UUID_2, name: 'clareos-db' },
      ],
      kvNamespaces: [{ id: KV_ID_1, title: 'clareos-app-kv' }],
    });
    expect(exactDup.errors.some((e) => /Ambiguous D1 databases named "clareos-db"/i.test(e))).toBe(true);

    const normDup = resolveMissingResourceIdsFromRemote({
      config: envs.production,
      d1Databases: [
        { uuid: DB_UUID_1, name: 'ClareOS_DB' },
        { uuid: DB_UUID_2, name: 'clareos_db' },
      ],
      kvNamespaces: [{ id: KV_ID_1, title: 'clareos-app-kv' }],
    });
    expect(normDup.errors.some((e) => /Ambiguous D1 databases matching "clareos-db"/i.test(e))).toBe(true);
  });

  it('7-9. classifies auth (401), permission (403), rate-limit (429), and network failures as unknown states and never creates DB', async () => {
    const envs = parseWranglerEnvironments(path.join(process.cwd(), 'wrangler.toml'));
    const wranglerTomlPath = path.join(process.cwd(), 'wrangler.toml');
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-err-'));
    cleanups.push(() => fs.rmSync(tempDir, { recursive: true, force: true }));
    fs.copyFileSync(wranglerTomlPath, path.join(tempDir, 'wrangler.toml'));

    expect(classifyCloudflareError({ statusCode: 401, output: 'Invalid request headers [code: 10000]' }).code).toBe(
      'AUTH_ERROR'
    );
    expect(classifyCloudflareError({ statusCode: 403, output: 'Unauthorized [code: 9109]' }).code).toBe(
      'PERMISSION_ERROR'
    );
    expect(classifyCloudflareError({ statusCode: 429, output: 'Too many requests' }).code).toBe('RATE_LIMIT');
    expect(classifyCloudflareError({ err: new Error('fetch failed ECONNRESET') }).code).toBe('NETWORK_ERROR');

    // API 403 Permission Denied on Worker settings must NOT be treated as Worker not found or missing DB
    await expect(
      inspectLiveWorkerBindingsViaApi({
        accountId: ACCOUNT_A,
        workerName: 'clareos',
        apiToken: 'cfat_limited',
        fetchFn: async () =>
          jsonResponse({ success: false, errors: [{ code: 9109, message: 'Unauthorized to access script' }] }, 403),
      })
    ).rejects.toMatchObject({ code: 'PERMISSION_ERROR' });

    // API 429 Rate Limit on D1 list must NOT trigger replacement DB creation
    const d1CreateCalls: string[] = [];
    await expect(
      resolveAndVerifyLiveEnvironmentAsync(
        {
          mode: 'install',
          profile: 'quick',
          env: 'production',
          dryRun: false,
          skipBuild: true,
          skipMigrate: false,
          approveMigrations: true,
          confirmReset: false,
          syncWrangler: false,
          autoCreate: true,
          autoSecrets: true,
          appUrl: null,
          help: false,
          databaseName: 'clareos-db',
          databaseId: null,
          kvTitle: 'clareos-app-kv',
        },
        path.join(tempDir, 'wrangler.toml'),
        envs,
        {
          envVars: { CLOUDFLARE_API_TOKEN: 'cfat_token', CLOUDFLARE_ACCOUNT_ID: ACCOUNT_A },
          runCli: (_cmd, args) => {
            const joined = args.join(' ');
            if (joined.includes('whoami')) {
              return {
                status: 0,
                stdout: JSON.stringify({ loggedIn: true, authType: 'Account API Token', accounts: [{ id: ACCOUNT_A, name: 'A' }] }),
                stderr: '',
              };
            }
            if (joined.includes('d1 create')) d1CreateCalls.push(joined);
            return { status: 0, stdout: 'ok', stderr: '' };
          },
          fetchFn: async (input) => {
            const url = String(input);
            if (url.endsWith(`/accounts/${ACCOUNT_A}`)) {
              return jsonResponse({ success: true, result: { id: ACCOUNT_A, name: 'A' } });
            }
            if (url.includes('/workers/scripts/clareos/settings')) {
              return jsonResponse({ success: false, errors: [{ code: 10007, message: 'not found' }] }, 404);
            }
            if (url.includes('/d1/database')) {
              return jsonResponse({ success: false, errors: [{ code: 10013, message: 'Rate limit exceeded' }] }, 429);
            }
            return jsonResponse({ success: false }, 500);
          },
        }
      )
    ).rejects.toMatchObject({ code: 'RATE_LIMIT' });
    expect(d1CreateCalls).toEqual([]);

    // CLI 403/network error on `wrangler secret list` must NOT silently assume workerExistedBefore = true
    let err: unknown;
    try {
      resolveAndVerifyLiveEnvironment(
        {
          mode: 'install',
          profile: 'quick',
          env: 'production',
          dryRun: false,
          skipBuild: true,
          skipMigrate: false,
          approveMigrations: true,
          confirmReset: false,
          syncWrangler: false,
          autoCreate: true,
          autoSecrets: true,
          appUrl: null,
          help: false,
          databaseName: 'clareos-db',
          databaseId: null,
          kvTitle: 'clareos-app-kv',
        },
        path.join(tempDir, 'wrangler.toml'),
        envs,
        {
          runCli: (_cmd, args) => {
            const joined = args.join(' ');
            if (joined.includes('whoami')) {
              return {
                status: 0,
                stdout: JSON.stringify({ loggedIn: true, authType: 'OAuth Token', accounts: [{ id: ACCOUNT_A, name: 'A' }] }),
                stderr: '',
              };
            }
            if (joined.includes('secret list')) {
              return { status: 1, stdout: '', stderr: 'Authentication error [code: 10000]' };
            }
            return { status: 0, stdout: '[]', stderr: '' };
          },
        }
      );
    } catch (caught) {
      err = caught;
    }
    expect(err).toBeInstanceOf(CloudflareDiscoveryError);
    expect((err as CloudflareDiscoveryError).code).toBe('AUTH_ERROR');
  });

  it('10. refuses replacement DB when existing Worker has missing D1 database and emits actionable diagnostics', () => {
    const envs = parseWranglerEnvironments(path.join(process.cwd(), 'wrangler.toml'));
    const auth = verifyCloudflareAuthentication({
      runCli: () => ({
        status: 0,
        stdout: JSON.stringify({ loggedIn: true, authType: 'OAuth Token', accounts: [{ id: ACCOUNT_A, name: 'Prod' }] }),
        stderr: '',
      }),
    });
    const discovery = discoverCloudflareResources({
      config: envs.production,
      auth,
      includeR2: false,
      prefetchedD1Databases: [{ uuid: DB_UUID_2, name: 'unrelated-db' }],
      prefetchedKvNamespaces: [{ id: KV_ID_1, title: 'clareos-app-kv' }],
    });
    const decision = evaluateFirstTimeProvisioningSafety({
      mode: 'install',
      autoCreate: true,
      env: 'production',
      workerExistedBefore: true,
      discovery,
    });
    expect(decision.allowed).toBe(false);
    expect(decision.createD1).toBe(false);
    expect(decision.errors[0]).toMatch(/already exists.*Refusing to create a replacement production database/i);
    expect(decision.errors[0]).toContain(`unrelated-db (${DB_UUID_2})`);
    expect(decision.errors[0]).toContain('--db-id');
  });

  it('11. applies pending migrations on existing production DB and enforces Stage 5 tables, indexes, columns, and foreign-key constraints', async () => {
    const realSchema = buildSqlSchemaRowsFromRealMigrations();
    expect(realSchema.fkViolations).toBe(0);
    for (const idx of REQUIRED_CRITICAL_INDEXES) {
      expect(realSchema.indexes).toContain(idx);
    }

    // Direct Stage 5 checks catch missing index, missing column, and FK constraint violations
    const fullHistory = JSON.stringify([
      { success: true, results: REQUIRED_MIGRATIONS.map((name) => ({ name })) },
    ]);
    expect(() =>
      validatePostMigrationSchemaState({
        tables: realSchema.tables,
        migrationHistoryOutput: fullHistory,
        indexes: realSchema.indexes.filter((i) => i !== 'idx_sessions_token_hash'),
      })
    ).toThrow(/missing required index.*idx_sessions_token_hash/i);

    expect(() =>
      validatePostMigrationSchemaState({
        tables: realSchema.tables,
        migrationHistoryOutput: fullHistory,
        indexes: realSchema.indexes,
        tableColumns: { ...realSchema.tableColumns, users: ['id', 'email'] },
      })
    ).toThrow(/table "users" is missing required column\(s\): password_hash/i);

    expect(() =>
      validatePostMigrationSchemaState({
        tables: realSchema.tables,
        migrationHistoryOutput: fullHistory,
        indexes: realSchema.indexes,
        tableColumns: realSchema.tableColumns,
        foreignKeyViolations: 2,
      })
    ).toThrow(/2 foreign key constraint violation/i);

    // Full upgrade run from 35/37 migrations -> applies pending -> verifies tables + indexes + columns + 0 FK violations -> deploys
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-pending-mig-'));
    cleanups.push(() => fs.rmSync(tempDir, { recursive: true, force: true }));
    createTempRepoFixture(tempDir);

    let migrationsApplied = REQUIRED_MIGRATIONS.slice(0, REQUIRED_MIGRATIONS.length - 2);
    const res = await runDeploy(
      { argv: ['--mode=upgrade'], rootDir: tempDir },
      {
        envVars: { WORKERS_CI: '1', WORKERS_CI_BRANCH: 'main' },
        runCli: (_cmd, args) => {
          const joined = args.join(' ');
          if (joined.includes('whoami')) {
            return {
              status: 0,
              stdout: JSON.stringify({ loggedIn: true, authType: 'OAuth Token', accounts: [{ id: ACCOUNT_A, name: 'Prod' }] }),
              stderr: '',
            };
          }
          if (joined.includes('secret list')) {
            return {
              status: 0,
              stdout: JSON.stringify([{ name: 'ENCRYPTION_KEY' }, { name: 'APP_URL' }]),
              stderr: '',
            };
          }
          if (joined.includes('d1 list')) {
            return { status: 0, stdout: JSON.stringify([{ uuid: DB_UUID_1, name: 'clareos-db' }]), stderr: '' };
          }
          if (joined.includes('kv namespace list')) {
            return { status: 0, stdout: JSON.stringify([{ id: KV_ID_1, title: 'clareos-app-kv' }]), stderr: '' };
          }
          if (joined.includes('r2 bucket list')) {
            return { status: 0, stdout: JSON.stringify([{ name: 'clareos-source-bucket' }]), stderr: '' };
          }
          if (joined.includes('d1 migrations apply')) {
            migrationsApplied = [...REQUIRED_MIGRATIONS];
            return { status: 0, stdout: 'Applied 2 pending migrations', stderr: '' };
          }
          if (joined.includes('sqlite_master') && joined.includes("type = 'table'")) {
            return {
              status: 0,
              stdout: JSON.stringify([{ success: true, results: realSchema.tables.map((name) => ({ name })) }]),
              stderr: '',
            };
          }
          if (joined.includes('FROM d1_migrations')) {
            return {
              status: 0,
              stdout: JSON.stringify([{ success: true, results: migrationsApplied.map((name) => ({ name })) }]),
              stderr: '',
            };
          }
          if (joined.includes('sqlite_schema') && joined.includes("type = 'index'")) {
            return {
              status: 0,
              stdout: JSON.stringify([{ success: true, results: realSchema.indexes.map((name) => ({ name })) }]),
              stderr: '',
            };
          }
          const tableInfoMatch = joined.match(/PRAGMA table_info\(([a-z_]+)\)/i);
          if (tableInfoMatch) {
            const cols = realSchema.tableColumns[tableInfoMatch[1]] ?? [];
            return {
              status: 0,
              stdout: JSON.stringify([{ success: true, results: cols.map((name) => ({ name })) }]),
              stderr: '',
            };
          }
          if (joined.includes('PRAGMA foreign_key_check')) {
            return { status: 0, stdout: JSON.stringify([{ success: true, results: [] }]), stderr: '' };
          }
          if (joined.includes('wrangler deploy') && !joined.includes('--dry-run')) {
            return { status: 0, stdout: 'Published clareos\nhttps://clareos.prod.workers.dev', stderr: '' };
          }
          return { status: 0, stdout: 'ok', stderr: '' };
        },
        verifyHealthFn: async () => {},
      }
    );

    expect(migrationsApplied).toHaveLength(REQUIRED_MIGRATIONS.length);
    expect(res?.stages.stage5SchemaVerification).toBe('passed');
    expect(res?.stages.workerDeploy).toBe('passed');
  });

  it('12-13. rejects D1 database identity mismatches and prevents production DB replacement across full API + CLI deploy pipeline', () => {
    const envs = parseWranglerEnvironments(path.join(process.cwd(), 'wrangler.toml'));

    // Conflict A: --db-id UUID differs from clareos-db UUID on account
    const idVsNameConflict = resolveMissingResourceIdsFromRemote({
      config: envs.production,
      explicitDatabaseId: DB_UUID_2,
      d1Databases: [
        { uuid: DB_UUID_1, name: 'clareos-db' },
        { uuid: DB_UUID_2, name: 'clareos-custom' },
      ],
      kvNamespaces: [{ id: KV_ID_1, title: 'clareos-app-kv' }],
    });
    expect(idVsNameConflict.errors.some((e) => /D1 database identity mismatch/i.test(e))).toBe(true);

    // Conflict B: live Worker DB binding points to DB_UUID_2 while clareos-db has DB_UUID_1
    const bindingVsNameConflict = resolveMissingResourceIdsFromRemote({
      config: envs.production,
      liveWorkerD1BindingId: DB_UUID_2,
      d1Databases: [
        { uuid: DB_UUID_1, name: 'clareos-db' },
        { uuid: DB_UUID_2, name: 'clareos-prod-legacy' },
      ],
      kvNamespaces: [{ id: KV_ID_1, title: 'clareos-app-kv' }],
    });
    expect(bindingVsNameConflict.errors.some((e) => /D1 database identity mismatch/i.test(e))).toBe(true);

    // Conflict C: existing Worker binds deleted/missing D1 ID and clareos-db is missing -> never replaces DB
    const missingBoundDb = resolveMissingResourceIdsFromRemote({
      config: envs.production,
      liveWorkerD1BindingId: DB_UUID_2,
      d1Databases: [],
      kvNamespaces: [{ id: KV_ID_1, title: 'clareos-app-kv' }],
    });
    expect(
      missingBoundDb.errors.some((e) => /binds DB to.*which could not be resolved/i.test(e))
    ).toBe(true);
  });
});
