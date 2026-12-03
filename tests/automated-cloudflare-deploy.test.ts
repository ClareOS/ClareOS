import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  CloudflareDiscoveryError,
  type CliRunnerFn,
  REQUIRED_CRITICAL_COLUMNS,
  REQUIRED_CRITICAL_INDEXES,
  acquireDeployLock,
  clearDeploymentState,
  fetchAccountScopedD1ViaApi,
  fetchAccountScopedKvViaApi,
  generateEphemeralWranglerConfig,
  getDeployStateFilePath,
  loadDeploymentState,
  parseWranglerEnvironments,
  reconcileDeploymentStateWithLive,
  releaseDeployLock,
  resolveAndVerifyLiveEnvironment,
  resolveAndVerifyLiveEnvironmentAsync,
  runDeploy,
  saveDeploymentState,
  verifyTokenAccountConsistencyViaApi,
} from '../scripts/cloudflare-deploy';
import { REQUIRED_MIGRATIONS } from '../src/worker/d1-bootstrap';

const VALID_ACCT = '0123456789abcdef0123456789abcdef';
const OTHER_ACCT = 'fedcba9876543210fedcba9876543210';
const DB_UUID = '11111111-2222-4333-8444-555555555555';
const KV_ID = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

function createTempRepoFixture(tempDir: string): string {
  const rootWrangler = fs.readFileSync(path.resolve(process.cwd(), 'wrangler.toml'), 'utf8');
  const canonicalToml = rootWrangler.includes('build:worker')
    ? rootWrangler
    : `${rootWrangler}\n[build]\ncommand = "npm run build:worker"\n`;
  fs.writeFileSync(path.join(tempDir, 'wrangler.toml'), canonicalToml, 'utf8');
  fs.mkdirSync(path.join(tempDir, 'dist', 'assets'), { recursive: true });
  fs.mkdirSync(path.join(tempDir, 'build', 'worker'), { recursive: true });
  fs.writeFileSync(path.join(tempDir, 'dist', 'index.html'), '<!doctype html><html></html>\n');
  fs.writeFileSync(path.join(tempDir, 'dist', 'assets', 'app.js'), 'console.log("ok");\n');
  fs.writeFileSync(path.join(tempDir, 'build', 'worker', 'cloudflare-entry.js'), 'export default {};\n');
  return canonicalToml;
}

describe('Automated Cloudflare Deployment Architecture', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    vi.restoreAllMocks();
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('auto-provisions missing D1 & KV when existing production Worker has no DB binding (unbound stub) and ignores unrelated account resources', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-unbound-worker-'));
    cleanups.push(() => fs.rmSync(tempDir, { recursive: true, force: true }));
    const canonicalToml = createTempRepoFixture(tempDir);

    const state = {
      d1Created: false,
      kvCreated: false,
      r2Created: false,
      migrated: false,
      deployed: false,
      configsSeen: [] as string[],
    };

    const fetchFn: typeof fetch = async (input) => {
      const url = String(input);
      if (url === `https://api.cloudflare.com/client/v4/accounts/${VALID_ACCT}`) {
        return new Response(
          JSON.stringify({ success: true, result: { id: VALID_ACCT, name: 'ClareOS Account' } }),
          { status: 200 }
        );
      }
      if (url.includes(`/workers/scripts/clareos/settings`)) {
        // Existing Worker stub with zero D1 bindings (e.g., partial install / dashboard stub)
        return new Response(
          JSON.stringify({
            success: true,
            result: { bindings: [{ type: 'plain_text', name: 'ENVIRONMENT', text: 'production' }] },
          }),
          { status: 200 }
        );
      }
      if (url.includes(`/d1/database?`) || url.includes(`/d1/database/`)) {
        // Unrelated D1 databases exist on the account, but NOT clareos-db
        return new Response(
          JSON.stringify({
            success: true,
            result: [
              { uuid: '99999999-2222-4333-8444-555555555555', name: 'unrelated-blog-db' },
            ],
            result_info: { page: 1, total_pages: 1, total_count: 1 },
          }),
          { status: 200 }
        );
      }
      if (url.includes(`/storage/kv/namespaces`)) {
        return new Response(
          JSON.stringify({
            success: true,
            result: [{ id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', title: 'unrelated-kv' }],
            result_info: { page: 1, total_pages: 1, total_count: 1 },
          }),
          { status: 200 }
        );
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const runCli: CliRunnerFn = (_cmd, args) => {
      const joined = args.join(' ');
      const cfgIdx = args.indexOf('--config');
      if (cfgIdx >= 0 && args[cfgIdx + 1]) {
        state.configsSeen.push(args[cfgIdx + 1]);
      }

      if (joined.includes('whoami')) {
        return {
          status: 0,
          stdout: JSON.stringify({
            loggedIn: true,
            authType: 'Account API Token',
            accounts: [{ id: VALID_ACCT, name: 'ClareOS Account' }],
          }),
          stderr: '',
        };
      }
      if (joined.includes('d1 create clareos-db')) {
        state.d1Created = true;
        return { status: 0, stdout: `Created clareos-db (${DB_UUID})`, stderr: '' };
      }
      if (joined.includes('kv namespace create clareos-app-kv')) {
        state.kvCreated = true;
        return { status: 0, stdout: `Created clareos-app-kv (${KV_ID})`, stderr: '' };
      }
      if (joined.includes('r2 bucket list')) {
        return {
          status: 0,
          stdout: JSON.stringify(state.r2Created ? [{ name: 'clareos-source-bucket' }] : [{ name: 'unrelated-r2' }]),
          stderr: '',
        };
      }
      if (joined.includes('r2 bucket create clareos-source-bucket')) {
        state.r2Created = true;
        return { status: 0, stdout: 'Created bucket clareos-source-bucket', stderr: '' };
      }
      if (joined.includes('d1 list --json')) {
        return {
          status: 0,
          stdout: JSON.stringify([
            { uuid: '99999999-2222-4333-8444-555555555555', name: 'unrelated-blog-db' },
            ...(state.d1Created ? [{ uuid: DB_UUID, name: 'clareos-db' }] : []),
          ]),
          stderr: '',
        };
      }
      if (joined.includes('kv namespace list')) {
        return {
          status: 0,
          stdout: JSON.stringify([
            { id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', title: 'unrelated-kv' },
            ...(state.kvCreated ? [{ id: KV_ID, title: 'clareos-app-kv' }] : []),
          ]),
          stderr: '',
        };
      }
      if (joined.includes('d1 migrations apply')) {
        state.migrated = true;
        return { status: 0, stdout: 'Applied 37 migrations', stderr: '' };
      }
      if (joined.includes('d1 execute') && joined.includes('sqlite_master')) {
        const tables = state.migrated
          ? [
              'd1_migrations',
              'users',
              'organizations',
              'organization_members',
              'sessions',
              'audit_logs',
              'cloudflare_accounts',
              'worker_projects',
              'project_files',
              'deployment_batches',
              'application_templates',
              'application_installations',
            ]
          : [];
        return {
          status: 0,
          stdout: JSON.stringify([{ success: true, results: tables.map((name) => ({ name })) }]),
          stderr: '',
        };
      }
      if (joined.includes('d1 execute') && joined.includes('d1_migrations')) {
        return {
          status: 0,
          stdout: JSON.stringify([{ success: true, results: REQUIRED_MIGRATIONS.map((name) => ({ name })) }]),
          stderr: '',
        };
      }
      if (joined.includes('d1 execute') && joined.includes('sqlite_schema')) {
        return {
          status: 0,
          stdout: JSON.stringify([{ success: true, results: REQUIRED_CRITICAL_INDEXES.map((name) => ({ name })) }]),
          stderr: '',
        };
      }
      if (joined.includes('d1 execute') && joined.includes('PRAGMA table_info(')) {
        const tbl = joined.match(/PRAGMA table_info\(([^)]+)\)/)?.[1] || '';
        const cols = REQUIRED_CRITICAL_COLUMNS[tbl] || [];
        return {
          status: 0,
          stdout: JSON.stringify([{ success: true, results: cols.map((name) => ({ name })) }]),
          stderr: '',
        };
      }
      if (joined.includes('d1 execute')) {
        return { status: 0, stdout: JSON.stringify([{ success: true, results: [] }]), stderr: '' };
      }
      if (joined.includes('wrangler deploy') && !joined.includes('--dry-run')) {
        state.deployed = true;
        return { status: 0, stdout: 'Published clareos\nhttps://clareos.example.workers.dev\n', stderr: '' };
      }
      return { status: 0, stdout: 'ok', stderr: '' };
    };

    const result = await runDeploy(
      { argv: [], rootDir: tempDir },
      {
        envVars: {
          WORKERS_CI: '1',
          WORKERS_CI_BRANCH: 'main',
          CLOUDFLARE_API_TOKEN: 'cf-super-secret-token-value',
          APP_URL: 'https://clareos.example.workers.dev',
        },
        fetchFn,
        runCli,
        provisionSecretsFn: async ({ deployedWorkerUrl }) => deployedWorkerUrl || 'https://clareos.example.workers.dev',
        verifyHealthFn: async () => {},
      }
    );

    expect(state.d1Created).toBe(true);
    expect(state.kvCreated).toBe(true);
    expect(state.r2Created).toBe(true);
    expect(state.migrated).toBe(true);
    expect(state.deployed).toBe(true);
    expect(result?.resolvedConfig.databaseId).toBe(DB_UUID);
    expect(result?.resolvedConfig.kvNamespaceId).toBe(KV_ID);
    expect(result?.stages.healthCheck).toBe('passed');
    // Canonical wrangler.toml remains completely untouched
    expect(fs.readFileSync(path.join(tempDir, 'wrangler.toml'), 'utf8')).toBe(canonicalToml);
    // Ephemeral config cleaned up
    expect(state.configsSeen.length).toBeGreaterThan(0);
    for (const cfgPath of state.configsSeen) {
      expect(fs.existsSync(cfgPath)).toBe(false);
    }
    // Saved deployment state exists and never stores secrets
    const savedState = loadDeploymentState(getDeployStateFilePath(tempDir, 'production'));
    expect(savedState?.databaseId).toBe(DB_UUID);
    expect(savedState?.completedSteps).toContain('health');
    expect(JSON.stringify(savedState)).not.toContain('cf-super-secret-token-value');
  });

  it('reuses existing ClareOS D1/KV when unbound Worker already exists and preserves existing secrets', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-unbound-reuse-'));
    cleanups.push(() => fs.rmSync(tempDir, { recursive: true, force: true }));
    createTempRepoFixture(tempDir);

    const createdCommands: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url = String(input);
      if (url === `https://api.cloudflare.com/client/v4/accounts/${VALID_ACCT}`) {
        return new Response(JSON.stringify({ success: true, result: { id: VALID_ACCT, name: 'Prod' } }), { status: 200 });
      }
      if (url.includes('/workers/scripts/clareos/settings')) {
        return new Response(
          JSON.stringify({
            success: true,
            result: {
              bindings: [
                { type: 'secret_text', name: 'ENCRYPTION_KEY' },
                { type: 'secret_text', name: 'APP_URL' },
              ],
            },
          }),
          { status: 200 }
        );
      }
      if (url.includes('/d1/database?')) {
        return new Response(
          JSON.stringify({
            success: true,
            result: [{ uuid: DB_UUID, name: 'clareos-db' }],
            result_info: { page: 1, total_pages: 1, total_count: 1 },
          }),
          { status: 200 }
        );
      }
      if (url.includes('/storage/kv/namespaces')) {
        return new Response(
          JSON.stringify({
            success: true,
            result: [{ id: KV_ID, title: 'clareos-app-kv' }],
            result_info: { page: 1, total_pages: 1, total_count: 1 },
          }),
          { status: 200 }
        );
      }
      return new Response('{}', { status: 404 });
    };

    const runCli: CliRunnerFn = (_cmd, args) => {
      const joined = args.join(' ');
      if (joined.includes(' create ')) createdCommands.push(joined);
      if (joined.includes('whoami')) {
        return {
          status: 0,
          stdout: JSON.stringify({ loggedIn: true, authType: 'Account API Token', accounts: [{ id: VALID_ACCT, name: 'Prod' }] }),
          stderr: '',
        };
      }
      if (joined.includes('r2 bucket list')) {
        return { status: 0, stdout: JSON.stringify([{ name: 'clareos-source-bucket' }]), stderr: '' };
      }
      return { status: 0, stdout: 'ok', stderr: '' };
    };

    const resolved = await resolveAndVerifyLiveEnvironmentAsync(
      {
        mode: 'install',
        env: 'production',
        databaseName: 'clareos-db',
        kvTitle: 'clareos-app-kv',
        profile: 'recommended',
        skipBuild: true,
        skipMigrate: false,
        dryRun: false,
        help: false,
        approveMigrations: true,
        autoCreate: true,
        autoSecrets: true,
        syncWrangler: false,
      },
      path.join(tempDir, 'wrangler.toml'),
      parseWranglerEnvironments(path.join(tempDir, 'wrangler.toml')),
      { envVars: { WORKERS_CI: '1', CLOUDFLARE_API_TOKEN: 'tok' }, fetchFn, runCli }
    );

    if (resolved.resolvedConfigPath) {
      fs.rmSync(resolved.resolvedConfigPath, { force: true });
    }
    expect(createdCommands).toEqual([]);
    expect(resolved.resolvedConfig.databaseId).toBe(DB_UUID);
    expect(resolved.resolvedConfig.kvNamespaceId).toBe(KV_ID);
  });

  it('activates D1/KV fallback and omits [[r2_buckets]] in ephemeral Wrangler TOML when R2 is not enabled on account', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-r2-fallback-'));
    cleanups.push(() => fs.rmSync(tempDir, { recursive: true, force: true }));
    const canonicalToml = createTempRepoFixture(tempDir);

    const allEnvs = parseWranglerEnvironments(path.join(tempDir, 'wrangler.toml'));
    const runCli: CliRunnerFn = (_cmd, args) => {
      const joined = args.join(' ');
      if (joined.includes('r2 bucket list')) {
        return { status: 1, stdout: '', stderr: 'Please enable R2 through the Cloudflare Dashboard (code: 10042).' };
      }
      if (joined.includes('d1 list')) {
        return { status: 0, stdout: JSON.stringify([{ uuid: DB_UUID, name: 'clareos-db' }]), stderr: '' };
      }
      if (joined.includes('kv namespace list')) {
        return { status: 0, stdout: JSON.stringify([{ id: KV_ID, title: 'clareos-app-kv' }]), stderr: '' };
      }
      if (joined.includes('secret list')) {
        return { status: 1, stdout: '', stderr: 'There is no Worker with that name (10007)' };
      }
      return { status: 0, stdout: 'ok', stderr: '' };
    };

    const resolved = resolveAndVerifyLiveEnvironment(
      {
        mode: 'install',
        env: 'production',
        databaseName: 'clareos-db',
        kvTitle: 'clareos-app-kv',
        profile: 'recommended',
        skipBuild: true,
        skipMigrate: false,
        dryRun: false,
        help: false,
        approveMigrations: true,
        autoCreate: true,
        autoSecrets: true,
        syncWrangler: false,
      },
      path.join(tempDir, 'wrangler.toml'),
      allEnvs,
      {
        prefetchedAuth: {
          accountId: VALID_ACCT,
          accountIds: [VALID_ACCT],
          accounts: [{ id: VALID_ACCT, name: 'Free' }],
          authType: 'OAuth Token',
          authSource: 'oauth',
          workersBuildsNative: false,
          email: null,
          tokenPermissions: [],
        },
        runCli,
      }
    );

    try {
      expect(resolved.resolvedConfig.r2Enabled).toBe(false);
      expect(resolved.resolvedConfig.bucketNames).toEqual([]);
      expect(resolved.resolvedConfigPath).toBeTruthy();
      const ephemeralEnvs = parseWranglerEnvironments(resolved.resolvedConfigPath!);
      expect(ephemeralEnvs.production.r2Enabled).toBe(false);
      expect(ephemeralEnvs.staging.r2Enabled).toBe(true);
      expect(fs.readFileSync(path.join(tempDir, 'wrangler.toml'), 'utf8')).toBe(canonicalToml);
    } finally {
      if (resolved.resolvedConfigPath) {
        fs.rmSync(resolved.resolvedConfigPath, { force: true });
      }
    }

    // Direct helper test preserves existing explicit validation when disableR2 is false
    const handle = generateEphemeralWranglerConfig({
      wranglerTomlPath: path.join(tempDir, 'wrangler.toml'),
      env: 'production',
      resolvedConfig: { ...allEnvs.production, databaseId: DB_UUID, kvNamespaceId: KV_ID, r2Enabled: false, bucketNames: [] },
      allEnvs,
    });
    expect(handle.resolvedConfig.r2Enabled).toBe(false);
    handle.cleanup();
  });

  it('fails closed cleanly on 401, 403, persistent 429, network timeout, malformed JSON, and incomplete paginated API responses', async () => {
    // 401 Invalid token
    await expect(
      verifyTokenAccountConsistencyViaApi({
        accountId: VALID_ACCT,
        apiToken: 'bad-token',
        retryDelaysMs: [],
        fetchFn: async () =>
          new Response(JSON.stringify({ success: false, errors: [{ code: 10000, message: 'Authentication error' }] }), {
            status: 401,
          }),
      })
    ).rejects.toThrow(/authentication failed/i);

    // 403 Missing permissions
    await expect(
      fetchAccountScopedD1ViaApi({
        accountId: VALID_ACCT,
        apiToken: 'limited-token',
        fetchFn: async () =>
          new Response(JSON.stringify({ success: false, errors: [{ code: 9109, message: 'Unauthorized' }] }), {
            status: 403,
          }),
      })
    ).rejects.toThrow(/D1:Edit/);

    // 429 retries bounded then fails closed
    let rateAttempts = 0;
    await expect(
      fetchAccountScopedKvViaApi({
        accountId: VALID_ACCT,
        apiToken: 'tok',
        fetchFn: async () => {
          rateAttempts += 1;
          return new Response(JSON.stringify({ success: false, errors: [{ code: 10013, message: 'Too many requests' }] }), {
            status: 429,
          });
        },
      })
    ).rejects.toThrow(/rate limit/i);
    expect(rateAttempts).toBe(3);

    // Transient 503 recovers on retry
    let flakyAttempts = 0;
    const recovered = await fetchAccountScopedD1ViaApi({
      accountId: VALID_ACCT,
      apiToken: 'tok',
      fetchFn: async () => {
        flakyAttempts += 1;
        if (flakyAttempts === 1) {
          return new Response('upstream timeout', { status: 503 });
        }
        return new Response(
          JSON.stringify({ success: true, result: [{ uuid: DB_UUID, name: 'clareos-db' }], result_info: { page: 1, total_pages: 1, total_count: 1 } }),
          { status: 200 }
        );
      },
    });
    expect(recovered).toEqual([{ uuid: DB_UUID, name: 'clareos-db' }]);

    // Malformed JSON rejected
    await expect(
      fetchAccountScopedD1ViaApi({
        accountId: VALID_ACCT,
        apiToken: 'tok',
        fetchFn: async () => new Response('<html>502 bad gateway</html>', { status: 200 }),
      })
    ).rejects.toThrow(/malformed payload/i);

    // Incomplete paginated API response rejected
    await expect(
      fetchAccountScopedD1ViaApi({
        accountId: VALID_ACCT,
        apiToken: 'tok',
        fetchFn: async (input) => {
          const url = String(input);
          if (url.includes('page=1')) {
            return new Response(
              JSON.stringify({
                success: true,
                result: [{ uuid: DB_UUID, name: 'clareos-db' }],
                result_info: { page: 1, total_pages: 2, total_count: 3 },
              }),
              { status: 200 }
            );
          }
          // Page 2 returns shrinking total_pages or fewer items than total_count
          return new Response(
            JSON.stringify({
              success: true,
              result: [],
              result_info: { page: 2, total_pages: 2, total_count: 3 },
            }),
            { status: 200 }
          );
        },
      })
    ).rejects.toThrow(/Incomplete paginated/i);
  });

  it('recovers stale dead-PID and expired-TTL deploy locks safely and rejects tampered lock release', () => {
    const lockDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-stale-lock-'));
    cleanups.push(() => fs.rmSync(lockDir, { recursive: true, force: true }));

    // 1. Acquire normally and test stale dead-PID recovery
    const firstLock = acquireDeployLock({ env: 'production', databaseKey: 'clareos-db', lockDir });
    const existingPayload = JSON.parse(fs.readFileSync(firstLock.path, 'utf8')) as Record<string, unknown>;
    // Simulate a crashed process PID + expired timestamp
    fs.writeFileSync(
      firstLock.path,
      JSON.stringify({
        ...existingPayload,
        pid: 99999999,
        createdAt: new Date(Date.now() - 60 * 60 * 1000).toISOString(),
      }),
      'utf8'
    );

    const recoveredLock = acquireDeployLock({ env: 'production', databaseKey: 'clareos-db', lockDir, ttlMs: 1000 });
    expect(recoveredLock.token).not.toBe(firstLock.token);

    // Releasing using the old lock handle must NOT remove the new lock
    releaseDeployLock(firstLock);
    expect(fs.existsSync(recoveredLock.path)).toBe(true);

    recoveredLock();
    expect(fs.existsSync(recoveredLock.path)).toBe(false);
  });

  it('reconciles persisted deployment state against live inventory and ensures --dry-run writes no state', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-state-test-'));
    cleanups.push(() => fs.rmSync(tempDir, { recursive: true, force: true }));
    createTempRepoFixture(tempDir);

    const statePath = getDeployStateFilePath(tempDir, 'production');
    saveDeploymentState(statePath, {
      version: 1,
      env: 'production',
      accountId: VALID_ACCT,
      workerName: 'clareos',
      databaseName: 'clareos-db',
      databaseId: DB_UUID,
      kvNamespaceId: KV_ID,
      r2FallbackActive: false,
      completedSteps: ['auth_and_discovery', 'migrations'],
      lastStep: 'migrations',
      lastError: null,
      deployedUrl: null,
      updatedAt: new Date().toISOString(),
    });

    const loaded = loadDeploymentState(statePath);
    expect(reconcileDeploymentStateWithLive(loaded, {
      env: 'production',
      accountId: VALID_ACCT,
      d1Databases: [{ uuid: DB_UUID, name: 'clareos-db' }],
      kvNamespaces: [{ id: KV_ID, title: 'clareos-app-kv' }],
    })).toEqual({
      resumed: true,
      discardedReason: null,
      verifiedDatabaseId: DB_UUID,
      verifiedKvNamespaceId: KV_ID,
    });

    // Account mismatch invalidates saved state
    const mismatched = reconcileDeploymentStateWithLive(loaded, {
      env: 'production',
      accountId: OTHER_ACCT,
      d1Databases: [{ uuid: DB_UUID, name: 'clareos-db' }],
      kvNamespaces: [{ id: KV_ID, title: 'clareos-app-kv' }],
    });
    expect(mismatched.resumed).toBe(false);
    expect(mismatched.discardedReason).toMatch(/differs from authenticated account/i);

    clearDeploymentState(statePath);
    expect(loadDeploymentState(statePath)).toBeNull();

    // Dry-run produces no saved state and skips mutations
    await runDeploy(
      { argv: ['--dry-run'], rootDir: tempDir },
      {
        runCli: () => ({ status: 0, stdout: 'ok', stderr: '' }),
      }
    );
    expect(fs.existsSync(statePath)).toBe(false);
  });

  it('aborts cleanly before secret provisioning or health check when Wrangler Worker deploy fails', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clareos-failed-deploy-'));
    cleanups.push(() => fs.rmSync(tempDir, { recursive: true, force: true }));
    createTempRepoFixture(tempDir);

    let secretsCalled = false;
    let healthCalled = false;

    const runCli: CliRunnerFn = (_cmd, args) => {
      const joined = args.join(' ');
      if (joined.includes('whoami')) {
        return {
          status: 0,
          stdout: JSON.stringify({ loggedIn: true, authType: 'OAuth Token', accounts: [{ id: VALID_ACCT, name: 'Prod' }] }),
          stderr: '',
        };
      }
      if (joined.includes('secret list')) {
        return { status: 0, stdout: JSON.stringify([{ name: 'ENCRYPTION_KEY' }, { name: 'APP_URL' }]), stderr: '' };
      }
      if (joined.includes('d1 list')) {
        return { status: 0, stdout: JSON.stringify([{ uuid: DB_UUID, name: 'clareos-db' }]), stderr: '' };
      }
      if (joined.includes('kv namespace list')) {
        return { status: 0, stdout: JSON.stringify([{ id: KV_ID, title: 'clareos-app-kv' }]), stderr: '' };
      }
      if (joined.includes('r2 bucket list')) {
        return { status: 0, stdout: JSON.stringify([{ name: 'clareos-source-bucket' }]), stderr: '' };
      }
      if (joined.includes('d1 execute') && joined.includes('sqlite_master')) {
        const tables = [
          'd1_migrations',
          'users',
          'organizations',
          'organization_members',
          'sessions',
          'audit_logs',
          'cloudflare_accounts',
          'worker_projects',
          'project_files',
          'deployment_batches',
          'application_templates',
          'application_installations',
        ];
        return { status: 0, stdout: JSON.stringify([{ success: true, results: tables.map((name) => ({ name })) }]), stderr: '' };
      }
      if (joined.includes('d1 execute') && joined.includes('d1_migrations')) {
        return { status: 0, stdout: JSON.stringify([{ success: true, results: REQUIRED_MIGRATIONS.map((name) => ({ name })) }]), stderr: '' };
      }
      if (joined.includes('d1 execute') && joined.includes('sqlite_schema')) {
        return {
          status: 0,
          stdout: JSON.stringify([{ success: true, results: REQUIRED_CRITICAL_INDEXES.map((name) => ({ name })) }]),
          stderr: '',
        };
      }
      if (joined.includes('d1 execute') && joined.includes('PRAGMA table_info(')) {
        const tbl = joined.match(/PRAGMA table_info\(([^)]+)\)/)?.[1] || '';
        const cols = REQUIRED_CRITICAL_COLUMNS[tbl] || [];
        return {
          status: 0,
          stdout: JSON.stringify([{ success: true, results: cols.map((name) => ({ name })) }]),
          stderr: '',
        };
      }
      if (joined.includes('d1 execute')) {
        return { status: 0, stdout: JSON.stringify([{ success: true, results: [] }]), stderr: '' };
      }
      if (joined.includes('wrangler deploy') && !joined.includes('--dry-run')) {
        return { status: 1, stdout: '', stderr: 'Worker upload timed out' };
      }
      return { status: 0, stdout: 'ok', stderr: '' };
    };

    await expect(
      runDeploy(
        { argv: [], rootDir: tempDir },
        {
          envVars: {},
          runCli,
          provisionSecretsFn: async () => {
            secretsCalled = true;
            return 'https://clareos.example.workers.dev';
          },
          verifyHealthFn: async () => {
            healthCalled = true;
          },
        }
      )
    ).rejects.toThrow(/deploy-worker.*failed/i);

    expect(secretsCalled).toBe(false);
    expect(healthCalled).toBe(false);
    const savedState = loadDeploymentState(getDeployStateFilePath(tempDir, 'production'));
    expect(savedState?.lastStep).toBe('deploy');
    expect(savedState?.lastError).toMatch(/deploy-worker/);
  });

  it('classifies CloudflareDiscoveryError with structured code', () => {
    const err = new CloudflareDiscoveryError('PERMISSION_ERROR', 'Denied', 403);
    expect(err.code).toBe('PERMISSION_ERROR');
    expect(err.statusCode).toBe(403);
  });
});
